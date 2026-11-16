//! One vInvoice request, from parsed message to replies.
//!
//! Every getCert, sign and signInvoices goes through the signing [`Backend`]:
//! in the desktop app that is the confirmation dialog (it shows the requesting
//! origin and, for signInvoices, the number of invoices) and the PIN prompt.
//! Without a backend (the headless `serve` command) these requests are refused,
//! exactly like ESIGN. Only one such operation runs at a time.
use super::{
    gateway::{self, Client, Flow, GatewayPolicy, Identity},
    notice::{self, Notifier},
    protocol::{self, CertInfo, InvoiceJob, Reply, Request, SignData, code},
    revocation::{self, Revocation, RevocationError},
    ticket::{ConfirmMode, Tickets},
};
use crate::esign::bridge::{self, Backend, KeyRequest, Refusal};
use std::{
    error::Error,
    sync::{Arc, Mutex, TryLockError},
    time::Duration,
};

pub const HEADLESS: &str = "vInvoice chỉ ký khi dịch vụ do ứng dụng MacSigner (app/) mở, để người dùng xác nhận và nhập PIN; chế độ dòng lệnh từ chối mọi yêu cầu ký";
const BUSY: &str = "MacSigner đang xử lý một yêu cầu ký khác, vui lòng thử lại sau";
const UNSUPPORTED_INSERT: &str = "MacSigner không hỗ trợ đăng ký chứng thư từ token (insertCert). Hãy tải chứng thư lên trang bằng tay";

/// What the activity history records about a request. Never payloads, tokens,
/// hashes, invoice contents or PINs.
#[derive(Debug, Clone, Default)]
pub struct Log {
    pub action: String,
    pub target: String,
    pub ok: bool,
    /// The reply's messageCode, or "OK".
    pub status: String,
    pub message: String,
    pub signing: bool,
    pub certificate: String,
    pub signer: String,
    /// signInvoices that ran: (signed, total) invoices.
    pub invoices: Option<(usize, usize)>,
}

pub struct Outcome {
    /// Close the WebSocket after the replies.
    pub close: bool,
    pub log: Log,
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    GetCert,
    Sign,
}

pub struct Handler {
    backend: Option<Arc<dyn Backend>>,
    policy: Arc<dyn GatewayPolicy>,
    busy: Mutex<()>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    wait: Arc<dyn Fn(Duration) + Send + Sync>,
    /// Approval tickets: a confirmed getCert covers the next signing.
    tickets: Arc<Tickets>,
    /// Told the result of every sign / signInvoices (the desktop app).
    notifier: Option<Arc<dyn Notifier>>,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn fail(message_code: &str, content: impl Into<String>) -> Box<Reply> {
    Box::new(Reply::failure(message_code, content))
}

type Signed = Result<(Reply, Revocation), Box<Reply>>;

fn refuse(log: &mut Log, reply: &Reply, message: &str) {
    log.ok = false;
    log.status = reply.message_code.clone().unwrap_or_default();
    log.message = message.to_owned();
}

impl Handler {
    pub fn new(backend: Option<Arc<dyn Backend>>, policy: Arc<dyn GatewayPolicy>) -> Self {
        Self {
            backend,
            policy,
            busy: Mutex::new(()),
            clock: Arc::new(now),
            wait: Arc::new(std::thread::sleep),
            tickets: Arc::new(Tickets::default()),
            notifier: None,
        }
    }

    /// Shares the approval tickets (and the confirmation mode) with the service
    /// that owns this handler, so a changed setting applies without a restart.
    pub fn with_tickets(mut self, tickets: Arc<Tickets>) -> Self {
        self.tickets = tickets;
        self
    }

    /// Reports each finished signing to `notifier`.
    pub fn with_notifier(mut self, notifier: Arc<dyn Notifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Replaces the clock (Unix seconds) used for certificate validity; tests.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the sleep between gateway polls; tests.
    pub fn with_wait(mut self, wait: Arc<dyn Fn(Duration) + Send + Sync>) -> Self {
        self.wait = wait;
        self
    }

    /// Handles one text frame from `origin`; every reply goes to `emit` as it
    /// is produced (signInvoices sends one per invoice).
    pub fn handle(&self, origin: &str, bytes: &[u8], emit: &mut dyn FnMut(Reply)) -> Outcome {
        let request = match protocol::parse(bytes) {
            Ok(r) => r,
            Err(reply) => {
                let reply = *reply;
                let mut log = Log {
                    action: "Yêu cầu không hợp lệ".into(),
                    ..Log::default()
                };
                refuse(&mut log, &reply, reply.content.as_deref().unwrap_or(""));
                emit(reply);
                return Outcome { close: true, log };
            }
        };
        let mut log = Log {
            action: request.action().into(),
            ..Log::default()
        };
        match request {
            Request::Finish => {
                log.ok = true;
                log.status = "OK".into();
                Outcome { close: true, log }
            }
            Request::InsertCert => {
                // Registering a certificate on the account is not implemented.
                let reply = Reply::failure(code::NOCERTIFICATE, UNSUPPORTED_INSERT);
                refuse(&mut log, &reply, UNSUPPORTED_INSERT);
                emit(reply);
                Outcome { close: true, log }
            }
            request => {
                // getCert answers HAVE_ERROR, the signing requests HAVE_ERROR_WHEN_SIGING.
                let refusal = if matches!(request, Request::GetCert) {
                    code::HAVE_ERROR
                } else {
                    code::HAVE_ERROR_WHEN_SIGING
                };
                let Some(backend) = self.backend.as_deref() else {
                    let reply = Reply::failure(refusal, HEADLESS);
                    refuse(&mut log, &reply, HEADLESS);
                    emit(reply);
                    return Outcome { close: true, log };
                };
                let _turn = match self.busy.try_lock() {
                    Ok(guard) => guard,
                    Err(TryLockError::Poisoned(p)) => p.into_inner(),
                    Err(TryLockError::WouldBlock) => {
                        let reply = Reply::failure(refusal, BUSY);
                        refuse(&mut log, &reply, BUSY);
                        emit(reply);
                        return Outcome { close: true, log };
                    }
                };
                let keep_open = matches!(request, Request::GetCert);
                let log = match request {
                    Request::GetCert => self.get_cert(origin, backend, log, emit),
                    Request::Sign(data) => self.sign(origin, backend, data, log, emit),
                    Request::SignInvoices(job) => {
                        self.sign_invoices(origin, backend, job, log, emit)
                    }
                    Request::Finish | Request::InsertCert => unreachable!(),
                };
                if let Some(notice) = notice::notice_for(&log)
                    && let Some(notifier) = &self.notifier
                {
                    notifier.notify(&notice);
                }
                // The vendor tool keeps the session after a good getCert only.
                Outcome {
                    close: !(keep_open && log.ok),
                    log,
                }
            }
        }
    }

    /// Validity dates, serial match and the revocation hook, in that order.
    fn check_certificate(
        &self,
        der: &[u8],
        expect_serial: Option<&str>,
    ) -> Result<(CertInfo, Revocation), Box<Reply>> {
        let info = CertInfo::parse(der).map_err(|m| fail(code::HAVE_ERROR_WHEN_SIGING, m))?;
        if expect_serial.is_some_and(|s| s != info.serial) {
            return Err(fail(
                code::INVALID_CERT_TO_SIGN,
                "Chứng thư được chọn không khớp serial mà trang yêu cầu",
            ));
        }
        if !info.is_valid_at((self.clock)()) {
            return Err(fail(
                code::INVALID_CERT_TO_SIGN,
                "Chứng thư đã hết hạn hoặc chưa có hiệu lực",
            ));
        }
        // HOOK: the vendor tool does an OCSP lookup here (see `revocation`).
        match revocation::check(der) {
            Ok(result) => Ok((info, result)),
            Err(RevocationError::Revoked) => {
                Err(fail(code::INVALID_CERT_TO_SIGN, "Chứng thư đã bị thu hồi"))
            }
            Err(RevocationError::Unreachable) => Err(fail(
                code::NO_INTERNET_CONNECTION_TO_VALIDATE_CERT_TO_SIGN,
                "Không kết nối được máy chủ kiểm tra thu hồi chứng thư",
            )),
            Err(RevocationError::Failed) => Err(fail(
                code::HAVE_ERROR_WHEN_SIGING,
                "Không kiểm tra được trạng thái thu hồi của chứng thư",
            )),
        }
    }

    fn describe(&self, log: &mut Log, der: &[u8]) {
        let (serial, subject) = bridge::describe(der);
        log.certificate = CertInfo::parse(der).map(|i| i.serial).unwrap_or(serial);
        log.signer = subject;
    }

    fn get_cert(
        &self,
        origin: &str,
        backend: &dyn Backend,
        mut log: Log,
        emit: &mut dyn FnMut(Reply),
    ) -> Log {
        let mut request = KeyRequest::for_service("VINVOICE_GETCERT", origin, Vec::new(), 1, false);
        request.covers_next = self.tickets.mode() == ConfirmMode::Once;
        let mut chosen: Option<Vec<u8>> = None;
        let result = backend.with_key(&request, &mut |key| {
            chosen = Some(key.certificate().to_vec());
            Ok(())
        });
        let reply = match (result, chosen) {
            (Err(e), _) => failure_reply(e.as_ref(), Op::GetCert),
            (Ok(()), None) => Reply::failure(code::HAVE_ERROR, "Không lấy được chứng thư"),
            (Ok(()), Some(der)) => {
                self.describe(&mut log, &der);
                match self.check_certificate(&der, None) {
                    Ok((info, checked)) => {
                        log.ok = true;
                        log.status = "OK".into();
                        log.message = revocation::describe(checked).into();
                        // The user confirmed this certificate: the next signing
                        // with it, from this origin, needs no second dialog.
                        self.tickets.issue(origin, &info.serial);
                        emit(Reply {
                            serial: Some(info.serial.clone()),
                            cert_raw: Some(info.cert_raw(&der)),
                            ..Reply::default()
                        });
                        return log;
                    }
                    Err(mut reply) => {
                        if reply.message_code.as_deref() == Some(code::HAVE_ERROR_WHEN_SIGING) {
                            reply.message_code = Some(code::HAVE_ERROR.into());
                        }
                        *reply
                    }
                }
            }
        };
        refuse(&mut log, &reply, reply.content.as_deref().unwrap_or(""));
        emit(reply);
        log
    }

    fn sign(
        &self,
        origin: &str,
        backend: &dyn Backend,
        data: SignData,
        mut log: Log,
        emit: &mut dyn FnMut(Reply),
    ) -> Log {
        log.signing = true;
        log.target = format!("{} mục", data.items.len());
        let serials = protocol::serial_decimal(&data.serial).into_iter().collect();
        let mut request =
            KeyRequest::for_service("VINVOICE_SIGN", origin, serials, data.items.len(), true);
        request.pre_approved = self.tickets.take(origin, &data.serial);
        let mut outcome: Option<(Vec<u8>, Signed)> = None;
        let result = backend.with_key(&request, &mut |key| {
            let der = key.certificate().to_vec();
            let signed =
                self.check_certificate(&der, Some(&data.serial))
                    .and_then(|(info, checked)| {
                        let signature =
                            protocol::sign_items(&data.items, &mut |d| protocol::sign_sha1(key, d))
                                .map_err(|_| {
                                    Reply::failure(
                                        code::HAVE_ERROR_WHEN_SIGING,
                                        "Token không ký được dữ liệu",
                                    )
                                })?;
                        Ok((
                            Reply {
                                serial: Some(info.serial.clone()),
                                cert_raw: Some(info.cert_raw(&der)),
                                sign_value: Some(signature),
                                ..Reply::default()
                            },
                            checked,
                        ))
                    });
            outcome = Some((der, signed));
            Ok(())
        });
        let reply = match (result, outcome) {
            (Err(e), _) => failure_reply(e.as_ref(), Op::Sign),
            (Ok(()), None) => Reply::failure(
                code::HAVE_ERROR_WHEN_SIGING,
                "Chương trình ký không trả về chữ ký",
            ),
            (Ok(()), Some((der, signed))) => {
                self.describe(&mut log, &der);
                match signed {
                    Ok((reply, checked)) => {
                        log.ok = true;
                        log.status = "OK".into();
                        log.message = revocation::describe(checked).into();
                        emit(reply);
                        return log;
                    }
                    Err(reply) => *reply,
                }
            }
        };
        refuse(&mut log, &reply, reply.content.as_deref().unwrap_or(""));
        emit(reply);
        log
    }

    fn sign_invoices(
        &self,
        origin: &str,
        backend: &dyn Backend,
        job: InvoiceJob,
        mut log: Log,
        emit: &mut dyn FnMut(Reply),
    ) -> Log {
        log.signing = true;
        let total = job.total();
        // The gateway receives the user's credentials: check it before anything
        // else, including before bothering the user for a PIN.
        let base = match self.policy.resolve(origin, &job.gateway) {
            Ok(base) => base,
            Err(why) => {
                let reply = Reply::failure(code::FORCE_CLOSE, why);
                log.target = format!("{total} hóa đơn");
                refuse(
                    &mut log,
                    &reply,
                    "Từ chối: địa chỉ máy chủ hóa đơn (gateWay) không được phép",
                );
                emit(reply);
                return log;
            }
        };
        log.target = format!("{total} hóa đơn · {}", base.as_str());
        let serials = protocol::serial_decimal(&job.serial).into_iter().collect();
        let mut request =
            KeyRequest::for_service("VINVOICE_SIGN_INVOICES", origin, serials, total, true);
        request.pre_approved = self.tickets.take(origin, &job.serial);
        let client = Client::new(base, &job.token);
        let mut rejected: Option<(Vec<u8>, Reply)> = None;
        let mut ran: Option<(Vec<u8>, Revocation, gateway::Summary)> = None;
        let result = backend.with_key(&request, &mut |key| {
            let der = key.certificate().to_vec();
            let (info, checked) = match self.check_certificate(&der, Some(&job.serial)) {
                Ok(v) => v,
                Err(reply) => {
                    rejected = Some((der, *reply));
                    return Ok(());
                }
            };
            let identity = Identity {
                serial: info.serial.clone(),
                cert_raw: info.cert_raw(&der),
            };
            let cert_base64 = gateway::cert_string(&der);
            let issue_date = job.issue_date.clone().unwrap_or_else(|| {
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            });
            let wait = self.wait.clone();
            let flow = Flow {
                client: &client,
                serial_sent: &job.serial_sent,
                cert_base64: &cert_base64,
                issue_date: &issue_date,
                identity: &identity,
                wait: &*wait,
            };
            let summary = gateway::sign_invoices(
                &flow,
                &job.invoices,
                &mut |hash| protocol::sign_sha1(key, hash),
                emit,
            );
            ran = Some((der, checked, summary));
            Ok(())
        });
        match (result, rejected, ran) {
            (Err(e), _, _) => {
                let reply = failure_reply(e.as_ref(), Op::Sign);
                refuse(&mut log, &reply, reply.content.as_deref().unwrap_or(""));
                emit(reply);
            }
            (Ok(()), Some((der, reply)), _) => {
                self.describe(&mut log, &der);
                refuse(&mut log, &reply, reply.content.as_deref().unwrap_or(""));
                emit(reply);
            }
            (Ok(()), None, Some((der, checked, summary))) => {
                self.describe(&mut log, &der);
                log.ok = !summary.fatal && summary.signed == summary.total;
                log.status = if summary.fatal {
                    code::FORCE_CLOSE
                } else {
                    "OK"
                }
                .into();
                log.invoices = Some((summary.signed, summary.total));
                log.message = format!(
                    "Đã ký {}/{} hóa đơn. {}",
                    summary.signed,
                    summary.total,
                    revocation::describe(checked)
                );
            }
            (Ok(()), None, None) => {
                let reply = Reply::failure(
                    code::HAVE_ERROR_WHEN_SIGING,
                    "Chương trình ký không trả về chữ ký",
                );
                refuse(&mut log, &reply, reply.content.as_deref().unwrap_or(""));
                emit(reply);
            }
        }
        log
    }
}

/// The reply for a backend that did not sign.
fn failure_reply(error: &(dyn Error + 'static), op: Op) -> Reply {
    match error.downcast_ref::<Refusal>() {
        Some(Refusal::Declined | Refusal::TimedOut) => {
            Reply::failure(code::FORCE_CLOSE, error.to_string())
        }
        Some(Refusal::NoCertificate) if op == Op::GetCert => Reply::failure(
            code::NO_USB_TOKEN_TO_SIGN,
            "Không tìm thấy token hoặc chứng thư còn hiệu lực; hãy cắm token rồi thử lại",
        ),
        Some(Refusal::NoCertificate) => Reply::failure(
            code::INVALID_CERT_TO_SIGN,
            "Không tìm thấy chứng thư khớp serial yêu cầu còn hiệu lực trên token",
        ),
        None if op == Op::GetCert => Reply::failure(code::HAVE_ERROR, error.to_string()),
        None => Reply::failure(code::HAVE_ERROR_WHEN_SIGING, error.to_string()),
    }
}
