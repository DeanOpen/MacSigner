// Approval for browser signing requests. The ESIGN WebSocket hands each
// CER_001 / ONLINE_XML_CER_001 / ONLINE_SUBMIT_SIGNING_001 request to
// `BrowserSigning`, which shows a prompt in the app window ("esign-sign-request")
// and waits for `esign_answer`: the certificate the user chose and, for a
// token, the PIN. Nothing is signed without that answer. The PIN is used for
// this request's login only and is never logged or returned to the page.
use crate::{AppState, approval, commands};
use macsigner::ctsign::{
    approval::Approver,
    certificate,
    model::CertificateInfo,
    session::{self, TokenLoginLost},
};
use macsigner::esign::bridge::{Backend, Key, KeyRequest, Refusal, Zeroizing};
use serde::Serialize;
use std::{
    collections::HashMap,
    error::Error,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;

/// How long a prompt waits for the user before the request fails.
const WAIT: Duration = Duration::from_secs(120);

struct Answer {
    cert_id: Option<String>,
    pin: Option<Zeroizing<String>>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Prompt {
    id: u64,
    code: String,
    origin: String,
    count: usize,
    sha1: bool,
    serials: Vec<String>,
    tin: Option<String>,
    /// The page sent a PIN_CODE; the user may leave the PIN field empty.
    pin_provided: bool,
    certificates: Vec<commands::CertDto>,
    timeout_secs: u64,
    /// Why the prompt appears again (token login lost); omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    notice: Option<String>,
    /// vInvoice getCert in the "once" mode: this choice also covers the next signing.
    covers_next: bool,
    /// The user approved this signing at the getCert before it; only the PIN may be missing.
    pre_approved: bool,
    /// What is being signed, one line each.
    details: Vec<String>,
}

/// Request codes that are never repeated automatically after a lost token login, because
/// running them again is not safe. The login is still recovered (module restarted, token
/// identities dropped), the failure is returned as a normal error, and the next request asks for
/// the PIN.
/// - `VINVOICE_SIGN_INVOICES` issues documents on a remote server: after a partial run some
///   invoices already exist, and a rerun from the start would submit them again.
const NO_AUTO_RETRY: [&str; 1] = ["VINVOICE_SIGN_INVOICES"];

/// Whether a request may be asked again once, silently, after the token login was lost.
fn auto_retry_allowed(code: &str) -> bool {
    !NO_AUTO_RETRY.iter().any(|c| c.eq_ignore_ascii_case(code))
}

/// Shown when the same request is asked again because the token login was lost.
const RELOGIN_NOTICE: &str = "Phiên đăng nhập token đã bị ngắt, nhập lại PIN";

#[derive(Default)]
pub struct BrowserSigning {
    app: OnceLock<AppHandle>,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, mpsc::Sender<Answer>>>,
    /// The prompt on screen, for a window that loads after it was sent.
    current: Mutex<Option<Prompt>>,
    /// One prompt at a time; further requests wait their turn.
    turn: Mutex<()>,
    listing: Mutex<()>,
}

impl BrowserSigning {
    pub fn attach(&self, app: AppHandle) {
        let _ = self.app.set(app);
    }

    /// A prompt is on screen waiting for the user.
    pub fn busy(&self) -> bool {
        self.current.lock().map(|c| c.is_some()).unwrap_or(false)
    }

    /// Raises the window and tells the user a prompt is waiting. Newer macOS refuses to let an
    /// app take focus from the browser the user is working in, so when the window is still not
    /// focused a system notification (generic text only) asks the user to open MacSigner; the
    /// Dock icon also bounces.
    fn bring_to_front(app: &AppHandle) {
        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
        // set_focus takes effect asynchronously; this runs on a request thread, so waiting is harmless.
        std::thread::sleep(Duration::from_millis(400));
        let focused = window.is_focused().unwrap_or(false);
        if cfg!(debug_assertions) {
            eprintln!(
                "[bridge] after bring_to_front: visible={:?} minimized={:?} focused={focused}",
                window.is_visible().ok(),
                window.is_minimized().ok()
            );
        }
        if !focused {
            // A failure to notify (permission off) must not affect the request.
            let _ = app
                .notification()
                .builder()
                .title("MacSigner cần bạn xác nhận")
                .body("Mở MacSigner để chọn chứng thư hoặc nhập mã PIN cho yêu cầu ký.")
                .show();
        }
    }

    fn ask(&self, app: &AppHandle, prompt: Prompt) -> Result<Answer, Box<dyn Error>> {
        let id = prompt.id;
        let candidates: Vec<(&str, bool)> = prompt
            .certificates
            .iter()
            .map(|c| (c.id.as_str(), c.needs_pin))
            .collect();
        if let Some(cert_id) = approval::unprompted_choice(prompt.pre_approved, &candidates) {
            return Ok(Answer {
                cert_id: Some(cert_id),
                pin: None,
            });
        }
        let (sender, receiver) = mpsc::channel();
        self.waiting
            .lock()
            .map_err(|e| e.to_string())?
            .insert(id, sender);
        if let Ok(mut current) = self.current.lock() {
            *current = Some(prompt.clone());
        }
        Self::bring_to_front(app);
        let answer = app
            .emit("esign-sign-request", prompt)
            .map_err(|e| e.to_string())
            .and_then(|()| receiver.recv_timeout(WAIT).map_err(|e| e.to_string()));
        if let Ok(mut waiting) = self.waiting.lock() {
            waiting.remove(&id);
        }
        if let Ok(mut current) = self.current.lock() {
            *current = None;
        }
        answer.map_err(|_| {
            let _ = app.emit("esign-sign-closed", id);
            Refusal::TimedOut.into()
        })
    }
}

impl BrowserSigning {
    /// One prompt-and-sign round. `notice` is shown in the prompt (a retry after a lost login).
    fn attempt(
        &self,
        request: &KeyRequest,
        sign: &mut dyn FnMut(&dyn Key) -> Result<(), Box<dyn Error>>,
        notice: Option<&str>,
    ) -> Result<(), Box<dyn Error>> {
        let app = self.app.get().ok_or("Ứng dụng MacSigner chưa sẵn sàng")?;
        let _turn = self.turn.lock().map_err(|e| e.to_string())?;
        let state = app.state::<AppState>();
        let certificates = commands::browser_candidates(&state, |der| request.accepts(der));
        if certificates.is_empty() {
            return Err(Refusal::NoCertificate.into());
        }
        let answer = self.ask(
            app,
            Prompt {
                id: self.next.fetch_add(1, Ordering::SeqCst) + 1,
                code: request.code.clone(),
                origin: request.origin.clone(),
                count: request.count,
                sha1: request.uses_sha1(),
                serials: request.serials.clone(),
                tin: request.tin.clone(),
                pin_provided: request.pin.is_some(),
                certificates: certificates.clone(),
                timeout_secs: WAIT.as_secs(),
                notice: notice.map(String::from),
                covers_next: request.covers_next,
                pre_approved: request.pre_approved,
                details: request.details.clone(),
            },
        )?;
        let cert_id = answer.cert_id.ok_or(Refusal::Declined)?;
        if !certificates
            .iter()
            .any(|c| commands::same_serial(&c.id, &cert_id))
        {
            return Err("Chứng thư đã chọn không thuộc danh sách được phép".into());
        }
        let pin = answer.pin.or_else(|| request.pin.clone());
        commands::ensure_loaded(&state, &cert_id, pin.as_ref().map(|p| p.as_str()))?;
        drop(pin);
        state
            .signing
            .with_identity(&cert_id, |identity| {
                sign(identity).map_err(|e| anyhow::anyhow!(e.to_string()))
            })
            .map_err(|e| -> Box<dyn Error> {
                // Typed, so `with_key` can tell a lost token login from any other failure.
                if session::is_login_lost(&e) {
                    Box::new(TokenLoginLost::default())
                } else {
                    e.to_string().into()
                }
            })?
            .ok_or("Chứng thư không còn khả dụng")?;
        Ok(())
    }
}

impl Backend for BrowserSigning {
    /// If the token turns out to be logged out (another program used it, or it was replugged),
    /// `with_identity` has already dropped it and its siblings, so asking once more shows the
    /// PIN field again and the web page never sees the failure. Only once: a second loss fails.
    fn with_key(
        &self,
        request: &KeyRequest,
        sign: &mut dyn FnMut(&dyn Key) -> Result<(), Box<dyn Error>>,
    ) -> Result<(), Box<dyn Error>> {
        let retry_allowed = auto_retry_allowed(&request.code);
        session::retry_once(
            |retry| self.attempt(request, sign, retry.then_some(RELOGIN_NOTICE)),
            |error| retry_allowed && error.is::<TokenLoginLost>(),
        )
    }
}

impl Approver for BrowserSigning {
    fn available_certificates(&self) -> anyhow::Result<Vec<CertificateInfo>> {
        let app = self
            .app
            .get()
            .ok_or_else(|| anyhow::anyhow!("Ứng dụng MacSigner chưa sẵn sàng"))?;
        // The portal asks twice in a row; do not scan the token from two threads.
        let _listing = self
            .listing
            .lock()
            .map_err(|_| anyhow::anyhow!("Listing lock poisoned"))?;
        let state = app.state::<AppState>();
        let offered = commands::browser_candidates(&state, |der| {
            certificate::time_valid(der).unwrap_or(false)
        });
        let serials: Vec<&str> = offered.iter().map(|c| c.id.as_str()).collect();
        commands::known_certificates(&state, &serials)
    }
}

/// The prompt waiting for an answer, if any (the window may have missed the event).
#[tauri::command]
pub fn esign_pending(signing: State<'_, std::sync::Arc<BrowserSigning>>) -> Option<Prompt> {
    signing.current.lock().ok()?.clone()
}

/// The user's answer to a prompt: a certificate id to sign, or none to decline.
#[tauri::command]
pub fn esign_answer(
    signing: State<'_, std::sync::Arc<BrowserSigning>>,
    id: u64,
    cert_id: Option<String>,
    pin: Option<String>,
) -> Result<(), String> {
    let sender = signing
        .waiting
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&id)
        .ok_or("Yêu cầu ký đã hết hạn")?;
    sender
        .send(Answer {
            cert_id: cert_id.filter(|c| !c.is_empty()),
            pin: pin.filter(|p| !p.is_empty()).map(Zeroizing::new),
        })
        .map_err(|_| "Yêu cầu ký đã hết hạn".to_string())
}

#[cfg(test)]
mod tests {
    use super::auto_retry_allowed;

    #[test]
    fn requests_that_issue_documents_are_not_retried_automatically() {
        assert!(!auto_retry_allowed("VINVOICE_SIGN_INVOICES"));
        assert!(!auto_retry_allowed("vinvoice_sign_invoices"));
    }

    #[test]
    fn signing_and_certificate_requests_keep_the_single_retry() {
        for code in [
            "CER_001",
            "ONLINE_XML_CER_001",
            "ONLINE_SUBMIT_SIGNING_001",
            "VINVOICE_GETCERT",
            "VINVOICE_SIGN",
        ] {
            assert!(auto_retry_allowed(code), "{code}");
        }
    }
}
