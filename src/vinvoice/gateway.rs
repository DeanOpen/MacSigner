//! The invoice gateway: where `signInvoices` sends the hashes the server builds
//! and the signatures it gets back.
//!
//! SECURITY. `gateWay` comes from a web page and the requests carry the user's
//! `vinvoiceToken` (base64 of the account's user name and password), so the URL
//! is validated before anything is sent ([`validate_gateway`]): https only, no
//! userinfo, no IP literal, no query/fragment/escapes, and the host must be the
//! host of the request's allowed Origin or a subdomain of it. Redirects are not
//! followed (a redirect would carry the Authorization header elsewhere) and TLS
//! certificates are always verified; the vendor tool turns both checks off.
//! The token, hashes and invoice contents are never logged.
use super::protocol::{InvoiceDto, Reply, code, sign_hash_value};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{error::Error, net::Ipv4Addr, time::Duration};
use zeroize::Zeroizing;

type BoxResult<T> = Result<T, Box<dyn Error>>;

/// Shown when the gateway gave no usable message (the vendor's text).
pub const GENERIC_ERROR: &str = "Có lỗi trong quá trình ký hóa đơn, bạn vui lòng thực hiện lại!";

// ---- URL allow-list ---------------------------------------------------------

/// A gateway base URL that passed a [`GatewayPolicy`]; no trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayUrl(String);

impl GatewayUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.0, path)
    }
}

/// Decides whether the page may point the helper at a gateway URL.
pub trait GatewayPolicy: Send + Sync {
    /// `origin` is the connection's (already allow-listed) Origin.
    fn resolve(&self, origin: &str, gateway: &str) -> Result<GatewayUrl, String>;
}

/// Production policy: [`validate_gateway`].
pub struct HostPolicy;

impl GatewayPolicy for HostPolicy {
    fn resolve(&self, origin: &str, gateway: &str) -> Result<GatewayUrl, String> {
        validate_gateway(origin, gateway)
    }
}

/// For tests only: accepts `http://127.0.0.1:<port>[/path]` and nothing else,
/// so a mock server on this machine can stand in for the gateway. It cannot
/// send a credential off the machine, but production never installs it.
pub struct LoopbackHttpForTests;

impl GatewayPolicy for LoopbackHttpForTests {
    fn resolve(&self, _origin: &str, gateway: &str) -> Result<GatewayUrl, String> {
        let rest = gateway
            .strip_prefix("http://127.0.0.1:")
            .ok_or("chỉ chấp nhận http://127.0.0.1 khi thử nghiệm")?;
        let (port, path) = rest.split_once('/').unwrap_or((rest, ""));
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("cổng không hợp lệ".into());
        }
        Ok(GatewayUrl(
            format!("http://127.0.0.1:{port}/{path}")
                .trim_end_matches('/')
                .to_owned(),
        ))
    }
}

fn is_dns_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    // A single label ("localhost", "intranet") is never a public site.
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return false;
        }
    }
    // The top-level label is letters (or punycode), which also rules out every
    // spelling of an IPv4 address: 127.0.0.1, 2130706433, 0x7f.1, 127.1 ...
    let tld = labels[labels.len() - 1];
    (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || (tld.starts_with("xn--") && tld.len() > 4)
}

/// `host[:port]` with a lower-cased DNS host; port None when absent.
fn host_and_port(authority: &str) -> Result<(String, Option<u16>), String> {
    if authority.is_empty() || authority.contains(['@', '[', ']']) {
        return Err("địa chỉ không được chứa thông tin đăng nhập hoặc IP literal".into());
    }
    if authority.matches(':').count() > 1 {
        return Err("địa chỉ máy chủ không hợp lệ".into());
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => {
            let value: u16 = port.parse().map_err(|_| "cổng không hợp lệ".to_string())?;
            if value == 0 || value.to_string() != port {
                return Err("cổng không hợp lệ".into());
            }
            (host, Some(value))
        }
        None => (authority, None),
    };
    let host = host.to_ascii_lowercase();
    if host.parse::<Ipv4Addr>().is_ok() || !is_dns_name(&host) {
        return Err("máy chủ phải là tên miền, không phải địa chỉ IP".into());
    }
    Ok((host, port))
}

fn valid_path(path: &str) -> bool {
    path.split('/').skip(1).all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    })
}

/// Checks a page-supplied gateway URL against the request's allowed `origin`
/// (`https://host[:port]`) and returns the normalized base URL.
///
/// Accepted: `https://<host>[:<port>][/<path>]` where host is the origin's host
/// or one of its subdomains (label boundary, so `evilvinvoice.viettel.vn` and
/// `vinvoice.viettel.vn.evil.com` do not match), and the port is 443 or the
/// origin's own port. Everything else is an error.
pub fn validate_gateway(origin: &str, gateway: &str) -> Result<GatewayUrl, String> {
    let (allowed_host, allowed_port) = origin
        .strip_prefix("https://")
        .ok_or("origin không phải https")
        .and_then(|authority| host_and_port(authority).map_err(|_| "origin không phải tên miền"))?;
    let reject = |why: &str| Err(format!("Địa chỉ máy chủ hóa đơn bị từ chối: {why}"));
    if gateway.len() > 2048 || !gateway.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return reject("ký tự không hợp lệ");
    }
    if gateway.contains(['\\', '?', '#', '%']) {
        return reject("không được có query, fragment hoặc ký tự escape");
    }
    if !gateway
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        return reject("bắt buộc dùng https");
    }
    let rest = &gateway[8..];
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return reject("không được có thông tin đăng nhập (userinfo)");
    }
    let (host, port) = match host_and_port(authority) {
        Ok(v) => v,
        Err(why) => return reject(&why),
    };
    let same = host == allowed_host;
    let sub = host
        .strip_suffix(&allowed_host)
        .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1);
    if !(same || sub) {
        return reject("máy chủ không thuộc trang web đã được cho phép");
    }
    if port.is_some_and(|p| p != 443 && Some(p) != allowed_port) {
        return reject("cổng không được phép");
    }
    let path = path.trim_end_matches('/');
    if !valid_path(path) {
        return reject("đường dẫn không hợp lệ");
    }
    let port = port.filter(|p| *p != 443);
    Ok(GatewayUrl(match port {
        Some(p) => format!("https://{host}:{p}{path}"),
        None => format!("https://{host}{path}"),
    }))
}

// ---- HTTP client ------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: Option<u16>,
    /// What to show on the page.
    pub message: String,
}

pub struct Client {
    base: GatewayUrl,
    authorization: Zeroizing<String>,
    agent: ureq::Agent,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base)
            .field("authorization", &"<redacted>")
            .finish()
    }
}

const MAX_RESPONSE: u64 = 16 * 1024 * 1024;

impl Client {
    /// `token` is the page's `vinvoiceToken`; it is sent as `Basic <token>`.
    pub fn new(base: GatewayUrl, token: &str) -> Self {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .timeout_connect(Some(Duration::from_secs(10)))
            // A redirect would forward the Authorization header to another host.
            .max_redirects(0)
            .http_status_as_error(false)
            // Verification stays on: the system trust store decides.
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Self {
            base,
            authorization: Zeroizing::new(format!("Basic {token}")),
            agent: config.into(),
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> Result<Value, ApiError> {
        let url = self.base.endpoint(path);
        let failure = |status: Option<u16>, message: &str| ApiError {
            status,
            message: message.to_owned(),
        };
        let response = match method {
            "GET" => self
                .agent
                .get(&url)
                .header("Authorization", self.authorization.as_str())
                .header("Accept", "*/*")
                .header("X-USB-PLUGIN", "OK")
                .header("Content-Type", "application/json")
                .call(),
            _ => self
                .agent
                .post(&url)
                .header("Authorization", self.authorization.as_str())
                .header("Accept", "*/*")
                .header("X-USB-PLUGIN", "OK")
                .header("Content-Type", "application/json")
                .send(body.unwrap_or_default()),
        };
        let mut response = response.map_err(|_| failure(None, GENERIC_ERROR))?;
        let status = response.status().as_u16();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_to_vec()
            .map_err(|_| failure(Some(status), GENERIC_ERROR))?;
        let parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
        if !matches!(status, 200 | 201) {
            // The vendor shows the server's text for 4xx only.
            let message = (400..500)
                .contains(&status)
                .then(|| parsed.as_ref().and_then(server_message))
                .flatten()
                .unwrap_or_else(|| GENERIC_ERROR.to_owned());
            return Err(ApiError {
                status: Some(status),
                message,
            });
        }
        // Successful responses are {"data": ...}.
        Ok(parsed
            .and_then(|mut v| v.get_mut("data").map(Value::take))
            .unwrap_or(Value::Null))
    }

    pub fn get(&self, path: &str) -> Result<Value, ApiError> {
        self.call("GET", path, None)
    }

    pub fn post(&self, path: &str, body: &impl Serialize) -> Result<Value, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(|_| ApiError {
            status: None,
            message: GENERIC_ERROR.into(),
        })?;
        self.call("POST", path, Some(bytes))
    }
}

/// `data`, else `message`, else `error` of an error body, when it is a string.
fn server_message(body: &Value) -> Option<String> {
    let pick = ["data", "message", "error"]
        .iter()
        .map(|k| &body[*k])
        .find(|v| !v.is_null())?;
    pick.as_str().map(str::to_owned)
}

// ---- DTOs -------------------------------------------------------------------

/// The batch endpoints' `InvoicesDTO`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct InvoicesDto {
    #[serde(rename = "invoiceIds")]
    invoice_ids: Option<Vec<i64>>,
    serial: Option<String>,
    #[serde(rename = "certString")]
    cert_string: Option<String>,
    #[serde(rename = "issueDate")]
    issue_date: Option<Value>,
    #[serde(rename = "hashCode")]
    hash_code: Option<String>,
    #[serde(rename = "lstInvoiceDTO")]
    lst_invoice_dto: Option<Vec<InvoiceDto>>,
    #[serde(rename = "lstInvoiceListUpdate")]
    lst_invoice_list_update: Option<Value>,
}

fn parse_data<T: for<'de> Deserialize<'de>>(data: Value) -> Result<T, ApiError> {
    serde_json::from_value(data).map_err(|_| ApiError {
        status: None,
        message: GENERIC_ERROR.into(),
    })
}

// ---- the signing flow --------------------------------------------------------

const BEFORE_ONE: &str = "/invoice/draft/release/usb-token/before-sign";
const AFTER_ONE: &str = "/invoice/draft/release/usb-token/after-sign";
const BEFORE_MANY: &str = "/invoice/draft/release-invoices/usb-token/before-sign";
const AFTER_MANY: &str = "/invoice/draft/release-invoices/usb-token/after-sign";
const ROLLBACK: &str = "/invoice/update/usb-token/after-sign-fail";
const PARAMS: &str = "/app-params/get-app-params-by-partype?parType=CONFIG_REDIS_RELEASE_MULTI_USB";
const COMPLETED: &str = "/invoice/get-completed-invoices-after-sign";

/// The signing certificate as the replies describe it.
pub struct Identity {
    /// Upper-case hex serial.
    pub serial: String,
    /// "<issuer CN>,<base64 DER>".
    pub cert_raw: String,
}

pub struct Flow<'a> {
    pub client: &'a Client,
    /// `serialToCheck` as the page sent it.
    pub serial_sent: &'a str,
    /// Certificate DER in base64, no PEM header or line breaks.
    pub cert_base64: &'a str,
    /// RFC 3339.
    pub issue_date: &'a str,
    pub identity: &'a Identity,
    /// Sleeps between polls; tests pass a no-op.
    pub wait: &'a dyn Fn(Duration),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub signed: usize,
    pub total: usize,
    /// The run stopped with a FORCE_CLOSE or a single-invoice SIGN_ERROR.
    pub fatal: bool,
}

#[derive(Debug, Clone, Copy)]
struct Params {
    batch: usize,
    sleep_ms: u64,
    repeat: u32,
}

impl Flow<'_> {
    fn params(&self) -> Params {
        let mut p = Params {
            batch: 20,
            sleep_ms: 500,
            repeat: 5,
        };
        let Ok(Value::Array(list)) = self.client.get(PARAMS) else {
            return p;
        };
        for item in list {
            let value = item["parName"]
                .as_str()
                .and_then(|s| s.trim().parse::<u64>().ok());
            match (item["parCode"].as_str(), value) {
                // A hostile or broken gateway must not make the helper spin or stall.
                (Some("CONFIG_REDIS_RELEASE_MULTI_USB_BATCH"), Some(v)) => {
                    p.batch = v.clamp(1, 100) as usize
                }
                (Some("CONFIG_REDIS_RELEASE_MULTI_USB_SLEEP"), Some(v)) => p.sleep_ms = v.min(5000),
                (Some("CONFIG_REDIS_RELEASE_MULTI_USB_REPEAT"), Some(v)) => {
                    p.repeat = v.min(20) as u32
                }
                _ => {}
            }
        }
        p
    }

    /// Tells the gateway these invoices will not be signed. Best effort.
    fn roll_back(&self, ids: &[i64]) {
        let _ = self.client.post(ROLLBACK, &ids);
    }

    fn completed(
        &self,
        signature: &str,
        invoice: Option<InvoiceDto>,
        signed: usize,
        total: usize,
    ) -> Reply {
        Reply {
            cert_raw: Some(self.identity.cert_raw.clone()),
            sign_value: Some(signature.to_owned()),
            serial: Some(self.identity.serial.clone()),
            message_code: Some(code::COMPLETED_SIGN_ONE_INVOICE.into()),
            content: Some(progress(signed, total)),
            invoice_dto: invoice,
            filename: None,
        }
    }
}

fn progress(signed: usize, total: usize) -> String {
    format!("Đã ký thành công {signed}/{total} hóa đơn")
}

/// Signs the invoices `groups` through the gateway.
///
/// One invoice: before-sign, sign, after-sign. Several: batches of the size the
/// gateway configures, a COMPLETED reply per signed invoice, one after-sign per
/// batch, then polling until the gateway reports the batch complete. Any failure
/// after the gateway handed out hashes rolls those invoices back
/// (`after-sign-fail`). Replies go to `emit` as they happen; the last one,
/// `Đã ký thành công N/M hóa đơn` with a null messageCode, is sent unless the run
/// stopped fatally.
pub fn sign_invoices(
    flow: &Flow,
    groups: &[Vec<i64>],
    sign: &mut dyn FnMut(&[u8]) -> BoxResult<Vec<u8>>,
    emit: &mut dyn FnMut(Reply),
) -> Summary {
    let total: usize = groups.iter().map(Vec::len).sum();
    let signed = if let [only] = groups
        && let [id] = only.as_slice()
    {
        if !sign_one(flow, *id, total, sign, emit) {
            return Summary {
                signed: 0,
                total,
                fatal: true,
            };
        }
        1
    } else {
        sign_many(flow, groups, total, sign, emit)
    };
    emit(Reply {
        content: Some(progress(signed, total)),
        ..Reply::default()
    });
    Summary {
        signed,
        total,
        fatal: false,
    }
}

fn sign_one(
    flow: &Flow,
    id: i64,
    total: usize,
    sign: &mut dyn FnMut(&[u8]) -> BoxResult<Vec<u8>>,
    emit: &mut dyn FnMut(Reply),
) -> bool {
    let request = InvoiceDto {
        id: Some(id),
        serial: Some(flow.serial_sent.to_owned()),
        cert_string: Some(flow.cert_base64.to_owned()),
        issue_date: Some(json!(flow.issue_date)),
        ..InvoiceDto::default()
    };
    // Step 1: ask for the hash. Nothing is reserved yet, so nothing to roll back.
    let hashed = flow
        .client
        .post(BEFORE_ONE, &request)
        .and_then(parse_data::<InvoiceDto>);
    let mut hashed = match hashed {
        Ok(h) => h,
        Err(e) => {
            emit(Reply {
                invoice_dto: Some(request),
                ..Reply::failure(code::SIGN_ERROR, e.message)
            });
            return false;
        }
    };
    // Step 2: sign and hand the signature back; failures here release the invoice.
    let step = (|| -> Result<(String, Option<InvoiceDto>), String> {
        let hash = hashed.hash_value.as_deref().ok_or(GENERIC_ERROR)?;
        let signature = sign_hash_value(hash, sign).map_err(|_| GENERIC_ERROR.to_string())?;
        hashed.signature_value = Some(signature.clone());
        let after = flow
            .client
            .post(AFTER_ONE, &hashed)
            .and_then(parse_data::<Option<InvoiceDto>>)
            .map_err(|e| e.message)?;
        Ok((signature, after))
    })();
    match step {
        Ok((signature, after)) => {
            emit(flow.completed(&signature, after, 1, total));
            true
        }
        Err(message) => {
            flow.roll_back(&[id]);
            emit(Reply::failure(code::FORCE_CLOSE, message));
            false
        }
    }
}

fn sign_many(
    flow: &Flow,
    groups: &[Vec<i64>],
    total: usize,
    sign: &mut dyn FnMut(&[u8]) -> BoxResult<Vec<u8>>,
    emit: &mut dyn FnMut(Reply),
) -> usize {
    let params = flow.params();
    let mut signed = 0;
    for group in groups {
        for ids in group.chunks(params.batch) {
            let request = InvoicesDto {
                invoice_ids: Some(ids.to_vec()),
                serial: Some(flow.serial_sent.to_owned()),
                cert_string: Some(flow.cert_base64.to_owned()),
                issue_date: Some(json!(flow.issue_date)),
                ..InvoicesDto::default()
            };
            let hashed = flow
                .client
                .post(BEFORE_MANY, &request)
                .and_then(parse_data::<InvoicesDto>);
            let mut hashed = match hashed {
                Ok(h) => h,
                Err(e) => {
                    emit(Reply::failure(code::SIGN_ERROR, e.message));
                    continue;
                }
            };
            let mut done = Vec::new();
            for mut invoice in hashed.lst_invoice_dto.take().unwrap_or_default() {
                let signature = invoice
                    .hash_value
                    .as_deref()
                    .ok_or(())
                    .and_then(|h| sign_hash_value(h, sign).map_err(|_| ()));
                match signature {
                    Ok(signature) => {
                        invoice.signature_value = Some(signature.clone());
                        done.push(invoice.clone());
                        signed += 1;
                        emit(flow.completed(&signature, Some(invoice), signed, total));
                    }
                    Err(()) => {
                        if let Some(id) = invoice.id {
                            flow.roll_back(&[id]);
                        }
                        emit(Reply {
                            invoice_dto: Some(invoice),
                            ..Reply::failure(code::SIGN_ERROR, GENERIC_ERROR)
                        });
                    }
                }
            }
            if done.is_empty() {
                continue;
            }
            hashed.lst_invoice_dto = Some(done.clone());
            if let Err(e) = flow.client.post(AFTER_MANY, &hashed) {
                let released: Vec<i64> = done.iter().filter_map(|i| i.id).collect();
                flow.roll_back(&released);
                signed -= done.len();
                emit(Reply::failure(code::SIGN_ERROR, e.message));
                continue;
            }
            // The gateway finishes the batch asynchronously.
            let mut left = params.repeat;
            loop {
                (flow.wait)(Duration::from_millis(params.sleep_ms));
                let completed = flow.client.get(COMPLETED).ok().and_then(|v| v.as_u64());
                left = left.saturating_sub(1);
                if left == 0 || completed.is_some_and(|c| c >= ids.len() as u64) {
                    break;
                }
            }
        }
    }
    signed
}

/// Base64 DER without line breaks, as the gateway's `certString` wants it.
pub fn cert_string(der: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://vinvoice.viettel.vn";

    fn ok(gateway: &str) -> String {
        validate_gateway(ORIGIN, gateway)
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn rejected(gateway: &str) {
        assert!(
            validate_gateway(ORIGIN, gateway).is_err(),
            "{gateway} must be rejected"
        );
    }

    #[test]
    fn allows_the_origin_host_and_its_subdomains() {
        assert_eq!(
            ok("https://vinvoice.viettel.vn"),
            "https://vinvoice.viettel.vn"
        );
        assert_eq!(
            ok("https://vinvoice.viettel.vn/"),
            "https://vinvoice.viettel.vn"
        );
        assert_eq!(
            ok("https://vinvoice.viettel.vn/api"),
            "https://vinvoice.viettel.vn/api"
        );
        assert_eq!(
            ok("https://vinvoice.viettel.vn/api/"),
            "https://vinvoice.viettel.vn/api"
        );
        assert_eq!(
            ok("HTTPS://VInvoice.Viettel.VN/api"),
            "https://vinvoice.viettel.vn/api"
        );
        assert_eq!(
            ok("https://vinvoice.viettel.vn:443/api"),
            "https://vinvoice.viettel.vn/api"
        );
        assert_eq!(
            ok("https://gw.api.vinvoice.viettel.vn/services/v1"),
            "https://gw.api.vinvoice.viettel.vn/services/v1"
        );
    }

    #[test]
    fn rejects_other_hosts_and_lookalikes() {
        for gateway in [
            "https://evil.com",
            "https://vinvoice.viettel.vn.evil.com",
            "https://evilvinvoice.viettel.vn",
            "https://xvinvoice.viettel.vn/api",
            "https://viettel.vn",
            "https://vinvoice.viettel.vn.",
            "https://.vinvoice.viettel.vn",
            "https://vinvoice.viettel.vn..evil.com",
            "https://vinvoice-viettel.vn",
            "https://vinvoice.viettel.vn.attacker.example/api",
            "https://vinvoice.viettel.vn_.evil.com",
            "https://vinvoice%2eviettel.vn",
            "https://vinvoice.viettel.vn%2f@evil.com",
            "https://vіnvoice.viettel.vn",
        ] {
            rejected(gateway);
        }
    }

    #[test]
    fn rejects_userinfo_tricks() {
        for gateway in [
            "https://user:pass@vinvoice.viettel.vn/api",
            "https://user@vinvoice.viettel.vn",
            "https://vinvoice.viettel.vn@evil.com",
            "https://vinvoice.viettel.vn:443@evil.com",
            "https://evil.com#@vinvoice.viettel.vn",
            "https://evil.com?@vinvoice.viettel.vn",
            "https://evil.com\\@vinvoice.viettel.vn",
            "https://vinvoice.viettel.vn\\@evil.com",
            "https://@vinvoice.viettel.vn",
            "https://:@vinvoice.viettel.vn",
            "https://evil.com/@vinvoice.viettel.vn/",
        ] {
            rejected(gateway);
        }
    }

    #[test]
    fn rejects_schemes_ip_literals_and_ports() {
        for gateway in [
            "http://vinvoice.viettel.vn/api",
            "ftp://vinvoice.viettel.vn",
            "//vinvoice.viettel.vn/api",
            "vinvoice.viettel.vn/api",
            "wss://vinvoice.viettel.vn",
            "https:/vinvoice.viettel.vn",
            "https:///vinvoice.viettel.vn",
            "https://127.0.0.1",
            "https://127.0.0.1:443/api",
            "https://2130706433",
            "https://0x7f000001",
            "https://127.1",
            "https://[::1]",
            "https://[::1]:443/api",
            "https://localhost",
            "https://vinvoice.viettel.vn:8443/api",
            "https://vinvoice.viettel.vn:80",
            "https://vinvoice.viettel.vn:0",
            "https://vinvoice.viettel.vn:0443",
            "https://vinvoice.viettel.vn:65536",
            "https://vinvoice.viettel.vn:abc",
            "https://vinvoice.viettel.vn:",
            "https://vinvoice.viettel.vn:443:443",
            "",
            "https://",
        ] {
            rejected(gateway);
        }
    }

    #[test]
    fn rejects_unsafe_paths_and_characters() {
        for gateway in [
            "https://vinvoice.viettel.vn/api?x=1",
            "https://vinvoice.viettel.vn/api#frag",
            "https://vinvoice.viettel.vn/a%2fb",
            "https://vinvoice.viettel.vn/../x",
            "https://vinvoice.viettel.vn/a/../b",
            "https://vinvoice.viettel.vn//api",
            "https://vinvoice.viettel.vn/a//b",
            "https://vinvoice.viettel.vn/a b",
            "https://vinvoice.viettel.vn/api\n",
            "https://vinvoice.viettel.vn/api\0",
            "https://vinvoice.viettel.vn/ap\\i",
            "https://vinvoice.viettel.vn/ápi",
            " https://vinvoice.viettel.vn",
        ] {
            rejected(gateway);
        }
        rejected(&format!("https://vinvoice.viettel.vn/{}", "a".repeat(3000)));
    }

    #[test]
    fn origin_port_and_odd_origins() {
        let with_port = "https://vinvoice.viettel.vn:8443";
        assert_eq!(
            validate_gateway(with_port, "https://vinvoice.viettel.vn:8443/api")
                .unwrap()
                .as_str(),
            "https://vinvoice.viettel.vn:8443/api"
        );
        assert!(validate_gateway(with_port, "https://vinvoice.viettel.vn:9443").is_err());
        assert!(validate_gateway(with_port, "https://vinvoice.viettel.vn/api").is_ok());
        // An origin that is not a plain https DNS name allows no gateway at all.
        for origin in [
            "http://vinvoice.viettel.vn",
            "https://127.0.0.1",
            "https://localhost",
            "chrome-extension://abc",
            "",
        ] {
            assert!(
                validate_gateway(origin, "https://vinvoice.viettel.vn").is_err(),
                "{origin}"
            );
        }
        // Another allowed origin yields another allow-list, not a union.
        assert!(validate_gateway("https://other.example", "https://vinvoice.viettel.vn").is_err());
        assert!(validate_gateway("https://other.example", "https://api.other.example/x").is_ok());
    }

    #[test]
    fn test_policy_only_accepts_loopback_http() {
        let policy = LoopbackHttpForTests;
        assert_eq!(
            policy
                .resolve(ORIGIN, "http://127.0.0.1:9000/api/")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:9000/api"
        );
        for gateway in [
            "http://localhost:9000",
            "http://127.0.0.1.evil.com:9000",
            "https://127.0.0.1:9000",
            "http://127.0.0.1:",
            "http://127.0.0.1:x",
            "http://10.0.0.1:9000",
        ] {
            assert!(policy.resolve(ORIGIN, gateway).is_err(), "{gateway}");
        }
    }
}
