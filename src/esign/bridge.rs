// Browser signing bridge: routes the prepared-byte legacy commands that arrive
// over the WebSocket to `legacy::sign_request`, with a key supplied by a
// `Backend` (the desktop app, which asks the user; tests use software keys).
//
// Certificate choice: a request with CHECK_CERT_SERIAL="true" accepts only the
// serials listed in SERIAL_NUMBER, and one with CHECK_TIN="true" only
// certificates whose MST equals TIN_VALID. The backend offers the user the
// certificates that pass and the user chooses; `legacy::sign_request` checks
// the chosen certificate again before and after signing.
//
// PIN: the user types it in the app's prompt. A non-empty PIN_CODE in the
// request is used only when the user leaves the prompt empty. The PIN is
// never logged and never returned (the reply's PIN_CODE is always empty).
//
// SHA-1 policy: CER_001 is SHA1withRSA in the original plugin, and the portal
// verifies it as such, so SHA-1 is allowed for CER_001 only. The ONLINE_*
// commands sign with the certificate's own algorithm and refuse SHA-1.
use crate::esign::{
    legacy, ntdt,
    online::{self, Algorithm},
};
use serde_json::{Value, json};
use std::error::Error;
pub use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Prepared-byte commands. NTDT commands sign XML and are listed separately.
pub const SIGNING_COMMANDS: [&str; 3] =
    ["CER_001", "ONLINE_XML_CER_001", "ONLINE_SUBMIT_SIGNING_001"];

/// XML signing commands for e-tax payment and service registration.
pub const NTDT_COMMANDS: [&str; 2] = ["NTDT_CER_001", "NTDT_CER_002"];

pub fn is_ntdt_command(code: &str) -> bool {
    NTDT_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(code))
}

pub fn is_signing_command(code: &str) -> bool {
    SIGNING_COMMANDS
        .iter()
        .chain(NTDT_COMMANDS.iter())
        .any(|c| c.eq_ignore_ascii_case(code))
}

/// What a browser signing request asks for, without the data to sign.
pub struct KeyRequest {
    /// Upper-case command code.
    pub code: String,
    /// Origin of the page that sent the request.
    pub origin: String,
    /// Decimal serials the request accepts; empty when it accepts any.
    pub serials: Vec<String>,
    /// Tax ID (MST) the certificate must carry, when the request checks it.
    pub tin: Option<String>,
    /// Number of values to sign.
    pub count: usize,
    /// PIN_CODE from the request, when non-empty.
    pub pin: Option<Zeroizing<String>>,
    /// The user already approved this request (vInvoice approval ticket from
    /// a getCert they confirmed). A backend may then skip its confirmation
    /// prompt, but only when no PIN is needed; it must still ask for a PIN.
    pub pre_approved: bool,
    /// Tell the user their choice also covers the next signing (vInvoice
    /// getCert in the "once" confirmation mode).
    pub covers_next: bool,
    /// Lines describing what is being signed, shown in the prompt.
    pub details: Vec<String>,
    constraints: Value,
    sha1: bool,
}

impl KeyRequest {
    pub fn from_input(input: &Value, origin: &str) -> Self {
        let text = |field: &str| input.get(field).and_then(Value::as_str).unwrap_or("");
        let checked = |field: &str| text(field).eq_ignore_ascii_case("true");
        let code = text("CODE").to_ascii_uppercase();
        Self {
            sha1: code == "CER_001",
            count: if is_ntdt_command(&code) {
                ntdt::document_count(input)
            } else if code == "ONLINE_SUBMIT_SIGNING_001" {
                text("BASE64_VALUE").split(',').count()
            } else {
                1
            },
            code,
            origin: origin.to_owned(),
            serials: if checked("CHECK_CERT_SERIAL") {
                text("SERIAL_NUMBER")
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            } else {
                Vec::new()
            },
            tin: checked("CHECK_TIN").then(|| text("TIN_VALID").to_owned()),
            pre_approved: false,
            covers_next: false,
            details: Vec::new(),
            pin: Some(text("PIN_CODE"))
                .filter(|p| !p.is_empty())
                .map(|p| Zeroizing::new(p.to_owned())),
            constraints: json!({
                "CHECK_CERT_SERIAL": text("CHECK_CERT_SERIAL"),
                "SERIAL_NUMBER": text("SERIAL_NUMBER"),
                "CHECK_TIN": text("CHECK_TIN"),
                "TIN_VALID": text("TIN_VALID"),
            }),
        }
    }

    /// A request from another service that reuses the app's approval prompt
    /// (vInvoice). `code` names the action in the prompt; `serials` are the
    /// accepted certificate serials in decimal (empty accepts any); `sha1` says
    /// the prompt should state that SHA-1 is used.
    pub fn for_service(
        code: &str,
        origin: &str,
        serials: Vec<String>,
        count: usize,
        sha1: bool,
    ) -> Self {
        let check = !serials.is_empty();
        Self {
            code: code.to_ascii_uppercase(),
            origin: origin.to_owned(),
            constraints: json!({
                "CHECK_CERT_SERIAL": if check { "true" } else { "false" },
                "SERIAL_NUMBER": serials.join(","),
                "CHECK_TIN": "false",
                "TIN_VALID": "",
            }),
            serials,
            tin: None,
            count,
            pin: None,
            pre_approved: false,
            covers_next: false,
            details: Vec::new(),
            sha1,
        }
    }

    /// Whether the certificate is currently valid and matches the request's
    /// serial and tax ID checks: the certificates to offer the user.
    pub fn accepts(&self, cert_der: &[u8]) -> bool {
        legacy::check_certificate(&self.constraints, cert_der).is_ok()
    }

    /// True when signing will use SHA-1 (CER_001), so the prompt can say so.
    pub fn uses_sha1(&self) -> bool {
        self.sha1
    }
}

/// Why a backend did not sign, for callers that must tell these apart (vInvoice
/// maps them to different reply codes). The text is what the app reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No certificate on the token or store matches the request.
    NoCertificate,
    /// The user declined the prompt.
    Declined,
    /// The user did not answer in time.
    TimedOut,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refusal::NoCertificate => {
                "Không có chứng thư còn hiệu lực khớp yêu cầu (serial/MST); hãy cắm token rồi thử lại"
            }
            Refusal::Declined => "Người dùng đã từ chối yêu cầu ký",
            Refusal::TimedOut => "Hết thời gian chờ người dùng xác nhận trong MacSigner",
        })
    }
}

impl Error for Refusal {}

/// A private key and its certificate.
pub trait Key {
    fn certificate(&self) -> &[u8];
    fn sign(&self, data: &[u8], algorithm: Algorithm) -> Result<Vec<u8>>;
}

impl Key for crate::ctsign::signing::Identity {
    fn certificate(&self) -> &[u8] {
        self.der()
    }

    fn sign(&self, data: &[u8], algorithm: Algorithm) -> Result<Vec<u8>> {
        crate::ctsign::signing::Identity::sign(self, data, algorithm)
            .map_err(|e| e.to_string().into())
    }
}

/// Supplies the key for a browser signing request.
///
/// An implementation must ask the user to approve every request (choosing among
/// the certificates `KeyRequest::accepts`, and entering the PIN when the key
/// needs one), must not keep the PIN after the call, and returns an error when
/// the user declines. The only exception is a request with `pre_approved` set
/// (vInvoice, after the user confirmed its getCert): the prompt may be skipped
/// when the certificate needs no PIN, never when it does. The reply sent to the
/// browser is built only from what `sign` produced; returning `Ok` without
/// calling it is reported as a failure.
pub trait Backend: Send + Sync {
    fn with_key(
        &self,
        request: &KeyRequest,
        sign: &mut dyn FnMut(&dyn Key) -> Result<()>,
    ) -> Result<()>;
}

/// A completed signature: the reply for the browser and the certificate used.
pub struct Signed {
    pub reply: Value,
    pub certificate_der: Vec<u8>,
}

/// Signs one validated prepared-byte request through `backend`.
pub fn sign(input: &Value, origin: &str, backend: &dyn Backend) -> Result<Signed> {
    let request = KeyRequest::from_input(input, origin);
    if !is_signing_command(&request.code) {
        return Err("not a prepared-byte signing command".into());
    }
    // Reject malformed data before the user is asked for a certificate or PIN.
    if is_ntdt_command(&request.code) {
        ntdt::prepare(input)?;
    } else {
        let values = input
            .get("BASE64_VALUE")
            .and_then(Value::as_str)
            .unwrap_or("");
        let values: Vec<&str> = if request.code == "ONLINE_SUBMIT_SIGNING_001" {
            values.split(',').collect()
        } else {
            vec![values]
        };
        if values.len() > 100 {
            return Err("invalid signing input count".into());
        }
        for value in values {
            online::decode_input(value)?;
        }
    }
    let allow_sha1 = request.uses_sha1();
    let mut done: Option<Signed> = None;
    backend.with_key(&request, &mut |key| {
        let der = key.certificate();
        let reply = if is_ntdt_command(&request.code) {
            ntdt::sign_request(input, der, &ntdt::now_stamp(), |payload, algorithm| {
                key.sign(payload, algorithm)
            })?
        } else {
            legacy::sign_request(input, der, allow_sha1, |payloads, algorithm| {
                payloads.iter().map(|p| key.sign(p, algorithm)).collect()
            })?
        };
        done = Some(Signed {
            reply,
            certificate_der: der.to_vec(),
        });
        Ok(())
    })?;
    let signed = done.ok_or("signing backend returned without signing")?;
    if signed.reply["SUCCESS"] != "TRUE" {
        return Err("signing did not complete".into());
    }
    Ok(signed)
}

/// Hex serial and subject of a certificate as the app shows them, for the
/// activity log.
pub fn describe(cert_der: &[u8]) -> (String, String) {
    crate::ctsign::certificate::describe(cert_der)
        .map(|info| (info.serinumber, info.subject))
        .unwrap_or_default()
}
