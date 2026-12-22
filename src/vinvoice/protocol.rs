//! vInvoice wire format: requests the page sends, replies the helper returns
//! (Jackson-style objects in which every field is present, null when unset),
//! the vendor's message codes, and the certificate and signing primitives.
use crate::esign::{bridge::Key, certificate, online::Algorithm};
use base64::{
    Engine,
    alphabet::STANDARD as ALPHABET,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};
use rsa::{
    pkcs1v15::{Signature, VerifyingKey},
    signature::Verifier,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{error::Error, fmt};
use x509_parser::{num_bigint::BigUint, parse_x509_certificate};
use zeroize::Zeroizing;

/// The vendor's `messageCode` strings. The page treats null/"" as success and
/// shows `content` for every other code.
pub mod code {
    pub const NO_USB_TOKEN_TO_SIGN: &str = "NO_USB_TOKEN_TO_SIGN";
    pub const HAVE_ERROR: &str = "HAVE_ERROR";
    pub const FORCE_CLOSE: &str = "FORCE_CLOSE";
    pub const VALUE_EMPTY: &str = "VALUE_EMPTY";
    pub const EMPTY_INVOICE: &str = "EMPTY_INVOICE";
    pub const HAVE_ERROR_WHEN_SIGING: &str = "HAVE_ERROR_WHEN_SIGING";
    pub const INVALID_CERT_TO_SIGN: &str = "INVALID_CERT_TO_SIGN";
    pub const NO_INTERNET_CONNECTION_TO_VALIDATE_CERT_TO_SIGN: &str =
        "NO_INTERNET_CONNECTION_TO_VALIDATE_CERT_TO_SIGN";
    pub const INVALID_INVOICE_USER: &str = "INVALID_INVOICE_USER";
    pub const SIGN_ERROR: &str = "SIGN_ERROR";
    pub const COMPLETED_SIGN_ONE_INVOICE: &str = "COMPLETED_SIGN_ONE_INVOICE";
    /// The page's insertCert flow shows an error toast only for this code (and
    /// closes silently for FORCE_CLOSE); every unknown code counts as success.
    pub const NOCERTIFICATE: &str = "NOCERTIFICATE";
}

/// Most items one `sign` request may carry.
pub const MAX_ITEMS: usize = 1000;
/// Most invoices one `signInvoices` request may carry.
pub const MAX_INVOICES: usize = 2000;

// The page's Java counterpart decodes leniently (commons-codec).
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Accepts values the way the vendor's decoder does: padding is optional.
pub fn decode_base64(value: &str) -> Option<Vec<u8>> {
    LENIENT.decode(value.trim()).ok()
}

// ---- reply ------------------------------------------------------------------

/// Accepts a string, number or bool where the vendor's DTO has a String.
fn lenient<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

/// The gateway's `InvoiceDTO`. Unknown fields are dropped, as the vendor does.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InvoiceDto {
    pub id: Option<i64>,
    #[serde(deserialize_with = "lenient")]
    pub serial: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub cert_string: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub signature_value: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub hash_value: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub invoice_no: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub tenant_tax_code: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub reservation_code: Option<String>,
    /// Passed through as the gateway sent it (ISO string or number).
    pub issue_date: Option<Value>,
    #[serde(deserialize_with = "lenient")]
    pub extra_name: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub extra_value: Option<String>,
}

/// The helper's reply (`OutPutObject`): all seven fields are always present.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Reply {
    #[serde(rename = "certRaw")]
    pub cert_raw: Option<String>,
    #[serde(rename = "signValue")]
    pub sign_value: Option<String>,
    pub serial: Option<String>,
    #[serde(rename = "messageCode")]
    pub message_code: Option<String>,
    pub content: Option<String>,
    #[serde(rename = "invoiceDTO")]
    pub invoice_dto: Option<InvoiceDto>,
    pub filename: Option<String>,
}

impl Reply {
    pub fn failure(message_code: &str, content: impl Into<String>) -> Self {
        Self {
            message_code: Some(message_code.into()),
            content: Some(content.into()),
            ..Self::default()
        }
    }

    pub fn is_success(&self) -> bool {
        self.message_code.as_deref().is_none_or(str::is_empty)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("reply serializes")
    }
}

// ---- requests ---------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub enum Request {
    GetCert,
    /// Registering a certificate on the account: answered, never performed.
    InsertCert,
    Sign(SignData),
    SignInvoices(InvoiceJob),
    Finish,
}

impl Request {
    /// Vietnamese name for the activity history.
    pub fn action(&self) -> &'static str {
        match self {
            Request::GetCert => "Lấy chứng thư",
            Request::InsertCert => "Đăng ký chứng thư (không hỗ trợ)",
            Request::Sign(_) => "Ký dữ liệu hóa đơn",
            Request::SignInvoices(_) => "Ký và phát hành hóa đơn",
            Request::Finish => "Kết thúc phiên",
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct SignData {
    /// Certificate serial, normalized: upper-case hex, no leading zeros.
    pub serial: String,
    /// Decoded items to sign.
    pub items: Vec<Vec<u8>>,
}

#[derive(PartialEq)]
pub struct InvoiceJob {
    /// Normalized serial of the certificate to sign with.
    pub serial: String,
    /// `serialToCheck` exactly as the page sent it; the gateway gets this.
    pub serial_sent: String,
    /// Gateway base URL as the page sent it. Not yet validated.
    pub gateway: String,
    /// `vinvoiceToken` (base64 of the user's credentials). Never logged.
    pub token: Zeroizing<String>,
    /// Invoice ids, grouped as the page grouped them.
    pub invoices: Vec<Vec<i64>>,
    /// RFC 3339 UTC, when the page sent one.
    pub issue_date: Option<String>,
}

impl InvoiceJob {
    pub fn total(&self) -> usize {
        self.invoices.iter().map(Vec::len).sum()
    }
}

impl fmt::Debug for InvoiceJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvoiceJob")
            .field("serial", &self.serial)
            .field("gateway", &self.gateway)
            .field("token", &"<redacted>")
            .field("invoices", &self.total())
            .finish()
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Incoming {
    token: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(rename = "serialToCheck")]
    serial_to_check: Option<String>,
    #[serde(rename = "dataSign")]
    data_sign: Option<String>,
    #[serde(rename = "vinvoiceToken")]
    vinvoice_token: Option<String>,
    #[serde(rename = "gateWay")]
    gate_way: Option<String>,
    invoices: Option<Vec<Vec<IncomingInvoice>>>,
    #[serde(rename = "issueDate")]
    issue_date: Option<Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct IncomingInvoice {
    id: Option<i64>,
}

/// Upper-case hex without leading zeros (the vendor's `BigInteger.toString(16)`
/// form), or None when `value` is not a hex number.
pub fn normalize_serial(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let trimmed = value.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".into()
    } else {
        trimmed.to_ascii_uppercase()
    })
}

/// Decimal form of a normalized hex serial, as the approval machinery compares.
pub fn serial_decimal(hex: &str) -> Option<String> {
    BigUint::parse_bytes(hex.as_bytes(), 16).map(|n| n.to_str_radix(10))
}

fn bad(code: &str, content: &str) -> Box<Reply> {
    Box::new(Reply::failure(code, content))
}

/// Parses one text frame. The error is the reply to send.
pub fn parse(bytes: &[u8]) -> Result<Request, Box<Reply>> {
    let incoming: Incoming = serde_json::from_slice(bytes).map_err(|_| {
        bad(
            code::HAVE_ERROR,
            "Yêu cầu không phải JSON hợp lệ của vInvoice",
        )
    })?;
    let kind = incoming.kind.as_deref().unwrap_or("");
    // The vendor acts on insertCert without the token field; nothing else.
    if kind == "insertCert" {
        return Ok(Request::InsertCert);
    }
    if incoming.token.as_deref() != Some("Token") {
        return Err(bad(code::HAVE_ERROR, "Yêu cầu thiếu token hợp lệ"));
    }
    match kind {
        "getCert" => Ok(Request::GetCert),
        "finish" => Ok(Request::Finish),
        "sign" => parse_sign(incoming),
        "signInvoices" => parse_invoices(incoming),
        _ => Err(bad(code::HAVE_ERROR, "Loại yêu cầu không được hỗ trợ")),
    }
}

fn parse_sign(incoming: Incoming) -> Result<Request, Box<Reply>> {
    let data = incoming.data_sign.unwrap_or_default();
    let data = data.trim();
    if data.is_empty() {
        return Err(bad(code::VALUE_EMPTY, "Không có dữ liệu để ký"));
    }
    let parts: Vec<&str> = data.split(' ').collect();
    if parts.iter().any(|p| p.trim().is_empty()) {
        return Err(bad(code::EMPTY_INVOICE, "Có hóa đơn rỗng trong dữ liệu ký"));
    }
    if parts.len() > MAX_ITEMS {
        return Err(bad(
            code::HAVE_ERROR_WHEN_SIGING,
            "Quá nhiều mục cần ký trong một yêu cầu",
        ));
    }
    let serial = incoming
        .serial_to_check
        .as_deref()
        .and_then(normalize_serial)
        .ok_or_else(|| {
            bad(
                code::INVALID_CERT_TO_SIGN,
                "Thiếu hoặc sai serial chứng thư cần ký (serialToCheck)",
            )
        })?;
    let items = parts
        .iter()
        .map(|p| decode_base64(p))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            bad(
                code::HAVE_ERROR_WHEN_SIGING,
                "Dữ liệu ký không phải base64 hợp lệ",
            )
        })?;
    Ok(Request::Sign(SignData { serial, items }))
}

fn parse_invoices(incoming: Incoming) -> Result<Request, Box<Reply>> {
    let groups = incoming.invoices.unwrap_or_default();
    let mut invoices = Vec::with_capacity(groups.len());
    for group in groups {
        let ids = group
            .into_iter()
            .map(|i| i.id)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad(code::EMPTY_INVOICE, "Hóa đơn thiếu mã (id)"))?;
        invoices.push(ids);
    }
    let total: usize = invoices.iter().map(Vec::len).sum();
    if total == 0 {
        return Err(bad(code::VALUE_EMPTY, "Không có hóa đơn để ký"));
    }
    if total > MAX_INVOICES {
        return Err(bad(
            code::HAVE_ERROR_WHEN_SIGING,
            "Quá nhiều hóa đơn trong một yêu cầu",
        ));
    }
    let serial_sent = incoming.serial_to_check.unwrap_or_default();
    let serial = normalize_serial(&serial_sent).ok_or_else(|| {
        bad(
            code::INVALID_CERT_TO_SIGN,
            "Thiếu hoặc sai serial chứng thư cần ký (serialToCheck)",
        )
    })?;
    let token = incoming.vinvoice_token.unwrap_or_default();
    if token.is_empty() {
        // The vendor tool opens its own login window here; MacSigner does not.
        return Err(bad(
            code::INVALID_INVOICE_USER,
            "Thiếu mã đăng nhập hóa đơn (vinvoiceToken); hãy đăng nhập lại trên trang",
        ));
    }
    let gateway = incoming.gate_way.unwrap_or_default();
    if gateway.is_empty() {
        return Err(bad(
            code::HAVE_ERROR_WHEN_SIGING,
            "Thiếu địa chỉ máy chủ hóa đơn (gateWay)",
        ));
    }
    let issue_date = match incoming.issue_date {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(
            chrono::DateTime::parse_from_rfc3339(s.trim())
                .map_err(|_| bad(code::HAVE_ERROR_WHEN_SIGING, "Ngày phát hành không hợp lệ"))?
                .with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        ),
        Some(_) => {
            return Err(bad(
                code::HAVE_ERROR_WHEN_SIGING,
                "Ngày phát hành không hợp lệ",
            ));
        }
    };
    Ok(Request::SignInvoices(InvoiceJob {
        serial,
        serial_sent,
        gateway,
        token: Zeroizing::new(token),
        invoices,
        issue_date,
    }))
}

// ---- certificates -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// Upper-case hex, no leading zeros: the reply's `serial`.
    pub serial: String,
    pub issuer_cn: String,
    pub not_before: i64,
    pub not_after: i64,
}

impl CertInfo {
    pub fn parse(der: &[u8]) -> Result<Self, String> {
        let (rest, cert) =
            parse_x509_certificate(der).map_err(|_| "Chứng thư X.509 không hợp lệ".to_string())?;
        if !rest.is_empty() {
            return Err("Chứng thư X.509 có dữ liệu thừa".into());
        }
        let serial = BigUint::from_bytes_be(cert.raw_serial()).to_str_radix(16);
        let issuer_cn = cert
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| cert.issuer().to_string());
        Ok(Self {
            serial: serial.to_ascii_uppercase(),
            issuer_cn,
            not_before: cert.validity().not_before.timestamp(),
            not_after: cert.validity().not_after.timestamp(),
        })
    }

    /// The vendor's rule: strictly after notBefore and strictly before notAfter.
    pub fn is_valid_at(&self, unix_seconds: i64) -> bool {
        unix_seconds > self.not_before && unix_seconds < self.not_after
    }

    /// `certRaw`: "<issuer CN>,<base64 DER>".
    pub fn cert_raw(&self, der: &[u8]) -> String {
        format!("{},{}", self.issuer_cn, STANDARD.encode(der))
    }
}

// ---- signing ----------------------------------------------------------------

type BoxResult<T> = Result<T, Box<dyn Error>>;

fn verify_sha1(cert_der: &[u8], data: &[u8], signature: &[u8]) -> BoxResult<()> {
    let key = certificate::rsa_public_key(cert_der)?;
    VerifyingKey::<sha1::Sha1>::new(key).verify(data, &Signature::try_from(signature)?)?;
    Ok(())
}

/// SHA1withRSA (PKCS#1 v1.5) over `data` with the key, checked against the
/// certificate before it is returned. SHA-1 is what the invoice server builds
/// its hash values for; this module never signs with anything else.
pub fn sign_sha1(key: &dyn Key, data: &[u8]) -> BoxResult<Vec<u8>> {
    let signature = key.sign(data, Algorithm::Sha1Rsa)?;
    verify_sha1(key.certificate(), data, &signature)?;
    Ok(signature)
}

/// Signs every item with `sign_one`; returns the base64 signatures joined by
/// single spaces, which is how the page expects `signValue`.
pub fn sign_items(
    items: &[Vec<u8>],
    sign_one: &mut dyn FnMut(&[u8]) -> BoxResult<Vec<u8>>,
) -> BoxResult<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(STANDARD.encode(sign_one(item)?));
    }
    Ok(out.join(" "))
}

/// Signs a space-separated list of base64 hash values (the gateway's
/// `hashValue`).
pub fn sign_hash_value(
    hash_value: &str,
    sign_one: &mut dyn FnMut(&[u8]) -> BoxResult<Vec<u8>>,
) -> BoxResult<String> {
    let items = hash_value
        .trim()
        .split(' ')
        .map(decode_base64)
        .collect::<Option<Vec<_>>>()
        .filter(|items| !items.is_empty() && items.iter().all(|i| !i.is_empty()))
        .ok_or("hashValue không hợp lệ")?;
    sign_items(&items, sign_one)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::{
        Pkcs1v15Sign, RsaPrivateKey,
        pkcs1v15::SigningKey,
        signature::{SignatureEncoding, Signer},
    };
    use serde_json::json;
    use sha1::{Digest, Sha1};

    fn parse_json(v: Value) -> Result<Request, Box<Reply>> {
        parse(v.to_string().as_bytes())
    }

    #[test]
    fn parses_each_request_type() {
        assert_eq!(
            parse_json(json!({"token": "Token", "type": "getCert"})).unwrap(),
            Request::GetCert
        );
        assert_eq!(
            parse_json(json!({"token": "Token", "type": "finish", "messageCode": "SIGN_SUCCESS"}))
                .unwrap(),
            Request::Finish
        );
        // insertCert needs no token field, like the vendor tool.
        assert_eq!(
            parse_json(json!({"taxCode": "0000000000-000", "type": "insertCert"})).unwrap(),
            Request::InsertCert
        );
        let a = STANDARD.encode(b"one");
        let b = STANDARD.encode(b"two");
        let Request::Sign(sign) = parse_json(json!({
            "token": "Token", "type": "sign",
            "dataSign": format!(" {a} {b} "), "serialToCheck": "00ab12"
        }))
        .unwrap() else {
            panic!("expected sign");
        };
        assert_eq!(sign.serial, "AB12");
        assert_eq!(sign.items, vec![b"one".to_vec(), b"two".to_vec()]);
        let Request::SignInvoices(job) = parse_json(json!({
            "token": "Token", "type": "signInvoices", "serialToCheck": "AB12",
            "gateWay": "https://vinvoice.viettel.vn/api", "vinvoiceToken": "dTpw",
            "invoices": [[{"id": 1, "extra": true}, {"id": 2}], [{"id": 3}]],
            "issueDate": "2026-11-06T10:00:00+07:00"
        }))
        .unwrap() else {
            panic!("expected signInvoices");
        };
        assert_eq!(job.invoices, vec![vec![1, 2], vec![3]]);
        assert_eq!(job.total(), 3);
        assert_eq!(job.issue_date.as_deref(), Some("2026-11-06T03:00:00.000Z"));
        assert_eq!(job.token.as_str(), "dTpw");
        // The token must never reach a log through Debug.
        assert!(!format!("{job:?}").contains("dTpw"));
    }

    #[test]
    fn rejects_malformed_requests_with_vendor_codes() {
        let code_of = |v: Value| parse_json(v).unwrap_err().message_code.unwrap();
        assert_eq!(code_of(json!({"type": "getCert"})), code::HAVE_ERROR);
        assert_eq!(
            code_of(json!({"token": "Nope", "type": "getCert"})),
            code::HAVE_ERROR
        );
        assert_eq!(
            code_of(json!({"token": "Token", "type": "weird"})),
            code::HAVE_ERROR
        );
        assert_eq!(
            parse(b"not json").unwrap_err().message_code.unwrap(),
            code::HAVE_ERROR
        );
        let sign = |data: &str, serial: &str| {
            code_of(
                json!({"token": "Token", "type": "sign", "dataSign": data, "serialToCheck": serial}),
            )
        };
        assert_eq!(sign("  ", "AB"), code::VALUE_EMPTY);
        assert_eq!(sign("QQ==  QQ==", "AB"), code::EMPTY_INVOICE);
        assert_eq!(sign("QQ==", ""), code::INVALID_CERT_TO_SIGN);
        assert_eq!(sign("QQ==", "xyz"), code::INVALID_CERT_TO_SIGN);
        assert_eq!(sign("!!!", "AB"), code::HAVE_ERROR_WHEN_SIGING);
        let invoices = |v: Value| {
            let mut base = json!({
                "token": "Token", "type": "signInvoices", "serialToCheck": "AB",
                "gateWay": "https://x", "vinvoiceToken": "t", "invoices": [[{"id": 1}]]
            });
            for (k, val) in v.as_object().unwrap() {
                base[k] = val.clone();
            }
            code_of(base)
        };
        assert_eq!(invoices(json!({"invoices": []})), code::VALUE_EMPTY);
        assert_eq!(invoices(json!({"invoices": [[]]})), code::VALUE_EMPTY);
        assert_eq!(invoices(json!({"invoices": [[{}]]})), code::EMPTY_INVOICE);
        assert_eq!(
            invoices(json!({"vinvoiceToken": ""})),
            code::INVALID_INVOICE_USER
        );
        assert_eq!(
            invoices(json!({"gateWay": ""})),
            code::HAVE_ERROR_WHEN_SIGING
        );
        assert_eq!(
            invoices(json!({"serialToCheck": null})),
            code::INVALID_CERT_TO_SIGN
        );
        assert_eq!(
            invoices(json!({"issueDate": "yesterday"})),
            code::HAVE_ERROR_WHEN_SIGING
        );
        assert_eq!(
            invoices(json!({"issueDate": 5})),
            code::HAVE_ERROR_WHEN_SIGING
        );
    }

    #[test]
    fn reply_always_has_every_field() {
        let value: Value = serde_json::from_str(&Reply::default().to_json()).unwrap();
        let object = value.as_object().unwrap();
        for field in [
            "certRaw",
            "signValue",
            "serial",
            "messageCode",
            "content",
            "invoiceDTO",
            "filename",
        ] {
            assert!(object.get(field).is_some_and(Value::is_null), "{field}");
        }
        assert_eq!(object.len(), 7);
        assert!(Reply::default().is_success());
        assert!(
            Reply {
                message_code: Some(String::new()),
                ..Reply::default()
            }
            .is_success()
        );
        let failure = Reply::failure(code::FORCE_CLOSE, "x");
        assert!(!failure.is_success());
        let value: Value = serde_json::from_str(&failure.to_json()).unwrap();
        assert_eq!(value["messageCode"], "FORCE_CLOSE");
        assert_eq!(value["content"], "x");
        // The invoice DTO has all eleven fields too.
        let with_dto = Reply {
            invoice_dto: Some(InvoiceDto {
                id: Some(7),
                ..InvoiceDto::default()
            }),
            ..Reply::default()
        };
        let value: Value = serde_json::from_str(&with_dto.to_json()).unwrap();
        assert_eq!(value["invoiceDTO"].as_object().unwrap().len(), 11);
        assert_eq!(value["invoiceDTO"]["id"], 7);
    }

    #[test]
    fn invoice_dto_accepts_gateway_variations() {
        let dto: InvoiceDto = serde_json::from_value(json!({
            "id": 5, "invoiceNo": 12, "hashValue": "QQ==", "unknown": [1],
            "issueDate": 1730000000, "tenantTaxCode": null
        }))
        .unwrap();
        assert_eq!(dto.invoice_no.as_deref(), Some("12"));
        assert_eq!(dto.hash_value.as_deref(), Some("QQ=="));
        assert_eq!(dto.tenant_tax_code, None);
        assert_eq!(dto.issue_date, Some(json!(1730000000)));
    }

    #[test]
    fn serial_formatting_is_uppercase_hex_without_padding() {
        assert_eq!(normalize_serial("0a0B").as_deref(), Some("A0B"));
        assert_eq!(normalize_serial("000").as_deref(), Some("0"));
        assert_eq!(normalize_serial(" 5402bc ").as_deref(), Some("5402BC"));
        assert_eq!(normalize_serial(""), None);
        assert_eq!(normalize_serial("12 34"), None);
        assert_eq!(normalize_serial("0x12"), None);
        assert_eq!(serial_decimal("FF").as_deref(), Some("255"));
        assert_eq!(serial_decimal("0").as_deref(), Some("0"));
    }

    #[test]
    fn lenient_base64_accepts_missing_padding() {
        assert_eq!(decode_base64("QQ"), Some(b"A".to_vec()));
        assert_eq!(decode_base64("QQ=="), Some(b"A".to_vec()));
        assert_eq!(decode_base64("Q!"), None);
    }

    fn software(bits: usize) -> impl FnMut(&[u8]) -> BoxResult<Vec<u8>> + Clone {
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), bits).unwrap();
        let signing = SigningKey::<Sha1>::new(key);
        move |data: &[u8]| Ok(signing.sign(data).to_vec())
    }

    #[test]
    fn signs_every_space_separated_item_with_sha1_rsa() {
        for bits in [1024, 2048] {
            let key = RsaPrivateKey::new(&mut rand::thread_rng(), bits).unwrap();
            let public = key.to_public_key();
            let signing = SigningKey::<Sha1>::new(key);
            let hashes = ["first".as_bytes(), "second".as_bytes(), "third".as_bytes()];
            let hash_value = hashes
                .iter()
                .map(|h| STANDARD.encode(h))
                .collect::<Vec<_>>()
                .join(" ");
            let mut calls = 0;
            let joined = sign_hash_value(&hash_value, &mut |d| {
                calls += 1;
                Ok(signing.sign(d).to_vec())
            })
            .unwrap();
            assert_eq!(calls, 3);
            let signatures: Vec<_> = joined.split(' ').collect();
            assert_eq!(signatures.len(), 3);
            for (data, signature) in hashes.iter().zip(signatures) {
                // Independent verification with the rsa crate, SHA-1 PKCS#1 v1.5.
                public
                    .verify(
                        Pkcs1v15Sign::new::<Sha1>(),
                        &Sha1::digest(data),
                        &STANDARD.decode(signature).unwrap(),
                    )
                    .unwrap();
            }
        }
        assert!(sign_hash_value("", &mut software(1024)).is_err());
        assert!(sign_hash_value("QQ== ", &mut software(1024)).is_ok());
        assert!(sign_hash_value("QQ==  QQ==", &mut software(1024)).is_err());
        let mut failing = |_: &[u8]| -> BoxResult<Vec<u8>> { Err("token".into()) };
        assert!(sign_items(&[vec![1]], &mut failing).is_err());
    }
}
