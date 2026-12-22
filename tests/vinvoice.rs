// vInvoice end to end, no hardware and no internet: a real loopback WebSocket
// server, a fake signing backend (TEST ONLY software key), and an axum mock
// standing in for the invoice gateway on 127.0.0.1.
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use macsigner::{
    activity,
    config::VinvoiceSettings,
    esign::{
        bridge::{Backend, Key, KeyRequest, Refusal},
        certificate,
        online::Algorithm,
    },
    selftest::SampleBackend,
    services::{Status, VinvoiceService},
    vinvoice::{
        gateway::{GatewayPolicy, HostPolicy, LoopbackHttpForTests},
        handler::Handler,
        protocol::CertInfo,
        websocket,
    },
};
use rsa::{
    pkcs1v15::{Signature, VerifyingKey},
    signature::Verifier,
};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

type BoxResult<T> = Result<T, Box<dyn Error>>;

const ORIGIN: &str = "https://vinvoice.viettel.vn";

// ---- fake backend -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Offers the certificate only when the request accepts it (as the app does).
    Approve,
    /// Hands over the certificate even when the request does not accept it.
    IgnoreConstraints,
    Decline,
    TimedOut,
    NoCertificate,
    /// The token fails while signing.
    BrokenToken,
    /// A faulty backend that reports success without calling `sign`.
    SkipSigning,
}

#[derive(Debug, Clone, PartialEq)]
struct Seen {
    code: String,
    origin: String,
    serials: Vec<String>,
    count: usize,
    sha1: bool,
}

struct TestBackend {
    sample: SampleBackend,
    mode: Mode,
    seen: Mutex<Vec<Seen>>,
    /// `pre_approved` of each request in `seen`.
    pre_approved: Mutex<Vec<bool>>,
    /// When set, `with_key` announces itself and waits for a release.
    gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

struct BrokenKey<'a>(&'a [u8]);

impl Key for BrokenKey<'_> {
    fn certificate(&self) -> &[u8] {
        self.0
    }
    fn sign(&self, _: &[u8], _: Algorithm) -> BoxResult<Vec<u8>> {
        Err("token lỗi".into())
    }
}

impl TestBackend {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            sample: SampleBackend::new().unwrap(),
            mode,
            seen: Mutex::new(Vec::new()),
            pre_approved: Mutex::new(Vec::new()),
            gate: Mutex::new(None),
        })
    }
    fn cert(&self) -> Vec<u8> {
        self.sample.certificate().to_vec()
    }
    fn info(&self) -> CertInfo {
        CertInfo::parse(&self.cert()).unwrap()
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    /// Requests that a real backend would have put in front of the user.
    fn prompts(&self) -> usize {
        self.pre_approved
            .lock()
            .unwrap()
            .iter()
            .filter(|p| !**p)
            .count()
    }
    fn pre_approved(&self) -> Vec<bool> {
        self.pre_approved.lock().unwrap().clone()
    }
}

impl Backend for TestBackend {
    fn with_key(
        &self,
        request: &KeyRequest,
        sign: &mut dyn FnMut(&dyn Key) -> BoxResult<()>,
    ) -> BoxResult<()> {
        self.seen.lock().unwrap().push(Seen {
            code: request.code.clone(),
            origin: request.origin.clone(),
            serials: request.serials.clone(),
            count: request.count,
            sha1: request.uses_sha1(),
        });
        self.pre_approved.lock().unwrap().push(request.pre_approved);
        if let Some((entered, release)) = self.gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(20)).unwrap();
        }
        match self.mode {
            Mode::Approve => {
                if !request.accepts(self.sample.certificate()) {
                    return Err(Refusal::NoCertificate.into());
                }
                sign(&self.sample)
            }
            Mode::IgnoreConstraints => sign(&self.sample),
            Mode::Decline => Err(Refusal::Declined.into()),
            Mode::TimedOut => Err(Refusal::TimedOut.into()),
            Mode::NoCertificate => Err(Refusal::NoCertificate.into()),
            Mode::BrokenToken => sign(&BrokenKey(self.sample.certificate())),
            Mode::SkipSigning => Ok(()),
        }
    }
}

// ---- server and client --------------------------------------------------------

struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    waits: Arc<Mutex<Vec<Duration>>>,
    thread: Option<std::thread::JoinHandle<std::io::Result<()>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_with(
    backend: Option<Arc<dyn Backend>>,
    policy: Arc<dyn GatewayPolicy>,
    clock: i64,
) -> Server {
    let waits = Arc::new(Mutex::new(Vec::new()));
    let recorder = waits.clone();
    let handler = Arc::new(
        Handler::new(backend, policy)
            .with_clock(Arc::new(move || clock))
            .with_wait(Arc::new(move |d| recorder.lock().unwrap().push(d))),
    );
    let listener = websocket::bind(0).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || {
        websocket::serve_until(listener, vec![ORIGIN.to_string()], handler, flag)
    });
    Server {
        address,
        stop,
        waits,
        thread: Some(thread),
    }
}

/// A moment inside the fixture certificate's validity.
fn valid_now(backend: &TestBackend) -> i64 {
    let info = backend.info();
    let now = chrono::Utc::now().timestamp();
    assert!(
        info.is_valid_at(now),
        "fixture certificate must be valid today"
    );
    now
}

fn start(backend: &Arc<TestBackend>) -> Server {
    let now = valid_now(backend);
    start_with(Some(backend.clone()), Arc::new(LoopbackHttpForTests), now)
}

struct Client {
    ws: tungstenite::WebSocket<TcpStream>,
}

fn connect_as(address: SocketAddr, origin: &str) -> Result<Client, tungstenite::Error> {
    use tungstenite::{client::IntoClientRequest, http::HeaderValue};
    let mut request = format!("ws://{address}/").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("origin", HeaderValue::from_str(origin).unwrap());
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let (ws, _) = tungstenite::client(request, stream).map_err(|e| match e {
        tungstenite::HandshakeError::Failure(e) => e,
        tungstenite::HandshakeError::Interrupted(_) => unreachable!(),
    })?;
    Ok(Client { ws })
}

fn connect(address: SocketAddr) -> Client {
    connect_as(address, ORIGIN).unwrap()
}

impl Client {
    fn send(&mut self, value: &Value) {
        self.ws
            .send(tungstenite::Message::Text(value.to_string().into()))
            .unwrap();
    }

    /// The next reply, or None once the server closed the connection.
    fn next(&mut self) -> Option<Value> {
        loop {
            match self.ws.read() {
                Ok(tungstenite::Message::Text(t)) => {
                    return Some(serde_json::from_str(&t).unwrap());
                }
                Ok(tungstenite::Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    /// Every reply until the server closes.
    fn rest(&mut self) -> Vec<Value> {
        std::iter::from_fn(|| self.next()).collect()
    }

    fn ask(&mut self, value: &Value) -> Value {
        self.send(value);
        self.next().expect("a reply")
    }
}

fn get_cert() -> Value {
    json!({"token": "Token", "type": "getCert"})
}

fn assert_reply_shape(reply: &Value) {
    let object = reply.as_object().unwrap();
    for field in [
        "certRaw",
        "signValue",
        "serial",
        "messageCode",
        "content",
        "invoiceDTO",
        "filename",
    ] {
        assert!(object.contains_key(field), "missing {field} in {reply}");
    }
    assert_eq!(object.len(), 7);
}

fn verify_sha1(cert: &[u8], data: &[u8], signature_b64: &str) {
    let key = certificate::rsa_public_key(cert).unwrap();
    let signature =
        Signature::try_from(STANDARD.decode(signature_b64).unwrap().as_slice()).unwrap();
    VerifyingKey::<sha1::Sha1>::new(key)
        .verify(data, &signature)
        .expect("SHA1withRSA signature");
}

fn raw_handshake(address: SocketAddr, path: &str, host: &str, origin: Option<&str>) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let origin = origin
        .map(|o| format!("Origin: {o}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n{origin}Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

// ---- WebSocket behaviour ------------------------------------------------------

#[test]
fn bad_origin_host_and_path_are_rejected_before_any_message() {
    let backend = TestBackend::new(Mode::Approve);
    let server = start(&backend);
    let port = server.address.port();
    let ok = raw_handshake(
        server.address,
        "/",
        &format!("localhost:{port}"),
        Some(ORIGIN),
    );
    assert!(ok.starts_with("HTTP/1.1 101"), "{ok}");
    for (path, host, origin) in [
        (
            "/",
            format!("localhost:{port}"),
            Some("https://evil.example"),
        ),
        (
            "/",
            format!("localhost:{port}"),
            Some("http://vinvoice.viettel.vn"),
        ),
        (
            "/",
            format!("localhost:{port}"),
            Some("https://vinvoice.viettel.vn.evil.com"),
        ),
        ("/", format!("localhost:{port}"), None),
        ("/", "evil.example".to_string(), Some(ORIGIN)),
        ("/", format!("evil.example:{port}"), Some(ORIGIN)),
        (
            "/",
            format!("localhost:{}", port.wrapping_add(1)),
            Some(ORIGIN),
        ),
        ("/plugin/sign", format!("localhost:{port}"), Some(ORIGIN)),
        ("/?a=b", format!("localhost:{port}"), Some(ORIGIN)),
    ] {
        let response = raw_handshake(server.address, path, &host, origin);
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "{path} {host} {origin:?}: {response}"
        );
    }
    assert!(connect_as(server.address, "https://evil.example").is_err());
    assert!(backend.seen().is_empty());
}

#[test]
fn oversized_messages_are_dropped_without_reaching_the_backend() {
    let backend = TestBackend::new(Mode::Approve);
    let server = start(&backend);
    let mut client = connect(server.address);
    let huge = "A".repeat(1024 * 1024 + 1);
    let _ = client.ws.send(tungstenite::Message::Text(
        json!({"token": "Token", "type": "sign", "dataSign": huge, "serialToCheck": "AB"})
            .to_string()
            .into(),
    ));
    // No reply: the server drops the connection.
    assert!(client.next().is_none());
    assert!(backend.seen().is_empty());
    // The service is still alive for the next client.
    let mut again = connect(server.address);
    assert_eq!(
        again.ask(&json!({"token": "Token", "type": "x"}))["messageCode"],
        "HAVE_ERROR"
    );
}

#[test]
fn get_cert_then_sign_with_the_fake_backend() {
    let backend = TestBackend::new(Mode::Approve);
    let server = start(&backend);
    let cert = backend.cert();
    let info = backend.info();
    let mut client = connect(server.address);

    let reply = client.ask(&get_cert());
    assert_reply_shape(&reply);
    assert!(reply["messageCode"].is_null());
    // Upper-case hex, no padding: the fixture's serial has a leading 0x00 byte.
    assert_eq!(reply["serial"], "AB54A98CEB1F0AD2");
    assert_eq!(reply["serial"], info.serial.as_str());
    assert_eq!(
        reply["certRaw"],
        format!("{},{}", info.issuer_cn, STANDARD.encode(&cert))
    );
    assert_eq!(reply["signValue"], Value::Null);

    // The session stays open after getCert, as the page reuses it for sign.
    let items = [
        b"first hash".to_vec(),
        b"second hash".to_vec(),
        b"third".to_vec(),
    ];
    let data_sign = items
        .iter()
        .map(|i| STANDARD.encode(i))
        .collect::<Vec<_>>()
        .join(" ");
    let reply = client.ask(&json!({
        "token": "Token", "type": "sign", "dataSign": data_sign,
        "serialToCheck": reply["serial"]
    }));
    assert_reply_shape(&reply);
    assert!(reply["messageCode"].is_null());
    assert_eq!(reply["serial"], "AB54A98CEB1F0AD2");
    let signatures: Vec<&str> = reply["signValue"].as_str().unwrap().split(' ').collect();
    assert_eq!(signatures.len(), 3);
    for (item, signature) in items.iter().zip(signatures) {
        verify_sha1(&cert, item, signature);
    }
    // The vendor closes after a sign reply.
    assert!(client.next().is_none());

    let seen = backend.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].code, "VINVOICE_GETCERT");
    assert_eq!(seen[1].code, "VINVOICE_SIGN");
    assert_eq!(seen[1].count, 3);
    assert_eq!(seen[1].serials, vec!["12345678901234567890".to_string()]);
    assert!(seen.iter().all(|s| s.origin == ORIGIN));
    assert!(seen[1].sha1);

    // `finish` closes without a reply.
    let mut client = connect(server.address);
    client.send(&json!({"token": "Token", "type": "finish", "messageCode": "SIGN_SUCCESS"}));
    assert!(client.next().is_none());
}

#[test]
fn refusals_use_the_vendor_codes() {
    let code_for = |mode: Mode, request: Value| -> Value {
        let backend = TestBackend::new(mode);
        let server = start(&backend);
        let mut client = connect(server.address);
        let reply = client.ask(&request);
        assert_reply_shape(&reply);
        assert!(client.next().is_none(), "the session closes after an error");
        reply
    };
    let hash = STANDARD.encode(b"x");
    let sign = |serial: &str| json!({"token": "Token", "type": "sign", "dataSign": hash, "serialToCheck": serial});
    // The user pressed "Từ chối" or let the prompt time out.
    assert_eq!(
        code_for(Mode::Decline, get_cert())["messageCode"],
        "FORCE_CLOSE"
    );
    assert_eq!(
        code_for(Mode::TimedOut, sign("AB54A98CEB1F0AD2"))["messageCode"],
        "FORCE_CLOSE"
    );
    // No (valid) certificate on the token.
    assert_eq!(
        code_for(Mode::NoCertificate, get_cert())["messageCode"],
        "NO_USB_TOKEN_TO_SIGN"
    );
    assert_eq!(
        code_for(Mode::NoCertificate, sign("AB54A98CEB1F0AD2"))["messageCode"],
        "INVALID_CERT_TO_SIGN"
    );
    // The approval machinery filters by serial; so does the handler itself.
    assert_eq!(
        code_for(Mode::Approve, sign("1234"))["messageCode"],
        "INVALID_CERT_TO_SIGN"
    );
    assert_eq!(
        code_for(Mode::IgnoreConstraints, sign("1234"))["messageCode"],
        "INVALID_CERT_TO_SIGN"
    );
    // A broken token and a backend that never signed.
    assert_eq!(
        code_for(Mode::BrokenToken, sign("AB54A98CEB1F0AD2"))["messageCode"],
        "HAVE_ERROR_WHEN_SIGING"
    );
    assert_eq!(
        code_for(Mode::SkipSigning, sign("AB54A98CEB1F0AD2"))["messageCode"],
        "HAVE_ERROR_WHEN_SIGING"
    );
    assert_eq!(
        code_for(Mode::SkipSigning, get_cert())["messageCode"],
        "HAVE_ERROR"
    );
    // Malformed requests never reach the backend.
    for (request, expected) in [
        (
            json!({"token": "Token", "type": "sign", "dataSign": "", "serialToCheck": "AB"}),
            "VALUE_EMPTY",
        ),
        (
            json!({"token": "Token", "type": "sign", "dataSign": "QQ==  QQ==", "serialToCheck": "AB"}),
            "EMPTY_INVOICE",
        ),
        (json!({"token": "Bad", "type": "getCert"}), "HAVE_ERROR"),
    ] {
        let backend = TestBackend::new(Mode::Approve);
        let server = start(&backend);
        assert_eq!(
            connect(server.address).ask(&request)["messageCode"],
            expected
        );
        assert!(backend.seen().is_empty());
    }
}

#[test]
fn expired_and_not_yet_valid_certificates_are_invalid_to_sign() {
    let probe = TestBackend::new(Mode::IgnoreConstraints);
    let info = probe.info();
    let hash = STANDARD.encode(b"x");
    let request =
        json!({"token": "Token", "type": "sign", "dataSign": hash, "serialToCheck": info.serial});
    for clock in [
        info.not_after + 1,
        info.not_before - 1,
        info.not_after,
        info.not_before,
    ] {
        let backend = TestBackend::new(Mode::IgnoreConstraints);
        let server = start_with(Some(backend.clone()), Arc::new(LoopbackHttpForTests), clock);
        for r in [&request, &get_cert()] {
            let reply = connect(server.address).ask(r);
            assert_eq!(
                reply["messageCode"], "INVALID_CERT_TO_SIGN",
                "clock {clock}"
            );
            assert!(reply["signValue"].is_null());
        }
    }
    let server = start_with(
        Some(probe),
        Arc::new(LoopbackHttpForTests),
        info.not_before + 1,
    );
    assert!(connect(server.address).ask(&request)["messageCode"].is_null());
}

#[test]
fn headless_mode_refuses_signing_and_insert_cert_is_unsupported() {
    let server = start_with(None, Arc::new(HostPolicy), chrono::Utc::now().timestamp());
    for request in [
        get_cert(),
        json!({"token": "Token", "type": "sign", "dataSign": "QQ==", "serialToCheck": "AB"}),
        json!({"token": "Token", "type": "signInvoices", "serialToCheck": "AB",
               "gateWay": "https://vinvoice.viettel.vn/api", "vinvoiceToken": "t",
               "invoices": [[{"id": 1}]]}),
    ] {
        let reply = connect(server.address).ask(&request);
        assert_reply_shape(&reply);
        let expected = if request["type"] == "getCert" {
            "HAVE_ERROR"
        } else {
            "HAVE_ERROR_WHEN_SIGING"
        };
        assert_eq!(reply["messageCode"], expected, "{reply}");
        assert!(reply["content"].as_str().unwrap().contains("MacSigner"));
        assert!(reply["signValue"].is_null() && reply["certRaw"].is_null());
    }
    let reply =
        connect(server.address).ask(&json!({"taxCode": "0000000000-000", "type": "insertCert"}));
    assert_reply_shape(&reply);
    assert_eq!(reply["messageCode"], "NOCERTIFICATE");
    assert!(reply["content"].as_str().unwrap().contains("không hỗ trợ"));
    assert!(reply["filename"].is_null() && reply["serial"].is_null());
}

#[test]
fn only_one_signing_operation_runs_at_a_time() {
    let backend = TestBackend::new(Mode::Approve);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *backend.gate.lock().unwrap() = Some((entered_tx, release_rx));
    let server = start(&backend);
    let mut first = connect(server.address);
    first.send(&get_cert());
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    // The first request is waiting for the user; a second one is turned away.
    let reply = connect(server.address).ask(&get_cert());
    assert_eq!(reply["messageCode"], "HAVE_ERROR");
    assert!(reply["content"].as_str().unwrap().contains("đang xử lý"));
    release_tx.send(()).unwrap();
    assert!(first.next().unwrap()["messageCode"].is_null());
    // Once it finishes, the next request goes through.
    assert!(connect(server.address).ask(&get_cert())["messageCode"].is_null());
}

#[test]
fn service_starts_serves_and_stops() {
    let backend = TestBackend::new(Mode::Approve);
    let mut service = VinvoiceService::with_backend(backend.clone());
    let settings = VinvoiceSettings {
        port: 0,
        ..VinvoiceSettings::default()
    };
    let address = service.start(&settings).unwrap();
    assert_eq!(service.status(), Status::Running(address));
    let mut client = connect(address);
    assert!(client.ask(&get_cert())["messageCode"].is_null());
    // A second service on the same port reports the conflict.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut other = VinvoiceService::default();
    let error = other
        .start(&VinvoiceSettings {
            port: busy.local_addr().unwrap().port(),
            ..VinvoiceSettings::default()
        })
        .unwrap_err();
    assert!(error.contains("không mở được cổng"), "{error}");
    // Bad origins are refused before binding.
    assert!(
        other
            .start(&VinvoiceSettings {
                port: 0,
                origins: vec!["http://vinvoice.viettel.vn".into()],
                ..VinvoiceSettings::default()
            })
            .is_err()
    );
    service.stop();
    assert_eq!(service.status(), Status::Stopped);
    assert!(TcpStream::connect(address).is_err());
}

#[test]
fn settings_without_vinvoice_still_load() {
    let old = r#"{"esign":{"enabled":true},"ctsign":{"port":32101}}"#;
    let settings: macsigner::config::Settings = serde_json::from_str(old).unwrap();
    assert_eq!(settings.vinvoice, VinvoiceSettings::default());
    assert!(!settings.vinvoice.enabled);
    assert!(!settings.vinvoice.port_8004);
    assert_eq!(settings.vinvoice.port, 8007);
    assert_eq!(settings.vinvoice.origins, vec![ORIGIN.to_string()]);
    settings.validate().unwrap();
    let mut clash = settings.clone();
    clash.vinvoice.port = settings.esign.port;
    assert!(clash.validate().is_err());
    let mut clash = settings.clone();
    clash.vinvoice.port_8004 = true;
    clash.vinvoice.port = 8004;
    assert!(clash.validate().is_err());
    let mut bad_origin = settings;
    bad_origin.vinvoice.origins = vec!["https://127.0.0.1".into()];
    assert!(bad_origin.validate().is_err());
}

// ---- gateway mock -------------------------------------------------------------

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    headers: HeaderMap,
    body: Value,
}

#[derive(Default)]
struct Behaviour {
    /// (batch, sleep ms, repeat); None answers 404 so defaults apply.
    params: Option<(u32, u32, u32)>,
    /// Invoice ids whose hash the "server" builds badly (unsigned-able).
    bad_hash: Vec<i64>,
    before_one_error: Option<(u16, Value)>,
    after_one_error: Option<(u16, Value)>,
    after_many_error: Option<(u16, Value)>,
    /// Polls that answer 0 before the completed count reaches the batch size.
    polls_until_done: usize,
    never_done: bool,
}

#[derive(Default)]
struct Mock {
    calls: Mutex<Vec<Recorded>>,
    behaviour: Mutex<Behaviour>,
    polls: AtomicUsize,
}

impl Mock {
    fn calls(&self) -> Vec<Recorded> {
        self.calls.lock().unwrap().clone()
    }
    fn to(&self, path: &str) -> Vec<Recorded> {
        self.calls()
            .into_iter()
            .filter(|c| c.path.ends_with(path))
            .collect()
    }
}

fn hash_for(id: i64) -> String {
    ["alpha", "beta"]
        .iter()
        .map(|part| STANDARD.encode(format!("hash-{id}-{part}")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn data(value: Value) -> Response {
    (StatusCode::OK, json!({"data": value}).to_string()).into_response()
}

fn failure((status, body): (u16, Value)) -> Response {
    (StatusCode::from_u16(status).unwrap(), body.to_string()).into_response()
}

async fn gateway(
    State(mock): State<Arc<Mock>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let path = uri.path_and_query().unwrap().as_str().to_owned();
    mock.calls.lock().unwrap().push(Recorded {
        method: method.to_string(),
        path: path.clone(),
        headers,
        body: body.clone(),
    });
    let b = mock.behaviour.lock().unwrap();
    let path = path.strip_prefix("/api").unwrap_or(&path);
    match (method.as_str(), path) {
        ("POST", "/invoice/draft/release/usb-token/before-sign") => {
            if let Some(e) = b.before_one_error.clone() {
                return failure(e);
            }
            let id = body["id"].as_i64().unwrap();
            let hash = if b.bad_hash.contains(&id) {
                "!!!".into()
            } else {
                hash_for(id)
            };
            data(json!({
                "id": id, "serial": body["serial"], "certString": body["certString"],
                "hashValue": hash, "invoiceNo": format!("INV{id}"), "unknownField": [1, 2]
            }))
        }
        ("POST", "/invoice/draft/release/usb-token/after-sign") => {
            if let Some(e) = b.after_one_error.clone() {
                return failure(e);
            }
            data(json!({
                "id": body["id"], "invoiceNo": format!("INV{}", body["id"]),
                "reservationCode": "RSV", "tenantTaxCode": "0000000000"
            }))
        }
        ("GET", p) if p.starts_with("/app-params/get-app-params-by-partype") => match b.params {
            None => StatusCode::NOT_FOUND.into_response(),
            Some((batch, sleep, repeat)) => data(json!([
                {"parCode": "CONFIG_REDIS_RELEASE_MULTI_USB_BATCH", "parName": batch.to_string()},
                {"parCode": "CONFIG_REDIS_RELEASE_MULTI_USB_SLEEP", "parName": sleep.to_string()},
                {"parCode": "CONFIG_REDIS_RELEASE_MULTI_USB_REPEAT", "parName": repeat.to_string()},
                {"parCode": "SOMETHING_ELSE", "parName": "9"}
            ])),
        },
        ("POST", "/invoice/draft/release-invoices/usb-token/before-sign") => {
            let list: Vec<Value> = body["invoiceIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| {
                    let id = id.as_i64().unwrap();
                    let hash = if b.bad_hash.contains(&id) {
                        "!!!".into()
                    } else {
                        hash_for(id)
                    };
                    json!({"id": id, "hashValue": hash, "invoiceNo": format!("INV{id}")})
                })
                .collect();
            data(json!({"serial": body["serial"], "lstInvoiceDTO": list}))
        }
        ("POST", "/invoice/draft/release-invoices/usb-token/after-sign") => {
            if let Some(e) = b.after_many_error.clone() {
                return failure(e);
            }
            data(Value::Null)
        }
        ("GET", "/invoice/get-completed-invoices-after-sign") => {
            let n = mock.polls.fetch_add(1, Ordering::SeqCst) + 1;
            let batch = mock
                .calls
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|c| c.path.ends_with("release-invoices/usb-token/after-sign"))
                .map(|c| c.body["lstInvoiceDTO"].as_array().map_or(0, Vec::len))
                .unwrap_or(0);
            let done = !b.never_done && n > b.polls_until_done;
            data(json!(if done { batch } else { 0 }))
        }
        ("POST", "/invoice/update/usb-token/after-sign-fail") => data(Value::Null),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn start_mock(behaviour: Behaviour) -> (SocketAddr, Arc<Mock>) {
    let mock = Arc::new(Mock {
        behaviour: Mutex::new(behaviour),
        ..Mock::default()
    });
    let app = Router::new().fallback(gateway).with_state(mock.clone());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });
    (rx.recv().unwrap(), mock)
}

const TOKEN: &str = "dGVzdC11c2VyOnRlc3QtcGFzc3dvcmQ=";

fn invoices_request(gateway: SocketAddr, groups: Value) -> Value {
    json!({
        "token": "Token", "type": "signInvoices", "serialToCheck": "AB54A98CEB1F0AD2",
        "gateWay": format!("http://{gateway}/api"), "vinvoiceToken": TOKEN,
        "invoices": groups, "issueDate": "2026-11-06T03:00:00Z"
    })
}

fn run_invoices(
    mode: Mode,
    behaviour: Behaviour,
    groups: Value,
) -> (Vec<Value>, Arc<Mock>, Arc<TestBackend>, Server) {
    let (gateway, mock) = start_mock(behaviour);
    let backend = TestBackend::new(mode);
    let server = start(&backend);
    let mut client = connect(server.address);
    client.send(&invoices_request(gateway, groups));
    let replies = client.rest();
    (replies, mock, backend, server)
}

fn assert_gateway_headers(call: &Recorded) {
    let header = |name: &str| {
        call.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    assert_eq!(
        header("authorization"),
        format!("Basic {TOKEN}"),
        "{}",
        call.path
    );
    assert_eq!(header("x-usb-plugin"), "OK");
    assert_eq!(header("content-type"), "application/json");
    assert_eq!(header("accept"), "*/*");
}

// ---- signInvoices: single invoice ---------------------------------------------

#[test]
fn single_invoice_signs_between_before_and_after() {
    let (replies, mock, backend, _server) =
        run_invoices(Mode::Approve, Behaviour::default(), json!([[{"id": 41}]]));
    let cert = backend.cert();
    assert_eq!(replies.len(), 2, "{replies:#?}");
    replies.iter().for_each(assert_reply_shape);

    let done = &replies[0];
    assert_eq!(done["messageCode"], "COMPLETED_SIGN_ONE_INVOICE");
    assert_eq!(done["content"], "Đã ký thành công 1/1 hóa đơn");
    assert_eq!(done["serial"], "AB54A98CEB1F0AD2");
    assert!(
        done["certRaw"]
            .as_str()
            .unwrap()
            .ends_with(&STANDARD.encode(&cert))
    );
    // invoiceDTO is the server's after-sign answer.
    assert_eq!(done["invoiceDTO"]["id"], 41);
    assert_eq!(done["invoiceDTO"]["reservationCode"], "RSV");
    assert_eq!(done["invoiceDTO"]["tenantTaxCode"], "0000000000");
    assert_eq!(done["invoiceDTO"].as_object().unwrap().len(), 11);
    for (hash, signature) in [&b"hash-41-alpha"[..], &b"hash-41-beta"[..]]
        .iter()
        .zip(done["signValue"].as_str().unwrap().split(' '))
    {
        verify_sha1(&cert, hash, signature);
    }
    let last = &replies[1];
    assert!(last["messageCode"].is_null());
    assert_eq!(last["content"], "Đã ký thành công 1/1 hóa đơn");

    let calls = mock.calls();
    let paths: Vec<_> = calls
        .iter()
        .map(|c| format!("{} {}", c.method, c.path))
        .collect();
    assert_eq!(
        paths,
        [
            "POST /api/invoice/draft/release/usb-token/before-sign",
            "POST /api/invoice/draft/release/usb-token/after-sign"
        ]
    );
    calls.iter().for_each(assert_gateway_headers);
    let before = &calls[0].body;
    assert_eq!(before["id"], 41);
    assert_eq!(before["serial"], "AB54A98CEB1F0AD2");
    assert_eq!(before["certString"], STANDARD.encode(&cert));
    assert!(!before["certString"].as_str().unwrap().contains("BEGIN"));
    assert_eq!(before["issueDate"], "2026-11-06T03:00:00.000Z");
    let after = &calls[1].body;
    assert_eq!(after["id"], 41);
    assert_eq!(after["hashValue"], hash_for(41));
    assert_eq!(after["signatureValue"], done["signValue"]);
    assert!(after.get("unknownField").is_none());
    // The user was shown the origin and the invoice count.
    let seen = backend.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].code, "VINVOICE_SIGN_INVOICES");
    assert_eq!(seen[0].origin, ORIGIN);
    assert_eq!(seen[0].count, 1);
}

#[test]
fn single_invoice_failure_before_sign_reports_sign_error_without_rollback() {
    let behaviour = Behaviour {
        before_one_error: Some((400, json!({"data": "Hóa đơn đã được phát hành"}))),
        ..Behaviour::default()
    };
    let (replies, mock, _backend, _server) =
        run_invoices(Mode::Approve, behaviour, json!([[{"id": 5}]]));
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["messageCode"], "SIGN_ERROR");
    assert_eq!(replies[0]["content"], "Hóa đơn đã được phát hành");
    assert_eq!(replies[0]["invoiceDTO"]["id"], 5);
    assert_eq!(mock.calls().len(), 1);
    assert!(mock.to("after-sign-fail").is_empty());
}

#[test]
fn single_invoice_failure_after_hashing_rolls_back() {
    // after-sign rejected: the server's `message` is shown (4xx text only).
    let behaviour = Behaviour {
        after_one_error: Some((409, json!({"message": "Chữ ký không hợp lệ"}))),
        ..Behaviour::default()
    };
    let (replies, mock, _b, _s) = run_invoices(Mode::Approve, behaviour, json!([[{"id": 7}]]));
    assert_eq!(replies.len(), 1, "{replies:#?}");
    assert_eq!(replies[0]["messageCode"], "FORCE_CLOSE");
    assert_eq!(replies[0]["content"], "Chữ ký không hợp lệ");
    let rollback = mock.to("/invoice/update/usb-token/after-sign-fail");
    assert_eq!(rollback.len(), 1);
    assert_eq!(rollback[0].body, json!([7]));
    assert_gateway_headers(&rollback[0]);

    // 5xx text is not trusted: the generic message is shown.
    let behaviour = Behaviour {
        after_one_error: Some((500, json!({"message": "stack trace"}))),
        ..Behaviour::default()
    };
    let (replies, mock, _b, _s) = run_invoices(Mode::Approve, behaviour, json!([[{"id": 8}]]));
    assert_eq!(replies[0]["messageCode"], "FORCE_CLOSE");
    assert!(
        replies[0]["content"]
            .as_str()
            .unwrap()
            .contains("Có lỗi trong quá trình ký")
    );
    assert_eq!(mock.to("after-sign-fail").len(), 1);

    // The token failing while signing, and a malformed hash, also roll back.
    let (replies, mock, _b, _s) = run_invoices(
        Mode::BrokenToken,
        Behaviour::default(),
        json!([[{"id": 9}]]),
    );
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["messageCode"], "FORCE_CLOSE");
    assert_eq!(mock.to("after-sign-fail")[0].body, json!([9]));
    assert!(mock.to("/release/usb-token/after-sign").is_empty());
    let behaviour = Behaviour {
        bad_hash: vec![10],
        ..Behaviour::default()
    };
    let (replies, mock, _b, _s) = run_invoices(Mode::Approve, behaviour, json!([[{"id": 10}]]));
    assert_eq!(replies[0]["messageCode"], "FORCE_CLOSE");
    assert_eq!(mock.to("after-sign-fail")[0].body, json!([10]));
}

// ---- signInvoices: batches ----------------------------------------------------

#[test]
fn many_invoices_are_batched_signed_and_polled() {
    let behaviour = Behaviour {
        params: Some((2, 7, 4)),
        polls_until_done: 1,
        ..Behaviour::default()
    };
    let (replies, mock, backend, server) = run_invoices(
        Mode::Approve,
        behaviour,
        json!([[{"id": 1}, {"id": 2}, {"id": 3}], [{"id": 4}, {"id": 5, "x": 1}]]),
    );
    let cert = backend.cert();
    replies.iter().for_each(assert_reply_shape);
    // One COMPLETED per invoice with a running count, then the final summary.
    assert_eq!(replies.len(), 6, "{replies:#?}");
    for (i, reply) in replies[..5].iter().enumerate() {
        assert_eq!(reply["messageCode"], "COMPLETED_SIGN_ONE_INVOICE");
        assert_eq!(
            reply["content"],
            format!("Đã ký thành công {}/5 hóa đơn", i + 1)
        );
        let id = reply["invoiceDTO"]["id"].as_i64().unwrap();
        assert_eq!(id, i as i64 + 1);
        assert_eq!(reply["invoiceDTO"]["invoiceNo"], format!("INV{id}"));
        let signatures = reply["signValue"]
            .as_str()
            .unwrap()
            .split(' ')
            .collect::<Vec<_>>();
        assert_eq!(signatures.len(), 2);
        for (part, signature) in ["alpha", "beta"].iter().zip(signatures) {
            verify_sha1(&cert, format!("hash-{id}-{part}").as_bytes(), signature);
        }
    }
    assert!(replies[5]["messageCode"].is_null());
    assert_eq!(replies[5]["content"], "Đã ký thành công 5/5 hóa đơn");

    let calls = mock.calls();
    calls.iter().for_each(assert_gateway_headers);
    let before: Vec<_> = mock
        .to("release-invoices/usb-token/before-sign")
        .iter()
        .map(|c| c.body["invoiceIds"].clone())
        .collect();
    // Batches of two, never crossing the page's groups.
    assert_eq!(before, [json!([1, 2]), json!([3]), json!([4, 5])]);
    let first = &mock.to("release-invoices/usb-token/before-sign")[0].body;
    assert_eq!(first["serial"], "AB54A98CEB1F0AD2");
    assert_eq!(first["certString"], STANDARD.encode(&cert));
    let after = mock.to("release-invoices/usb-token/after-sign");
    assert_eq!(after.len(), 3);
    assert_eq!(after[0].body["lstInvoiceDTO"].as_array().unwrap().len(), 2);
    assert_eq!(
        after[0].body["lstInvoiceDTO"][0]["signatureValue"],
        replies[0]["signValue"]
    );
    assert!(
        mock.to("/invoice/draft/release/usb-token/before-sign")
            .is_empty()
    );
    assert!(mock.to("after-sign-fail").is_empty());
    // Per batch: poll until the gateway reports it complete. The mock answers 0
    // to its first poll only, so the first batch needs two polls, the others one.
    assert_eq!(mock.polls.load(Ordering::SeqCst), 4);
    let waits = server.waits.lock().unwrap().clone();
    assert_eq!(waits.len(), 4);
    assert!(waits.iter().all(|w| *w == Duration::from_millis(7)));
    // Order: params first, then before/after/poll per batch.
    assert!(
        calls[0]
            .path
            .contains("get-app-params-by-partype?parType=CONFIG_REDIS_RELEASE_MULTI_USB")
    );
    assert_eq!(calls[0].method, "GET");
    assert_eq!(backend.seen()[0].count, 5);
}

#[test]
fn polling_stops_after_the_configured_repeats() {
    let behaviour = Behaviour {
        params: Some((10, 3, 3)),
        never_done: true,
        ..Behaviour::default()
    };
    let (replies, mock, _b, server) =
        run_invoices(Mode::Approve, behaviour, json!([[{"id": 1}, {"id": 2}]]));
    assert_eq!(
        replies.last().unwrap()["content"],
        "Đã ký thành công 2/2 hóa đơn"
    );
    assert_eq!(mock.polls.load(Ordering::SeqCst), 3);
    assert_eq!(server.waits.lock().unwrap().len(), 3);
}

#[test]
fn defaults_apply_when_the_gateway_has_no_parameters() {
    let ids: Vec<Value> = (1..=25).map(|id| json!({"id": id})).collect();
    let (replies, mock, _b, _s) = run_invoices(Mode::Approve, Behaviour::default(), json!([ids]));
    assert_eq!(
        replies.last().unwrap()["content"],
        "Đã ký thành công 25/25 hóa đơn"
    );
    let batches: Vec<usize> = mock
        .to("release-invoices/usb-token/before-sign")
        .iter()
        .map(|c| c.body["invoiceIds"].as_array().unwrap().len())
        .collect();
    assert_eq!(batches, [20, 5]);
}

#[test]
fn a_hostile_batch_size_is_clamped() {
    let behaviour = Behaviour {
        params: Some((0, 999_999, 999)),
        polls_until_done: 0,
        ..Behaviour::default()
    };
    let (replies, mock, _b, server) =
        run_invoices(Mode::Approve, behaviour, json!([[{"id": 1}, {"id": 2}]]));
    assert_eq!(
        replies.last().unwrap()["content"],
        "Đã ký thành công 2/2 hóa đơn"
    );
    // Batch 0 became 1; the sleep is capped at 5 s.
    assert_eq!(mock.to("release-invoices/usb-token/before-sign").len(), 2);
    assert!(
        server
            .waits
            .lock()
            .unwrap()
            .iter()
            .all(|w| *w <= Duration::from_secs(5))
    );
}

#[test]
fn a_bad_invoice_in_a_batch_is_rolled_back_and_the_rest_complete() {
    let behaviour = Behaviour {
        params: Some((10, 1, 2)),
        bad_hash: vec![2],
        ..Behaviour::default()
    };
    let (replies, mock, _b, _s) = run_invoices(
        Mode::Approve,
        behaviour,
        json!([[{"id": 1}, {"id": 2}, {"id": 3}]]),
    );
    let codes: Vec<_> = replies.iter().map(|r| r["messageCode"].as_str()).collect();
    assert_eq!(
        codes,
        [
            Some("COMPLETED_SIGN_ONE_INVOICE"),
            Some("SIGN_ERROR"),
            Some("COMPLETED_SIGN_ONE_INVOICE"),
            None
        ]
    );
    assert_eq!(replies[1]["invoiceDTO"]["id"], 2);
    assert!(replies[1]["content"].as_str().unwrap().contains("Có lỗi"));
    // Only the failed invoice was released, and only the good ones were sent back.
    let rollback = mock.to("after-sign-fail");
    assert_eq!(rollback.len(), 1);
    assert_eq!(rollback[0].body, json!([2]));
    let after = &mock.to("release-invoices/usb-token/after-sign")[0].body;
    let ids: Vec<_> = after["lstInvoiceDTO"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert_eq!(ids, [json!(1), json!(3)]);
    assert_eq!(
        replies.last().unwrap()["content"],
        "Đã ký thành công 2/3 hóa đơn"
    );
}

#[test]
fn a_rejected_batch_after_sign_rolls_back_what_was_signed() {
    let behaviour = Behaviour {
        params: Some((10, 1, 2)),
        after_many_error: Some((400, json!({"data": "Lô bị từ chối"}))),
        ..Behaviour::default()
    };
    let (replies, mock, _b, _s) =
        run_invoices(Mode::Approve, behaviour, json!([[{"id": 1}, {"id": 2}]]));
    let codes: Vec<_> = replies.iter().map(|r| r["messageCode"].as_str()).collect();
    assert_eq!(
        codes,
        [
            Some("COMPLETED_SIGN_ONE_INVOICE"),
            Some("COMPLETED_SIGN_ONE_INVOICE"),
            Some("SIGN_ERROR"),
            None
        ]
    );
    assert_eq!(replies[2]["content"], "Lô bị từ chối");
    assert_eq!(mock.to("after-sign-fail")[0].body, json!([1, 2]));
    // The final count is truthful: nothing was accepted.
    assert_eq!(replies[3]["content"], "Đã ký thành công 0/2 hóa đơn");
    assert_eq!(mock.polls.load(Ordering::SeqCst), 0);
}

// ---- signInvoices: safety -----------------------------------------------------

#[test]
fn a_gateway_outside_the_allowed_origin_is_refused_before_the_user_is_asked() {
    let backend = TestBackend::new(Mode::Approve);
    let server = start_with(
        Some(backend.clone()),
        Arc::new(HostPolicy),
        valid_now(&backend),
    );
    for gateway in [
        "https://evil.example/api",
        "https://vinvoice.viettel.vn.evil.example/api",
        "https://user:pw@vinvoice.viettel.vn/api",
        "http://vinvoice.viettel.vn/api",
        "https://127.0.0.1/api",
        "https://vinvoice.viettel.vn:8443/api",
    ] {
        let mut request = invoices_request("127.0.0.1:9".parse().unwrap(), json!([[{"id": 1}]]));
        request["gateWay"] = json!(gateway);
        let mut client = connect(server.address);
        let replies = {
            client.send(&request);
            client.rest()
        };
        assert_eq!(replies.len(), 1, "{gateway}");
        assert_eq!(replies[0]["messageCode"], "FORCE_CLOSE", "{gateway}");
        assert!(
            replies[0]["content"]
                .as_str()
                .unwrap()
                .contains("bị từ chối")
        );
        // The token never comes back in a reply.
        assert!(!replies[0].to_string().contains(TOKEN));
    }
    assert!(backend.seen().is_empty(), "the user must not be prompted");
}

#[test]
fn certificate_problems_stop_sign_invoices_before_any_gateway_call() {
    let probe = TestBackend::new(Mode::IgnoreConstraints);
    let info = probe.info();
    let (gateway, mock) = start_mock(Behaviour::default());
    let server = start_with(
        Some(probe),
        Arc::new(LoopbackHttpForTests),
        info.not_after + 10,
    );
    let reply = connect(server.address).ask(&invoices_request(gateway, json!([[{"id": 1}]])));
    assert_eq!(reply["messageCode"], "INVALID_CERT_TO_SIGN");
    // A different serial than the page asked for.
    let backend = TestBackend::new(Mode::IgnoreConstraints);
    let server = start(&backend);
    let mut request = invoices_request(gateway, json!([[{"id": 1}]]));
    request["serialToCheck"] = json!("FF");
    assert_eq!(
        connect(server.address).ask(&request)["messageCode"],
        "INVALID_CERT_TO_SIGN"
    );
    // The user said no.
    let backend = TestBackend::new(Mode::Decline);
    let server = start(&backend);
    let reply = connect(server.address).ask(&invoices_request(gateway, json!([[{"id": 1}]])));
    assert_eq!(reply["messageCode"], "FORCE_CLOSE");
    assert!(mock.calls().is_empty());
    // A missing login token is reported with the vendor's code.
    let mut request = invoices_request(gateway, json!([[{"id": 1}]]));
    request["vinvoiceToken"] = json!("");
    assert_eq!(
        connect(server.address).ask(&request)["messageCode"],
        "INVALID_INVOICE_USER"
    );
}

#[test]
fn secrets_and_contents_never_reach_the_activity_history() {
    let (replies, _mock, _backend, _server) = run_invoices(
        Mode::Approve,
        Behaviour {
            params: Some((2, 1, 2)),
            ..Behaviour::default()
        },
        json!([[{"id": 9001}, {"id": 9002}, {"id": 9003}]]),
    );
    assert_eq!(
        replies.last().unwrap()["content"],
        "Đã ký thành công 3/3 hóa đơn"
    );
    // History is written when each call finishes; give the server thread a moment.
    std::thread::sleep(Duration::from_millis(300));
    let history = activity::entries()
        .into_iter()
        .filter(|e| e.channel == activity::Channel::Vinvoice)
        .map(|e| serde_json::to_string(&e).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(history.contains("Ký và phát hành hóa đơn"), "{history}");
    assert!(history.contains("3 hóa đơn"));
    assert!(history.contains("Chưa kiểm tra thu hồi"));
    for secret in [
        TOKEN.to_string(),
        "test-password".to_string(),
        STANDARD.encode(b"hash-9001-alpha"),
        hash_for(9001),
        "9001".to_string(),
    ] {
        assert!(!history.contains(&secret), "history leaked {secret}");
    }
    // Neither does the certificate itself.
    let cert = STANDARD.encode(SampleBackend::new().unwrap().certificate());
    assert!(!history.contains(&cert[..60]));
}

// ---- approval ticket: one confirmation per signing ------------------------------

use macsigner::vinvoice::{
    handler::Outcome,
    notice::{Notice, Notifier},
    ticket::{ConfirmMode, TTL, Tickets},
};

const SERIAL: &str = "AB54A98CEB1F0AD2";
const OTHER_ORIGIN: &str = "https://other.example";

struct Rig {
    handler: Handler,
    tickets: Arc<Tickets>,
    /// Unix milliseconds the ticket clock reads.
    ticket_clock: Arc<std::sync::atomic::AtomicI64>,
    notices: Arc<Mutex<Vec<Notice>>>,
}

struct Recorder(Arc<Mutex<Vec<Notice>>>);

impl Notifier for Recorder {
    fn notify(&self, notice: &Notice) {
        self.0.lock().unwrap().push(notice.clone());
    }
}

fn rig(backend: &Arc<TestBackend>, mode: ConfirmMode) -> Rig {
    let ticket_clock = Arc::new(std::sync::atomic::AtomicI64::new(5_000_000));
    let clock = ticket_clock.clone();
    let tickets = Arc::new(Tickets::new(mode).with_clock(Arc::new(move || {
        clock.load(std::sync::atomic::Ordering::SeqCst)
    })));
    let notices = Arc::new(Mutex::new(Vec::new()));
    let now = valid_now(backend);
    let handler = Handler::new(Some(backend.clone()), Arc::new(LoopbackHttpForTests))
        .with_clock(Arc::new(move || now))
        .with_wait(Arc::new(|_| {}))
        .with_tickets(tickets.clone())
        .with_notifier(Arc::new(Recorder(notices.clone())));
    Rig {
        handler,
        tickets,
        ticket_clock,
        notices,
    }
}

impl Rig {
    fn call(&self, origin: &str, request: &Value) -> (Vec<Value>, Outcome) {
        let mut replies = Vec::new();
        let outcome = self
            .handler
            .handle(origin, request.to_string().as_bytes(), &mut |r| {
                replies.push(serde_json::from_str(&r.to_json()).unwrap())
            });
        (replies, outcome)
    }
    fn advance(&self, millis: u64) {
        self.ticket_clock
            .fetch_add(millis as i64, std::sync::atomic::Ordering::SeqCst);
    }
    fn notices(&self) -> Vec<Notice> {
        self.notices.lock().unwrap().clone()
    }
}

fn sign_request(serial: &str) -> Value {
    json!({
        "token": "Token", "type": "sign", "serialToCheck": serial,
        "dataSign": STANDARD.encode(b"hash to sign")
    })
}

fn signed_ok(replies: &[Value]) -> bool {
    replies.len() == 1 && replies[0]["messageCode"].is_null() && replies[0]["signValue"].is_string()
}

#[test]
fn an_approved_get_cert_covers_the_next_sign() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    let (replies, outcome) = rig.call(ORIGIN, &get_cert());
    assert_eq!(replies[0]["serial"], SERIAL);
    assert!(!outcome.close, "getCert keeps the session");
    assert_eq!(backend.prompts(), 1);
    assert_eq!(rig.tickets.len(), 1);

    let (replies, _) = rig.call(ORIGIN, &sign_request(SERIAL));
    assert!(signed_ok(&replies), "{replies:?}");
    // Both requests reached the backend; only the first needed the user.
    assert_eq!(backend.pre_approved(), vec![false, true]);
    assert_eq!(backend.prompts(), 1);
    assert!(rig.tickets.is_empty());
    // The pre-approved request still names the serial, so the backend can only offer that certificate.
    assert_eq!(
        backend.seen()[1].serials,
        vec!["12345678901234567890".to_string()]
    );
}

#[test]
fn a_ticket_covers_one_signing_only() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &get_cert());
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false, true, false]);
    assert_eq!(backend.prompts(), 2);
}

#[test]
fn a_sign_without_get_cert_asks() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false]);
}

#[test]
fn another_serial_or_origin_asks_and_leaves_the_ticket_alone() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &get_cert());
    // Another serial: the fake backend (like the app) offers no such certificate.
    let (replies, _) = rig.call(ORIGIN, &sign_request("AB54A98CEB1F0AD3"));
    assert_eq!(replies[0]["messageCode"], "INVALID_CERT_TO_SIGN");
    // Another origin.
    assert!(signed_ok(&rig.call(OTHER_ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false, false, false]);
    assert_eq!(
        rig.tickets.len(),
        1,
        "the ticket for the real pair is untouched"
    );
    // The pair that was approved still gets it.
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false, false, false, true]);
}

#[test]
fn an_expired_ticket_is_ignored() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &get_cert());
    rig.advance(TTL.as_millis() as u64);
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false, false]);

    // One millisecond before the limit it still works.
    rig.call(ORIGIN, &get_cert());
    rig.advance(TTL.as_millis() as u64 - 1);
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved()[2..], [false, true]);
}

#[test]
fn twice_mode_asks_every_time_and_issues_nothing() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Twice);
    rig.call(ORIGIN, &get_cert());
    assert!(rig.tickets.is_empty());
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false, false]);
    assert_eq!(backend.prompts(), 2);
}

#[test]
fn switching_the_mode_applies_to_the_next_request() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &get_cert());
    rig.tickets.set_mode(ConfirmMode::Twice);
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    assert_eq!(backend.pre_approved(), vec![false, false]);
}

#[test]
fn a_declined_or_failed_get_cert_issues_nothing() {
    for mode in [
        Mode::Decline,
        Mode::TimedOut,
        Mode::NoCertificate,
        Mode::SkipSigning,
    ] {
        let backend = TestBackend::new(mode);
        let rig = rig(&backend, ConfirmMode::Once);
        let (replies, _) = rig.call(ORIGIN, &get_cert());
        assert!(!replies[0]["messageCode"].is_null());
        assert!(rig.tickets.is_empty());
    }
}

#[test]
fn a_get_cert_for_an_expired_certificate_issues_nothing() {
    let backend = TestBackend::new(Mode::IgnoreConstraints);
    let rig = rig(&backend, ConfirmMode::Once);
    // Same handler, but a clock far in the future: the certificate is expired.
    let handler = Handler::new(Some(backend.clone()), Arc::new(LoopbackHttpForTests))
        .with_clock(Arc::new(|| 32_503_680_000))
        .with_tickets(rig.tickets.clone());
    let mut replies = Vec::new();
    handler.handle(ORIGIN, get_cert().to_string().as_bytes(), &mut |r| {
        replies.push(r.to_json())
    });
    assert!(replies[0].contains("INVALID_CERT_TO_SIGN") || replies[0].contains("HAVE_ERROR"));
    assert!(rig.tickets.is_empty());
}

#[test]
fn sign_invoices_consumes_the_ticket_the_same_way() {
    let (gateway, _mock) = start_mock(Behaviour::default());
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &get_cert());
    let request = invoices_request(gateway, json!([[{"id": 41}]]));
    let (replies, _) = rig.call(ORIGIN, &request);
    assert_eq!(replies[0]["messageCode"], "COMPLETED_SIGN_ONE_INVOICE");
    assert_eq!(backend.pre_approved(), vec![false, true]);
    // A second run needs a new confirmation.
    let (replies, _) = rig.call(ORIGIN, &request);
    assert_eq!(replies[0]["messageCode"], "COMPLETED_SIGN_ONE_INVOICE");
    assert_eq!(backend.pre_approved(), vec![false, true, false]);
    // And a ticket is shared between the two signing commands: one signing each.
    rig.call(ORIGIN, &get_cert());
    assert!(signed_ok(&rig.call(ORIGIN, &sign_request(SERIAL)).0));
    let (replies, _) = rig.call(ORIGIN, &request);
    assert_eq!(replies[0]["messageCode"], "COMPLETED_SIGN_ONE_INVOICE");
    assert_eq!(backend.pre_approved()[3..], [false, true, false]);
}

#[test]
fn a_refused_gateway_does_not_use_up_the_ticket() {
    let backend = TestBackend::new(Mode::Approve);
    let now = valid_now(&backend);
    let tickets = Arc::new(Tickets::new(ConfirmMode::Once));
    let handler = Handler::new(Some(backend.clone()), Arc::new(HostPolicy))
        .with_clock(Arc::new(move || now))
        .with_tickets(tickets.clone());
    handler.handle(ORIGIN, get_cert().to_string().as_bytes(), &mut |_| {});
    let mut request = invoices_request("127.0.0.1:9".parse().unwrap(), json!([[{"id": 1}]]));
    request["gateWay"] = json!("https://evil.example/api");
    handler.handle(ORIGIN, request.to_string().as_bytes(), &mut |_| {});
    assert_eq!(backend.seen().len(), 1, "refused before the backend");
    assert_eq!(tickets.len(), 1);
}

#[test]
fn stopping_the_service_drops_the_tickets_and_the_mode_applies_live() {
    let backend = TestBackend::new(Mode::Approve);
    let mut service = VinvoiceService::with_backend(backend.clone());
    let settings = VinvoiceSettings {
        port: 0,
        ..VinvoiceSettings::default()
    };
    let sign = |address| {
        let mut client = connect(address);
        client.ask(&sign_request(SERIAL))
    };
    let address = service.start(&settings).unwrap();
    assert!(connect(address).ask(&get_cert())["messageCode"].is_null());
    service.stop();
    // A restart (or the app quitting) starts with no tickets.
    let address = service.start(&settings).unwrap();
    assert!(sign(address)["signValue"].is_string());
    assert_eq!(backend.pre_approved(), vec![false, false]);

    // Same running service: a ticket works, then the mode changes live.
    assert!(connect(address).ask(&get_cert())["messageCode"].is_null());
    service.set_confirm_mode(ConfirmMode::Twice);
    assert!(sign(address)["signValue"].is_string());
    assert!(connect(address).ask(&get_cert())["messageCode"].is_null());
    assert!(sign(address)["signValue"].is_string());
    assert_eq!(backend.pre_approved()[2..], [false, false, false, false]);
    service.set_confirm_mode(ConfirmMode::Once);
    assert!(connect(address).ask(&get_cert())["messageCode"].is_null());
    assert!(sign(address)["signValue"].is_string());
    assert_eq!(backend.pre_approved()[6..], [false, true]);
    service.stop();
}

#[test]
fn a_saved_twice_setting_starts_the_service_in_twice_mode() {
    let backend = TestBackend::new(Mode::Approve);
    let mut service = VinvoiceService::with_backend(backend.clone());
    let address = service
        .start(&VinvoiceSettings {
            port: 0,
            confirm_mode: "twice".into(),
            ..VinvoiceSettings::default()
        })
        .unwrap();
    connect(address).ask(&get_cert());
    connect(address).ask(&sign_request(SERIAL));
    assert_eq!(backend.pre_approved(), vec![false, false]);
}

#[test]
fn get_cert_tells_the_backend_its_choice_covers_the_next_signing() {
    struct Spy(Mutex<Vec<(String, bool)>>);
    impl Backend for Spy {
        fn with_key(
            &self,
            request: &KeyRequest,
            _: &mut dyn FnMut(&dyn Key) -> BoxResult<()>,
        ) -> BoxResult<()> {
            self.0
                .lock()
                .unwrap()
                .push((request.code.clone(), request.covers_next));
            Err(Refusal::Declined.into())
        }
    }
    for (mode, expected) in [(ConfirmMode::Once, true), (ConfirmMode::Twice, false)] {
        let spy = Arc::new(Spy(Mutex::new(Vec::new())));
        let handler = Handler::new(Some(spy.clone()), Arc::new(LoopbackHttpForTests))
            .with_tickets(Arc::new(Tickets::new(mode)));
        handler.handle(ORIGIN, get_cert().to_string().as_bytes(), &mut |_| {});
        handler.handle(
            ORIGIN,
            sign_request(SERIAL).to_string().as_bytes(),
            &mut |_| {},
        );
        assert_eq!(
            *spy.0.lock().unwrap(),
            vec![
                ("VINVOICE_GETCERT".to_string(), expected),
                ("VINVOICE_SIGN".to_string(), false)
            ]
        );
    }
}

// ---- result notifications -------------------------------------------------------

#[test]
fn every_sign_reports_a_result_but_get_cert_does_not() {
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &get_cert());
    assert!(rig.notices().is_empty());
    rig.call(ORIGIN, &sign_request(SERIAL));
    let notices = rig.notices();
    assert_eq!(notices.len(), 1);
    assert!(notices[0].ok);
    assert_eq!(notices[0].body, "Đã ký dữ liệu hóa đơn");
}

#[test]
fn sign_invoices_reports_the_count_and_never_the_secrets() {
    let (gateway, _mock) = start_mock(Behaviour {
        params: Some((2, 1, 2)),
        ..Behaviour::default()
    });
    let backend = TestBackend::new(Mode::Approve);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(
        ORIGIN,
        &invoices_request(gateway, json!([[{"id": 9001}, {"id": 9002}, {"id": 9003}]])),
    );
    let notices = rig.notices();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].ok);
    assert_eq!(notices[0].body, "Đã ký xong 3 hóa đơn");
    let text = format!("{} {}", notices[0].title, notices[0].body);
    for secret in [TOKEN, "9001", "AB54A98C", "127.0.0.1", "viettel"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

#[test]
fn a_declined_signing_reports_a_failure() {
    let backend = TestBackend::new(Mode::Decline);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &sign_request(SERIAL));
    let notices = rig.notices();
    assert_eq!(notices.len(), 1);
    assert!(!notices[0].ok);
    assert!(notices[0].body.starts_with("Ký không thành công"));
    assert!(!notices[0].body.contains(SERIAL));
}

#[test]
fn a_broken_token_reports_a_failure_without_its_error_text() {
    let backend = TestBackend::new(Mode::BrokenToken);
    let rig = rig(&backend, ConfirmMode::Once);
    rig.call(ORIGIN, &sign_request(SERIAL));
    let notices = rig.notices();
    assert_eq!(notices.len(), 1);
    assert!(!notices[0].ok);
    assert!(!notices[0].body.contains("token lỗi"));
}

// ---- confirm_mode setting -------------------------------------------------------

#[test]
fn confirm_mode_defaults_to_once_and_old_files_load() {
    assert_eq!(VinvoiceSettings::default().confirm_mode, "once");
    // A vInvoice block saved before the setting existed.
    let old = r#"{"vinvoice":{"enabled":true,"port":8007,"port_8004":false,"origins":["https://vinvoice.viettel.vn"]}}"#;
    let settings: macsigner::config::Settings = serde_json::from_str(old).unwrap();
    assert!(settings.vinvoice.enabled);
    assert_eq!(settings.vinvoice.confirm_mode, "once");
    settings.validate().unwrap();
    // A file without any vInvoice block too.
    let settings: macsigner::config::Settings = serde_json::from_str("{}").unwrap();
    assert_eq!(settings.vinvoice.confirm_mode, "once");
}

#[test]
fn confirm_mode_is_validated_and_round_trips() {
    let mut settings = macsigner::config::Settings::default();
    settings.vinvoice.confirm_mode = "twice".into();
    settings.validate().unwrap();
    let json = serde_json::to_string(&settings).unwrap();
    let back: macsigner::config::Settings = serde_json::from_str(&json).unwrap();
    assert_eq!(back.vinvoice.confirm_mode, "twice");
    for bad in ["", "Once", "always", "never", "once "] {
        settings.vinvoice.confirm_mode = bad.into();
        let error = settings.validate().unwrap_err();
        assert!(error.contains("once"), "{bad}: {error}");
    }
    // Saving refuses it; a hand-edited file still loads and runs in the stricter mode.
    let dir = std::env::temp_dir().join(format!("macsigner-confirm-{}", std::process::id()));
    let path = dir.join("settings.json");
    assert!(settings.save(&path).is_err());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&path, r#"{"vinvoice":{"confirm_mode":"sometimes"}}"#).unwrap();
    let loaded = macsigner::config::Settings::load(&path).unwrap();
    assert_eq!(
        ConfirmMode::from_setting(&loaded.vinvoice.confirm_mode),
        ConfirmMode::Twice
    );
    let _ = std::fs::remove_dir_all(&dir);
}
