//! Loopback WebSocket server for the page (`ws://localhost:8007`, optionally
//! `ws://localhost:8004`). The vendor tool accepts any page; this one accepts
//! only a handshake whose Origin is exactly in the allow-list, whose Host is
//! loopback with the listener's own port, and whose path is `/`.
use super::{gateway, handler::Handler};
use crate::activity::{Call, Channel};
use std::{
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tungstenite::{
    Message, accept_hdr_with_config,
    handshake::server::{Request, Response},
    protocol::WebSocketConfig,
};

/// Same bound as the other services: one request or reply never exceeds 1 MiB.
pub const MAX_MESSAGE: usize = crate::esign::native::MAX_MESSAGE;
/// A session the page leaves open between getCert and sign may idle this long.
const IDLE: Duration = Duration::from_secs(10 * 60);
const HANDSHAKE: Duration = Duration::from_secs(10);
const WRITE: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 8;

/// A configured origin must be `https://host[:port]` with a DNS host name: the
/// gateway allow-list is derived from it.
pub fn validate_origin(value: &str) -> Result<(), String> {
    if !value.starts_with("https://") {
        return Err(format!(
            "vInvoice chỉ nhận origin https://host[:port]: {value}"
        ));
    }
    crate::esign::websocket::validate_origin(value)?;
    gateway::validate_gateway(value, value)
        .map(|_| ())
        .map_err(|_| format!("origin phải dùng tên miền, không phải IP hoặc tên nội bộ: {value}"))
}

pub fn bind(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}

/// Exact Origin, loopback Host (with this listener's port) and `/` path.
pub fn permitted(request: &Request, origins: &[String], port: u16) -> bool {
    let hosts = request.headers().get_all("host");
    let expected = [format!("localhost:{port}"), format!("127.0.0.1:{port}")];
    request.uri().path() == "/"
        && request.uri().query().is_none()
        && hosts.iter().count() == 1
        && hosts
            .iter()
            .next()
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| expected.iter().any(|v| v.eq_ignore_ascii_case(h)))
        && request.headers().get_all("origin").iter().count() == 1
        && request
            .headers()
            .get("origin")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| origins.iter().any(|o| o == h))
}

// Tungstenite's callback ABI requires an unboxed HTTP error response.
#[allow(clippy::result_large_err)]
fn connection(
    stream: TcpStream,
    origins: Arc<Vec<String>>,
    port: u16,
    handler: Arc<Handler>,
) -> Result<(), Box<dyn std::error::Error>> {
    stream.set_read_timeout(Some(HANDSHAKE))?;
    stream.set_write_timeout(Some(WRITE))?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let seen = Arc::new(std::sync::Mutex::new(String::new()));
    let slot = seen.clone();
    let handshake = Call::start(Channel::Vinvoice, "Kết nối", "");
    let accepted = accept_hdr_with_config(
        stream,
        move |req: &Request, response: Response| {
            if let Ok(mut slot) = slot.lock() {
                *slot = req
                    .headers()
                    .get("origin")
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
            }
            if permitted(req, &origins, port) {
                Ok(response)
            } else {
                Err(Response::builder()
                    .status(403)
                    .body(Some("request origin, host or path rejected".into()))
                    .unwrap())
            }
        },
        Some(config),
    );
    let origin = seen.lock().map(|s| s.clone()).unwrap_or_default();
    let mut ws = match accepted {
        Ok(ws) => ws,
        Err(e) => {
            handshake.client(origin).finish(
                false,
                "403",
                format!("Từ chối kết nối (origin, host hoặc đường dẫn không hợp lệ): {e}"),
            );
            return Err(e.into());
        }
    };
    ws.get_ref().set_read_timeout(Some(IDLE))?;
    loop {
        match ws.read()? {
            Message::Text(text) => {
                let call = Call::start(Channel::Vinvoice, "", origin.as_str());
                let mut write_error = None;
                let outcome = handler.handle(&origin, text.as_bytes(), &mut |reply| {
                    if write_error.is_none()
                        && let Err(e) = ws.send(Message::Text(reply.to_json().into()))
                    {
                        write_error = Some(e);
                    }
                });
                let log = outcome.log;
                call.action(log.action)
                    .target(log.target)
                    .signing(log.signing)
                    .certificate(log.certificate)
                    .signer(log.signer)
                    .finish(log.ok, log.status, log.message);
                if let Some(e) = write_error {
                    return Err(e.into());
                }
                if outcome.close {
                    // Let the page read the last reply before the socket goes.
                    let _ = ws.close(None);
                    let _ = ws.get_ref().set_read_timeout(Some(Duration::from_secs(2)));
                    for _ in 0..8 {
                        if ws.read().is_err() {
                            break;
                        }
                    }
                    return Ok(());
                }
            }
            Message::Close(_) => {
                let _ = ws.flush();
                return Ok(());
            }
            Message::Ping(_) => ws.flush()?,
            Message::Binary(_) => {
                ws.close(None)?;
                return Ok(());
            }
            _ => {}
        }
    }
}

/// Accepts connections until `stop` is set. The listener is polled so the
/// desktop can stop the service without ending the process.
pub fn serve_until(
    listener: TcpListener,
    origins: Vec<String>,
    handler: Arc<Handler>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let origins = Arc::new(origins);
    let count = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        stream.set_nonblocking(false)?;
        // The accept loop is the only incrementer; workers only decrement.
        if count.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue;
        }
        count.fetch_add(1, Ordering::SeqCst);
        let (origins, count, handler) = (origins.clone(), count.clone(), handler.clone());
        std::thread::spawn(move || {
            struct Active(Arc<AtomicUsize>);
            impl Drop for Active {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _active = Active(count);
            // Never print payloads, tokens, certificate material or PINs.
            let _ = connection(stream, origins, port, handler);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str, host: &str, origin: &str) -> Request {
        Request::builder()
            .uri(path)
            .header("host", host)
            .header("origin", origin)
            .body(())
            .unwrap()
    }

    #[test]
    fn rejects_other_origins_hosts_and_paths() {
        let origins = vec!["https://vinvoice.viettel.vn".to_string()];
        let good = origins[0].as_str();
        for host in ["localhost:8007", "127.0.0.1:8007", "LOCALHOST:8007"] {
            assert!(
                permitted(&request("/", host, good), &origins, 8007),
                "{host}"
            );
        }
        for (path, host, origin) in [
            ("/plugin/sign", "localhost:8007", good),
            ("/?x=1", "localhost:8007", good),
            ("/", "localhost:8004", good),
            ("/", "localhost", good),
            ("/", "attacker.example:8007", good),
            ("/", "localhost:8007.attacker.example", good),
            ("/", "[::1]:8007", good),
            ("/", "localhost:8007", "https://attacker.example"),
            ("/", "localhost:8007", "http://vinvoice.viettel.vn"),
            (
                "/",
                "localhost:8007",
                "https://vinvoice.viettel.vn.evil.com",
            ),
            ("/", "localhost:8007", "https://sub.vinvoice.viettel.vn"),
            ("/", "localhost:8007", "https://vinvoice.viettel.vn/"),
            ("/", "localhost:8007", "null"),
            ("/", "localhost:8007", ""),
        ] {
            assert!(
                !permitted(&request(path, host, origin), &origins, 8007),
                "{path} {host} {origin}"
            );
        }
        let duplicate = Request::builder()
            .uri("/")
            .header("host", "localhost:8007")
            .header("origin", good)
            .header("origin", good)
            .body(())
            .unwrap();
        assert!(!permitted(&duplicate, &origins, 8007));
        let missing = Request::builder()
            .uri("/")
            .header("host", "localhost:8007")
            .body(())
            .unwrap();
        assert!(!permitted(&missing, &origins, 8007));
    }

    #[test]
    fn configured_origins_must_be_https_domains() {
        assert!(validate_origin("https://vinvoice.viettel.vn").is_ok());
        assert!(validate_origin("https://vinvoice.viettel.vn:8443").is_ok());
        for bad in [
            "http://vinvoice.viettel.vn",
            "chrome-extension://abc",
            "https://vinvoice.viettel.vn/",
            "https://user@vinvoice.viettel.vn",
            "https://127.0.0.1",
            "https://localhost",
            "vinvoice.viettel.vn",
            "",
        ] {
            assert!(validate_origin(bad).is_err(), "{bad}");
        }
    }
}
