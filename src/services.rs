// Start/stop control for the two loopback services, shared by the desktop UI,
// the headless `serve` command and the integration tests.
use crate::{
    config::{CtsignSettings, EsignSettings, VinvoiceSettings},
    ctsign::{api, signing::SigningState},
    esign::{bridge::Backend, websocket},
    vinvoice::{
        self,
        gateway::{GatewayPolicy, HostPolicy},
        handler::Handler,
        notice::Notifier,
        ticket::{ConfirmMode, Tickets},
    },
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Running(SocketAddr),
    Failed(String),
}

impl Status {
    pub fn is_running(&self) -> bool {
        matches!(self, Status::Running(_))
    }
}

struct EsignRunning {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<std::io::Result<()>>,
    address: SocketAddr,
}

#[derive(Default)]
pub struct EsignService {
    running: Option<EsignRunning>,
    failure: Option<String>,
    backend: Option<Arc<dyn Backend>>,
}

impl EsignService {
    /// Signs browser requests with `backend`, which must ask the user to approve
    /// each one. Without it the signing commands answer FALSE.
    pub fn with_backend(backend: Arc<dyn Backend>) -> Self {
        Self {
            running: None,
            failure: None,
            backend: Some(backend),
        }
    }

    pub fn start(&mut self, settings: &EsignSettings) -> Result<SocketAddr, String> {
        self.stop();
        for origin in &settings.origins {
            websocket::validate_origin(origin)?;
        }
        if settings.origins.is_empty() {
            return Err("ESIGN cần ít nhất một origin được phép".into());
        }
        let listener = websocket::bind(settings.port, settings.fallback_port)
            .map_err(|e| format!("ESIGN không mở được cổng {}: {e}", settings.port))?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let origins = settings.origins.clone();
        let flag = stop.clone();
        let backend = self.backend.clone();
        let thread = std::thread::Builder::new()
            .name("esign-websocket".into())
            .spawn(move || websocket::serve_until(listener, origins, flag, backend))
            .map_err(|e| e.to_string())?;
        self.failure = None;
        self.running = Some(EsignRunning {
            stop,
            thread,
            address,
        });
        Ok(address)
    }

    pub fn stop(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop.store(true, Ordering::SeqCst);
            if let Ok(Err(e)) = running.thread.join() {
                self.failure = Some(e.to_string());
            }
        }
    }

    pub fn status(&mut self) -> Status {
        if self
            .running
            .as_ref()
            .is_some_and(|r| r.thread.is_finished())
        {
            let running = self.running.take().unwrap();
            self.failure = Some(match running.thread.join() {
                Ok(Ok(())) => "Dịch vụ đã dừng".into(),
                Ok(Err(e)) => e.to_string(),
                Err(_) => "Luồng dịch vụ bị lỗi".into(),
            });
        }
        match (&self.running, &self.failure) {
            (Some(r), _) => Status::Running(r.address),
            (None, Some(e)) => Status::Failed(e.clone()),
            (None, None) => Status::Stopped,
        }
    }
}

impl Drop for EsignService {
    fn drop(&mut self) {
        self.stop();
    }
}

struct VinvoiceRunning {
    stop: Arc<AtomicBool>,
    /// One listener thread per port (8007, plus 8004 when enabled).
    threads: Vec<JoinHandle<std::io::Result<()>>>,
    address: SocketAddr,
    /// The handler's approval tickets and confirmation mode.
    tickets: Arc<Tickets>,
}

/// The vInvoice WebSocket helper. Like ESIGN it signs only through a backend
/// that asks the user; without one every signing request is refused.
#[derive(Default)]
pub struct VinvoiceService {
    running: Option<VinvoiceRunning>,
    failure: Option<String>,
    backend: Option<Arc<dyn Backend>>,
    policy: Option<Arc<dyn GatewayPolicy>>,
    notifier: Option<Arc<dyn Notifier>>,
}

impl VinvoiceService {
    /// Signs page requests with `backend`, which must ask the user to approve
    /// each one and enter the PIN.
    pub fn with_backend(backend: Arc<dyn Backend>) -> Self {
        Self {
            running: None,
            failure: None,
            backend: Some(backend),
            policy: None,
            notifier: None,
        }
    }

    /// Reports the result of every sign / signInvoices (the desktop app).
    pub fn with_notifier(mut self, notifier: Arc<dyn Notifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Applies a changed `confirm_mode` to the running service without a
    /// restart; the next start reads it from the settings.
    pub fn set_confirm_mode(&self, mode: ConfirmMode) {
        if let Some(running) = &self.running {
            running.tickets.set_mode(mode);
        }
    }

    /// Replaces the gateway URL policy (default: the host allow-list). Tests only.
    pub fn with_gateway_policy(mut self, policy: Arc<dyn GatewayPolicy>) -> Self {
        self.policy = Some(policy);
        self
    }

    pub fn start(&mut self, settings: &VinvoiceSettings) -> Result<SocketAddr, String> {
        self.stop();
        if settings.origins.is_empty() {
            return Err("vInvoice cần ít nhất một origin được phép".into());
        }
        for origin in &settings.origins {
            vinvoice::websocket::validate_origin(origin)?;
        }
        let busy = |port: u16, e: std::io::Error| {
            format!(
                "vInvoice không mở được cổng {port}: {e} (có thể công cụ SInvoice gốc đang chạy)"
            )
        };
        let mut listeners =
            vec![vinvoice::websocket::bind(settings.port).map_err(|e| busy(settings.port, e))?];
        if settings.port_8004 {
            listeners.push(
                vinvoice::websocket::bind(vinvoice::SECOND_PORT)
                    .map_err(|e| busy(vinvoice::SECOND_PORT, e))?,
            );
        }
        let address = listeners[0].local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let policy = self.policy.clone().unwrap_or_else(|| Arc::new(HostPolicy));
        // One handler for both ports, so only one signing runs at a time.
        let tickets = Arc::new(Tickets::new(ConfirmMode::from_setting(
            &settings.confirm_mode,
        )));
        let mut handler = Handler::new(self.backend.clone(), policy).with_tickets(tickets.clone());
        if let Some(notifier) = &self.notifier {
            handler = handler.with_notifier(notifier.clone());
        }
        let handler = Arc::new(handler);
        let mut threads = Vec::new();
        for listener in listeners {
            let (origins, flag, handler) =
                (settings.origins.clone(), stop.clone(), handler.clone());
            let spawned = std::thread::Builder::new()
                .name("vinvoice-websocket".into())
                .spawn(move || vinvoice::websocket::serve_until(listener, origins, handler, flag));
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(e) => {
                    stop.store(true, Ordering::SeqCst);
                    for thread in threads {
                        let _ = thread.join();
                    }
                    return Err(e.to_string());
                }
            }
        }
        self.failure = None;
        self.running = Some(VinvoiceRunning {
            stop,
            threads,
            address,
            tickets,
        });
        Ok(address)
    }

    pub fn stop(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop.store(true, Ordering::SeqCst);
            running.tickets.clear();
            for thread in running.threads {
                if let Ok(Err(e)) = thread.join() {
                    self.failure = Some(e.to_string());
                }
            }
        }
    }

    pub fn status(&mut self) -> Status {
        if self
            .running
            .as_ref()
            .is_some_and(|r| r.threads.iter().any(|t| t.is_finished()))
        {
            let running = self.running.take().unwrap();
            running.stop.store(true, Ordering::SeqCst);
            running.tickets.clear();
            let mut failure = "Dịch vụ đã dừng".to_string();
            for thread in running.threads {
                match thread.join() {
                    Ok(Err(e)) => failure = e.to_string(),
                    Err(_) => failure = "Luồng dịch vụ bị lỗi".into(),
                    Ok(Ok(())) => {}
                }
            }
            self.failure = Some(failure);
        }
        match (&self.running, &self.failure) {
            (Some(r), _) => Status::Running(r.address),
            (None, Some(e)) => Status::Failed(e.clone()),
            (None, None) => Status::Stopped,
        }
    }
}

impl Drop for VinvoiceService {
    fn drop(&mut self) {
        self.stop();
    }
}

struct CtsignRunning {
    shutdown: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    address: SocketAddr,
}

pub struct CtsignService {
    pub state: SigningState,
    runtime: tokio::runtime::Runtime,
    running: Option<CtsignRunning>,
    failure: Option<String>,
}

impl CtsignService {
    pub fn new(state: SigningState) -> std::io::Result<Self> {
        Ok(Self {
            state,
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?,
            running: None,
            failure: None,
        })
    }

    pub fn start(&mut self, settings: &CtsignSettings) -> Result<SocketAddr, String> {
        self.stop();
        let address = format!("127.0.0.1:{}", settings.port);
        let listener = self
            .runtime
            .block_on(tokio::net::TcpListener::bind(address.as_str()))
            .map_err(|e| {
                // Windows reports a port held by http.sys (e.g. the original
                // CTSigningHub) as PermissionDenied (10013) rather than AddrInUse.
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) {
                    format!("Cổng {} đang bị ứng dụng khác giữ (có thể CTSigningHub gốc). Đổi cổng trong Cài đặt hoặc đóng ứng dụng đó", settings.port)
                } else {
                    format!("CTSIGN không mở được {address}: {e}")
                }
            })?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = self.runtime.spawn(
            axum::serve(listener, api::router(self.state.clone()))
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .into_future(),
        );
        self.failure = None;
        self.running = Some(CtsignRunning {
            shutdown,
            server,
            address,
        });
        Ok(address)
    }

    pub fn stop(&mut self) {
        if let Some(running) = self.running.take() {
            let _ = running.shutdown.send(());
            match self.runtime.block_on(running.server) {
                Ok(Err(e)) => self.failure = Some(e.to_string()),
                Err(e) => self.failure = Some(e.to_string()),
                Ok(Ok(())) => {}
            }
        }
    }

    pub fn status(&mut self) -> Status {
        if self
            .running
            .as_ref()
            .is_some_and(|r| r.server.is_finished())
        {
            let running = self.running.take().unwrap();
            self.failure = Some(match self.runtime.block_on(running.server) {
                Ok(Ok(())) => "Dịch vụ đã dừng".into(),
                Ok(Err(e)) => e.to_string(),
                Err(e) => e.to_string(),
            });
        }
        match (&self.running, &self.failure) {
            (Some(r), _) => Status::Running(r.address),
            (None, Some(e)) => Status::Failed(e.clone()),
            (None, None) => Status::Stopped,
        }
    }
}

impl Drop for CtsignService {
    fn drop(&mut self) {
        self.stop();
    }
}
