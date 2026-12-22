// Locks idle USB tokens again. The check also runs lazily on every lookup (see
// `SigningState::with_identity`); this timer covers a token nobody asks for.
use crate::AppState;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

const TICK: Duration = Duration::from_secs(30);

/// Runs for the lifetime of the app. When tokens were locked, tells the window so it re-reads
/// which certificates need their PIN.
pub fn spawn(app: AppHandle) {
    std::thread::Builder::new()
        .name("token-session-expiry".into())
        .spawn(move || {
            loop {
                std::thread::sleep(TICK);
                if app.state::<AppState>().signing.expire_idle() > 0 {
                    let _ = app.emit("token-session-changed", ());
                }
            }
        })
        .ok();
}
