// Result of a vInvoice signing, shown after the browser page has taken over.
//
// Two channels, both fed by macsigner::vinvoice::notice (counts and generic
// reasons only, never certificate names, serials, tokens, PINs or invoice data):
//  * a macOS system notification (tauri-plugin-notification, called from Rust,
//    so the web view gets no notification permission), visible while the
//    browser is in front;
//  * the "vinvoice-result" event, which the window shows as a small toast.
use macsigner::vinvoice::notice::{Notice, Notifier};
use serde::Serialize;
use std::sync::OnceLock;
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

#[derive(Default)]
pub struct ResultNotifier {
    app: OnceLock<AppHandle>,
}

#[derive(Serialize, Clone)]
struct ResultEvent<'a> {
    ok: bool,
    title: &'a str,
    body: &'a str,
}

impl ResultNotifier {
    pub fn attach(&self, app: AppHandle) {
        let _ = self.app.set(app);
    }
}

impl Notifier for ResultNotifier {
    fn notify(&self, notice: &Notice) {
        let Some(app) = self.app.get() else { return };
        let _ = app.emit(
            "vinvoice-result",
            ResultEvent {
                ok: notice.ok,
                title: &notice.title,
                body: &notice.body,
            },
        );
        // A failure to notify (permission off, no notification centre) must never affect the signing.
        let _ = app
            .notification()
            .builder()
            .title(&notice.title)
            .body(&notice.body)
            .show();
    }
}
