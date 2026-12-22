//! vInvoice: an independent, interoperable implementation of the local signing
//! helper that the Viettel e-invoice website (vinvoice.viettel.vn) talks to over
//! `ws://localhost:8007` (and `ws://localhost:8004`). It is not affiliated with
//! or endorsed by Viettel; see DISCLAIMER.md.
//!
//! Status: experimental. The wire format was derived from the website's own
//! client code and has not been run against the live site with a real token.
//!
//! * `protocol`   request parsing, reply shape, message codes, certificate helpers
//! * `handler`    one request: approval + PIN through the app, certificate checks
//! * `gateway`    HTTPS client for the invoice gateway, URL allow-list, batching
//! * `ticket`     the single-use approval ticket (one confirmation per signing)
//! * `notice`     the result notification text (counts and generic reasons only)
//! * `revocation` the (not yet implemented) certificate revocation hook
//! * `websocket`  loopback WebSocket server with Origin/Host/path checks
//!
//! `insertCert` (registering a certificate on the account) is deliberately not
//! implemented; the page gets an error reply that says so.
pub mod gateway;
pub mod handler;
pub mod notice;
pub mod protocol;
pub mod revocation;
pub mod ticket;
pub mod websocket;

pub const DEFAULT_ORIGIN: &str = "https://vinvoice.viettel.vn";
/// The port the page falls back to for `signInvoices` ("tool type 2").
pub const DEFAULT_PORT: u16 = 8007;
/// The page's other port ("tool type 1"); opened only when the setting asks.
pub const SECOND_PORT: u16 = 8004;
