//! The approval ticket: one confirmation per signing.
//!
//! The vInvoice page calls `getCert` and then `sign` / `signInvoices`. When the
//! user approves a getCert dialog (their choice of certificate), the handler
//! issues a ticket for (origin, certificate serial). The next signing request
//! from the same origin for the same serial, within [`TTL`], takes the ticket
//! and skips the second confirmation. Rules:
//!
//! * only an approved getCert issues a ticket; nothing else ever does;
//! * a ticket matches its (origin, serial) exactly and is used at most once
//!   (taking it removes it, whether or not the signing then succeeds);
//! * it expires after [`TTL`] and lives in memory only, so it never survives a
//!   restart or a service stop;
//! * in [`ConfirmMode::Twice`] nothing is issued or taken.
use std::{collections::HashMap, sync::Arc, sync::Mutex, time::Duration};

/// How long an approved getCert also covers the next signing.
pub const TTL: Duration = Duration::from_secs(120);

/// Setting value: one approval covers getCert and the signing after it (default).
pub const CONFIRM_ONCE: &str = "once";
/// Setting value: a dialog for every request.
pub const CONFIRM_TWICE: &str = "twice";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfirmMode {
    #[default]
    Once,
    Twice,
}

impl ConfirmMode {
    /// Strict parse, for validating the setting.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            CONFIRM_ONCE => Some(Self::Once),
            CONFIRM_TWICE => Some(Self::Twice),
            _ => None,
        }
    }

    /// The mode for a stored setting. An unknown value (a hand-edited file)
    /// becomes the stricter `Twice` rather than an error that hides every
    /// other setting.
    pub fn from_setting(value: &str) -> Self {
        Self::parse(value).unwrap_or(Self::Twice)
    }
}

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Wall-clock milliseconds. Wall time, not a monotonic clock, so a laptop that
/// sleeps does not extend a ticket's life.
fn wall_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub struct Tickets {
    mode: Mutex<ConfirmMode>,
    /// (origin, serial) -> issue time in milliseconds.
    issued: Mutex<HashMap<(String, String), i64>>,
    clock: Clock,
}

impl Default for Tickets {
    fn default() -> Self {
        Self::new(ConfirmMode::default())
    }
}

impl Tickets {
    pub fn new(mode: ConfirmMode) -> Self {
        Self {
            mode: Mutex::new(mode),
            issued: Mutex::new(HashMap::new()),
            clock: Arc::new(wall_millis),
        }
    }

    /// Replaces the clock (Unix milliseconds); tests.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn mode(&self) -> ConfirmMode {
        *self.mode.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Applies a changed setting to the running service. Any change drops the
    /// tickets that exist, so switching modes never leaves one behind.
    pub fn set_mode(&self, mode: ConfirmMode) {
        *self.mode.lock().unwrap_or_else(|p| p.into_inner()) = mode;
        self.clear();
    }

    /// Records that the user approved a getCert for `serial` (normalized hex).
    /// Returns whether a ticket was issued (never in `Twice` mode).
    pub fn issue(&self, origin: &str, serial: &str) -> bool {
        if self.mode() != ConfirmMode::Once || origin.is_empty() || serial.is_empty() {
            return false;
        }
        let now = (self.clock)();
        let mut issued = self.issued.lock().unwrap_or_else(|p| p.into_inner());
        Self::prune(&mut issued, now);
        issued.insert((origin.to_owned(), serial.to_owned()), now);
        true
    }

    /// Takes the ticket for exactly (origin, serial) if it is still valid. A
    /// second call returns false: one ticket covers one signing.
    pub fn take(&self, origin: &str, serial: &str) -> bool {
        if self.mode() != ConfirmMode::Once {
            return false;
        }
        let now = (self.clock)();
        let mut issued = self.issued.lock().unwrap_or_else(|p| p.into_inner());
        Self::prune(&mut issued, now);
        issued
            .remove(&(origin.to_owned(), serial.to_owned()))
            .is_some()
    }

    /// Drops every ticket (service stop, mode change).
    pub fn clear(&self) {
        self.issued
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Tickets currently held, expired ones excluded; tests.
    pub fn len(&self) -> usize {
        let now = (self.clock)();
        let mut issued = self.issued.lock().unwrap_or_else(|p| p.into_inner());
        Self::prune(&mut issued, now);
        issued.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes expired tickets. A ticket from "the future" (the clock went
    /// back) is expired too.
    fn prune(issued: &mut HashMap<(String, String), i64>, now: i64) {
        let ttl = TTL.as_millis() as i64;
        issued.retain(|_, at| now >= *at && now - *at < ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    const ORIGIN: &str = "https://vinvoice.viettel.vn";
    const OTHER: &str = "https://other.example";
    const SERIAL: &str = "54010101ABCD";

    fn tickets(mode: ConfirmMode) -> (Tickets, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(1_000_000));
        let clock = now.clone();
        let t = Tickets::new(mode).with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        (t, now)
    }

    fn ttl() -> i64 {
        TTL.as_millis() as i64
    }

    #[test]
    fn ttl_is_two_minutes() {
        assert_eq!(TTL, Duration::from_secs(120));
    }

    #[test]
    fn nothing_is_taken_without_an_issued_ticket() {
        let (t, _) = tickets(ConfirmMode::Once);
        assert!(!t.take(ORIGIN, SERIAL));
    }

    #[test]
    fn an_issued_ticket_is_taken_once() {
        let (t, _) = tickets(ConfirmMode::Once);
        assert!(t.issue(ORIGIN, SERIAL));
        assert!(t.take(ORIGIN, SERIAL));
        assert!(!t.take(ORIGIN, SERIAL), "single use");
        assert!(t.is_empty());
    }

    #[test]
    fn origin_and_serial_must_both_match() {
        let (t, _) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        assert!(!t.take(OTHER, SERIAL));
        assert!(!t.take(ORIGIN, "54010101ABCE"));
        assert!(
            !t.take(ORIGIN, "54010101abcd"),
            "serials are compared exactly"
        );
        assert!(t.take(ORIGIN, SERIAL), "mismatches do not consume it");
    }

    #[test]
    fn ttl_boundary() {
        let (t, now) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        now.fetch_add(ttl() - 1, Ordering::SeqCst);
        assert!(t.take(ORIGIN, SERIAL), "one millisecond before the TTL");

        let (t, now) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        now.fetch_add(ttl(), Ordering::SeqCst);
        assert!(!t.take(ORIGIN, SERIAL), "exactly at the TTL is expired");
        assert!(t.is_empty(), "expired tickets are dropped");
    }

    #[test]
    fn a_clock_that_goes_back_expires_the_ticket() {
        let (t, now) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        now.fetch_sub(1, Ordering::SeqCst);
        assert!(!t.take(ORIGIN, SERIAL));
    }

    #[test]
    fn issuing_again_restarts_the_ttl() {
        let (t, now) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        now.fetch_add(ttl() - 10, Ordering::SeqCst);
        t.issue(ORIGIN, SERIAL);
        now.fetch_add(ttl() - 10, Ordering::SeqCst);
        assert!(t.take(ORIGIN, SERIAL));
    }

    #[test]
    fn twice_mode_never_issues_or_takes() {
        let (t, _) = tickets(ConfirmMode::Twice);
        assert!(!t.issue(ORIGIN, SERIAL));
        assert!(t.is_empty());
        assert!(!t.take(ORIGIN, SERIAL));
    }

    #[test]
    fn switching_modes_drops_tickets() {
        let (t, _) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        t.set_mode(ConfirmMode::Twice);
        assert!(!t.take(ORIGIN, SERIAL));
        t.set_mode(ConfirmMode::Once);
        assert!(
            !t.take(ORIGIN, SERIAL),
            "switching back does not resurrect it"
        );
    }

    #[test]
    fn clear_drops_everything() {
        let (t, _) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, SERIAL);
        t.issue(OTHER, SERIAL);
        t.clear();
        assert!(!t.take(ORIGIN, SERIAL));
        assert!(!t.take(OTHER, SERIAL));
    }

    #[test]
    fn origins_and_serials_do_not_interfere() {
        let (t, _) = tickets(ConfirmMode::Once);
        t.issue(ORIGIN, "AA");
        t.issue(ORIGIN, "BB");
        t.issue(OTHER, "AA");
        assert_eq!(t.len(), 3);
        assert!(t.take(ORIGIN, "AA"));
        assert!(!t.take(ORIGIN, "AA"));
        assert!(t.take(OTHER, "AA"));
        assert!(t.take(ORIGIN, "BB"));
    }

    #[test]
    fn empty_keys_are_not_issued() {
        let (t, _) = tickets(ConfirmMode::Once);
        assert!(!t.issue("", SERIAL));
        assert!(!t.issue(ORIGIN, ""));
        assert!(t.is_empty());
    }

    #[test]
    fn setting_values() {
        assert_eq!(ConfirmMode::parse("once"), Some(ConfirmMode::Once));
        assert_eq!(ConfirmMode::parse("twice"), Some(ConfirmMode::Twice));
        assert_eq!(ConfirmMode::parse("Once"), None);
        assert_eq!(ConfirmMode::parse(""), None);
        assert_eq!(ConfirmMode::from_setting("garbage"), ConfirmMode::Twice);
        assert_eq!(ConfirmMode::default(), ConfirmMode::Once);
    }
}
