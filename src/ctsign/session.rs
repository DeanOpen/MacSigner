//! Token session policy, kept free of PKCS#11 sessions so it can be tested without hardware:
//! which failures mean "the login is gone", when an unlocked token has been idle
//! long enough to lock again, and the single retry used by the browser-signing flow.
//!
//! PKCS#11 login belongs to the token, not to a certificate, so everything here talks about a
//! [`TokenId`] (module + slot), never about one certificate.
use cryptoki::error::{Error as Pkcs11Error, RvError};
use std::{
    fmt,
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};

/// Shown to the user whenever a token has to be unlocked again.
pub const LOGIN_LOST_MESSAGE: &str = "Phiên đăng nhập token đã bị ngắt (token bị rút hoặc chương trình khác đã dùng token). Hãy nhập lại mã PIN.";

/// Longest idle time the app honours (24 hours), in minutes.
pub const MAX_IDLE_MINUTES: u32 = 24 * 60;

/// One physical token: the PKCS#11 module and the slot it sits in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TokenId {
    pub module: PathBuf,
    pub slot: u64,
}

/// A signing attempt failed because the token is no longer logged in (see [`login_lost`]).
/// The identity and every other identity of the same token have been dropped by then, so the
/// next request asks for the PIN again.
#[derive(Debug, Default)]
pub struct TokenLoginLost {
    source: Option<Pkcs11Error>,
}

impl TokenLoginLost {
    pub(crate) fn caused_by(source: Pkcs11Error) -> Self {
        Self {
            source: Some(source),
        }
    }
}

impl fmt::Display for TokenLoginLost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(LOGIN_LOST_MESSAGE)
    }
}

impl std::error::Error for TokenLoginLost {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// Whether a PKCS#11 failure while signing means the token session is gone, so that signing
/// again needs a fresh login (and for the retry flow: a fresh PIN).
///
/// Included:
/// - `UserNotLoggedIn`: another program reset the token (the observed case), or the user logged
///   out elsewhere.
/// - `SessionHandleInvalid` / `SessionClosed`: the session we hold no longer exists in the module.
/// - `DeviceRemoved` / `TokenNotPresent`: the token was unplugged; once it is plugged again the
///   old session is unusable and a new login is needed.
/// - `GeneralError`: measured on a Feitian ePass2003 via OpenSC. After another process had
///   talked to the card, the failing signature returned `CKR_GENERAL_ERROR` (not
///   `UserNotLoggedIn`), `C_GetSessionInfo` still reported a logged-in session, retrying gave
///   the same error, and even `C_Logout` + `C_Login` with the right PIN failed with it. It is a
///   vague code, so a genuine `GeneralError` is treated the same way; the price of that false
///   positive is one extra PIN prompt, and the browser flow retries only once.
///
/// Deliberately not included: `PinIncorrect`, `PinLocked`, `PinExpired` and friends (a PIN
/// problem, not a lost session), `KeyHandleInvalid` / `KeyFunctionNotPermitted` /
/// `MechanismInvalid` (the session is fine, the key or mechanism is not), `DeviceError`,
/// `FunctionFailed` and `UserAlreadyLoggedIn`.
pub fn login_lost(error: &Pkcs11Error) -> bool {
    matches!(
        error,
        Pkcs11Error::Pkcs11(
            RvError::UserNotLoggedIn
                | RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::DeviceRemoved
                | RvError::TokenNotPresent
                | RvError::GeneralError,
            _
        )
    )
}

/// Typed check over a whole `anyhow` chain (never matches on message text).
pub fn is_login_lost(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<TokenLoginLost>() || cause.downcast_ref::<Pkcs11Error>().is_some_and(login_lost)
    })
}

/// A moment, measured on both clocks. The monotonic clock ignores system sleep on macOS and the
/// wall clock can be set backwards, so idle time is the larger of the two readings: a laptop
/// that slept past the limit counts as idle, and a clock set back never makes a token look
/// freshly used (nor idle).
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    mono: Instant,
    wall: SystemTime,
}

impl Stamp {
    pub fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// This moment shifted forward, to simulate the passing of time in tests.
    #[cfg(test)]
    pub fn plus(self, by: Duration) -> Self {
        Self {
            mono: self.mono + by,
            wall: self.wall + by,
        }
    }

    /// Time elapsed from `earlier` to `self`; zero when a clock went backwards.
    pub fn idle_since(self, earlier: Stamp) -> Duration {
        let mono = self.mono.saturating_duration_since(earlier.mono);
        let wall = self.wall.duration_since(earlier.wall).unwrap_or_default();
        mono.max(wall)
    }
}

/// Tokens whose last use is more than `max_idle` before `now`. `entries` is one item per loaded
/// identity: the token it unlocked (`None` for file / store identities, never expired) and when
/// it was last used. A token is as recent as its most recently used identity, because logging
/// out locks every identity of the token. `max_idle` of zero means "never expire".
pub fn expired_tokens<K: Clone + PartialEq>(
    entries: impl IntoIterator<Item = (Option<K>, Stamp)>,
    now: Stamp,
    max_idle: Duration,
) -> Vec<K> {
    if max_idle.is_zero() {
        return Vec::new();
    }
    let mut idle: Vec<(K, Duration)> = Vec::new();
    for (token, used) in entries {
        let Some(token) = token else { continue };
        let age = now.idle_since(used);
        match idle.iter_mut().find(|(known, _)| *known == token) {
            Some((_, shortest)) => *shortest = (*shortest).min(age),
            None => idle.push((token, age)),
        }
    }
    idle.into_iter()
        .filter(|(_, age)| *age > max_idle)
        .map(|(token, _)| token)
        .collect()
}

/// Runs `run(false)`; when it fails with an error `lost` recognises, runs `run(true)` exactly
/// once more and returns that result. No other failure is retried, and the retry is never
/// repeated.
pub fn retry_once<T, E>(
    mut run: impl FnMut(bool) -> Result<T, E>,
    lost: impl Fn(&E) -> bool,
) -> Result<T, E> {
    match run(false) {
        Err(error) if lost(&error) => run(true),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptoki::context::Function;

    fn rv(error: RvError) -> Pkcs11Error {
        Pkcs11Error::Pkcs11(error, Function::Sign)
    }

    fn later(base: Stamp, by: Duration) -> Stamp {
        Stamp {
            mono: base.mono + by,
            wall: base.wall + by,
        }
    }

    const LIMIT: Duration = Duration::from_secs(30 * 60);

    #[test]
    fn lost_logins_are_recognised() {
        for error in [
            RvError::UserNotLoggedIn,
            RvError::SessionHandleInvalid,
            RvError::SessionClosed,
            RvError::DeviceRemoved,
            RvError::TokenNotPresent,
            RvError::GeneralError,
        ] {
            assert!(login_lost(&rv(error)), "{error:?}");
        }
    }

    #[test]
    fn other_failures_are_not_a_lost_login() {
        for error in [
            RvError::PinIncorrect,
            RvError::PinLocked,
            RvError::PinExpired,
            RvError::KeyHandleInvalid,
            RvError::KeyFunctionNotPermitted,
            RvError::MechanismInvalid,
            RvError::DeviceError,
            RvError::FunctionFailed,
            RvError::DataInvalid,
            RvError::HostMemory,
            RvError::UserAlreadyLoggedIn,
        ] {
            assert!(!login_lost(&rv(error)), "{error:?}");
        }
        assert!(!login_lost(&Pkcs11Error::NotSupported));
    }

    #[test]
    fn the_whole_error_chain_is_searched_by_type() {
        use anyhow::Context;
        let wrapped = Err::<(), _>(rv(RvError::UserNotLoggedIn))
            .context("Token không ký được dữ liệu")
            .unwrap_err();
        assert!(is_login_lost(&wrapped));
        assert!(is_login_lost(
            &anyhow::Error::new(TokenLoginLost::default())
        ));
        let pin = Err::<(), _>(rv(RvError::PinIncorrect))
            .context("UserNotLoggedIn")
            .unwrap_err();
        assert!(!is_login_lost(&pin), "message text must not matter");
        assert!(!is_login_lost(&anyhow::anyhow!("CKR_USER_NOT_LOGGED_IN")));
    }

    #[test]
    fn login_lost_error_keeps_its_cause_and_message() {
        let error = TokenLoginLost::caused_by(rv(RvError::SessionClosed));
        assert_eq!(error.to_string(), LOGIN_LOST_MESSAGE);
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn expiry_boundaries() {
        let used = Stamp::now();
        let entries = |_: ()| vec![(Some(1u8), used)];
        let at = |by| expired_tokens(entries(()), later(used, by), LIMIT);
        assert!(at(Duration::ZERO).is_empty());
        assert!(at(LIMIT - Duration::from_secs(1)).is_empty());
        assert!(at(LIMIT).is_empty(), "exactly at the limit is still valid");
        assert_eq!(at(LIMIT + Duration::from_millis(1)), vec![1]);
    }

    #[test]
    fn zero_limit_never_expires() {
        let used = Stamp::now();
        let far = later(used, Duration::from_secs(10 * 24 * 3600));
        assert!(expired_tokens(vec![(Some(1u8), used)], far, Duration::ZERO).is_empty());
    }

    #[test]
    fn a_clock_going_backwards_is_safe() {
        let used = later(Stamp::now(), Duration::from_secs(3600));
        let now = Stamp {
            mono: used.mono - Duration::from_secs(10),
            wall: used.wall - Duration::from_secs(7200),
        };
        assert!(expired_tokens(vec![(Some(1u8), used)], now, LIMIT).is_empty());
    }

    #[test]
    fn either_clock_counts_so_a_sleeping_laptop_is_idle() {
        let used = Stamp::now();
        let slept = Stamp {
            mono: used.mono + Duration::from_secs(5),
            wall: used.wall + Duration::from_secs(8 * 3600),
        };
        assert_eq!(
            expired_tokens(vec![(Some(1u8), used)], slept, LIMIT),
            vec![1]
        );
    }

    #[test]
    fn only_tokens_expire_and_a_token_is_as_recent_as_its_newest_identity() {
        let base = Stamp::now();
        let now = later(base, LIMIT * 2);
        let entries = vec![
            (None, base),                                // file / store identity: never
            (Some("a"), base),                           // token a: stale identity ...
            (Some("a"), later(base, LIMIT * 2)),         // ... but a sibling was just used
            (Some("b"), base),                           // token b: idle
            (Some("c"), later(base, LIMIT + LIMIT / 2)), // token c: recent enough
        ];
        assert_eq!(expired_tokens(entries, now, LIMIT), vec!["b"]);
    }

    #[test]
    fn retry_happens_once_and_only_for_a_lost_login() {
        let mut calls = Vec::new();
        let result = retry_once(
            |retry| {
                calls.push(retry);
                if retry { Ok("signed") } else { Err("lost") }
            },
            |e| *e == "lost",
        );
        assert_eq!(result, Ok("signed"));
        assert_eq!(calls, [false, true]);

        // Lost twice: the second failure is returned, no third attempt.
        let mut calls = 0;
        let result: Result<(), _> = retry_once(
            |_| {
                calls += 1;
                Err("lost")
            },
            |e| *e == "lost",
        );
        assert_eq!(result, Err("lost"));
        assert_eq!(calls, 2);

        // Any other failure, and success, run once.
        let mut calls = 0;
        let result: Result<(), _> = retry_once(
            |_| {
                calls += 1;
                Err("declined")
            },
            |e| *e == "lost",
        );
        assert_eq!(result, Err("declined"));
        assert_eq!(calls, 1);
        let mut calls = 0;
        assert_eq!(
            retry_once(
                |_| {
                    calls += 1;
                    Ok::<_, &str>(1)
                },
                |_| true
            ),
            Ok(1)
        );
        assert_eq!(calls, 1);
    }
}
