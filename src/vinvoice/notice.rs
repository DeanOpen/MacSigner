//! What the user is told after a sign / signInvoices finishes.
//!
//! The text is built here, from the request's outcome only: a success or
//! failure flag, counts and a generic reason. It never contains certificate
//! names, serials, tokens, PINs, invoice contents, origins or gateway text, so
//! it is safe to show in a system notification (which other apps and the lock
//! screen can see). The desktop app shows it; the headless command does not.
use super::{handler::Log, protocol::code};

pub const TITLE: &str = "MacSigner · vInvoice";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub ok: bool,
    pub title: String,
    pub body: String,
}

/// Receives the notice of every finished sign / signInvoices.
pub trait Notifier: Send + Sync {
    fn notify(&self, notice: &Notice);
}

/// The notice for a finished request, or none for requests that sign nothing
/// (getCert, finish, malformed input).
pub fn notice_for(log: &Log) -> Option<Notice> {
    if !log.signing {
        return None;
    }
    let (ok, body) = match (log.ok, log.invoices) {
        (true, Some((signed, _))) => (true, format!("Đã ký xong {signed} hóa đơn")),
        (true, None) => (true, "Đã ký dữ liệu hóa đơn".to_owned()),
        (false, Some((signed, total))) if signed > 0 => (
            false,
            format!("Chỉ ký được {signed}/{total} hóa đơn. Xem Lịch sử trong MacSigner"),
        ),
        (false, _) => (
            false,
            format!("Ký không thành công: {}", reason(&log.status)),
        ),
    };
    Some(Notice {
        ok,
        title: TITLE.into(),
        body,
    })
}

/// A generic reason for a reply code; never the reply's own text.
fn reason(status: &str) -> &'static str {
    match status {
        code::FORCE_CLOSE => "yêu cầu bị từ chối hoặc hết thời gian chờ",
        code::INVALID_CERT_TO_SIGN => "chứng thư không hợp lệ hoặc không khớp yêu cầu",
        code::NO_USB_TOKEN_TO_SIGN | code::NOCERTIFICATE => "không tìm thấy token hoặc chứng thư",
        code::NO_INTERNET_CONNECTION_TO_VALIDATE_CERT_TO_SIGN => "không kiểm tra được chứng thư",
        _ => "có lỗi khi ký, xem Lịch sử trong MacSigner",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(ok: bool, status: &str, invoices: Option<(usize, usize)>) -> Log {
        Log {
            action: "signInvoices".into(),
            target: "3 hóa đơn · https://gateway.example".into(),
            ok,
            status: status.into(),
            message: "Đã ký 3/3 hóa đơn. token=SECRET serial=ABCDEF".into(),
            signing: true,
            certificate: "54010101ABCD".into(),
            signer: "CÔNG TY TNHH BÍ MẬT".into(),
            invoices,
        }
    }

    #[test]
    fn invoices_success_reports_the_count() {
        let n = notice_for(&log(true, "OK", Some((12, 12)))).unwrap();
        assert!(n.ok);
        assert_eq!(n.body, "Đã ký xong 12 hóa đơn");
    }

    #[test]
    fn data_success() {
        let n = notice_for(&log(true, "OK", None)).unwrap();
        assert!(n.ok);
        assert_eq!(n.body, "Đã ký dữ liệu hóa đơn");
    }

    #[test]
    fn partial_run_is_a_failure_with_counts() {
        let n = notice_for(&log(false, "OK", Some((2, 5)))).unwrap();
        assert!(!n.ok);
        assert!(n.body.contains("2/5"));
    }

    #[test]
    fn failures_give_a_generic_reason() {
        for (status, part) in [
            ("FORCE_CLOSE", "từ chối"),
            ("INVALID_CERT_TO_SIGN", "chứng thư"),
            ("NO_USB_TOKEN_TO_SIGN", "token"),
            ("HAVE_ERROR_WHEN_SIGING", "lỗi"),
            ("SOMETHING_NEW", "lỗi"),
        ] {
            let n = notice_for(&log(false, status, None)).unwrap();
            assert!(!n.ok, "{status}");
            assert!(n.body.starts_with("Ký không thành công"), "{status}");
            assert!(n.body.contains(part), "{status}: {}", n.body);
        }
    }

    #[test]
    fn nothing_for_requests_that_sign_nothing() {
        let mut l = log(true, "OK", None);
        l.signing = false;
        l.action = "getCert".into();
        assert!(notice_for(&l).is_none());
    }

    #[test]
    fn no_sensitive_data_in_any_notice() {
        let cases = [
            log(true, "OK", Some((3, 3))),
            log(true, "OK", None),
            log(false, "OK", Some((1, 3))),
            log(false, "FORCE_CLOSE", None),
            log(false, "HAVE_ERROR_WHEN_SIGING", None),
        ];
        for l in cases {
            let n = notice_for(&l).unwrap();
            let text = format!("{} {}", n.title, n.body);
            for secret in [
                "SECRET",
                "ABCDEF",
                "BÍ MẬT",
                "54010101",
                "gateway",
                "token=",
            ] {
                assert!(!text.contains(secret), "{secret} leaked in {text}");
            }
        }
    }
}
