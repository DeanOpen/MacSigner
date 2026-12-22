//! Desktop approval for CTSIGN. When the app installs an [`Approver`], every signing call
//! shows its prompt (certificate, what is being signed, PIN if the token is locked) and
//! GetCert can list the certificates on a plugged token without unlocking it. Without one
//! (command line), CTSIGN keeps its original behaviour behind the "sign through the API"
//! switch.

use crate::{
    ctsign::{certificate, model::CertificateInfo},
    esign::bridge::{Backend, KeyRequest},
};
use anyhow::{Result, anyhow};
use x509_parser::num_bigint::BigUint;

pub trait Approver: Backend {
    /// Currently valid certificates the user could sign with, locked tokens included.
    fn available_certificates(&self) -> Result<Vec<CertificateInfo>>;
}

/// Sites that may see the certificates of a locked token. Other origins keep seeing only
/// certificates the user already loaded, so a random page cannot read who owns the token.
pub fn is_tax_portal(origin: &str) -> bool {
    origin
        .strip_prefix("https://")
        .is_some_and(|host| host.ends_with(".gdt.gov.vn") && !host.contains(['/', ':', '@']))
}

/// Asks the user to approve signing with the certificate `serial` (hex), unlocking its
/// token if needed. Nothing is signed here.
pub fn approve(
    approver: &dyn Approver,
    code: &str,
    origin: &str,
    serial: &str,
    count: usize,
    details: Vec<String>,
) -> Result<()> {
    let serial = certificate::normalize_serial(serial)?;
    let decimal = BigUint::parse_bytes(serial.as_bytes(), 16)
        .ok_or_else(|| anyhow!("Invalid certificate serial number"))?
        .to_str_radix(10);
    let mut request = KeyRequest::for_service(code, origin, vec![decimal], count, false);
    request.details = details;
    approver
        .with_key(&request, &mut |_| Ok(()))
        .map_err(|e| anyhow!(e.to_string()))
}

/// What the XML says it is, for the prompt. Missing tags are left out.
pub fn describe_xml(xml: &str) -> Vec<String> {
    let Ok(document) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    let text = |name: &str| -> Option<String> {
        document
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(|t| t.trim().chars().take(200).collect::<String>())
            .filter(|t| !t.is_empty())
    };
    [
        ("Tờ khai", text("tenTKhai")),
        ("Kỳ", text("kyKKhai")),
        ("Người nộp thuế", text("tenNNT")),
        ("Mã số thuế", text("mst")),
    ]
    .into_iter()
    .filter_map(|(label, value)| value.map(|v| format!("{label}: {v}")))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_tax_portals_see_locked_certificates() {
        assert!(is_tax_portal("https://dichvucong.gdt.gov.vn"));
        for origin in [
            "http://dichvucong.gdt.gov.vn",
            "https://gdt.gov.vn.evil.example",
            "https://evilgdt.gov.vn",
            "https://a.gdt.gov.vn:8443",
            "",
        ] {
            assert!(!is_tax_portal(origin), "{origin}");
        }
    }

    #[test]
    fn describes_a_declaration() {
        let xml = "<a><tenTKhai>Tờ khai</tenTKhai><kyKKhai>11/2026</kyKKhai><mst>123</mst></a>";
        assert_eq!(
            describe_xml(xml),
            ["Tờ khai: Tờ khai", "Kỳ: 11/2026", "Mã số thuế: 123"]
        );
    }
}
