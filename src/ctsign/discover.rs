//! Certificates a plugged token exposes, without logging in.
//!
//! The new tax portal calls `HubClient/GetCert` before any PIN prompt. Listing
//! uses the same PKCS#11 probe as the ESIGN channel. A short cache covers the
//! portal's back-to-back POST and GET.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::time::{Duration, Instant};

pub fn certificate_ders() -> Vec<Vec<u8>> {
    let mut ders = Vec::new();
    if let Ok(list) = crate::token::discovery::certificates() {
        for cert in list["certificates"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let Some(b64) = cert["certificate_der_base64"].as_str() else {
                continue;
            };
            if let Ok(der) = STANDARD.decode(b64)
                && !ders.iter().any(|existing| existing == &der)
            {
                ders.push(der);
            }
        }
    }
    #[cfg(windows)]
    if let Ok(certs) = crate::token::windows_store::personal() {
        for cert in certs {
            let der = cert.der();
            if !ders.iter().any(|existing| existing == &der) {
                ders.push(der);
            }
        }
    }
    ders
}

pub fn cached_certificate_ders() -> Vec<Vec<u8>> {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(Instant, Vec<Vec<u8>>)>> = Mutex::new(None);
    const TTL: Duration = Duration::from_secs(4);
    if let Ok(guard) = CACHE.lock()
        && let Some((when, ders)) = guard.as_ref()
        && when.elapsed() < TTL
    {
        return ders.clone();
    }
    let ders = certificate_ders();
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), ders.clone()));
    }
    ders
}
