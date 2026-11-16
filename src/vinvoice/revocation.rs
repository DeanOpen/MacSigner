//! Certificate revocation hook.
//!
//! The vendor tool refuses to sign unless an OCSP query to
//! `http://ocsp.viettel-ca.vn` says the certificate is good. MacSigner has no
//! revocation checking yet, so [`check`] always answers
//! [`Revocation::NotChecked`]. Callers must not present that as "valid": the
//! activity history records "chưa kiểm tra thu hồi" for every signature.
//!
//! To add OCSP/CRL later, implement the body of [`check`] only; every vInvoice
//! operation (getCert, sign, signInvoices) already calls it after the validity
//! dates and maps its errors to the vendor's reply codes:
//! `Revoked` -> INVALID_CERT_TO_SIGN, `Unreachable` ->
//! NO_INTERNET_CONNECTION_TO_VALIDATE_CERT_TO_SIGN, `Failed` ->
//! HAVE_ERROR_WHEN_SIGING.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// No revocation source was consulted.
    NotChecked,
    /// A responder said the certificate is not revoked.
    Good,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationError {
    Revoked,
    Unreachable,
    Failed,
}

/// Placeholder for the OCSP lookup. Currently performs no network access.
pub fn check(_certificate_der: &[u8]) -> Result<Revocation, RevocationError> {
    Ok(Revocation::NotChecked)
}

/// Text for the activity history.
pub fn describe(result: Revocation) -> &'static str {
    match result {
        Revocation::NotChecked => "Chưa kiểm tra thu hồi chứng thư (OCSP)",
        Revocation::Good => "Chứng thư chưa bị thu hồi (OCSP)",
    }
}
