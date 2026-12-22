use crate::ctsign::{
    certificate,
    model::{CertificateInfo, HashInfo, Response, SignHashRequest},
    session::{self, Stamp, TokenId, TokenLoginLost},
};
use crate::esign::online::Algorithm;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use cryptoki::{
    mechanism::{Mechanism, MechanismType},
    object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
    session::{Session, SessionState, UserType},
    types::AuthPin,
};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rsa::{Pkcs1v15Sign, RsaPrivateKey, pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePrivateKey};
use sha2::Sha256;
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;

enum Backend {
    Software(Box<RsaPrivateKey>),
    Token {
        session: Session,
        key: ObjectHandle,
        token: TokenId,
    },
    WorkerToken {
        client: crate::token::remote::WorkerClient,
        slot: u64,
        key_id: Vec<u8>,
        pin: Option<Zeroizing<String>>,
        token: TokenId,
    },
    #[cfg(windows)]
    Store(crate::certstore::StoreCert),
    /// A software key standing in for a token, so session handling can be tested without
    /// hardware: signing fails with `fail` when set, and `logouts` counts logout calls.
    #[cfg(test)]
    Fake {
        key: Box<RsaPrivateKey>,
        token: TokenId,
        fail: Option<cryptoki::error::RvError>,
        logouts: Arc<std::sync::atomic::AtomicUsize>,
        /// Counts how many fake identities have been dropped (tests of eviction order).
        dropped: Option<DropProbe>,
    },
}

/// Test probe: bumps a counter when the identity that owns it is dropped.
#[cfg(test)]
struct DropProbe(Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
impl Drop for DropProbe {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Where a signing identity's private key lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    File,
    Token,
    WindowsStore,
}

pub struct Identity {
    pub info: CertificateInfo,
    der: Vec<u8>,
    backend: Backend,
    /// When this identity was last used or its use was approved (idle expiry of tokens).
    last_used: Mutex<Stamp>,
    /// A signing attempt found the token logged out (see `session::login_lost`).
    login_lost: AtomicBool,
}

fn digest_of(data: &[u8], algorithm: Algorithm) -> Vec<u8> {
    use sha2::Digest;
    match algorithm {
        Algorithm::Sha1Rsa => sha1::Sha1::digest(data).to_vec(),
        Algorithm::Sha256Rsa => Sha256::digest(data).to_vec(),
        Algorithm::Sha384Rsa => sha2::Sha384::digest(data).to_vec(),
        Algorithm::Sha512Rsa => sha2::Sha512::digest(data).to_vec(),
    }
}

fn padding(algorithm: Algorithm) -> Pkcs1v15Sign {
    match algorithm {
        Algorithm::Sha1Rsa => Pkcs1v15Sign::new::<sha1::Sha1>(),
        Algorithm::Sha256Rsa => Pkcs1v15Sign::new::<Sha256>(),
        Algorithm::Sha384Rsa => Pkcs1v15Sign::new::<sha2::Sha384>(),
        Algorithm::Sha512Rsa => Pkcs1v15Sign::new::<sha2::Sha512>(),
    }
}

// DER DigestInfo prefixes for CKM_RSA_PKCS, which signs DigestInfo, not the hash.
fn digest_info_prefix(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Sha1Rsa => "3021300906052b0e03021a05000414",
        Algorithm::Sha256Rsa => "3031300d060960864801650304020105000420",
        Algorithm::Sha384Rsa => "3041300d060960864801650304020205000430",
        Algorithm::Sha512Rsa => "3051300d060960864801650304020305000440",
    }
}

impl Identity {
    pub fn software(der: Vec<u8>, key: RsaPrivateKey) -> Result<Self> {
        key.validate()?;
        ensure!(
            certificate::public_key(&der)? == key.to_public_key(),
            "Certificate and private key do not match"
        );
        Ok(Self::assemble(
            certificate::describe(&der)?,
            der,
            Backend::Software(Box::new(key)),
        ))
    }

    #[cfg(windows)]
    pub fn windows_store(cert: crate::certstore::StoreCert) -> Result<Self> {
        let der = cert.der();
        certificate::public_key(&der)?;
        Ok(Self::assemble(
            certificate::describe(&der)?,
            der,
            Backend::Store(cert),
        ))
    }

    fn assemble(info: CertificateInfo, der: Vec<u8>, backend: Backend) -> Self {
        Self {
            info,
            der,
            backend,
            last_used: Mutex::new(Stamp::now()),
            login_lost: AtomicBool::new(false),
        }
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The token this identity is unlocked through, if it lives on one.
    pub fn token_id(&self) -> Option<&TokenId> {
        match &self.backend {
            Backend::Token { token, .. } | Backend::WorkerToken { token, .. } => Some(token),
            #[cfg(test)]
            Backend::Fake { token, .. } => Some(token),
            _ => None,
        }
    }

    /// The token whose PKCS#11 login this identity holds, so its other certificates need no PIN.
    /// Not a worker-process token: that backend keeps the PIN per identity and logs in per use.
    pub fn unlocked_token(&self) -> Option<&TokenId> {
        match &self.backend {
            Backend::Token { token, .. } => Some(token),
            #[cfg(test)]
            Backend::Fake { token, .. } => Some(token),
            _ => None,
        }
    }

    /// Records a use (or an approved request), restarting the token's idle clock.
    pub fn touch(&self) {
        if let Ok(mut used) = self.last_used.lock() {
            *used = Stamp::now();
        }
    }

    fn last_used(&self) -> Stamp {
        self.last_used
            .lock()
            .map(|used| *used)
            .unwrap_or_else(|_| Stamp::now())
    }

    /// Best-effort PKCS#11 logout (token-wide); errors are ignored, the session may be dead.
    fn logout(&self) {
        match &self.backend {
            Backend::Token { session, .. } => {
                let _ = session.logout();
            }
            #[cfg(test)]
            Backend::Fake { logouts, .. } => {
                logouts.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
    }

    /// Notes a signing failure; a lost login marks the identity so `with_identity` evicts it.
    fn token_failure(&self, error: cryptoki::error::Error) -> anyhow::Error {
        if session::login_lost(&error) {
            self.login_lost.store(true, Ordering::SeqCst);
            anyhow::Error::new(TokenLoginLost::caused_by(error))
        } else {
            anyhow::Error::new(error)
        }
    }

    pub fn source(&self) -> Source {
        match &self.backend {
            Backend::Software(_) => Source::File,
            Backend::Token { .. } | Backend::WorkerToken { .. } => Source::Token,
            #[cfg(test)]
            Backend::Fake { .. } => Source::Token,
            #[cfg(windows)]
            Backend::Store(_) => Source::WindowsStore,
        }
    }

    /// RSASSA-PKCS1-v1_5 over `data` with the given hash, verified before return.
    pub fn sign(&self, data: &[u8], algorithm: Algorithm) -> Result<Vec<u8>> {
        self.sign_digest(&digest_of(data, algorithm), algorithm)
    }

    pub fn sign_sha256(&self, digest: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            digest.len() == 32,
            "SHA-256 digest must contain exactly 32 bytes"
        );
        self.sign_digest(digest, Algorithm::Sha256Rsa)
    }

    fn sign_digest(&self, digest: &[u8], algorithm: Algorithm) -> Result<Vec<u8>> {
        ensure!(
            certificate::time_valid(&self.der)?,
            "Certificate is outside its validity period"
        );
        let signature = match &self.backend {
            Backend::Software(key) => {
                key.sign_with_rng(&mut rsa::rand_core::OsRng, padding(algorithm), digest)?
            }
            Backend::Token { session, key, .. } => {
                let mut digest_info = hex::decode(digest_info_prefix(algorithm))?;
                digest_info.extend_from_slice(digest);
                session
                    .sign(&Mechanism::RsaPkcs, *key, &digest_info)
                    .map_err(|error| self.token_failure(error))?
            }
            Backend::WorkerToken {
                client,
                slot,
                key_id,
                pin,
                ..
            } => client
                .sign_digest(
                    *slot,
                    key_id,
                    &self.der,
                    pin.as_ref().map(|value| value.as_str()),
                    digest,
                    algorithm,
                )
                .map_err(|error| anyhow::anyhow!(error.to_string()))?,
            #[cfg(windows)]
            Backend::Store(cert) => cert
                .sign_digest(digest, algorithm)
                .map_err(|e| anyhow::anyhow!(e))?,
            #[cfg(test)]
            Backend::Fake { key, fail, .. } => match fail {
                Some(error) => {
                    return Err(self.token_failure(cryptoki::error::Error::Pkcs11(
                        *error,
                        cryptoki::context::Function::Sign,
                    )));
                }
                None => {
                    key.sign_with_rng(&mut rsa::rand_core::OsRng, padding(algorithm), digest)?
                }
            },
        };
        certificate::public_key(&self.der)?
            .verify(padding(algorithm), digest, &signature)
            .context("Signature does not verify against selected certificate")?;
        self.touch();
        Ok(signature)
    }
}
#[derive(Clone, Default)]
pub struct SigningState {
    pub identities: Arc<Mutex<Vec<Identity>>>,
    pub api_signing_enabled: Arc<AtomicBool>,
    /// The desktop app's approval prompt; unset on the command line.
    pub approver: Arc<std::sync::OnceLock<Arc<dyn crate::ctsign::approval::Approver>>>,
    /// Idle seconds after which an unlocked token locks again; 0 = never.
    token_idle_secs: Arc<AtomicU64>,
}

impl SigningState {
    pub fn certificates(&self) -> Result<Vec<CertificateInfo>> {
        Ok(self
            .identities
            .lock()
            .map_err(|_| anyhow::anyhow!("Signer lock poisoned"))?
            .iter()
            .map(|i| i.info.clone())
            .collect())
    }

    pub fn add(&self, additions: Vec<Identity>) -> Result<usize> {
        ensure!(
            !additions.is_empty(),
            "No RSA private-key/certificate pairs found"
        );
        let mut identities = self
            .identities
            .lock()
            .map_err(|_| anyhow::anyhow!("Signer lock poisoned"))?;
        for identity in additions {
            certificate::normalize_serial(&identity.info.serinumber)?;
            identities.retain(|existing| existing.der() != identity.der());
            identities.push(identity);
        }
        Ok(identities.len())
    }

    pub fn clear(&self) -> Result<()> {
        self.api_signing_enabled.store(false, Ordering::SeqCst);
        self.identities
            .lock()
            .map_err(|_| anyhow::anyhow!("Signer lock poisoned"))?
            .clear();
        Ok(())
    }

    /// Sets how long an unlocked token may stay unused before it is locked again (`None`: never).
    /// Takes effect on the next lookup or timer tick, no restart needed.
    pub fn set_token_idle_limit(&self, limit: Option<Duration>) {
        self.token_idle_secs
            .store(limit.map_or(0, |l| l.as_secs().max(1)), Ordering::SeqCst);
    }

    /// Locks every token that has been idle longer than the configured limit: best-effort
    /// logout, then its identities (and any PIN they hold) are dropped. File and Windows-store
    /// identities are untouched. Returns how many identities were removed.
    pub fn expire_idle(&self) -> usize {
        let limit = Duration::from_secs(self.token_idle_secs.load(Ordering::SeqCst));
        match self.identities.lock() {
            Ok(mut identities) => Self::expire_locked(&mut identities, Stamp::now(), limit),
            Err(_) => 0,
        }
    }

    fn expire_locked(identities: &mut Vec<Identity>, now: Stamp, limit: Duration) -> usize {
        let expired = session::expired_tokens(
            identities
                .iter()
                .map(|i| (i.token_id().cloned(), i.last_used())),
            now,
            limit,
        );
        expired
            .iter()
            .map(|token| Self::evict_locked(identities, token))
            .sum()
    }

    /// Drops every identity of `token` (login is token-wide, so one dead identity means all are)
    /// after a best-effort logout. Returns how many were removed.
    pub fn evict_token(&self, token: &TokenId) -> usize {
        match self.identities.lock() {
            Ok(mut identities) => Self::evict_locked(&mut identities, token),
            Err(_) => 0,
        }
    }

    /// Recovery from a lost login: the card's secure channel is stale on our side, and neither
    /// a new session nor a new login fixes that (measured on a real token), only restarting the
    /// PKCS#11 module does. The module's context is shared by all its slots, so every identity
    /// of the module is dropped first (their sessions close), then `restart` runs (it
    /// finalizes the module and forgets its context; the next `open_token` initialises it
    /// afresh). No logout is attempted: the channel is dead and the restart ends the login.
    fn recover_module_locked(
        identities: &mut Vec<Identity>,
        module: &std::path::Path,
        restart: &mut dyn FnMut(&std::path::Path),
    ) -> usize {
        let before = identities.len();
        identities.retain(|i| i.token_id().is_none_or(|t| t.module != module));
        restart(module);
        before - identities.len()
    }

    fn evict_locked(identities: &mut Vec<Identity>, token: &TokenId) -> usize {
        let same = |i: &Identity| i.token_id() == Some(token);
        if let Some(first) = identities.iter().find(|i| same(i)) {
            first.logout();
        }
        let before = identities.len();
        identities.retain(|i| !same(i));
        before - identities.len()
    }

    /// Runs `f` with the identity whose serial matches. On Windows a certificate
    /// that is not loaded yet is looked up in CurrentUser\My, like the original.
    /// Returns `Ok(None)` when no such certificate exists.
    ///
    /// When a signing operation on a token identity found the login lost, the module is
    /// recovered and this returns `Err(TokenLoginLost)` whatever `f` returned: callers such as
    /// the vInvoice handler swallow signing failures into their own reply and return `Ok`, so the
    /// closure's result cannot be trusted once the identity is flagged.
    pub fn with_identity<R>(
        &self,
        serial: &str,
        f: impl FnOnce(&Identity) -> Result<R>,
    ) -> Result<Option<R>> {
        self.with_identity_restarting(serial, f, &mut |module| {
            crate::token::reset(module);
        })
    }

    /// `with_identity` with the module restart after a lost login spelled out (tests record it).
    #[cfg_attr(not(windows), allow(unused_mut))]
    fn with_identity_restarting<R>(
        &self,
        serial: &str,
        f: impl FnOnce(&Identity) -> Result<R>,
        restart: &mut dyn FnMut(&std::path::Path),
    ) -> Result<Option<R>> {
        let wanted = certificate::normalize_serial(serial)?;
        let matches = |i: &Identity| {
            certificate::normalize_serial(&i.info.serinumber)
                .ok()
                .as_ref()
                == Some(&wanted)
        };
        let mut identities = self
            .identities
            .lock()
            .map_err(|_| anyhow::anyhow!("Signer lock poisoned"))?;
        let idle = Duration::from_secs(self.token_idle_secs.load(Ordering::SeqCst));
        Self::expire_locked(&mut identities, Stamp::now(), idle);
        if !identities.iter().any(&matches) {
            #[cfg(windows)]
            for cert in crate::certstore::personal().unwrap_or_default() {
                if let Ok(identity) = Identity::windows_store(cert)
                    && matches(&identity)
                    && !identities
                        .iter()
                        .any(|existing| existing.der() == identity.der())
                {
                    identities.push(identity);
                }
            }
        }
        let mut matching = identities.iter().filter(|identity| matches(identity));
        let identity = matching.next();
        ensure!(
            matching.next().is_none(),
            "Có nhiều chứng thư cùng serial; hãy chỉ nạp chứng thư cần ký trước khi gửi yêu cầu"
        );
        let Some(identity) = identity else {
            return Ok(None);
        };
        let result = f(identity);
        // `f` may have stringified or swallowed the failure, so the identity itself remembers
        // that its token lost the login. The module is then restarted (see
        // `recover_module_locked`) and the caller always gets the typed error, so it can ask for
        // the PIN again.
        let lost = identity
            .login_lost
            .load(Ordering::SeqCst)
            .then(|| identity.token_id().cloned())
            .flatten();
        if let Some(token) = lost {
            Self::recover_module_locked(&mut identities, &token.module, restart);
            return Err(TokenLoginLost::default().into());
        }
        result.map(Some)
    }

    /// Restarts the idle clock of the token that holds this certificate (an approved request).
    pub fn touch(&self, serial: &str) {
        let Ok(wanted) = certificate::normalize_serial(serial) else {
            return;
        };
        if let Ok(identities) = self.identities.lock() {
            for identity in identities.iter().filter(|i| {
                certificate::normalize_serial(&i.info.serinumber)
                    .ok()
                    .as_ref()
                    == Some(&wanted)
            }) {
                identity.touch();
            }
        }
    }

    /// DER of the loaded certificate with this serial, if any.
    pub fn certificate_der(&self, serial: &str) -> Option<Vec<u8>> {
        self.with_identity(serial, |i| Ok(i.der().to_vec()))
            .ok()
            .flatten()
    }

    pub fn sign_hash(&self, request: SignHashRequest) -> Response<Vec<HashInfo>> {
        let run = || -> Result<Response<Vec<HashInfo>>> {
            // The original reports a missing certificate before validating input.
            if self
                .with_identity(&request.serinumber, |_| Ok(()))?
                .is_none()
            {
                return Ok(Response::error(
                    404,
                    format!("Không tìm thấy CTS có serinumber {}", request.serinumber),
                ));
            }
            // Validate the whole batch before asking a token to sign any item.
            let digests = request
                .hash
                .iter()
                .map(|h| -> Result<Vec<u8>> {
                    let bytes = STANDARD
                        .decode(&h.digest)
                        .context("Invalid base64 DLieuHash")?;
                    ensure!(
                        bytes.len() == 32,
                        "SHA-256 digest must contain exactly 32 bytes"
                    );
                    Ok(bytes)
                })
                .collect::<Result<Vec<_>>>()?;
            let serial = request.serinumber.clone();
            let signed = self.with_identity(&serial, |identity| {
                request
                    .hash
                    .into_iter()
                    .zip(digests)
                    .map(|(mut h, digest)| -> Result<HashInfo> {
                        h.signature = Some(STANDARD.encode(identity.sign_sha256(&digest)?));
                        Ok(h)
                    })
                    .collect::<Result<Vec<_>>>()
            })?;
            Ok(match signed {
                Some(signed) => Response::success(signed, "SUCCESS"),
                None => Response::error(404, format!("Không tìm thấy CTS có serinumber {serial}")),
            })
        };
        run().unwrap_or_else(|e| Response::error(500, e.to_string()))
    }
}

impl SigningState {
    /// Implements `HubClient/signxml`: returns the signed XML as base64.
    pub fn sign_xml(&self, request: crate::ctsign::model::SignXmlRequest) -> Response<String> {
        let run = || -> Result<Response<String>> {
            let data = STANDARD
                .decode(request.data_file.as_deref().unwrap_or(""))
                .context("dataFile không phải base64")?;
            let text = std::str::from_utf8(&data).context("Tệp XML phải dùng mã UTF-8")?;
            let text = text.strip_prefix('\u{feff}').unwrap_or(text);
            let time = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
            let signed = self.with_identity(&request.serinumber, |identity| {
                crate::ctsign::xml::sign(
                    text,
                    &request.data_tags,
                    &request.cks,
                    identity.der(),
                    &time,
                    |bytes| identity.sign(bytes, Algorithm::Sha256Rsa),
                )
            })?;
            Ok(match signed {
                Some(xml) => Response::success(STANDARD.encode(xml), "SUCCESS"),
                None => Response::error(
                    404,
                    format!("Không tìm thấy CTS có serinumber {}", request.serinumber),
                ),
            })
        };
        run().unwrap_or_else(|e| Response::error(500, e.to_string()))
    }

    /// Implements `HubClient/signpdf` with the original request/response shape.
    pub fn sign_pdf(&self, request: crate::ctsign::model::SignPdfRequest) -> Response<String> {
        use crate::pdf::{Appearance, SignOptions};
        let run = || -> Result<Response<String>> {
            let mut data = match request
                .file_path
                .as_deref()
                .filter(|p| !p.trim().is_empty())
            {
                Some(path) => {
                    std::fs::read(path).with_context(|| format!("Không đọc được {path}"))?
                }
                None => STANDARD
                    .decode(request.data_file.as_deref().unwrap_or(""))
                    .context("dataFile không phải base64")?,
            };
            ensure!(!request.sig.is_empty(), "Thiếu danh sách vị trí ký (sig)");
            let found = self.with_identity(&request.serinumber, |identity| {
                for sig in &request.sig {
                    let mut sig = sig.clone();
                    let mut text = sig.info.clone().unwrap_or_default();
                    if sig.kind == 5 {
                        (sig.x, sig.y, sig.w, sig.h, sig.kind) = (0, 0, 200, 100, 2);
                        text = crate::pdf::default_text(identity.der());
                    }
                    let image = match (sig.kind, sig.image.as_deref()) {
                        (2, _) | (_, None) | (_, Some("")) => None,
                        (_, Some(b64)) => {
                            Some(STANDARD.decode(b64).context("image không phải base64")?)
                        }
                    };
                    if sig.kind == 1 && image.is_some() {
                        text.clear();
                    }
                    let page = sig.page.max(1) as u32;
                    let (x, y) = (sig.x as f32, sig.y as f32);
                    let (w, h) = (sig.w.max(1) as f32, sig.h.max(1) as f32);
                    let options = SignOptions {
                        appearance: Appearance::Visible {
                            page,
                            rect: [x, y, x + w, y + h],
                            text,
                            image,
                            image_background: sig.kind == 3,
                        },
                        field_name: sig.sig_field.clone(),
                        ..Default::default()
                    };
                    data = crate::pdf::sign(&data, &[identity.der().to_vec()], &options, |bytes| {
                        identity
                            .sign(bytes, Algorithm::Sha256Rsa)
                            .map_err(|e| e.to_string())
                    })
                    .map_err(|e| anyhow::anyhow!(e))?;
                }
                Ok(())
            })?;
            Ok(match found {
                Some(()) => Response::success(STANDARD.encode(&data), "Ký pdf thành công"),
                None => Response::error(
                    301,
                    format!(
                        "Không tìm thấy chứng thư số với serinumber:{}",
                        request.serinumber
                    ),
                ),
            })
        };
        run().unwrap_or_else(|e| Response::error(500, format!("Lỗi không xác định:{e}")))
    }
}

pub fn load_pkcs12(path: &Path, password: &str) -> Result<Vec<Identity>> {
    let bytes = Zeroizing::new(std::fs::read(path)?);
    let store = KeyStore::from_pkcs12(&bytes, password, Pkcs12ImportPolicy::Strict)?;
    let mut result = Vec::new();
    for (_, entry) in store.entries() {
        if let KeyStoreEntry::PrivateKeyChain(chain) = entry {
            let cert = chain.certs().first().context("No leaf certificate")?;
            let key = RsaPrivateKey::from_pkcs8_der(chain.key().as_der())
                .context("Only RSA keys match the original SignHash contract")?;
            result.push(Identity::software(cert.as_der().to_vec(), key)?);
        }
    }
    Ok(result)
}

pub fn load_pem(cert_path: &Path, key_path: &Path) -> Result<Vec<Identity>> {
    let data = std::fs::read(cert_path)?;
    let der = if data.starts_with(b"-----BEGIN") {
        x509_parser::pem::parse_x509_pem(&data)
            .map_err(|e| anyhow::anyhow!("Certificate PEM: {e}"))?
            .1
            .contents
    } else {
        data
    };
    let key_text = Zeroizing::new(std::fs::read_to_string(key_path)?);
    let key = RsaPrivateKey::from_pkcs8_pem(&key_text)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&key_text))
        .context("Expected unencrypted RSA PKCS#8 or PKCS#1 PEM key")?;
    Ok(vec![Identity::software(der, key)?])
}

pub fn load_token(module: &Path, slot_index: usize, pin: Option<&str>) -> Result<Vec<Identity>> {
    let pkcs11 = crate::token::context(module).map_err(|e| anyhow::anyhow!(e))?;
    let slots = pkcs11.get_slots_with_token()?;
    let slot = *slots
        .get(slot_index)
        .context("No token at selected slot index")?;
    let mechanisms = pkcs11.get_mechanism_list(slot)?;
    ensure!(
        mechanisms.contains(&MechanismType::RSA_PKCS)
            && pkcs11
                .get_mechanism_info(slot, MechanismType::RSA_PKCS)?
                .sign(),
        "Token does not support CKM_RSA_PKCS signing required for the original RSA/SHA-256 contract"
    );
    let token_info = pkcs11.get_token_info(slot)?;
    ensure!(!token_info.user_pin_locked(), "Token PIN bị khóa");
    let login = login_mode(
        token_info.login_required(),
        token_info.protected_authentication_path(),
        pin,
    )?;
    // Retain one session per identity: object handles belong to their session.
    let inventory = pkcs11.open_ro_session(slot)?;
    match login {
        LoginMode::Skip => {}
        LoginMode::Pin(pin) => {
            inventory.login(UserType::User, Some(&AuthPin::new(pin.into())))?;
        }
        LoginMode::ProtectedPath => {
            inventory.login(UserType::User, None)?;
        }
    }
    let certificates = inventory.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])?;
    let mut result = Vec::new();
    for cert in certificates {
        let attrs = inventory.get_attributes(cert, &[AttributeType::Id, AttributeType::Value])?;
        let id = attrs.iter().find_map(|a| {
            if let Attribute::Id(v) = a {
                Some(v.clone())
            } else {
                None
            }
        });
        let der = attrs.iter().find_map(|a| {
            if let Attribute::Value(v) = a {
                Some(v.clone())
            } else {
                None
            }
        });
        let (Some(id), Some(der)) = (id, der) else {
            continue;
        };
        if certificate::public_key(&der).is_err() {
            continue;
        }
        let session = pkcs11.open_ro_session(slot)?;
        let keys = session.find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(id),
            Attribute::KeyType(KeyType::RSA),
        ])?;
        if keys.len() > 1 {
            bail!("Ambiguous private key ID on token");
        }
        if let Some(key) = keys.first() {
            result.push(Identity::assemble(
                certificate::describe(&der)?,
                der,
                Backend::Token {
                    session,
                    key: *key,
                    token: TokenId {
                        module: module.to_path_buf(),
                        slot: slot.id(),
                    },
                },
            ));
        }
    }
    Ok(result)
}

/// Opens one token certificate (by slot ID and CKA_ID) for signing.
pub fn open_token(
    module: &Path,
    slot_id: u64,
    key_id: &[u8],
    pin: Option<&str>,
) -> Result<Identity> {
    if let Some(client) = crate::token::remote::WorkerClient::for_module(module)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?
    {
        let tokens = client
            .tokens()
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let token = tokens
            .as_array()
            .and_then(|tokens| {
                tokens
                    .iter()
                    .find(|token| token["slot"].as_u64() == Some(slot_id))
            })
            .context("Không thấy token ở khe đã chọn (đã rút token?)")?;
        ensure!(
            token["user_pin_locked"].as_bool() != Some(true),
            "Token PIN bị khóa"
        );
        let login = login_mode(
            token["login_required"]
                .as_bool()
                .context("Thiếu trạng thái đăng nhập token")?,
            token["protected_authentication_path"]
                .as_bool()
                .unwrap_or(false),
            pin,
        )?;
        let certificates = client
            .certificates(slot_id)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let expected_id = hex::encode(key_id);
        let matches: Vec<_> = certificates
            .as_array()
            .context("Danh sách chứng thư không hợp lệ")?
            .iter()
            .filter(|certificate| certificate["id_hex"].as_str() == Some(expected_id.as_str()))
            .collect();
        ensure!(
            matches.len() == 1,
            "Khóa phải tương ứng chính xác một chứng thư"
        );
        let der = STANDARD.decode(
            matches[0]["certificate_der_base64"]
                .as_str()
                .context("Chứng thư không có dữ liệu")?,
        )?;
        certificate::public_key(&der)?;
        let pin = match login {
            LoginMode::Pin(pin) => Some(Zeroizing::new(pin.to_owned())),
            LoginMode::Skip | LoginMode::ProtectedPath => None,
        };
        return Ok(Identity::assemble(
            certificate::describe(&der)?,
            der,
            Backend::WorkerToken {
                client,
                slot: slot_id,
                key_id: key_id.to_vec(),
                pin,
                token: TokenId {
                    module: module.to_path_buf(),
                    slot: slot_id,
                },
            },
        ));
    }
    let pkcs11 = crate::token::context(module).map_err(|e| anyhow::anyhow!(e))?;
    let slot = pkcs11
        .get_slots_with_token()?
        .into_iter()
        .find(|s| s.id() == slot_id)
        .context("Không thấy token ở khe đã chọn (đã rút token?)")?;
    let info = pkcs11.get_token_info(slot)?;
    ensure!(!info.user_pin_locked(), "Token PIN bị khóa");
    let session = pkcs11.open_ro_session(slot)?;
    // PKCS#11 login belongs to the token, not to one session: when another loaded
    // identity already unlocked it, a new session starts logged in and needs no PIN
    // (and a second login would answer CKR_USER_ALREADY_LOGGED_IN).
    let login = if session_logged_in(&session) {
        LoginMode::Skip
    } else {
        login_mode(
            info.login_required(),
            info.protected_authentication_path(),
            pin,
        )?
    };
    match login {
        LoginMode::Skip => {}
        LoginMode::Pin(pin) => {
            match session.login(UserType::User, Some(&AuthPin::new(pin.into()))) {
                Ok(()) => {}
                Err(error) if already_logged_in(&error) => {}
                Err(error) => {
                    return Err(anyhow::Error::new(error).context("Sai PIN hoặc token bị khóa"));
                }
            }
        }
        LoginMode::ProtectedPath => match session.login(UserType::User, None) {
            Ok(()) => {}
            Err(error) if already_logged_in(&error) => {}
            Err(error) => return Err(error.into()),
        },
    }
    let certs = session.find_objects(&[
        Attribute::Class(ObjectClass::CERTIFICATE),
        Attribute::Id(key_id.to_vec()),
    ])?;
    ensure!(
        certs.len() == 1,
        "Khóa phải tương ứng chính xác một chứng thư"
    );
    let cert = &certs[0];
    let der = session
        .get_attributes(*cert, &[AttributeType::Value])?
        .into_iter()
        .find_map(|a| match a {
            Attribute::Value(v) => Some(v),
            _ => None,
        })
        .context("Chứng thư không có dữ liệu")?;
    certificate::public_key(&der)?;
    let keys = session.find_objects(&[
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::Id(key_id.to_vec()),
    ])?;
    ensure!(
        keys.len() == 1,
        "Không thấy khóa bí mật tương ứng trên token"
    );
    Ok(Identity::assemble(
        certificate::describe(&der)?,
        der,
        Backend::Token {
            session,
            key: keys[0],
            token: TokenId {
                module: module.to_path_buf(),
                slot: slot_id,
            },
        },
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum LoginMode<'a> {
    Skip,
    Pin(&'a str),
    ProtectedPath,
}

/// The session already acts as the normal user (another identity unlocked the token).
fn session_logged_in(session: &Session) -> bool {
    matches!(
        session.get_session_info().map(|info| info.session_state()),
        Ok(SessionState::RoUser | SessionState::RwUser)
    )
}

/// `C_Login` on a token that is already unlocked: not a wrong PIN.
fn already_logged_in(error: &cryptoki::error::Error) -> bool {
    matches!(
        error,
        cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)
    )
}

fn login_mode<'a>(
    login_required: bool,
    protected_path: bool,
    pin: Option<&'a str>,
) -> Result<LoginMode<'a>> {
    if !login_required {
        return Ok(LoginMode::Skip);
    }
    if let Some(pin) = pin.filter(|value| !value.is_empty()) {
        return Ok(LoginMode::Pin(pin));
    }
    if protected_path {
        return Ok(LoginMode::ProtectedPath);
    }
    bail!("Token requires a PIN and has no protected PIN-pad authentication path")
}

#[cfg(test)]
mod tests {
    use super::{
        Backend, Duration, Identity, LoginMode, SigningState, Stamp, TokenId, already_logged_in,
        login_mode,
    };
    use crate::ctsign::session::{self, TokenLoginLost};
    use cryptoki::error::RvError;
    use rsa::{RsaPrivateKey, pkcs8::DecodePrivateKey};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn software_identity(signature_variant: bool) -> Identity {
        let mut der = include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec();
        if signature_variant {
            *der.last_mut().unwrap() ^= 1;
        }
        Identity::software(
            der,
            RsaPrivateKey::from_pkcs8_pem(include_str!(
                "../../tests/fixtures/ctsign/private-key.fixture"
            ))
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn an_already_unlocked_token_is_not_a_wrong_pin() {
        use cryptoki::{
            context::Function,
            error::{Error, RvError},
        };
        assert!(already_logged_in(&Error::Pkcs11(
            RvError::UserAlreadyLoggedIn,
            Function::Login
        )));
        assert!(!already_logged_in(&Error::Pkcs11(
            RvError::PinIncorrect,
            Function::Login
        )));
        assert!(!already_logged_in(&Error::Pkcs11(
            RvError::PinLocked,
            Function::Login
        )));
    }

    #[test]
    fn distinct_certificates_with_the_same_serial_are_not_replaced() {
        let state = SigningState::default();
        let original = software_identity(false);
        let variant = software_identity(true);
        assert_eq!(original.info.serinumber, variant.info.serinumber);
        assert_ne!(original.der(), variant.der());
        assert_eq!(state.add(vec![original]).unwrap(), 1);
        assert_eq!(state.add(vec![variant]).unwrap(), 2);
        assert_eq!(state.add(vec![software_identity(false)]).unwrap(), 2);
    }

    #[test]
    fn ambiguous_serial_never_invokes_the_signing_operation() {
        let state = SigningState::default();
        let original = software_identity(false);
        let serial = original.info.serinumber.clone();
        state.add(vec![original, software_identity(true)]).unwrap();
        let mut invoked = false;
        let result = state.with_identity(&format!(" 00{serial} "), |_| {
            invoked = true;
            Ok(())
        });
        assert!(result.unwrap_err().to_string().contains("cùng serial"));
        assert!(!invoked);
        assert!(state.certificate_der(&serial).is_none());
    }

    #[test]
    fn token_login_requires_pin_or_advertised_protected_path() {
        assert_eq!(login_mode(false, false, None).unwrap(), LoginMode::Skip);
        assert_eq!(
            login_mode(true, false, Some("1234")).unwrap(),
            LoginMode::Pin("1234")
        );
        assert_eq!(
            login_mode(true, true, None).unwrap(),
            LoginMode::ProtectedPath
        );
        assert_eq!(
            login_mode(true, true, Some("")).unwrap(),
            LoginMode::ProtectedPath
        );
        assert!(login_mode(true, false, None).is_err());
        assert!(login_mode(true, false, Some("")).is_err());
    }

    fn token(name: &str) -> TokenId {
        TokenId {
            module: format!("/lib/{name}.so").into(),
            slot: 1,
        }
    }

    /// A token identity backed by a software key; `serial` makes its lookup key unique.
    fn fake_token_identity(
        serial: &str,
        on: &TokenId,
        fail: Option<RvError>,
        logouts: &Arc<AtomicUsize>,
    ) -> Identity {
        let mut identity = software_identity(false);
        let Backend::Software(key) = std::mem::replace(
            &mut identity.backend,
            Backend::Software(Box::new(
                RsaPrivateKey::from_pkcs8_pem(include_str!(
                    "../../tests/fixtures/ctsign/private-key.fixture"
                ))
                .unwrap(),
            )),
        ) else {
            unreachable!()
        };
        identity.info.serinumber = serial.into();
        identity.backend = Backend::Fake {
            key,
            token: on.clone(),
            fail,
            logouts: logouts.clone(),
            dropped: None,
        };
        identity
    }

    fn state_with(identities: Vec<Identity>) -> SigningState {
        let state = SigningState::default();
        *state.identities.lock().unwrap() = identities;
        state
    }

    fn serials(state: &SigningState) -> Vec<String> {
        state
            .identities
            .lock()
            .unwrap()
            .iter()
            .map(|i| i.info.serinumber.clone())
            .collect()
    }

    #[test]
    fn evicting_a_token_takes_all_its_identities_and_nothing_else() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let other_logouts = Arc::new(AtomicUsize::new(0));
        let (a, b) = (token("a"), token("b"));
        let state = state_with(vec![
            fake_token_identity("A1", &a, None, &logouts),
            software_identity(false),
            fake_token_identity("B1", &b, None, &other_logouts),
            fake_token_identity("A2", &a, None, &logouts),
        ]);
        assert_eq!(state.evict_token(&a), 2);
        let left = serials(&state);
        assert_eq!(left.len(), 2);
        assert!(left.contains(&"B1".to_string()));
        assert_eq!(logouts.load(Ordering::SeqCst), 1, "one token-wide logout");
        assert_eq!(other_logouts.load(Ordering::SeqCst), 0);
        // Evicting an unknown token is a no-op.
        assert_eq!(state.evict_token(&token("zzz")), 0);
    }

    #[test]
    fn a_lost_login_while_signing_evicts_the_whole_token_and_reports_it_typed() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let (a, b) = (token("a"), token("b"));
        let state = state_with(vec![
            fake_token_identity("A1", &a, Some(RvError::UserNotLoggedIn), &logouts),
            fake_token_identity("A2", &a, None, &logouts),
            fake_token_identity("B1", &b, None, &logouts),
            software_identity(false),
        ]);
        // The caller stringifies the failure, as the browser and PDF paths do.
        let error = state
            .with_identity("A1", |identity| {
                identity
                    .sign(b"data", crate::esign::online::Algorithm::Sha256Rsa)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            })
            .unwrap_err();
        assert!(session::is_login_lost(&error));
        assert!(error.downcast_ref::<TokenLoginLost>().is_some());
        assert!(!serials(&state).iter().any(|s| s.starts_with('A')));
        assert_eq!(
            serials(&state).len(),
            2,
            "other token and file identity stay"
        );
        assert_eq!(
            logouts.load(Ordering::SeqCst),
            0,
            "no logout over a dead channel"
        );
        // Gone for good: the next lookup finds nothing instead of failing again.
        assert!(state.with_identity("A1", |_| Ok(())).unwrap().is_none());
    }

    #[test]
    fn a_general_error_from_the_card_is_a_lost_login_too() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let a = token("a");
        let state = state_with(vec![fake_token_identity(
            "A1",
            &a,
            Some(RvError::GeneralError),
            &logouts,
        )]);
        let error = state
            .with_identity("A1", |i| {
                i.sign(b"data", crate::esign::online::Algorithm::Sha256Rsa)
            })
            .unwrap_err();
        assert!(session::is_login_lost(&error));
        assert!(serials(&state).is_empty());
    }

    #[test]
    fn a_swallowed_signing_failure_still_reports_the_lost_login() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let (a, b) = (token("a"), token("b"));
        let second_slot = TokenId {
            slot: 2,
            ..a.clone()
        };
        let state = state_with(vec![
            fake_token_identity("A1", &a, Some(RvError::GeneralError), &logouts),
            fake_token_identity("A2", &second_slot, None, &logouts),
            fake_token_identity("B1", &b, None, &logouts),
        ]);
        let mut restarts = Vec::new();
        // Like the vInvoice handler: the failure goes into the closure's own reply, then Ok.
        let mut reply = None;
        let error = state
            .with_identity_restarting(
                "A1",
                |identity| {
                    reply = Some(
                        identity
                            .sign(b"data", crate::esign::online::Algorithm::Sha256Rsa)
                            .map_err(|_| "Token không ký được dữ liệu"),
                    );
                    Ok(())
                },
                &mut |module| restarts.push(module.to_path_buf()),
            )
            .unwrap_err();
        assert!(reply.unwrap().is_err(), "the closure did swallow a failure");
        assert!(error.downcast_ref::<TokenLoginLost>().is_some());
        assert_eq!(serials(&state), vec!["B1".to_string()]);
        assert_eq!(restarts, vec![a.module.clone()], "restarted exactly once");
    }

    #[test]
    fn recovery_drops_the_whole_module_before_restarting_it() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let module = token("a");
        let second_slot = TokenId {
            slot: 2,
            ..module.clone()
        };
        let elsewhere = token("b");
        let watched = |serial: &str, on: &TokenId| {
            let mut identity = fake_token_identity(serial, on, None, &logouts);
            if let Backend::Fake { dropped: probe, .. } = &mut identity.backend {
                *probe = Some(super::DropProbe(dropped.clone()));
            }
            identity
        };
        let mut identities = vec![
            watched("A1", &module),
            watched("A2", &second_slot),
            watched("B1", &elsewhere),
            software_identity(false),
        ];
        let mut restarted = Vec::new();
        let removed = SigningState::recover_module_locked(
            &mut identities,
            &module.module,
            &mut |restarted_module| {
                // Both identities of the module are gone (sessions closed) by now.
                restarted.push((
                    restarted_module.to_path_buf(),
                    dropped.load(Ordering::SeqCst),
                ));
            },
        );
        assert_eq!(removed, 2, "every slot of the module, nothing else");
        assert_eq!(restarted, vec![(module.module.clone(), 2)]);
        assert_eq!(identities.len(), 2);
        assert_eq!(logouts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn other_signing_failures_leave_identities_loaded() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let a = token("a");
        let state = state_with(vec![
            fake_token_identity("A1", &a, Some(RvError::KeyHandleInvalid), &logouts),
            fake_token_identity("A2", &a, None, &logouts),
        ]);
        let error = state
            .with_identity("A1", |i| {
                i.sign(b"data", crate::esign::online::Algorithm::Sha256Rsa)
            })
            .unwrap_err();
        assert!(!session::is_login_lost(&error));
        assert_eq!(serials(&state).len(), 2);
        assert_eq!(logouts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_successful_signature_restarts_the_idle_clock() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let a = token("a");
        let state = state_with(vec![fake_token_identity("A1", &a, None, &logouts)]);
        let before = state.identities.lock().unwrap()[0].last_used();
        std::thread::sleep(Duration::from_millis(5));
        state
            .with_identity("A1", |i| {
                i.sign(b"data", crate::esign::online::Algorithm::Sha256Rsa)
            })
            .unwrap();
        let after = state.identities.lock().unwrap()[0].last_used();
        assert!(after.idle_since(before) > Duration::ZERO);
    }

    #[test]
    fn idle_expiry_locks_only_idle_tokens() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let (a, b) = (token("a"), token("b"));
        let state = state_with(vec![
            fake_token_identity("A1", &a, None, &logouts),
            fake_token_identity("B1", &b, None, &logouts),
            fake_token_identity("B2", &b, None, &logouts),
            software_identity(false),
        ]);
        let limit = Duration::from_secs(30 * 60);
        let in_an_hour = Stamp::now().plus(Duration::from_secs(3600));
        // Token b was used 10 minutes ago, token a and the file key an hour ago.
        {
            let identities = state.identities.lock().unwrap();
            let recent = Stamp::now().plus(Duration::from_secs(3000));
            *identities[2].last_used.lock().unwrap() = recent;
        }
        let removed =
            SigningState::expire_locked(&mut state.identities.lock().unwrap(), in_an_hour, limit);
        assert_eq!(removed, 1, "only token a (one identity) is idle");
        assert_eq!(serials(&state).len(), 3);
        assert!(!serials(&state).contains(&"A1".to_string()));
        assert_eq!(logouts.load(Ordering::SeqCst), 1);
        // The file identity survives even a limit it is far past.
        let much_later = Stamp::now().plus(Duration::from_secs(48 * 3600));
        SigningState::expire_locked(&mut state.identities.lock().unwrap(), much_later, limit);
        assert_eq!(serials(&state).len(), 1);
        assert_eq!(
            state.identities.lock().unwrap()[0].source(),
            super::Source::File
        );
    }

    #[test]
    fn the_idle_limit_can_be_changed_and_zero_means_never() {
        let logouts = Arc::new(AtomicUsize::new(0));
        let state = state_with(vec![fake_token_identity("A1", &token("a"), None, &logouts)]);
        assert_eq!(state.expire_idle(), 0, "default is never");
        state.set_token_idle_limit(Some(Duration::from_secs(3600)));
        assert_eq!(state.expire_idle(), 0, "just used");
        state.set_token_idle_limit(None);
        assert_eq!(state.expire_idle(), 0);
        assert_eq!(serials(&state).len(), 1);
    }
}
