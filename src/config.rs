// Per-module settings: only on/off and ports. Certificates are found\n// automatically; keys, PINs and passwords are never stored here.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EsignSettings {
    /// Start the WebSocket service when the application opens.
    pub enabled: bool,
    pub port: u16,
    /// Used only when `port` is occupied; `None` disables fallback.
    pub fallback_port: Option<u16>,
    pub origins: Vec<String>,
}

impl Default for EsignSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 8768,
            fallback_port: Some(8769),
            origins: vec![crate::esign::websocket::DEFAULT_ORIGIN.into()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CtsignSettings {
    /// Start the loopback HTTP API when the application opens.
    pub enabled: bool,
    pub port: u16,
}

impl Default for CtsignSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: crate::ctsign::DEFAULT_PORT,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub esign: EsignSettings,
    pub ctsign: CtsignSettings,
    pub vnpt: VnptSettings,
    /// Minutes an unlocked token may stay unused before it is locked again (0 = never).
    pub token_session_minutes: TokenSessionMinutes,
    pub vinvoice: VinvoiceSettings,
}

/// `token_session_minutes`: a plain number in settings.json, 30 when absent. A newtype so that
/// `Settings::default()` (first run, unreadable file) also gets 30 instead of 0 = never.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TokenSessionMinutes(pub u32);

impl TokenSessionMinutes {
    pub const DEFAULT: u32 = 30;
}

impl Default for TokenSessionMinutes {
    fn default() -> Self {
        Self(Self::DEFAULT)
    }
}

/// vInvoice: the Viettel e-invoice website's local signing helper (experimental).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VinvoiceSettings {
    /// Start the WebSocket service when the application opens.
    pub enabled: bool,
    /// The page tries this port first for `signInvoices`.
    pub port: u16,
    /// Also listen on 8004, the page's other port ("tool type 1").
    pub port_8004: bool,
    /// Web origins allowed to call the service; gateway URLs must belong to them.
    pub origins: Vec<String>,
    /// "once" (default): one approval covers getCert and the signing right
    /// after it (see `vinvoice::ticket`); "twice": a dialog for every request.
    pub confirm_mode: String,
}

impl Default for VinvoiceSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: crate::vinvoice::DEFAULT_PORT,
            port_8004: false,
            origins: vec![crate::vinvoice::DEFAULT_ORIGIN.into()],
            confirm_mode: crate::vinvoice::ticket::CONFIRM_ONCE.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VnptSettings {
    pub enabled: bool,
    pub port: u16,
}

impl Default for VnptSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: crate::vnpt::protocol::PORTS[0],
        }
    }
}

impl Settings {
    /// Idle time after which unlocked tokens lock again: `None` for "never" (0), otherwise
    /// capped at 24 hours (a hand-edited file may hold anything).
    pub fn token_idle_limit(&self) -> Option<std::time::Duration> {
        match self.token_session_minutes.0 {
            0 => None,
            minutes => Some(std::time::Duration::from_secs(
                u64::from(minutes.min(crate::ctsign::session::MAX_IDLE_MINUTES)) * 60,
            )),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.esign.port == 0 || self.ctsign.port == 0 || self.vnpt.port == 0 {
            return Err("Cổng phải từ 1 đến 65535".into());
        }
        if self.token_session_minutes.0 > crate::ctsign::session::MAX_IDLE_MINUTES {
            return Err("Thời gian khóa lại token tối đa là 1440 phút (24 giờ)".into());
        }
        if self.esign.fallback_port == Some(0) {
            return Err("Cổng dự phòng ESIGN phải từ 1 đến 65535".into());
        }
        if self.esign.origins.is_empty() {
            return Err("ESIGN cần ít nhất một origin được phép".into());
        }
        for origin in &self.esign.origins {
            crate::esign::websocket::validate_origin(origin)?;
        }
        let ports = [
            Some(self.esign.port),
            self.esign.fallback_port,
            Some(self.ctsign.port),
        ];
        if ports[2] == ports[0] || ports[2] == ports[1] {
            return Err("ESIGN và CTSIGN không được dùng chung cổng".into());
        }
        if ports.contains(&Some(self.vnpt.port)) {
            return Err("VNPT không được dùng chung cổng với ESIGN hoặc CTSIGN".into());
        }
        if self.vnpt.enabled {
            crate::vnpt::ensure_available()?;
        }
        self.validate_vinvoice(&ports)?;

        Ok(())
    }

    fn validate_vinvoice(&self, taken: &[Option<u16>]) -> Result<(), String> {
        let v = &self.vinvoice;
        if v.port == 0 {
            return Err("Cổng phải từ 1 đến 65535".into());
        }
        if crate::vinvoice::ticket::ConfirmMode::parse(&v.confirm_mode).is_none() {
            return Err("Chế độ xác nhận vInvoice phải là \"once\" hoặc \"twice\"".into());
        }
        if v.origins.is_empty() {
            return Err("vInvoice cần ít nhất một origin được phép".into());
        }
        for origin in &v.origins {
            crate::vinvoice::websocket::validate_origin(origin)?;
        }
        let second = v.port_8004.then_some(crate::vinvoice::SECOND_PORT);
        if v.port_8004 && v.port == crate::vinvoice::SECOND_PORT {
            return Err("vInvoice đã dùng cổng 8004, hãy tắt cổng 8004 phụ".into());
        }
        let mine = [Some(v.port), second];
        if mine
            .iter()
            .flatten()
            .any(|p| taken.contains(&Some(*p)) || *p == self.vnpt.port)
        {
            return Err("vInvoice không được dùng chung cổng với ESIGN, CTSIGN hoặc VNPT".into());
        }
        Ok(())
    }

    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        self.validate()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        // Write then rename so a crash never leaves a truncated settings file.
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

/// `MACSIGNER_CONFIG` overrides the per-user location.
pub fn default_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MACSIGNER_CONFIG") {
        return PathBuf::from(path);
    }
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home().map(|h| h.join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".config")))
    };
    base.unwrap_or_else(|| PathBuf::from("."))
        .join("MacSigner")
        .join("settings.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn tokens_lock_again_after_30_minutes_by_default() {
        assert_eq!(Settings::default().token_session_minutes.0, 30);
        assert_eq!(
            Settings::default().token_idle_limit(),
            Some(Duration::from_secs(30 * 60))
        );
    }

    #[test]
    fn settings_files_from_before_the_field_still_load() {
        let old =
            r#"{"esign":{"enabled":true,"port":8768},"ctsign":{"enabled":false,"port":32001}}"#;
        let settings: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(settings.token_session_minutes.0, 30);
        assert!(settings.esign.enabled);
        // Written back as a plain number.
        let json = serde_json::to_value(&settings).unwrap();
        assert_eq!(json["token_session_minutes"], 30);
    }

    #[test]
    fn a_missing_settings_file_gives_the_default() {
        let path = std::env::temp_dir().join("macsigner-no-such-settings.json");
        assert_eq!(Settings::load(&path).unwrap(), Settings::default());
    }

    #[test]
    fn zero_means_never_and_large_values_are_capped() {
        let with = |minutes| Settings {
            token_session_minutes: TokenSessionMinutes(minutes),
            ..Settings::default()
        };
        assert_eq!(with(0).token_idle_limit(), None);
        assert!(with(0).validate().is_ok());
        assert_eq!(
            with(5).token_idle_limit(),
            Some(Duration::from_secs(5 * 60))
        );
        assert_eq!(
            with(1440).token_idle_limit(),
            Some(Duration::from_secs(24 * 3600))
        );
        assert!(with(1440).validate().is_ok());
        // Saving refuses it; a file edited by hand is capped when read.
        assert!(with(1441).validate().is_err());
        assert_eq!(
            with(u32::MAX).token_idle_limit(),
            Some(Duration::from_secs(24 * 3600))
        );
    }
}
