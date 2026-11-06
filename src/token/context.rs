// Shared PKCS#11 contexts. ESIGN and CTSIGN may open the same vendor module in one
// process; a second C_Initialize fails and dropping a context calls C_Finalize,
// which would invalidate the other module's sessions. Keep one context per path.
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

fn contexts() -> &'static Mutex<HashMap<PathBuf, Pkcs11>> {
    static CONTEXTS: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();
    CONTEXTS.get_or_init(Default::default)
}

pub fn context(module: &Path) -> Result<Pkcs11, Box<dyn std::error::Error + Send + Sync>> {
    if !module.is_absolute() || !module.is_file() {
        return Err("PKCS#11 module must be an absolute path to an existing vendor library".into());
    }
    let key = module.canonicalize()?;
    let mut contexts = contexts()
        .lock()
        .map_err(|_| "PKCS#11 registry lock poisoned")?;
    if let Some(ctx) = contexts.get(&key) {
        return Ok(ctx.clone());
    }
    #[cfg(windows)]
    let _library = super::loader::WindowsModule::load(&key)?;
    let ctx = Pkcs11::new(&key)?;
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
    contexts.insert(key, ctx.clone());
    Ok(ctx)
}

/// Removes the entry for `module`, whichever way the path was spelled (the registry is keyed
/// by the canonical path, callers may hold the path as it was found).
fn take_entry<V>(contexts: &mut HashMap<PathBuf, V>, module: &Path) -> Option<V> {
    if let Some(entry) = module
        .canonicalize()
        .ok()
        .and_then(|key| contexts.remove(&key))
    {
        return Some(entry);
    }
    contexts.remove(module)
}

/// Restarts a module: forgets its cached context and runs `C_Finalize` on it, so the next
/// `context(module)` loads and initialises it afresh (new `C_Initialize`, new secure channel).
///
/// cryptoki 0.12 does not finalize on drop, so this does it explicitly. The caller must have
/// dropped every `Session` of the module first (closing a session after `C_Finalize` fails);
/// sessions that are still around see `CKR_CRYPTOKI_NOT_INITIALIZED`. The registry lock is held
/// throughout, so a concurrent `context()` cannot `C_Initialize` before the finalize is done.
/// Needed when the card's secure channel went stale (another process talked to the card):
/// neither a new session nor a new login recovers that. Returns whether a context existed.
pub fn reset(module: &Path) -> bool {
    let Ok(mut contexts) = contexts().lock() else {
        return false;
    };
    match take_entry(&mut contexts, module) {
        Some(ctx) => {
            // The module is already misbehaving; a failing finalize changes nothing.
            let _ = ctx.finalize();
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::take_entry;
    use std::{collections::HashMap, path::PathBuf};

    #[test]
    fn reset_removes_the_entry_however_the_path_is_spelled() {
        let dir = std::env::temp_dir().join(format!("macsigner-ctx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let module = dir.join("module.so");
        std::fs::write(&module, b"").unwrap();
        let canonical = module.canonicalize().unwrap();
        let dotted = dir.join(".").join("module.so");

        let other = PathBuf::from("/lib/other.so");
        let mut registry = HashMap::from([(canonical.clone(), 1), (other.clone(), 2)]);
        assert_eq!(take_entry(&mut registry, &dotted), Some(1));
        assert_eq!(registry.len(), 1, "other modules keep their context");
        assert_eq!(
            take_entry(&mut registry, &dotted),
            None,
            "already forgotten"
        );

        // A module that is gone from disk can still be forgotten by its stored spelling.
        assert_eq!(take_entry(&mut registry, &other), Some(2));
        assert!(registry.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resetting_an_unknown_module_is_a_no_op() {
        assert!(!super::reset(std::path::Path::new("/no/such/module.so")));
    }
}
