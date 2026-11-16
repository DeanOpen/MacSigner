use super::catalog::{candidate_name, known_module_paths, portable_candidate};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

fn visit(root: &Path, depth: usize, portable: bool, found: &mut BTreeSet<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_file() {
            if path
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(candidate_name)
                || (portable && portable_candidate(&path))
            {
                found.insert(path);
            }
        } else if kind.is_dir() && !kind.is_symlink() {
            visit(&path, depth - 1, portable, found);
        }
    }
}

#[cfg(windows)]
fn roots() -> Vec<(PathBuf, usize)> {
    let mut roots = Vec::new();
    if let Some(windows) = std::env::var_os("SystemRoot") {
        let windows = PathBuf::from(windows);
        roots.extend(windows_system_roots(&windows));
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(value) = std::env::var_os(key) {
            roots.push((PathBuf::from(value), 5));
        }
    }
    roots
}

#[cfg(windows)]
fn windows_system_roots(windows: &Path) -> [(PathBuf, usize); 2] {
    [(windows.join("System32"), 1), (windows.join("SysWOW64"), 1)]
}

#[cfg(not(windows))]
fn roots() -> Vec<(PathBuf, usize)> {
    let mut roots = vec![
        (PathBuf::from("/usr/lib"), 5),
        (PathBuf::from("/usr/local/lib"), 4),
        (PathBuf::from("/lib"), 4),
        (PathBuf::from("/opt"), 6),
    ];
    if cfg!(target_os = "macos") {
        roots.extend([
            (PathBuf::from("/Library"), 6),
            (PathBuf::from("/opt/homebrew/lib"), 3),
        ]);
    }
    roots
}

fn portable_roots(executable: &Path) -> Vec<PathBuf> {
    let Some(directory) = executable.parent() else {
        return Vec::new();
    };
    let mut roots = vec![directory.join("pkcs11")];
    if directory.file_name().is_some_and(|name| name == "MacOS")
        && let Some(contents) = directory.parent()
        && contents.file_name().is_some_and(|name| name == "Contents")
    {
        roots.push(contents.join("Resources").join("pkcs11"));
    }
    roots
}

#[cfg(any(target_os = "macos", test))]
fn macos_application_roots(directory: &Path) -> Vec<(PathBuf, usize)> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let kind = entry.file_type().ok()?;
            if !kind.is_dir() || kind.is_symlink() {
                return None;
            }
            let name = entry.file_name().to_str()?.to_ascii_lowercase();
            [
                "token",
                "pkcs11",
                "ca2",
                "nacencomm",
                "e-ca",
                "eca ",
                "eca.",
                "vnpt",
            ]
            .iter()
            .any(|hint| name.contains(hint))
            .then(|| (entry.path(), 7))
        })
        .collect()
}

#[cfg(not(windows))]
fn registered_modules(found: &mut BTreeSet<PathBuf>) {
    let mut dirs = vec![
        PathBuf::from("/etc/pkcs11/modules"),
        PathBuf::from("/usr/share/p11-kit/modules"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".config/pkcs11/modules"));
    }
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|v| v != "module") {
                continue;
            }
            let Ok(config) = fs::read_to_string(path) else {
                continue;
            };
            for line in config.lines() {
                let line = line.trim();
                if let Some(value) = line.strip_prefix("module:") {
                    let value = value.trim();
                    let module = PathBuf::from(value);
                    if module.is_absolute() && module.is_file() {
                        found.insert(module);
                    }
                }
            }
        }
    }
}

pub fn modules() -> Vec<PathBuf> {
    let mut found = BTreeSet::new();
    for path in known_module_paths().map(PathBuf::from) {
        if path.is_absolute() && path.is_file() {
            found.insert(path);
        }
    }
    if let Ok(executable) = std::env::current_exe() {
        for directory in portable_roots(&executable) {
            visit(&directory, 4, true, &mut found);
        }
    }
    if let Some(paths) = std::env::var_os("MACSIGNER_PKCS11_MODULES") {
        for path in std::env::split_paths(&paths) {
            if path.is_absolute() && path.is_file() {
                found.insert(path);
            }
        }
    }
    for (root, depth) in roots() {
        visit(&root, depth, false, &mut found);
    }
    #[cfg(target_os = "macos")]
    {
        let mut directories = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME") {
            directories.push(PathBuf::from(home).join("Applications"));
        }
        for directory in directories {
            for (root, depth) in macos_application_roots(&directory) {
                visit(&root, depth, true, &mut found);
            }
        }
    }
    #[cfg(not(windows))]
    registered_modules(&mut found);
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_bundles_search_both_executable_and_resource_modules() {
        let contents = PathBuf::from("apps").join("MacSigner.app").join("Contents");
        assert_eq!(
            portable_roots(&contents.join("MacOS").join("MacSigner")),
            vec![
                contents.join("MacOS").join("pkcs11"),
                contents.join("Resources").join("pkcs11"),
            ]
        );
        assert_eq!(
            portable_roots(&PathBuf::from("apps").join("MacSigner")),
            vec![PathBuf::from("apps").join("pkcs11")]
        );
    }

    #[test]
    fn macos_vendor_applications_are_discovered_without_scanning_every_app() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "macsigner-macos-apps-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        for name in [
            "ECA Token Manager.app",
            "CA2 Ace Token Manager.app",
            "Safari.app",
        ] {
            fs::create_dir(directory.join(name)).unwrap();
        }
        let found: BTreeSet<_> = macos_application_roots(&directory)
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(
            found,
            BTreeSet::from([
                directory.join("ECA Token Manager.app"),
                directory.join("CA2 Ace Token Manager.app"),
            ])
        );
        for name in [
            "ECA Token Manager.app",
            "CA2 Ace Token Manager.app",
            "Safari.app",
        ] {
            fs::remove_dir(directory.join(name)).unwrap();
        }
        fs::remove_dir(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_discovery_includes_both_system_architectures() {
        let windows = Path::new(r"C:\Windows");
        assert_eq!(
            windows_system_roots(windows),
            [
                (PathBuf::from(r"C:\Windows\System32"), 1),
                (PathBuf::from(r"C:\Windows\SysWOW64"), 1),
            ]
        );
    }

    #[test]
    fn portable_discovery_finds_unknown_vendor_names_without_loading_dependencies() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("macsigner-modules-{}-{unique}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let extension = if cfg!(windows) {
            "dll"
        } else if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let module = directory.join(format!("unknown-vendor.{extension}"));
        let dependency = directory.join(format!("dependency.{extension}"));
        fs::write(&module, b"fixture\0C_GetFunctionList\0").unwrap();
        fs::write(&dependency, b"fixture without PKCS11 entrypoint").unwrap();
        let mut found = BTreeSet::new();
        visit(&directory, 4, false, &mut found);
        assert!(found.is_empty());
        visit(&directory, 4, true, &mut found);
        assert_eq!(found.into_iter().collect::<Vec<_>>(), vec![module.clone()]);
        fs::remove_file(module).unwrap();
        fs::remove_file(dependency).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn bundled_opensc_directory_exposes_only_the_pkcs11_entry_module() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let app =
            std::env::temp_dir().join(format!("macsigner-opensc-{}-{unique}", std::process::id()));
        let contents = app.join("MacSigner.app").join("Contents");
        let opensc = contents.join("Resources").join("pkcs11").join("opensc");
        fs::create_dir_all(&opensc).unwrap();
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        let module = opensc.join("opensc-pkcs11.so");
        fs::write(&module, b"fixture\0C_GetFunctionList\0").unwrap();
        // The module's own dependency and OpenSC's extra modules must not be probed as drivers.
        fs::write(
            opensc.join("libopensc.13.dylib"),
            b"C_GetFunctionList is not exported",
        )
        .unwrap();
        fs::write(
            opensc.join("libopensc.so.13"),
            b"fixture\0C_GetFunctionList\0",
        )
        .unwrap();
        fs::write(
            opensc.join("pkcs11-spy.so"),
            b"fixture\0C_GetFunctionList\0",
        )
        .unwrap();
        fs::write(
            opensc.join("onepin-opensc-pkcs11.so"),
            b"fixture\0C_GetFunctionList\0",
        )
        .unwrap();
        let mut found = BTreeSet::new();
        for root in portable_roots(&contents.join("MacOS").join("MacSigner")) {
            visit(&root, 4, true, &mut found);
        }
        assert_eq!(found.iter().collect::<Vec<_>>(), vec![&module]);
        // A system scan (no symbol check) relies on the name rules.
        let mut by_name = BTreeSet::new();
        visit(&opensc, 1, false, &mut by_name);
        assert_eq!(by_name.into_iter().collect::<Vec<_>>(), vec![module]);
        fs::remove_dir_all(app).unwrap();
    }
}
