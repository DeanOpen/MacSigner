use serde_json::Value;
use std::{
    error::Error,
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

fn check_module_architecture(module: &Path) -> Result<(), Box<dyn Error>> {
    if cfg!(target_os = "macos") {
        let architectures = super::macho::architectures(&mut fs::File::open(module)?)?;
        if !architectures
            .iter()
            .any(|cpu| super::macho::matches(*cpu, std::env::consts::ARCH))
        {
            return Err(format!(
                "PKCS#11 architecture mismatch: MacSigner {}; module CPUs {architectures:x?}. An ARM64 process cannot load an Intel-only module; use a compatible connector or matching executable",
                std::env::consts::ARCH
            ).into());
        }
        return Ok(());
    }
    if !cfg!(windows) {
        return Ok(());
    }
    let mut file = fs::File::open(module)?;
    let mut header = [0_u8; 64];
    file.read_exact(&mut header)?;
    if &header[..2] != b"MZ" {
        return Err("PKCS#11 module is not a Windows PE library".into());
    }
    let offset = u32::from_le_bytes(header[60..64].try_into()?);
    file.seek(SeekFrom::Start(offset.into()))?;
    let mut pe = [0_u8; 6];
    file.read_exact(&mut pe)?;
    if &pe[..4] != b"PE\0\0" {
        return Err("Invalid Windows PE signature".into());
    }
    let machine = u16::from_le_bytes(pe[4..6].try_into()?);
    if !machine_matches(machine, std::env::consts::ARCH) {
        return Err(format!(
            "PKCS#11 architecture mismatch: PE machine 0x{machine:04x}, MacSigner {}; use matching vendor middleware and executable",
            std::env::consts::ARCH
        ).into());
    }
    Ok(())
}

fn machine_matches(machine: u16, architecture: &str) -> bool {
    matches!(
        (machine, architecture),
        (0x014c, "x86") | (0x8664, "x86_64") | (0xaa64, "aarch64")
    )
}

/// Upper bound for one probe child. Some middleware needs many round trips to the token
/// (OpenSC with a secure-messaging card such as the Feitian ePass2003 takes about 6 s to
/// list it), and the diagnostics run one probe per module and one per token. The limit
/// stays finite so a hung driver is still killed, but it no longer cuts off a slow, healthy one.
const PROBE_TIME_LIMIT: Duration = Duration::from_secs(30);

/// Wait for `child`, killing it if it outlives `limit`.
fn wait_with_limit(child: &mut Child, limit: Duration) -> Result<ExitStatus, Box<dyn Error>> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err("PKCS#11 probe timed out".into());
        }
        thread::sleep(Duration::from_millis(25));
    }
}

/// Run untrusted vendor middleware in a child, so a broken DLL cannot crash the parent.
pub(super) fn probe(module: &Path, mode: &str, slot: Option<u64>) -> Result<Value, Box<dyn Error>> {
    if let Some(worker) = crate::token::remote::WorkerClient::for_module(module)? {
        return match mode {
            "probe-token" => worker.tokens(),
            "probe-cert" => worker.certificates(slot.ok_or("missing token slot")?),
            _ => Err("unsupported token probe operation".into()),
        };
    }
    check_module_architecture(module)?;
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.arg(mode)
        .arg(module)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(slot) = slot {
        cmd.arg(slot.to_string());
    }
    #[cfg(windows)]
    {
        // Probes are console processes; without this each one flashes a window.
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take().ok_or("missing probe output")?;
    let reader = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        stdout
            .by_ref()
            .take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut output)?;
        io::copy(&mut stdout, &mut io::sink())?;
        Ok(output)
    });
    let status = match wait_with_limit(&mut child, PROBE_TIME_LIMIT) {
        Ok(status) => status,
        Err(error) => {
            let _ = reader.join();
            return Err(error);
        }
    };
    let output = reader.join().map_err(|_| "PKCS#11 probe reader failed")??;
    if !status.success() {
        return Err("PKCS#11 probe failed".into());
    }
    if output.len() > 4 * 1024 * 1024 {
        return Err("PKCS#11 probe output too large".into());
    }
    Ok(serde_json::from_slice(&output)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_time_limit_is_generous_but_bounded() {
        assert!(PROBE_TIME_LIMIT >= Duration::from_secs(20));
        assert!(PROBE_TIME_LIMIT <= Duration::from_secs(60));
    }

    #[cfg(unix)]
    #[test]
    fn a_slow_child_within_the_limit_is_waited_for() {
        let mut child = Command::new("sh")
            .args(["-c", "sleep 0.3; exit 0"])
            .spawn()
            .unwrap();
        let started = Instant::now();
        let status = wait_with_limit(&mut child, Duration::from_secs(10)).unwrap();
        assert!(status.success());
        assert!(started.elapsed() >= Duration::from_millis(250));
    }

    #[cfg(unix)]
    #[test]
    fn a_child_past_the_limit_is_killed() {
        let mut child = Command::new("sh")
            .args(["-c", "exec sleep 30"])
            .spawn()
            .unwrap();
        let started = Instant::now();
        let error = wait_with_limit(&mut child, Duration::from_millis(200)).unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(child.try_wait().unwrap().is_some(), "child was reaped");
    }

    #[test]
    fn pe_architecture_must_match_the_running_process() {
        assert!(machine_matches(0x8664, "x86_64"));
        assert!(machine_matches(0x014c, "x86"));
        assert!(machine_matches(0xaa64, "aarch64"));
        assert!(!machine_matches(0x014c, "x86_64"));
        assert!(!machine_matches(0x8664, "aarch64"));
        assert!(!machine_matches(0, "x86_64"));
    }
}
