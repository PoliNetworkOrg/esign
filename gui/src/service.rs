//! Runs the signing service's executable, which sits next to the window's: in the app bundle on macOS, in the
//! installation folder on Windows, in /usr/bin on Linux.

use std::path::PathBuf;
use std::process::{Command, Stdio};

const CANDIDATES: &[&str] = if cfg!(windows) {
    &["esign.exe"]
} else {
    &["esign", "polinetwork-esign"]
};

pub fn exe() -> Option<PathBuf> {
    let dir = std::env::current_exe()
        .ok()?
        .canonicalize()
        .ok()?
        .parent()?
        .to_path_buf();
    CANDIDATES.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

fn command(args: &[&str]) -> Result<Command, String> {
    let exe =
        exe().ok_or("the PoliNetwork eSign service is missing next to the app: reinstall it")?;
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(cmd)
}

/// Runs the service with args and waits for it, returning what it printed on failure.
pub fn run(args: &[&str]) -> Result<(), String> {
    let out = command(args)?.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&out.stderr);
    let msg = msg.trim().trim_start_matches("esign:").trim();
    Err(if msg.is_empty() {
        format!("the service exited with {}", out.status)
    } else {
        msg.to_string()
    })
}

/// Opens a web page in the default browser.
pub fn open_url(url: &str) {
    let _ = if cfg!(target_os = "macos") {
        Command::new("/usr/bin/open").arg(url).spawn()
    } else if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000);
        }
        c.spawn()
    } else {
        Command::new("xdg-open").arg(url).spawn()
    };
}

/// Starts this app again, from the same path: after an update, that is the new version.
pub fn relaunch() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    #[cfg(target_os = "macos")]
    if let Some(app) = exe
        .ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
    {
        // -n: a new instance even though this one still runs; it quits right after.
        return Command::new("/usr/bin/open")
            .arg("-n")
            .arg(app)
            .spawn()
            .is_ok();
    }
    Command::new(exe).stdin(Stdio::null()).spawn().is_ok()
}
