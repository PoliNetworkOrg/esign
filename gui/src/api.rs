//! A small client for the service's loopback API (internal/server): plain HTTP/1.0 over a TCP socket, so the window
//! needs no HTTP or TLS library.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

pub const DEFAULT_PORT: u16 = 47321;

/// The port in the service's configuration file, as config.Load reads it; PN_ESIGN_PORT overrides it, for development.
pub fn configured_port() -> u16 {
    if let Some(p) = std::env::var("PN_ESIGN_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
    {
        return p;
    }
    config_dir()
        .and_then(|dir| std::fs::read(dir.join("PoliNetwork eSign").join("config.json")).ok())
        .and_then(|data| serde_json::from_slice::<serde_json::Value>(&data).ok())
        .and_then(|v| v.get("port")?.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_PORT)
}

/// Go's os.UserConfigDir.
fn config_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(target_os = "windows") {
        env("APPDATA")
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        env("XDG_CONFIG_HOME").or_else(|| env("HOME").map(|h| h.join(".config")))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatus {
    pub provider: String,
    pub available: bool,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub readers: Vec<String>,
    pub card_present: Option<bool>,
    #[serde(default)]
    pub problem: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub strategy: String,
    pub strategy_fixed: bool,
    pub auto_update: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Update {
    pub status: String,
    #[serde(default)]
    pub latest: String,
    #[serde(default)]
    pub error: String,
    pub installable: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub page: String,
}

/// GET /api/app.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub version: String,
    /// A signature is running: the card is not asked.
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub providers: Vec<ProviderStatus>,
    #[serde(default)]
    pub card: String,
    #[serde(default)]
    pub signing: String,
    pub settings: Option<Settings>,
    pub update: Option<Update>,
    /// The official CIE middleware module installed, "" when none (not loaded unless it is in use).
    #[serde(default)]
    pub middleware: String,
    /// The middleware is for Intel Macs only and needs Rosetta here: it is loaded only when it comes first.
    #[serde(default)]
    pub middleware_rosetta: bool,
}

impl AppState {
    pub fn provider(&self, name: &str) -> Option<&ProviderStatus> {
        self.providers.iter().find(|p| p.provider == name)
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    message: String,
}

#[derive(Debug, Clone)]
pub enum Error {
    /// Nothing answers on the port.
    NotRunning,
    /// A version before the app (up to 0.4) answers: it has no /api/app.
    Outdated,
    /// A non-2xx answer, before app and post turn it into the errors above.
    Status(u16, String),
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotRunning => f.write_str("PoliNetwork eSign is not running"),
            Error::Outdated => f.write_str(
                "An older version of PoliNetwork eSign is still running: quit it, or restart the computer",
            ),
            Error::Status(_, m) | Error::Failed(m) => f.write_str(m),
        }
    }
}

pub fn app(port: u16) -> Result<AppState, Error> {
    let body = match request(port, "GET", "/api/app", None) {
        Err(Error::Status(404, _)) => return Err(Error::Outdated),
        Err(Error::Status(_, msg)) => return Err(Error::Failed(msg)),
        res => res?,
    };
    serde_json::from_slice(&body).map_err(|e| Error::Failed(format!("unexpected answer: {e}")))
}

pub fn post(port: u16, path: &str, body: &str) -> Result<(), Error> {
    match request(port, "POST", path, Some(body)) {
        Err(Error::Status(_, msg)) => Err(Error::Failed(msg)),
        res => res.map(|_| ()),
    }
}

fn request(port: u16, method: &str, path: &str, body: Option<&str>) -> Result<Vec<u8>, Error> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut conn =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|_| Error::NotRunning)?;
    let io = |e: std::io::Error| Error::Failed(e.to_string());
    // Settings wait up to 45s for a running signature (Server.SetProviders).
    conn.set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(io)?;
    let host = format!("127.0.0.1:{port}");
    let body = body.unwrap_or("");
    // HTTP/1.0: the server closes the connection after a plain, unchunked answer.
    let mut req = format!(
        "{method} {path} HTTP/1.0\r\nHost: {host}\r\nX-PN-eSign: 1\r\nAccept: application/json\r\n"
    );
    if method != "GET" {
        req += &format!(
            "Origin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    req += "\r\n";
    req += body;
    conn.write_all(req.as_bytes()).map_err(io)?;
    let mut res = Vec::new();
    conn.take(1 << 20).read_to_end(&mut res).map_err(io)?;
    let split = res
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Failed("malformed answer".into()))?;
    let head = String::from_utf8_lossy(&res[..split]);
    let payload = res[split + 4..].to_vec();
    let code: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        let msg = serde_json::from_slice::<ErrorBody>(&payload)
            .map(|e| e.message)
            .unwrap_or_else(|_| format!("the service answered {code}"));
        return Err(Error::Status(code, msg));
    }
    Ok(payload)
}

/// A release version, vX.Y.Z; None for a development build.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.strip_prefix('v')?.splitn(3, '.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.5.0"), Some((0, 5, 0)));
        assert_eq!(parse_version("v1.2.3-rc1"), Some((1, 2, 3)));
        assert_eq!(parse_version("dev"), None);
        assert!(parse_version("v0.10.0") > parse_version("v0.9.9"));
    }

    #[test]
    fn app_state() {
        let s: AppState = serde_json::from_str(
            r#"{"agent":"polinetwork-esign","version":"v0.5.0","os":"macos","providers":[{"provider":"cie","available":true,"readers":["ACS"],"cardPresent":true}],"ready":true,"card":"present","signing":"cie","settings":{"strategy":"builtin","strategyFixed":false,"autoUpdate":true},"update":{"current":"v0.5.0","status":"current","installable":true,"automatic":true,"page":"x"}}"#,
        )
        .unwrap();
        assert_eq!(s.provider("cie").unwrap().readers, vec!["ACS"]);
        assert!(s.settings.unwrap().auto_update);
        let busy: AppState = serde_json::from_str(
            r#"{"busy":true,"version":"v0.5.0","settings":null,"update":null}"#,
        )
        .unwrap();
        assert!(busy.busy);
    }
}
