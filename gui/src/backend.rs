use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde::{Deserialize, Deserializer, Serialize};

pub fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Obfuscation {
    pub version: String,
    pub profile: String,
    pub jc: i32,
    pub jmin: i32,
    pub jmax: i32,
    pub s1: i32,
    pub s2: i32,
    pub s3: i32,
    pub s4: i32,
    pub emit_s3_s4: bool,
    pub h1: i32,
    pub h2: i32,
    pub h3: i32,
    pub h4: i32,
    pub i1: String,
    #[serde(default)]
    pub i2: String,
    pub awg30: bool,
    #[serde(default)]
    pub content_padding_addition: String,
    #[serde(default)]
    pub rekey_after_time: String,
    #[serde(default)]
    pub rekey_timeout: String,
    #[serde(default)]
    pub reject_after_time: String,
    #[serde(default)]
    pub keepalive_timeout: String,
    #[serde(default)]
    pub max_handshake_attempts: String,
    pub awg31: bool,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Default for Obfuscation {
    fn default() -> Self {
        Self {
            version: "2.0".into(),
            profile: "quic".into(),
            jc: 6,
            jmin: 10,
            jmax: 50,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            emit_s3_s4: true,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
            i1: String::new(),
            i2: String::new(),
            awg30: false,
            content_padding_addition: String::new(),
            rekey_after_time: String::new(),
            rekey_timeout: String::new(),
            reject_after_time: String::new(),
            keepalive_timeout: String::new(),
            max_handshake_attempts: String::new(),
            awg31: false,
            random_trailers: false,
            disable_cookies: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RenderOptions {
    pub endpoint: String,
    pub dns: Vec<String>,
    pub ipv6: bool,
    pub mtu: i32,
    pub keepalive: i32,
    pub allowed_ips: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub key: String,
    pub label: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub host: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub static_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub standard: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub note: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EnvInfo {
    #[serde(default, deserialize_with = "de_null_default")]
    pub active_vpn: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub can_bypass_mark: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub providers: Vec<ProviderInfo>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EndpointResult {
    pub endpoint: String,
    pub colo: String,
    pub loc: String,
    pub exit_ip: String,
    pub rtt_ms: i64,
    pub loss: f64,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize)]
pub struct ServiceResult {
    pub key: String,
    pub label: String,
    pub category: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub healthy_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub dead_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub healthy_v6_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub dead_v6_ips: Vec<String>,
    pub total_nodes: usize,
    pub web_ms: i64,
    pub https_ms: i64,
    pub stab_ok: usize,
    pub stab_total: usize,
    #[serde(default, deserialize_with = "de_null_default")]
    pub exit: String,
    #[serde(default)]
    pub v6_https_ms: i64,
    #[serde(default)]
    pub v6_stab_ok: usize,
    #[serde(default)]
    pub v6_stab_total: usize,
    #[serde(default, deserialize_with = "de_null_default")]
    pub v6_exit: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RouteInfo {
    #[serde(default)]
    pub available: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub loc: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub colo: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub warp: String,
    #[serde(default)]
    pub trace_ms: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SmokeMeta {
    #[serde(default, deserialize_with = "de_null_default")]
    pub exit_ip: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub colo: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub loc: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub warp: String,
    #[serde(default)]
    pub trace_ms: i64,
    #[serde(default)]
    pub connect_ms: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SmokeCheck {
    #[serde(default, deserialize_with = "de_null_default")]
    pub target: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub resolved: String,
    #[serde(default)]
    pub code: i32,
    #[serde(default, deserialize_with = "de_null_default")]
    pub status: String,
    #[serde(default)]
    pub rtt_ms: i64,
    #[serde(default)]
    pub dns_ms: i64,
    #[serde(default)]
    pub dns_attempts: i32,
    #[serde(default, deserialize_with = "de_null_default")]
    pub dns_server: usize,
    #[serde(default)]
    pub via_smart_dns: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub detail: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub err: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SmokeResponse {
    #[serde(default)]
    pub meta: SmokeMeta,
    #[serde(default, deserialize_with = "de_null_default")]
    pub checks: Vec<SmokeCheck>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RenderResponse {
    #[serde(default, deserialize_with = "de_null_default")]
    pub conf: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub saved_path: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SaveProvidersResponse {
    #[serde(default)]
    pub saved: usize,
}

#[derive(Deserialize)]
struct ApiErr {
    error: String,
}

pub fn find_backend_bin() -> PathBuf {
    let bin_name = if cfg!(windows) { "warpforge.exe" } else { "warpforge" };
    #[cfg(test)]
    if let Some(dir) = std::env::var_os("WARPFORGE_TEST_DIR") {
        return PathBuf::from(dir).join(bin_name);
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.exists() {
                return sibling;
            }
            if let Some(parent) = dir.parent() {
                let up1 = parent.join(bin_name);
                if up1.exists() {
                    return up1;
                }
                if let Some(p2) = parent.parent() {
                    let up2 = p2.join(bin_name);
                    if up2.exists() {
                        return up2;
                    }
                    if let Some(p3) = p2.parent() {
                        let up3 = p3.join(bin_name);
                        if up3.exists() {
                            return up3;
                        }
                    }
                }
            }
        }
    }

    let local = PathBuf::from(format!("./{bin_name}"));
    if local.exists() {
        return local;
    }
    let parent = PathBuf::from(format!("../{bin_name}"));
    if parent.exists() {
        return parent;
    }
    PathBuf::from(bin_name)
}

pub fn call_api<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    cancel: &AtomicBool,
    subcmd: &str,
    lang: &str,
    req: Option<&Req>,
) -> Result<Resp, String> {
    let cancelled = if lang == "ru" { "Отменено" } else { "Cancelled" };
    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled.into());
    }
    let payload = req.map(serde_json::to_vec).transpose().map_err(|e| e.to_string())?;
    let bin = find_backend_bin();
    let mut cmd = Command::new(&bin);
    if cfg!(not(test)) || std::env::var_os("WARPFORGE_TEST_DIR").is_none() {
        let bin_name = if cfg!(windows) { "warpforge.exe" } else { "warpforge" };
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if dir.join(bin_name) == bin {
                    cmd.current_dir(dir);
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.args(["api", subcmd])
        .env("WARPFORGE_LANG", lang)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    // Once a persistent operation starts, wait for its actual outcome.
    let persistent = matches!(subcmd, "register" | "save-preview" | "save-providers" | "render");
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch {}: {e}", bin.display()))?;

    const MAX_REPLY: usize = 8 * 1024 * 1024;
    // Drain both pipes independently of the watchdog, even for large DNS results.
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let writer = std::thread::spawn(move || input.write_all(payload.as_deref().unwrap_or_default()));
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        output
            .take((MAX_REPLY + 1) as u64)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let timeout = Duration::from_secs(if subcmd.starts_with("scan-") { 1800 } else { 120 });
    let start = Instant::now();
    let status = loop {
        let reason = match child.try_wait() {
            Ok(Some(status)) => break status,
            Err(e) => e.to_string(),
            Ok(None) if !persistent && cancel.load(Ordering::Relaxed) => cancelled.to_string(),
            Ok(None) if persistent && start.elapsed() >= timeout =>
                format!("{subcmd}: timeout; check saved files and any .pending recovery key"),
            Ok(None) if start.elapsed() >= timeout => format!("{subcmd}: timeout"),
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(40));
                continue;
            }
        };
        let _ = child.kill();
        let _ = child.wait();
        return Err(reason);
    };
    let written = writer.join().map_err(|_| "stdin worker failed")?;
    let stdout = reader.join().map_err(|_| "stdout worker failed")?.map_err(|e| e.to_string())?;
    if stdout.len() > MAX_REPLY {
        return Err(format!("{subcmd}: response exceeds {MAX_REPLY} bytes"));
    }
    if !status.success() {
        if let Ok(err_obj) = serde_json::from_slice::<ApiErr>(&stdout) {
            return Err(err_obj.error);
        }
        return Err(format!("{subcmd}: {status}"));
    }
    written.map_err(|e| e.to_string())?;
    // Responses may contain a private key or an account token.
    serde_json::from_slice::<Resp>(&stdout)
        .map_err(|e| format!("JSON error ({subcmd}, {}:{})", e.line(), e.column()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_info_tolerates_null_slices() {
        let raw = r#"{
            "active_vpn": null,
            "can_bypass_mark": false,
            "providers": [
                {"key": "geohide", "label": "Geohide DNS", "static_ips": ["5.175.161.3"], "standard": false},
                {"key": "wlrus", "label": "dns.wlrus.cfd", "host": "dns.wlrus.cfd"}
            ]
        }"#;
        let info: EnvInfo = serde_json::from_str(raw).expect("EnvInfo must parse with null active_vpn");
        assert!(info.active_vpn.is_empty());
        assert_eq!(info.providers.len(), 2);
        assert_eq!(info.providers[0].static_ips, vec!["5.175.161.3"]);
        assert!(info.providers[1].static_ips.is_empty());
        assert!(!info.providers[1].standard);
    }

    #[test]
    fn service_result_tolerates_null_slices() {
        let raw = r#"{
            "key": "geohide",
            "label": "Geohide DNS",
            "category": "SmartDNS [IPv4-clean]",
            "healthy_ips": null,
            "dead_ips": null,
            "total_nodes": 0,
            "web_ms": 0,
            "https_ms": 0,
            "stab_ok": 0,
            "stab_total": 0,
            "exit": null,
            "tags": null
        }"#;
        let svc: ServiceResult = serde_json::from_str(raw).expect("ServiceResult must parse null fields");
        assert!(svc.healthy_ips.is_empty());
        assert!(svc.dead_ips.is_empty());
        assert!(svc.tags.is_empty());
    }
}
