use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::i18n::{tr, Lang};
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

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Account {
    pub id: String,
    pub token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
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
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RenderOptions {
    pub endpoint: String,
    pub dns: Vec<String>,
    pub ipv6: bool,
    pub mtu: i32,
    pub keepalive: i32,
    pub allowed_ips: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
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

#[derive(Clone, Debug, Deserialize)]
pub struct DnsNode {
    pub ip: String,
    pub ok: usize,
    pub total: usize,
    pub median_ms: i64,
    pub direct_ok: Option<bool>,
    #[serde(default)]
    pub direct_ms: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ServiceResult {
    pub key: String,
    pub label: String,
    pub category: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub nodes: Vec<DnsNode>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub healthy_ips: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub dead_ips: Vec<String>,
    pub total_nodes: usize,
    pub web_ms: i64,
    #[serde(default)]
    pub dns_ok: usize,
    #[serde(default)]
    pub dns_total: usize,
    pub https_ms: i64,
    pub stab_ok: usize,
    #[serde(default)]
    pub stab_reached: Option<usize>,
    pub stab_total: usize,
    #[serde(default, deserialize_with = "de_null_default")]
    pub exit: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RouteInfo {
    #[serde(default)]
    pub endpoint: String,
    pub available: bool,
    pub loc: String,
    pub colo: String,
    pub warp: String,
    pub trace_ms: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmokeMeta {
    pub exit_ip: String,
    pub colo: String,
    pub loc: String,
    #[serde(default)]
    pub warp: String,
    #[serde(default)]
    pub trace_ms: i64,
    #[serde(default)]
    pub connect_ms: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmokeCheck {
    pub target: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub resolved: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub status: String,
    pub code: i32,
    pub rtt_ms: i64,
    #[serde(default)]
    pub dns_ms: i64,
    #[serde(default)]
    pub dns_attempts: usize,
    #[serde(default)]
    pub dns_server: usize,
    #[serde(default, deserialize_with = "de_null_default")]
    pub err: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmokeResponse {
    pub meta: SmokeMeta,
    #[serde(default, deserialize_with = "de_null_default")]
    pub checks: Vec<SmokeCheck>,
}

#[derive(Deserialize)]
struct ApiErr {
    error: String,
}

pub fn find_backend_bin() -> io::Result<PathBuf> {
    let name = if cfg!(windows) {
        "warpforge.exe"
    } else {
        "warpforge"
    };
    // The test runner may use a freshly built backend outside the GUI tree.
    // In production an environment variable must never redirect account keys.
    #[cfg(test)]
    if let Some(path) = std::env::var_os("WARPFORGE_TEST_DIR") {
        let dir = PathBuf::from(path);
        if !dir.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WARPFORGE_TEST_DIR must be absolute",
            ));
        }
        return Ok(dir.join(name));
    }

    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| io::Error::other("Missing executable directory"))?;
    let sibling = dir.join(name);
    if sibling.is_file() {
        return Ok(sibling);
    }

    // Only fall back to a known source checkout for cargo run. Never let a
    // shortcut's working directory or PATH select the recipient of WARP keys.
    if let Some(root) = dir.ancestors().nth(3) {
        if (dir == root.join("gui/target/debug") || dir == root.join("gui/target/release"))
            && root.join("gui/Cargo.toml").is_file()
            && root.join("go.mod").is_file()
            && root.join(name).is_file()
        {
            return Ok(root.join(name));
        }
    }
    Ok(sibling)
}

pub fn resolve_path(path: &str) -> PathBuf {
    let p = PathBuf::from(path.trim());
    match find_backend_bin() {
        Ok(mut base) => {
            base.pop();
            base.join(p)
        }
        Err(_) => p,
    }
}

fn decode_response<T: for<'de> Deserialize<'de>>(
    success: bool,
    bytes: &[u8],
    subcmd: &str,
    lang: Lang,
) -> Result<T, String> {
    if !success {
        if let Ok(err) = serde_json::from_slice::<ApiErr>(bytes) {
            return Err(err.error.chars().take(500).collect());
        }
        return Err(format!(
            "{subcmd} · {}",
            tr(
                lang,
                "Процесс завершился без ответа. Проверьте версию warpforge.",
                "Backend exited without a response. Check the warpforge version."
            )
        ));
    }
    // A render/register payload can contain a private key or account token.
    // serde's error text can also quote the offending value.
    serde_json::from_slice::<T>(bytes).map_err(|e| {
        format!(
            "{subcmd} · {} ({}, {})",
            tr(
                lang,
                "Некорректный JSON от warpforge",
                "Invalid JSON from warpforge"
            ),
            e.line(),
            e.column()
        )
    })
}

fn run_command(
    cmd: &mut Command,
    payload: Vec<u8>,
    cancel: &AtomicBool,
    timeout: Duration,
    lang: Lang,
) -> Result<(bool, Vec<u8>), String> {
    const MAX_REPLY: u64 = 8 * 1024 * 1024;
    let cancelled = tr(lang, "Операция отменена", "Operation cancelled");
    if cancel.load(Ordering::Acquire) {
        return Err(cancelled.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            format!(
                "{} · {e}",
                tr(
                    lang,
                    "Положите warpforge рядом с графическим приложением",
                    "Place warpforge beside the GUI executable"
                )
            )
        })?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let start = Instant::now();

    // Drain both pipes independently so cancellation and deadlines also
    // work when the other process stops reading input or writes a large reply.
    thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(&payload));
        let reader = scope.spawn(move || {
            let mut data = Vec::new();
            stdout.take(MAX_REPLY + 1).read_to_end(&mut data)?;
            io::Result::Ok(data)
        });
        let result = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status.success()),
                Ok(None) => {}
                Err(err) => break Err(err.to_string()),
            }
            if cancel.load(Ordering::Acquire) {
                break Err(cancelled.into());
            }
            if start.elapsed() >= timeout {
                break Err(tr(
                    lang,
                    "Истекло время ожидания warpforge",
                    "Backend timed out",
                )
                .into());
            }
            thread::sleep(Duration::from_millis(30));
        };
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let write_result = writer.join();
        let reply = reader.join();
        let success = result?;
        let io_error = tr(
            lang,
            "Ошибка обмена данными с warpforge",
            "Backend communication failed",
        );
        if success {
            write_result.map_err(|_| io_error)?.map_err(|_| io_error)?;
        }
        let bytes = reply.map_err(|_| io_error)?.map_err(|_| io_error)?;
        if bytes.len() as u64 > MAX_REPLY {
            return Err(tr(
                lang,
                "Слишком большой ответ warpforge",
                "Backend response too large",
            )
            .into());
        }
        Ok((success, bytes))
    })
}

pub struct Api<'a> {
    pub lang: Lang,
    pub cancel: &'a AtomicBool,
}

pub trait Connection {
    fn language(&self) -> Lang;
    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        subcmd: &str,
        req: impl Serialize,
    ) -> Result<T, String>;
}

impl Connection for Api<'_> {
    fn language(&self) -> Lang {
        self.lang
    }
    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        subcmd: &str,
        req: impl Serialize,
    ) -> Result<T, String> {
        let bin = find_backend_bin().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&bin);
        if let Some(dir) = bin.parent() {
            cmd.current_dir(dir);
        }
        cmd.args(["api", subcmd])
            .env("WARPFORGE_LANG", self.lang.code());
        // The env command does not read stdin and can exit before a write.
        let payload = if subcmd == "env" {
            Vec::new()
        } else {
            serde_json::to_vec(&req).map_err(|e| e.to_string())?
        };
        let seconds = match subcmd {
            "scan-endpoints" | "scan-dns" => 900,
            "register" | "smoke" => 90,
            _ => 15,
        };
        let (success, bytes) = run_command(
            &mut cmd,
            payload,
            self.cancel,
            Duration::from_secs(seconds),
            self.lang,
        )?;
        decode_response(success, &bytes, subcmd, self.lang)
    }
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
        let info: EnvInfo =
            serde_json::from_str(raw).expect("EnvInfo must parse with null active_vpn");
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
        let svc: ServiceResult =
            serde_json::from_str(raw).expect("ServiceResult must parse null fields");
        assert!(svc.healthy_ips.is_empty());
        assert!(svc.dead_ips.is_empty());
        assert!(svc.tags.is_empty());
        assert!(svc.nodes.is_empty());
    }

    #[test]
    fn bad_responses_cannot_dump_key_material() {
        for success in [true, false] {
            let err = decode_response::<u32>(success, br#""sensitive-data""#, "render", Lang::En)
                .unwrap_err();
            assert!(!err.contains("sensitive-data"));
        }
    }

    #[test]
    fn cancelling_before_spawn_prevents_execution() {
        let err = run_command(
            &mut Command::new("not-a-program"),
            Vec::new(),
            &AtomicBool::new(true),
            Duration::from_secs(2),
            Lang::En,
        )
        .unwrap_err();
        assert_eq!(err, "Operation cancelled");
    }

    #[test]
    fn sleepy_backend_for_process_tests() {
        if std::env::var_os("WARPFORGE_TEST_SLEEP").is_some() {
            thread::sleep(Duration::from_secs(10));
        }
    }

    #[test]
    fn timeout_and_cancel_reap_unresponsive_backend() {
        for cancel_task in [false, true] {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "backend::tests::sleepy_backend_for_process_tests",
            ])
            .env("WARPFORGE_TEST_SLEEP", "1");
            let cancel = AtomicBool::new(false);
            let start = Instant::now();
            let timeout = Duration::from_millis(if cancel_task { 4000 } else { 120 });
            let err = thread::scope(|scope| {
                if cancel_task {
                    scope.spawn(|| {
                        thread::sleep(Duration::from_millis(120));
                        cancel.store(true, Ordering::Release);
                    });
                }
                run_command(&mut cmd, vec![1; 512_000], &cancel, timeout, Lang::En)
            })
            .unwrap_err();
            assert_eq!(
                err,
                if cancel_task {
                    "Operation cancelled"
                } else {
                    "Backend timed out"
                }
            );
            assert!(start.elapsed() < Duration::from_secs(6));
        }
    }
}
