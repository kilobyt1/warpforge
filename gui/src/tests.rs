use super::*;
use crate::model::{provider_key, provider_target, smoke_status_label, valid_route, SmokeTone};
use backend::SmokeCheck;
use std::fs;
use std::time::{Duration, Instant};

fn finish(app: &mut WarpForgeApp) {
    let start = Instant::now();
    while app.busy.is_some() {
        assert!(start.elapsed() < Duration::from_secs(15), "GUI stayed busy");
        app.poll_results();
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn nil_slices_do_not_discard_providers_or_dns_results() {
    let env: EnvInfo = serde_json::from_str(r#"{
        "active_vpn":null,
        "providers":[{"key":"a","label":"A","static_ips":null,"standard":true}]
    }"#).unwrap();
    assert!(env.active_vpn.is_empty());
    assert_eq!(env.providers.len(), 1);
    let result: ServiceResult = serde_json::from_str(r#"{
        "key":"a","label":"A","category":"Standard","healthy_ips":["1.1.1.1"],
        "dead_ips":null,"tags":null,"total_nodes":1,"web_ms":1,"https_ms":1,
        "stab_ok":1,"stab_total":1,"exit":"-"
    }"#).unwrap();
    assert!(result.dead_ips.is_empty() && result.tags.is_empty());
    assert_eq!(result.healthy_ips, ["1.1.1.1"]);
}

#[test]
fn smoke_accepts_numeric_resolver_and_missing_server() {
    let response: SmokeResponse = serde_json::from_str(
        r#"{"checks":[{"status":"ok","dns_server":4},{"status":"dns_error"}]}"#,
    ).unwrap();
    assert_eq!(response.checks[0].dns_server, 4);
    assert_eq!(response.checks[1].dns_server, 0);
}

#[test]
fn edits_survive_repeated_settings_changes() {
    let mut app = WarpForgeApp::initial();
    app.conf_preview = "# manual edit".into();
    app.preview_edited = true;
    app.invalidate_config();
    app.invalidate_config();
    assert_eq!(app.previous_edit.as_deref(), Some("# manual edit"));
    assert!(!app.preview_edited);
}

#[test]
fn invalid_inputs_stop_before_registration() {
    let ctx = egui::Context::default();
    let mut app = WarpForgeApp::initial();
    app.spawn_scan_dns(ctx.clone());
    assert!(app.is_error && app.busy.is_none());
    app.endpoint = "192.0.2.1:0".into();
    app.spawn_render(ctx.clone(), true);
    assert!(app.busy.is_none());
    app.endpoint = "[2001:db8::1]:443".into();
    app.dns_input = "1.1.1.1, 999.0.0.1".into();
    app.spawn_smoke(ctx.clone());
    assert!(app.busy.is_none());
    app.dns_input = "1.1.1.1, 2001:db8::1".into();
    assert!(!app.valid_dns() && !app.valid_endpoint());
    app.ipv6 = true;
    app.endpoint = "192.0.2.1:443".into();
    assert!(app.valid_dns() && app.valid_endpoint());
    app.out_path = " ".into();
    app.spawn_render(ctx, true);
    assert!(app.busy.is_none());
    assert!(!valid_route("192.0.2.0/33"));
    assert!(valid_route("::/0"));
}

#[test]
fn provider_names_and_addresses() {
    assert_ne!(provider_key("Первый", &[]), provider_key("Второй", &[]));
    assert!(provider_key("ALL", &[]).is_none());
    assert!(provider_target("300.0.0.1").is_none());
    assert!(provider_target("example.org, 1.1.1.1").is_none());
    assert_eq!(provider_target("1.1.1.1, ::1").unwrap().1.len(), 2);
}

#[test]
fn preset_cannot_displace_an_active_scan() {
    let mut app = WarpForgeApp::initial();
    app.busy = Some("scan".into());
    app.spawn_preset(egui::Context::default(), "3.1".into(), "sip".into(), String::new(), true, false);
    assert_eq!(app.busy.as_deref(), Some("scan"));
    assert_eq!(app.obf.version, "2.0");
}

#[test]
fn cancelled_operation_releases_busy_state() {
    let mut app = WarpForgeApp::initial();
    app.spawn_task(egui::Context::default(), "scan", |cancel| {
        while !cancel.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        TaskResult::Smoke(call_api::<(), _>(cancel, "smoke", "en", None))
    });
    app.cancel.store(true, Ordering::Relaxed);
    finish(&mut app);
    assert!(app.is_error && app.status.contains("Cancelled"));
}

#[test]
fn preset_switch_is_committed_only_on_success() {
    if std::env::var_os("WARPFORGE_TEST_DIR").is_none() {
        return;
    }
    let ctx = egui::Context::default();
    let mut app = WarpForgeApp::initial();
    app.conf_preview = "previous config".into();
    app.spawn_preset(ctx.clone(), "3.1".into(), "invalid".into(), String::new(), false, false);
    finish(&mut app);
    assert!(app.is_error);
    assert_eq!(app.obf.version, "2.0");
    assert_eq!(app.conf_preview, "previous config");

    for (version, profile) in [("3.1", "sip"), ("1.5", "quic"), ("3.0", "sip"), ("2.0", "quic")] {
        app.spawn_preset(ctx.clone(), version.into(), profile.into(), String::new(), false, false);
        assert!(app.busy.is_some());
        finish(&mut app);
        assert!(!app.is_error, "{}", app.status);
        assert_eq!(app.obf.version, version);
        assert!(app.valid_awg());
        assert!(app.conf_preview.is_empty());
    }
}

#[test]
fn offline_render_reuses_account_and_saves_exact_edits() {
    if std::env::var_os("WARPFORGE_TEST_DIR").is_none() {
        return;
    }
    let ctx = egui::Context::default();
    let mut app = WarpForgeApp::initial();
    let dir = std::env::temp_dir().join(format!("warpforge-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let cache = dir.join("account.json");
    let conf = dir.join("изменённый.conf");
    let fixture = r#"{"id":"test","token":"test","private_key":"offline",
        "peer_public_key":"peer","ipv4":"192.0.2.1","ipv6":"2001:db8::1"}"#;
    fs::write(&cache, fixture).unwrap();
    app.proxy_url = "http://127.0.0.1:1".into();
    app.account_path = cache.to_str().unwrap().into();
    app.out_path = conf.to_str().unwrap().into();
    app.endpoint = "192.0.2.2:443".into();
    app.ipv6 = true;
    app.spawn_render(ctx.clone(), false);
    finish(&mut app);
    assert!(!app.is_error, "{}", app.status);
    assert!(app.conf_preview.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    assert_eq!(fs::read_to_string(&cache).unwrap(), fixture);
    fs::remove_file(cache).unwrap();
    app.allowed_ips = "192.0.2.0/24".into();
    app.spawn_render(ctx.clone(), false);
    finish(&mut app);
    assert!(!app.is_error, "{}", app.status);
    assert!(app.conf_preview.contains("AllowedIPs = 192.0.2.0/24\n"));
    app.conf_preview.push_str("# manual edit\n");
    app.preview_edited = true;
    let expected = app.conf_preview.clone();
    app.spawn_render(ctx.clone(), true);
    finish(&mut app);
    assert!(!app.is_error, "{}", app.status);
    assert_eq!(fs::read_to_string(&conf).unwrap(), expected);

    // A second save without Overwrite must auto-number to -1 and preserve both files.
    let conf_one = dir.join("изменённый-1.conf");
    app.spawn_render(ctx.clone(), true);
    finish(&mut app);
    assert!(!app.is_error, "{}", app.status);
    assert!(app.status.contains("изменённый-1.conf"), "{}", app.status);
    assert_eq!(fs::read_to_string(&conf).unwrap(), expected);
    assert_eq!(fs::read_to_string(&conf_one).unwrap(), expected);

    // Overwrite enabled updates the original file in place.
    let updated = format!("{expected}# overwritten\n");
    app.conf_preview = updated.clone();
    app.overwrite = true;
    app.spawn_render(ctx, true);
    finish(&mut app);
    assert!(!app.is_error, "{}", app.status);
    assert_eq!(fs::read_to_string(&conf).unwrap(), updated);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smoke_status_labels_classify_http_and_dns_errors() {
    let mk = |status: &str, code: i32, err: &str| SmokeCheck {
        status: status.into(),
        code,
        err: err.into(),
        ..Default::default()
    };

    assert_eq!(smoke_status_label(&mk("ok", 204, ""), Lang::En), ("OK (204)".into(), SmokeTone::Ok));
    assert_eq!(smoke_status_label(&mk("auth_required", 401, ""), Lang::Ru), ("API 401".into(), SmokeTone::Ok));
    assert_eq!(smoke_status_label(&mk("blocked_or_waf", 403, "http 403"), Lang::En), ("Blocked/WAF 403".into(), SmokeTone::Error));
    assert_eq!(smoke_status_label(&mk("rate_limited", 429, ""), Lang::Ru), ("Rate Limit 429".into(), SmokeTone::Warn));
    assert_eq!(smoke_status_label(&mk("dns_error", 0, "nxdomain"), Lang::En), ("DNS err".into(), SmokeTone::Error));
    assert_eq!(smoke_status_label(&mk("no_aaaa", 0, ""), Lang::Ru), ("Нет AAAA".into(), SmokeTone::Warn));
    assert_eq!(smoke_status_label(&mk("no_aaaa", 0, ""), Lang::En), ("No AAAA".into(), SmokeTone::Warn));
    assert_eq!(
        smoke_status_label(&mk("network_error", 0, "i/o timeout"), Lang::Ru),
        ("Таймаут".into(), SmokeTone::Error)
    );
}
