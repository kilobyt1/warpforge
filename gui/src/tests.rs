use super::*;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn ready_app() -> WarpForgeApp {
    let mut app = WarpForgeApp::blank(Lang::En);
    app.ready = true;
    app
}

fn finish(app: &mut WarpForgeApp) {
    let start = Instant::now();
    while app.job.is_some() {
        assert!(start.elapsed() < Duration::from_secs(20), "GUI stayed busy");
        app.poll_results();
        thread::sleep(Duration::from_millis(10));
    }
}

fn preset(version: &str, profile: &str) -> Action {
    Action::Preset {
        version: version.into(),
        profile: profile.into(),
        input: String::new(),
        i1_only: false,
    }
}

fn preview() -> Action {
    Action::Render {
        path: String::new(),
        overwrite: false,
    }
}

#[test]
fn nil_slices_do_not_discard_providers_or_dns_results() {
    let env: EnvInfo = serde_json::from_value(json!({
        "active_vpn":null,
        "providers":[{"key":"a","label":"A","static_ips":null,"standard":true}]
    }))
    .unwrap();
    assert!(env.active_vpn.is_empty());
    assert_eq!(env.providers.len(), 1);
    assert!(env.providers[0].static_ips.is_empty());
    let result: ServiceResult = serde_json::from_value(json!({
        "key":"a","label":"A","category":"Standard","healthy_ips":["192.0.2.1"],
        "dead_ips":null,"tags":null,"nodes":null,"total_nodes":1,"web_ms":1,"https_ms":1,
        "stab_ok":1,"stab_total":1,"exit":"-"
    }))
    .unwrap();
    assert!(result.dead_ips.is_empty() && result.tags.is_empty() && result.nodes.is_empty());
    assert_eq!(result.healthy_ips, ["192.0.2.1"]);
}

#[test]
fn invalid_inputs_stop_before_registration() {
    let ctx = egui::Context::default();
    let mut app = ready_app();
    let dns = |direct| Action::Dns {
        key: "all".into(),
        providers: vec![],
        probes: 1,
        compare: false,
        direct,
    };
    assert!(dns(false).validate(&app.settings, app.lang).is_err());
    assert!(dns(true).validate(&app.settings, app.lang).is_ok());

    app.settings.endpoint = "192.0.2.1:0".into();
    assert!(preview().validate(&app.settings, app.lang).is_err());
    app.settings.endpoint = "192.0.2.1:443".into();
    app.settings.dns_input = "192.0.2.2, 999.0.0.1".into();
    assert!(Action::Smoke.validate(&app.settings, app.lang).is_err());
    app.settings.ipv6 = true;
    app.settings.dns_input = "192.0.2.2; 2001:db8::1 192.0.2.3".into();
    app.settings.allowed_ips = "192.0.2.0/33".into();
    assert!(preview().validate(&app.settings, app.lang).is_err());
    app.settings.allowed_ips = "::/0".into();
    app.settings.endpoint = "[2001:db8::1]:443".into();
    let opts = app.settings.render_options(app.lang).unwrap();
    assert_eq!(opts.endpoint, "[2001:db8::1]:443");
    assert_eq!(opts.dns, ["192.0.2.2", "2001:db8::1", "192.0.2.3"]);
    assert!(Action::Smoke.validate(&app.settings, app.lang).is_err());
    assert!(Action::Quick.validate(&app.settings, app.lang).is_err());
    app.out_path = " ".into();
    app.request_save(&ctx, false);
    assert_eq!(app.tone, Tone::Error);
    assert!(app.job.is_none() && app.account.is_none());
}

#[test]
fn provider_names_and_addresses() {
    let provider = |name, target| model::new_provider(name, target, false, &[], Lang::En);
    let first = provider("Первый", "192.0.2.1").unwrap();
    let second = provider("Второй", "192.0.2.2").unwrap();
    assert_ne!(first.key, second.key);
    assert!(provider("ALL", "192.0.2.1").is_err());
    assert!(model::new_provider("пЕРВЫЙ", "192.0.2.2", true, &[first], Lang::Ru).is_err());
    assert!(provider("DNS", "300.0.0.1").is_err());
    assert!(provider("DNS", "example.org, 192.0.2.1").is_err());
    let pair = provider("DNS", "192.0.2.1, 2001:db8::1").unwrap();
    assert_eq!(pair.static_ips, ["192.0.2.1", "2001:db8::1"]);
}

fn active_scan() -> WarpForgeApp {
    let mut app = ready_app();
    let tx = app.tx.clone();
    app.job = Some(Job {
        cancel: Arc::new(AtomicBool::new(false)),
        worker: thread::spawn(move || {
            // Even if the worker has finished, its result is still pending
            // until the UI processes the next frame.
            let result = Ok(ResultData::Endpoints(Vec::new()));
            let _ = tx.send(Message::Done(Box::new(result)));
        }),
        label: "scan",
        started: Instant::now(),
        cancellable: true,
    });
    app
}

#[test]
fn preset_cannot_displace_an_active_scan() {
    let mut app = active_scan();
    app.start(&egui::Context::default(), preset("3.1", "sip"));
    assert_eq!(app.job.as_ref().unwrap().label, "scan");
    assert_eq!(app.settings.obf.version, "2.0");
}

#[test]
fn cancelled_operation_releases_busy_state() {
    let mut app = active_scan();
    app.job
        .as_ref()
        .unwrap()
        .cancel
        .store(true, Ordering::Release);
    finish(&mut app);
    assert!(app.job.is_none());
    assert_eq!(app.tone, Tone::Info);
    assert_eq!(app.status, "Operation cancelled");
}

#[test]
fn preset_switch_is_committed_only_on_success() {
    if std::env::var_os("WARPFORGE_TEST_DIR").is_none() {
        return;
    }
    let ctx = egui::Context::default();
    let mut app = ready_app();
    app.preview = "previous config".into();
    app.start(&ctx, preset("3.1", "invalid"));
    finish(&mut app);
    assert_eq!(app.tone, Tone::Error);
    assert_eq!(app.settings.obf.version, "2.0");
    assert_eq!(app.preview, "previous config");

    for (version, profile) in [
        ("3.1", "sip"),
        ("1.5", "quic"),
        ("3.0", "sip"),
        ("2.0", "quic"),
    ] {
        let before = app.settings.obf.clone();
        app.start(&ctx, preset(version, profile));
        assert!(app.job.is_some());
        assert_eq!(app.settings.obf, before);
        finish(&mut app);
        assert_ne!(app.tone, Tone::Error, "{}", app.status);
        assert_eq!(app.settings.obf.version, version);
        assert_eq!(app.settings.obf.profile, profile);
        assert!(app.settings.validate_tunnel(app.lang).is_ok());
        assert!(app.preview.is_empty());
    }
}

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("warpforge-test-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let result = fs::remove_dir_all(&self.0);
        if !thread::panicking() {
            result.unwrap();
            assert!(!self.0.exists());
        }
    }
}

#[test]
fn offline_render_reuses_account_and_saves_exact_edits() {
    if std::env::var_os("WARPFORGE_TEST_DIR").is_none() {
        return;
    }
    let dir = TestDir::new();
    let cache = dir.0.join("account.json");
    let conf = dir.0.join("изменённый.conf");
    // Synthetic 32-byte values filled with 0x01 and 0x02, never registered.
    let key = "AQEB".repeat(10) + "AQE=";
    let fixture = json!({
        "id":"test","token":"test","private_key":key,
        "peer_public_key":"AgIC".repeat(10) + "AgI=",
        "ipv4":"192.0.2.1","ipv6":"2001:db8::1"
    })
    .to_string();
    fs::write(&cache, &fixture).unwrap();

    let mut app = ready_app();
    let ctx = egui::Context::default();
    app.settings.proxy_url = "http://127.0.0.1:1".into();
    app.settings.account_path = cache.to_str().unwrap().into();
    app.out_path = conf.to_str().unwrap().into();
    app.settings.endpoint = "192.0.2.2:443".into();
    app.settings.ipv6 = true;
    app.start(&ctx, preview());
    finish(&mut app);
    assert_ne!(app.tone, Tone::Error, "{}", app.status);
    assert!(app.preview.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    assert!(app.account.is_some() && !app.reveal);
    assert!(fs::read_to_string(&cache).unwrap() == fixture);

    // A second render must use the account in memory. An invalid cache makes
    // an accidental reload fail locally, without triggering a registration.
    fs::write(&cache, "{}").unwrap();
    let before = app.settings.clone();
    app.settings.allowed_ips = "192.0.2.0/24".into();
    app.settings.endpoint = "[2001:db8::2]:443".into();
    app.on_settings_changed(&before);
    app.start(&ctx, preview());
    finish(&mut app);
    assert_ne!(app.tone, Tone::Error, "{}", app.status);
    assert!(app.preview.contains("AllowedIPs = 192.0.2.0/24\n"));
    assert!(app.preview.contains("Endpoint = [2001:db8::2]:443\n"));

    // Saving edits must not need a registration, an account reload or a render.
    app.account = None;
    app.preview
        .push_str("# ручная правка\r\n# no final newline");
    app.preview_edited = true;
    app.preview_dirty = true;
    let expected = app.preview.clone();
    assert!(expected.contains(&key));
    assert!(!model::mask_private_keys(&expected).contains(&key));
    app.request_save(&ctx, false);
    finish(&mut app);
    assert_eq!(app.tone, Tone::Good, "{}", app.status);
    assert!(fs::read_to_string(&conf).unwrap() == expected);
    assert!(!app.preview_dirty && !app.reveal);

    let copy = dir.0.join("second.conf");
    app.out_path = copy.to_str().unwrap().into();
    app.request_save(&ctx, false);
    finish(&mut app);
    assert!(fs::read_to_string(&copy).unwrap() == expected);

    app.preview.push_str("\n# second edit\n");
    app.preview_edited = true;
    app.preview_dirty = true;
    app.request_save(&ctx, false);
    assert!(matches!(app.confirmation, Some(Confirmation::Overwrite)));
    assert!(app.job.is_none() && app.preview_dirty);
    assert!(fs::read_to_string(&copy).unwrap() == expected);
    app.confirm(&ctx, Confirmation::Overwrite);
    finish(&mut app);
    assert_eq!(app.tone, Tone::Good, "{}", app.status);
    assert!(fs::read_to_string(&copy).unwrap() == format!("{expected}\n# second edit\n"));
    assert!(fs::read_to_string(&conf).unwrap() == expected);

    // A rejected replacement must leave both the file and the edit intact.
    let invalid = expected.replace(&key, "not-a-key");
    app.preview = invalid.clone();
    app.preview_dirty = true;
    app.out_path = conf.to_str().unwrap().into();
    app.request_save(&ctx, true);
    finish(&mut app);
    assert_eq!(app.tone, Tone::Error);
    assert!(app.preview_dirty && app.preview == invalid);
    assert!(fs::read_to_string(&conf).unwrap() == expected);
    assert_eq!(fs::read_to_string(&cache).unwrap(), "{}");
}

#[test]
fn unsafe_edits_cannot_replace_the_original_or_account() {
    let dir = TestDir::new();
    let cache = dir.0.join("account.json");
    let conf = dir.0.join("profile.conf");
    fs::write(&cache, "account").unwrap();
    fs::write(&conf, "original").unwrap();
    let mut app = ready_app();
    let ctx = egui::Context::default();
    app.settings.account_path = cache.to_str().unwrap().into();
    app.settings.endpoint = "192.0.2.2:443".into();
    app.preview_edited = true;
    app.preview_dirty = true;
    for (path, text) in [
        (&cache, "[Interface]\n# edited\n"),
        (&conf, " \n\t"),
        (&conf, "[Interface]\nPrivateKey = ********\n"),
    ] {
        app.preview = text.into();
        app.out_path = path.to_str().unwrap().into();
        app.tone = Tone::Info;
        app.request_save(&ctx, true);
        assert!(app.job.is_none());
        assert_eq!(app.tone, Tone::Error);
        assert!(app.preview_dirty && app.preview == text);
        assert_eq!(fs::read_to_string(&cache).unwrap(), "account");
        assert_eq!(fs::read_to_string(&conf).unwrap(), "original");
    }
}
