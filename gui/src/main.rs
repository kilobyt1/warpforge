#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod backend;
mod fonts;
mod i18n;
mod model;
mod report;
mod ui;

#[cfg(test)]
#[path = "tests.rs"]
mod upstream_tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use backend::{
    Account, Api, EndpointResult, EnvInfo, Obfuscation, ProviderInfo, RouteInfo, ServiceResult,
    SmokeResponse,
};
use eframe::egui;
use i18n::{tr, Lang};
use model::{http_outcome, Settings, Tone};
use serde::Deserialize;
use serde_json::json;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Endpoints,
    Dns,
    Smoke,
    Preview,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Confirmation {
    Overwrite,
    DiscardEdits,
    ExitWithEdits,
    Rotate,
    NewAccount,
    RemoveProvider,
}

enum Action {
    Startup,
    Account {
        fresh: bool,
        rotate: bool,
    },
    Preset {
        version: String,
        profile: String,
        input: String,
        i1_only: bool,
    },
    SaveProviders(Vec<ProviderInfo>, String),
    Endpoints {
        sample: i32,
        workers: i32,
        all_ports: bool,
    },
    Dns {
        key: String,
        providers: Vec<ProviderInfo>,
        probes: i32,
        compare: bool,
        direct: bool,
    },
    Smoke,
    Quick,
    Current,
    Diagnose {
        path: String,
    },
    Render {
        path: String,
        overwrite: bool,
    },
    SavePreview {
        path: String,
        overwrite: bool,
        conf: String,
    },
}

enum ResultData {
    Startup(EnvInfo, Obfuscation),
    Account,
    Preset(Obfuscation, bool),
    Providers(Vec<ProviderInfo>, String),
    Endpoints(Vec<EndpointResult>),
    Dns(Vec<ServiceResult>),
    Smoke(Result<SmokeResponse, String>),
    Current(RouteInfo),
    Diagnose { path: String, report: String },
    Render(String, String),
    PreviewSaved(String),
}

enum Message {
    Account(Account),
    Baseline(RouteInfo),
    Phase(&'static str),
    Done(Box<Result<ResultData, String>>),
}

struct Job {
    cancel: Arc<AtomicBool>,
    worker: thread::JoinHandle<()>,
    label: &'static str,
    started: Instant,
    cancellable: bool,
}

impl Action {
    fn title(&self, lang: Lang) -> &'static str {
        match self {
            Self::Startup => tr(lang, "Читаю локальные настройки", "Reading local settings"),
            Self::Account { .. } => tr(lang, "Подключаю аккаунт WARP", "Setting up WARP account"),
            Self::Preset { .. } => tr(lang, "Применяю настройки", "Applying settings"),
            Self::SaveProviders(..) => tr(lang, "Сохраняю список DNS", "Saving DNS providers"),
            Self::Endpoints { .. } => tr(lang, "Проверяю серверы WARP", "Checking WARP endpoints"),
            Self::Dns { .. } => tr(lang, "Проверяю DNS", "Checking DNS servers"),
            Self::Current | Self::Quick => tr(
                lang,
                "Проверяю текущую сеть",
                "Checking the current network",
            ),
            Self::Smoke => tr(
                lang,
                "Проверяю доступность сервисов",
                "Checking service connectivity",
            ),
            Self::Diagnose { .. } => {
                tr(lang, "Читаю журнал Antigravity", "Reading Antigravity log")
            }
            Self::Render { .. } => tr(lang, "Готовлю конфигурацию", "Preparing configuration"),
            Self::SavePreview { .. } => tr(lang, "Сохраняю правки", "Saving edits"),
        }
    }

    fn validate(&self, settings: &Settings, lang: Lang) -> Result<(), &'static str> {
        match self {
            Self::Endpoints { .. } => settings.validate_tunnel(lang)?,
            Self::Dns { direct: true, .. } if settings.endpoint.trim().is_empty() => {}
            Self::Dns { direct, .. } => {
                settings.validate_tunnel(lang)?;
                if *direct || !settings.valid_endpoint() {
                    return Err(tr(
                        lang,
                        "Укажите IPv4 и порт сервера или явно выберите проверку через текущую сеть.",
                        "Enter an IPv4 endpoint and port or explicitly select the current connection.",
                    ));
                }
            }
            Self::Quick | Self::Smoke => {
                settings.connection_options(lang, matches!(self, Self::Quick))?;
            }
            Self::Render { .. } => {
                settings.render_options(lang)?;
            }
            Self::SavePreview { conf, .. } => model::validate_preview(conf, lang)?,
            Self::Diagnose { path } if path.trim().is_empty() => {
                return Err(tr(
                    lang,
                    "Укажите путь к журналу.",
                    "Enter a log file path.",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    fn run(
        self,
        api: impl backend::Connection,
        s: Settings,
        cached: Option<Account>,
        tx: &mpsc::Sender<Message>,
    ) -> Result<ResultData, String> {
        let lang = api.language();
        self.validate(&s, lang)?;
        let register = |fresh: bool, rotate: bool| -> Result<Account, String> {
            let acct: Account = api.call(
                "register",
                json!({
                    "account_path":s.account_path.trim(),"fresh":fresh, "rotate":rotate,
                    "proxy":s.proxy_url.trim(), "bypass_mark":s.mark()
                }),
            )?;
            // Keep a successful implicit registration even if the network
            // operation after it fails. This also covers a disabled disk cache.
            let _ = tx.send(Message::Account(acct.clone()));
            Ok(acct)
        };
        let account = || match cached {
            Some(acct) => Ok(acct),
            None => register(false, false),
        };
        match self {
            Action::Startup => {
                let info = api.call("env", json!({}))?;
                let obf = api.call("preset", json!({"version":"2.0","i1_profile":"quic"}))?;
                Ok(ResultData::Startup(info, obf))
            }
            Action::Account { fresh, rotate } => {
                register(fresh, rotate)?;
                Ok(ResultData::Account)
            }
            Action::Preset {
                version,
                profile,
                input,
                i1_only,
            } => {
                let randomize = !i1_only && matches!(version.as_str(), "3.0" | "3.1");
                let obf = api.call("preset",json!({
                    "version":version,"i1_profile":profile, "i1_input":input,"randomize_awg30":randomize
                }))?;
                Ok(ResultData::Preset(obf, i1_only))
            }
            Action::SaveProviders(providers, key) => {
                #[derive(Deserialize)]
                struct Resp {
                    saved: usize,
                }
                let response: Resp = api.call(
                    "save-providers",
                    json!({
                        "path":"dns-providers.json","providers":providers
                    }),
                )?;
                if response.saved != providers.len() {
                    return Err(tr(
                        lang,
                        "Сохранены не все DNS.",
                        "Some DNS entries were not saved.",
                    )
                    .into());
                }
                Ok(ResultData::Providers(providers, key))
            }
            Action::Endpoints {
                sample,
                workers,
                all_ports,
            } => {
                #[derive(Deserialize)]
                struct Resp {
                    #[serde(deserialize_with = "backend::de_null_default")]
                    endpoints: Vec<EndpointResult>,
                }
                let response: Resp = api.call("scan-endpoints",json!({
                    "account":account()?, "obfuscation":s.obf, "sample":sample, "workers":workers,
                    "all_ports":all_ports, "bypass_mark":s.mark(), "mtu":s.mtu, "ipv6":s.ipv6
                }))?;
                Ok(ResultData::Endpoints(response.endpoints))
            }
            Action::Dns {
                key,
                providers,
                probes,
                compare,
                direct,
            } => {
                #[derive(Deserialize)]
                struct Resp {
                    #[serde(deserialize_with = "backend::de_null_default")]
                    services: Vec<ServiceResult>,
                }
                let keys = if key.is_empty() {
                    // Catalog keys are never empty. An empty selection means
                    // explicitly standard providers only, never the whole grid.
                    let group: Vec<_> = providers
                        .iter()
                        .filter(|p| p.standard)
                        .map(|p| p.key.clone())
                        .collect();
                    if group.is_empty() {
                        return Err(tr(
                            lang,
                            "В каталоге нет обычных DNS.",
                            "No standard DNS providers in the catalog.",
                        )
                        .into());
                    }
                    group
                } else if key == "all" {
                    vec![]
                } else {
                    vec![key]
                };
                let acct = if direct {
                    Account::default()
                } else {
                    account()?
                };
                let response: Resp = api.call(
                    "scan-dns",
                    json!({
                        "account":acct,"obfuscation":s.obf,"endpoint":s.endpoint.trim(),
                        "service_keys":keys, "providers":providers,"probes":probes,
                        "compare_direct":!direct && compare, "bypass_mark":s.mark(), "mtu":s.mtu, "ipv6":s.ipv6
                    }),
                )?;
                Ok(ResultData::Dns(response.services))
            }
            Action::Current => Ok(ResultData::Current(
                api.call("route", json!({"resolve_endpoint":false}))?,
            )),
            Action::Smoke | Action::Quick => {
                let quick = matches!(self, Action::Quick);
                let mut opts = s.connection_options(lang, quick)?;
                if quick {
                    let route: RouteInfo = api.call(
                        "route",
                        json!({"resolve_endpoint":opts.endpoint.is_empty()}),
                    )?;
                    if opts.endpoint.is_empty() {
                        if route.endpoint.is_empty() {
                            return Err(tr(
                                lang,
                                "Не удалось выбрать стандартный сервер.",
                                "The default endpoint was unavailable.",
                            )
                            .into());
                        }
                        opts.endpoint = route.endpoint.clone();
                    }
                    let _ = tx.send(Message::Baseline(route));
                }
                let _ = tx.send(Message::Phase(tr(
                    lang,
                    "Подготавливаю ключи WARP",
                    "Preparing WARP keys",
                )));
                let acct = account()?;
                let _ = tx.send(Message::Phase(tr(
                    lang,
                    "Проверяю туннель, DNS и HTTPS",
                    "Checking the tunnel, DNS and HTTPS",
                )));
                Ok(ResultData::Smoke(api.call(
                    "smoke",
                    json!({
                        "account":acct,"obfuscation":s.obf, "endpoint":opts.endpoint,
                        "dns":opts.dns,"mtu":opts.mtu,"ipv6":opts.ipv6,"bypass_mark":s.mark()
                    }),
                )))
            }
            Action::Diagnose { path } => {
                #[derive(Deserialize)]
                struct Resp {
                    report: String,
                }
                let response: Resp = api.call("diagnose", json!({"path": path.trim()}))?;
                if response.report.trim().is_empty() {
                    return Err(tr(lang, "Отчёт пуст.", "Empty diagnostic report.").into());
                }
                Ok(ResultData::Diagnose {
                    path,
                    report: response.report,
                })
            }
            Action::Render { path, overwrite } => {
                #[derive(Deserialize)]
                struct Resp {
                    conf: String,
                }
                let opts = s.render_options(lang)?;
                let response: Resp = api.call(
                    "render",
                    json!({
                        "account":account()?,"obfuscation":s.obf,"options":opts,
                        "out_path":path, "overwrite":overwrite, "account_path":s.account_path.trim()
                    }),
                )?;
                if response.conf.trim().is_empty() {
                    return Err(tr(lang, "Пустая конфигурация.", "Empty configuration.").into());
                }
                Ok(ResultData::Render(response.conf, path))
            }
            Action::SavePreview {
                path,
                overwrite,
                conf,
            } => {
                #[derive(Deserialize)]
                struct Resp {
                    ok: bool,
                }
                // This path never registers an account or re-renders the input.
                let response: Resp = api.call(
                    "save-preview",
                    json!({
                        "path":path, "account_path":s.account_path.trim(),
                        "providers_path":"dns-providers.json", "overwrite":overwrite,
                        "conf":conf
                    }),
                )?;
                if !response.ok {
                    return Err(tr(
                        lang,
                        "Не удалось сохранить правки.",
                        "Could not save edits.",
                    )
                    .into());
                }
                Ok(ResultData::PreviewSaved(path))
            }
        }
    }
}

struct WarpForgeApp {
    rx: Receiver<Message>,
    tx: mpsc::Sender<Message>,
    lang: Lang,
    job: Option<Job>,
    ready: bool,
    tone: Tone,
    status: String,
    confirmation: Option<Confirmation>,
    active_vpn: Vec<String>,
    can_bypass_mark: bool,
    providers: Vec<ProviderInfo>,
    account: Option<Account>,
    settings: Settings,
    i1_input: String,
    profile_input: String,
    selected_service: String,
    new_dns_label: String,
    new_dns_target: String,
    new_dns_standard: bool,
    out_path: String,
    sample: i32,
    workers: i32,
    all_ports: bool,
    dns_probes: i32,
    compare_direct: bool,
    direct_dns: bool,
    tab: Tab,
    endpoints: Vec<EndpointResult>,
    services: Vec<ServiceResult>,
    smoke: Option<SmokeResponse>,
    recent: report::RecentChecks,
    baseline: Option<RouteInfo>,
    testing_connection: bool,
    check_error: String,
    log_path: String,
    log_report: String,
    preview: String,
    // An edited file remains authoritative after a save, including Save As.
    // Only unsaved edits block changes to the underlying form.
    preview_edited: bool,
    preview_dirty: bool,
    preview_generation: u64,
    reveal: bool,
}

impl WarpForgeApp {
    fn blank(lang: Lang) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            lang,
            job: None,
            ready: false,
            tone: Tone::Info,
            status: String::new(),
            confirmation: None,
            active_vpn: Vec::new(),
            can_bypass_mark: false,
            providers: Vec::new(),
            account: None,
            settings: Settings::default(),
            i1_input: String::new(),
            profile_input: "quic".into(),
            selected_service: String::new(),
            new_dns_label: String::new(),
            new_dns_target: String::new(),
            new_dns_standard: false,
            out_path: "awg-warp.conf".into(),
            sample: 4,
            workers: 16,
            all_ports: false,
            dns_probes: 3,
            compare_direct: false,
            direct_dns: false,
            tab: Tab::Endpoints,
            endpoints: Vec::new(),
            services: Vec::new(),
            smoke: None,
            recent: report::RecentChecks::default(),
            baseline: None,
            testing_connection: false,
            check_error: String::new(),
            log_path: String::new(),
            log_report: String::new(),
            preview: String::new(),
            preview_edited: false,
            preview_dirty: false,
            preview_generation: 0,
            reveal: false,
        }
    }

    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        fonts::install_cyrillic_fonts(&cc.egui_ctx);
        ui::install_style(&cc.egui_ctx);
        let mut app = Self::blank(Lang::detect());
        app.start(&cc.egui_ctx, Action::Startup);
        app
    }

    fn notify(&mut self, tone: Tone, text: impl Into<String>) {
        self.tone = tone;
        self.status = text.into();
    }

    fn reset_preview(&mut self) {
        self.preview.clear();
        self.preview_edited = false;
        self.preview_dirty = false;
        // Isolate the editor's undo history for each configuration.
        self.preview_generation = self.preview_generation.wrapping_add(1);
        self.reveal = false;
    }

    fn reset_network_results(&mut self) {
        self.recent.clear();
        if !self.testing_connection {
            self.baseline = None;
            self.check_error.clear();
        }
        self.endpoints.clear();
        self.services.clear();
        self.smoke = None;
        self.reset_preview();
    }

    fn on_settings_changed(&mut self, before: &Settings) {
        if self.settings == *before {
            return;
        }
        // Even a pending input event from a previously focused control must
        // not let settings invalidate the currently edited configuration.
        if self.preview_dirty {
            self.settings.clone_from(before);
            return;
        }
        self.confirmation = None;
        self.check_error.clear();
        self.recent.clear();
        self.baseline = None;
        if self.settings.account_path != before.account_path {
            self.account = None;
        }
        if self.settings.network_changed(before) {
            self.reset_network_results();
        }
        if self.settings.endpoint != before.endpoint {
            self.direct_dns = false;
            self.compare_direct = false;
            self.services.clear();
        }
        self.smoke = None;
        self.reset_preview();
        self.notify(
            Tone::Info,
            tr(self.lang, "Параметры изменены", "Settings changed"),
        );
    }

    fn start(&mut self, ctx: &egui::Context, action: Action) {
        if self.job.is_some() || (!self.ready && !matches!(action, Action::Startup)) {
            return;
        }
        if self.preview_dirty && !matches!(action, Action::SavePreview { .. }) {
            self.notify(
                Tone::Warning,
                tr(
                    self.lang,
                    "Сначала сохраните или отмените правки конфигурации.",
                    "Save or discard your configuration edits first.",
                ),
            );
            return;
        }
        if let Err(e) = action.validate(&self.settings, self.lang) {
            self.notify(Tone::Error, e);
            return;
        }
        let label = action.title(self.lang);
        self.confirmation = None;
        let cancellable = matches!(
            action,
            Action::Endpoints { .. }
                | Action::Dns { .. }
                | Action::Smoke
                | Action::Quick
                | Action::Current
                | Action::Diagnose { .. }
        );
        self.testing_connection = matches!(action, Action::Current | Action::Smoke | Action::Quick);
        self.reveal = false;
        match &action {
            Action::Endpoints { .. } => {
                self.tab = Tab::Endpoints;
                self.endpoints.clear();
            }
            Action::Dns { .. } => {
                self.tab = Tab::Dns;
                self.services.clear();
            }
            Action::Smoke | Action::Quick | Action::Current => {
                if matches!(action, Action::Current) {
                    self.recent.clear();
                }
                self.tab = Tab::Smoke;
                self.smoke = None;
                self.baseline = None;
                self.check_error.clear();
            }
            Action::Diagnose { .. } => {
                self.tab = Tab::Smoke;
                self.log_report.clear();
            }
            Action::Render { .. } => {
                self.tab = Tab::Preview;
            }
            Action::Account { rotate: true, .. } | Action::Account { fresh: true, .. } => {
                self.account = None;
                self.reset_network_results();
            }
            _ => {}
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let lang = self.lang;
        let settings = self.settings.clone();
        let account = self.account.clone();
        let result = thread::Builder::new()
            .name("warpforge-api".into())
            .spawn(move || {
                let api = Api {
                    lang,
                    cancel: &flag,
                };
                let result = std::panic::catch_unwind(|| action.run(api, settings, account, &tx))
                    .unwrap_or_else(|_| {
                        Err(tr(lang, "Сбой фоновой задачи.", "Background task failed.").into())
                    });
                let _ = tx.send(Message::Done(Box::new(result)));
                ctx.request_repaint();
            });
        match result {
            Ok(worker) => {
                self.job = Some(Job {
                    cancel,
                    worker,
                    label,
                    started: Instant::now(),
                    cancellable,
                })
            }
            Err(err) => {
                if self.testing_connection {
                    self.testing_connection = false;
                    self.check_error = err.to_string();
                }
                self.notify(Tone::Error, err.to_string())
            }
        }
    }

    fn poll_results(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Message::Phase(label) => {
                    if let Some(job) = self.job.as_mut() {
                        job.label = label;
                    }
                }
                Message::Baseline(route) => {
                    if self
                        .job
                        .as_ref()
                        .is_some_and(|job| job.cancel.load(Ordering::Acquire))
                    {
                        continue;
                    }
                    self.baseline = Some(route);
                }
                Message::Account(acct) => {
                    if self.account.as_ref() != Some(&acct) {
                        self.reset_network_results();
                        self.account = Some(acct);
                    }
                }
                Message::Done(result) => {
                    let checking = std::mem::take(&mut self.testing_connection);
                    let cancelled = self
                        .job
                        .take()
                        .is_some_and(|job| job.cancel.load(Ordering::Acquire));
                    if cancelled {
                        if checking {
                            self.baseline = None;
                        }
                        self.notify(
                            Tone::Info,
                            tr(self.lang, "Операция отменена", "Operation cancelled"),
                        );
                        continue;
                    }
                    match *result {
                        Ok(data) => self.apply(data),
                        Err(err) => {
                            if checking {
                                self.check_error = err.clone();
                            }
                            self.notify(Tone::Error, err)
                        }
                    }
                }
            }
        }
    }

    fn apply(&mut self, data: ResultData) {
        let lang = self.lang;
        match data {
            ResultData::Startup(info, obf) => {
                self.active_vpn = info.active_vpn;
                self.can_bypass_mark = info.can_bypass_mark;
                self.providers = info.providers;
                self.selected_service.clear();
                self.profile_input = obf.profile.clone();
                self.settings.obf = obf;
                self.ready = true;
                self.notify(
                    Tone::Info,
                    tr(
                        lang,
                        "Готово к работе. Сетевые проверки запускаются вручную.",
                        "Ready. Network checks only run on request.",
                    ),
                );
            }
            ResultData::Account => {
                self.notify(
                    Tone::Good,
                    tr(lang, "Аккаунт WARP готов", "WARP account ready"),
                );
            }
            ResultData::Preset(obf, i1_only) => {
                self.profile_input = obf.profile.clone();
                if i1_only {
                    self.settings.obf.profile = obf.profile;
                    self.settings.obf.i1 = obf.i1;
                    self.settings.obf.i2 = obf.i2;
                } else {
                    self.settings.obf = obf;
                    self.i1_input.clear();
                }
                self.reset_network_results();
                self.notify(
                    Tone::Info,
                    tr(
                        lang,
                        "Настройки профиля применены",
                        "Profile settings applied",
                    ),
                );
            }
            ResultData::Providers(list, key) => {
                self.services.clear();
                self.providers = list;
                self.selected_service = key;
                self.new_dns_label.clear();
                self.new_dns_target.clear();
                self.notify(
                    Tone::Good,
                    tr(lang, "Список DNS сохранён", "DNS providers saved"),
                );
            }
            ResultData::Endpoints(list) => {
                if list.is_empty() {
                    self.notify(Tone::Warning,tr(lang,"Нет доступных серверов. Проверьте сеть или введите адрес вручную.",
                        "No endpoints responded. Check the network or enter an endpoint manually."));
                } else {
                    if self.settings.endpoint.trim().is_empty() {
                        self.settings.endpoint = list[0].endpoint.clone();
                        self.recent.clear();
                        self.services.clear();
                        self.smoke = None;
                        self.baseline = None;
                        self.check_error.clear();
                        self.reset_preview();
                    }
                    self.notify(
                        Tone::Good,
                        format!(
                            "{} · {}",
                            tr(lang, "Доступные серверы", "Available endpoints"),
                            list.len()
                        ),
                    );
                }
                self.endpoints = list;
            }
            ResultData::Dns(list) => {
                let available = list.iter().filter(|s| !s.healthy_ips.is_empty()).count();
                self.notify(
                    if available == 0 {
                        Tone::Warning
                    } else {
                        Tone::Info
                    },
                    format!(
                        "{} · {available}/{}",
                        tr(
                            lang,
                            "Провайдеры с доступными DNS",
                            "Providers with reachable DNS"
                        ),
                        list.len()
                    ),
                );
                self.services = list;
            }
            ResultData::Current(route) => {
                self.notify(
                    if route.available {
                        Tone::Info
                    } else {
                        Tone::Warning
                    },
                    if route.available {
                        tr(lang, "Текущая сеть проверена", "Current network checked")
                    } else {
                        tr(
                            lang,
                            "Cloudflare Trace не ответил",
                            "Cloudflare Trace unavailable",
                        )
                    },
                );
                self.baseline = Some(route);
            }
            ResultData::Smoke(Err(err)) => {
                // Automatic selection can yield a different address next time.
                // Start the window once we have a fixed endpoint to compare.
                if self.settings.valid_endpoint() {
                    self.recent.record(None);
                }
                self.smoke = None;
                self.check_error = err.clone();
                self.notify(Tone::Error, err);
            }
            ResultData::Smoke(Ok(response)) => {
                if self.settings.endpoint.trim().is_empty() {
                    if let Some(route) = &self.baseline {
                        self.settings.endpoint = route.endpoint.clone();
                        self.services.clear();
                        self.reset_preview();
                    }
                }
                self.recent.record(Some(&response));
                let n = response.checks.len();
                let ok = response
                    .checks
                    .iter()
                    .filter(|c| http_outcome(c, lang).0 == Tone::Good)
                    .count();
                self.notify(
                    if report::healthy(&response) {
                        Tone::Good
                    } else {
                        Tone::Warning
                    },
                    format!(
                        "{} · HTTP 2xx {ok}/{n}",
                        tr(lang, "Проверка завершена", "Checks complete")
                    ),
                );
                self.smoke = Some(response);
            }
            ResultData::Diagnose { path, report } => {
                if self.log_path == path {
                    self.log_report = report;
                    self.notify(
                        Tone::Info,
                        tr(lang, "Журнал разобран", "Log analysis complete"),
                    );
                }
            }
            ResultData::Render(conf, path) => {
                self.reset_preview();
                self.preview = conf;
                if path.is_empty() {
                    self.notify(
                        Tone::Info,
                        tr(lang, "Предпросмотр обновлён", "Preview updated"),
                    );
                } else {
                    self.saved(&path);
                }
            }
            ResultData::PreviewSaved(path) => {
                self.preview_dirty = false;
                self.reveal = false;
                self.saved(&path);
            }
        }
    }

    fn saved(&mut self, path: &str) {
        self.notify(
            Tone::Good,
            format!(
                "{} · {}",
                tr(self.lang, "Файл сохранён", "Saved"),
                backend::resolve_path(path).display()
            ),
        );
    }

    fn request_save(&mut self, ctx: &egui::Context, overwrite: bool) {
        let path = self.out_path.trim().to_owned();
        if path.is_empty() {
            self.notify(
                Tone::Error,
                tr(
                    self.lang,
                    "Введите имя файла для сохранения.",
                    "Enter an output file name.",
                ),
            );
            return;
        }
        let output = backend::resolve_path(&path);
        if output.is_dir()
            || output.file_name().is_none()
            || output == backend::resolve_path("dns-providers.json")
            || output == backend::resolve_path(&self.settings.account_path)
        {
            self.notify(
                Tone::Error,
                tr(
                    self.lang,
                    "Выберите отдельный файл для конфигурации.",
                    "Choose a separate output file.",
                ),
            );
            return;
        }
        if self.preview_edited {
            if let Err(e) = model::validate_preview(&self.preview, self.lang) {
                self.notify(Tone::Error, e);
                return;
            }
        }
        if !overwrite && output.exists() {
            self.reveal = false;
            self.confirmation = Some(Confirmation::Overwrite);
        } else if self.preview_edited {
            self.start(
                ctx,
                Action::SavePreview {
                    path,
                    overwrite,
                    conf: self.preview.clone(),
                },
            );
        } else {
            self.start(ctx, Action::Render { path, overwrite });
        }
    }

    fn confirm(&mut self, ctx: &egui::Context, choice: Confirmation) {
        self.confirmation = None;
        match choice {
            Confirmation::Overwrite => self.request_save(ctx, true),
            Confirmation::DiscardEdits => {
                self.reset_preview();
                self.notify(
                    Tone::Info,
                    tr(self.lang, "Правки отменены", "Edits discarded"),
                );
            }
            Confirmation::ExitWithEdits => {
                self.reset_preview();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Confirmation::Rotate => self.start(
                ctx,
                Action::Account {
                    fresh: false,
                    rotate: true,
                },
            ),
            Confirmation::NewAccount => self.start(
                ctx,
                Action::Account {
                    fresh: true,
                    rotate: false,
                },
            ),
            Confirmation::RemoveProvider => {
                let mut providers = self.providers.clone();
                if providers.len() <= 1 {
                    return;
                }
                let Some(index) = providers
                    .iter()
                    .position(|p| p.key == self.selected_service)
                else {
                    return;
                };
                providers.remove(index);
                self.start(ctx, Action::SaveProviders(providers, String::new()));
            }
        }
    }
}

impl Drop for WarpForgeApp {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            // Never interrupt a key rotation between the server's reply and
            // saving the replacement key. Backend calls have bounded timeouts.
            if job.cancellable {
                job.cancel.store(true, Ordering::Release);
            }
            let _ = job.worker.join();
        }
    }
}

impl eframe::App for WarpForgeApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_results();
        if !ctx.input(|i| i.focused) {
            self.reveal = false;
        }
        if self.preview_dirty && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.reveal = false;
            if self.job.is_none() {
                self.confirmation = Some(Confirmation::ExitWithEdits);
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

fn fit_main_window(viewport: egui::ViewportBuilder) -> egui::ViewportBuilder {
    // eframe centers the client area using the full monitor. A shallow margin
    // leaves the status bar behind the Windows taskbar. Let the OS fit the
    // work area on small screens, without entering fullscreen.
    if viewport.position.is_some_and(|p| p.y < 84.0 || p.x < 10.0) {
        viewport.with_maximized(true)
    } else {
        viewport
    }
}

fn main() -> eframe::Result<()> {
    let lang = Lang::detect();
    let title = tr(
        lang,
        "WarpForge · Конфигурация WARP",
        "WarpForge · WARP configuration",
    );
    let options = eframe::NativeOptions {
        centered: true,
        window_builder: Some(Box::new(fit_main_window)),
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1150.0, 780.0])
            .with_min_inner_size([830.0, 540.0])
            .with_title(title),
        ..Default::default()
    };
    eframe::run_native(
        "warpforge-gui",
        options,
        Box::new(|cc| Ok(Box::new(WarpForgeApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_window_fits_short_monitors_and_respects_large_desktops() {
        let viewport = egui::ViewportBuilder::default().with_inner_size([1150.0, 780.0]);
        for origin in [[193.0, 42.0], [0.0, 160.0], [45.0, 0.0]] {
            let fitted = fit_main_window(viewport.clone().with_position(origin));
            assert_eq!(fitted.maximized, Some(true));
            assert_ne!(fitted.fullscreen, Some(true));
        }
        let desktop = fit_main_window(viewport.clone().with_position([385.0, 150.0]));
        assert_ne!(desktop.maximized, Some(true));
        assert_eq!(desktop.inner_size, viewport.inner_size);
        assert_ne!(fit_main_window(viewport).maximized, Some(true));
    }

    // The test transport rejects unplanned actions. No network or files.
    struct Simulated<'a> {
        calls: &'a std::cell::RefCell<Vec<String>>,
        missing_endpoint: bool,
    }
    impl backend::Connection for Simulated<'_> {
        fn language(&self) -> Lang {
            Lang::En
        }
        fn call<T: for<'de> Deserialize<'de>>(
            &self,
            subcmd: &str,
            req: impl serde::Serialize,
        ) -> Result<T, String> {
            let req = serde_json::to_value(req).unwrap();
            self.calls.borrow_mut().push(subcmd.to_owned());
            let response = match subcmd {
                "route" => {
                    let resolve = req["resolve_endpoint"].as_bool().unwrap();
                    json!({"available":true,"loc":"ZZ","colo":"ABC","warp":"off","trace_ms":100,
                    "endpoint":if resolve&&!self.missing_endpoint{"192.0.2.2:2408"}else{""}})
                }
                "register" => {
                    assert_eq!(req["fresh"], false);
                    assert_eq!(req["rotate"], false);
                    json!({"id":"test","token":"fake","private_key":"test-key","peer_public_key":"test-peer","ipv4":"192.0.2.1"})
                }
                "smoke" => {
                    assert_eq!(req["endpoint"], "192.0.2.2:2408");
                    assert_eq!(req["account"]["id"], "test");
                    json!({"meta":{"exit_ip":"192.0.2.3","loc":"ZZ","colo":"ABC","warp":"on","trace_ms":140,"connect_ms":420},
                          "checks":[{"target":"Gemini","code":200,"status":"ok","rtt_ms":360,"dns_server":2,"dns_ms":1800,"dns_attempts":2},
                                    {"target":"Antigravity API","code":401,"status":"auth_required","rtt_ms":300}]})
                }
                "scan-dns" => {
                    assert_eq!(req["service_keys"], json!(["one", "two"]));
                    assert_eq!(req["endpoint"], "");
                    json!({"services":[]})
                }
                other => panic!("unexpected action: {other}"),
            };
            serde_json::from_value(response).map_err(|e| e.to_string())
        }
    }

    #[test]
    fn quick_check_is_explicit_and_never_resets_a_valid_account() {
        let calls = std::cell::RefCell::new(Vec::new());
        let mut app = WarpForgeApp::blank(Lang::En);
        assert!(Action::Quick.validate(&app.settings, Lang::En).is_ok());
        let run = |app: &mut WarpForgeApp, action: Action| {
            app.testing_connection = true;
            let response = action.run(
                Simulated {
                    calls: &calls,
                    missing_endpoint: false,
                },
                app.settings.clone(),
                app.account.clone(),
                &app.tx,
            );
            app.tx.send(Message::Done(Box::new(response))).unwrap();
            app.poll_results();
        };
        run(&mut app, Action::Current);
        assert!(app.account.is_none() && app.settings.endpoint.is_empty() && app.smoke.is_none());
        assert_eq!(*calls.borrow(), ["route"]);
        run(&mut app, Action::Quick);
        assert_eq!(*calls.borrow(), ["route", "route", "register", "smoke"]);
        assert_eq!(app.settings.endpoint, "192.0.2.2:2408");
        assert_eq!(app.baseline.as_ref().unwrap().warp, "off");
        assert!(app.smoke.as_ref().is_some_and(report::healthy));
        run(&mut app, Action::Quick);
        assert_eq!(
            *calls.borrow(),
            ["route", "route", "register", "smoke", "route", "smoke"]
        );
        assert!(app.recent.summary(Lang::En).unwrap().contains("passed 2/2"));
        app.apply(ResultData::Smoke(Err("timeout".into())));
        assert!(app.recent.summary(Lang::En).unwrap().contains("passed 2/3"));
        assert!(app.smoke.is_none() && app.check_error == "timeout");
        let previous = app.settings.clone();
        app.settings.endpoint = "192.0.2.18:2408".to_owned();
        app.on_settings_changed(&previous);
        assert!(app.smoke.is_none() && app.baseline.is_none());
        assert!(app.recent.summary(Lang::En).is_none());
        app.settings.endpoint = "invalid".to_owned();
        assert!(Action::Quick.validate(&app.settings, Lang::En).is_err());
    }

    #[test]
    fn missing_endpoint_stops_before_registration() {
        let calls = std::cell::RefCell::new(vec![]);
        let app = WarpForgeApp::blank(Lang::En);
        let result = Action::Quick.run(
            Simulated {
                calls: &calls,
                missing_endpoint: true,
            },
            app.settings.clone(),
            None,
            &app.tx,
        );
        assert!(result.is_err());
        assert_eq!(*calls.borrow(), ["route"]);
    }

    #[test]
    fn cancelled_checks_do_not_count_as_failures() {
        let mut app = WarpForgeApp::blank(Lang::Ru);
        app.settings.endpoint = "192.0.2.1:2408".to_owned();
        app.recent.record(None);
        app.testing_connection = true;
        app.job = Some(Job {
            cancel: Arc::new(AtomicBool::new(true)),
            worker: thread::spawn(|| {}),
            label: "cancel",
            started: Instant::now(),
            cancellable: true,
        });
        app.tx
            .send(Message::Done(Box::new(Ok(ResultData::Smoke(Err(
                "cancelled".into(),
            ))))))
            .unwrap();
        app.poll_results();
        assert!(app.job.is_none() && !app.testing_connection);
        assert!(app.check_error.is_empty() && app.recent.summary(Lang::Ru).is_none());
        app.apply(ResultData::Smoke(Err("timeout".into())));
        assert!(app.recent.summary(Lang::Ru).unwrap().contains("0/2"));
        let before = app.settings.clone();
        app.settings.dns_input = "192.0.2.2".into();
        app.on_settings_changed(&before);
        assert!(app.recent.summary(Lang::Ru).is_none());
    }

    #[test]
    fn empty_standard_group_does_not_register_an_account() {
        let calls = std::cell::RefCell::new(vec![]);
        let mut app = WarpForgeApp::blank(Lang::En);
        let info: EnvInfo = serde_json::from_value(
            json!({"providers":[{"key":"example","label":"A","standard":false}]}),
        )
        .unwrap();
        app.apply(ResultData::Startup(info, Obfuscation::default()));
        assert!(app.selected_service.is_empty());
        let settings = Settings {
            endpoint: "192.0.2.2:2408".into(),
            ..Default::default()
        };
        let action = Action::Dns {
            key: app.selected_service.clone(),
            providers: app.providers.clone(),
            probes: 3,
            compare: false,
            direct: false,
        };
        let result = action.run(
            Simulated {
                calls: &calls,
                missing_endpoint: false,
            },
            settings,
            None,
            &app.tx,
        );
        assert!(result.is_err() && calls.borrow().is_empty());
    }

    #[test]
    fn standard_dns_group_does_not_expand_to_all_providers() {
        let calls = std::cell::RefCell::new(vec![]);
        let app = WarpForgeApp::blank(Lang::En);
        let providers = serde_json::from_value(json!([
            {"key":"one","label":"A","standard":true},
            {"key":"other","label":"B","standard":false},
            {"key":"two","label":"C","standard":true}
        ]))
        .unwrap();
        let action = Action::Dns {
            key: String::new(),
            providers,
            probes: 3,
            compare: false,
            direct: true,
        };
        let result = action.run(
            Simulated {
                calls: &calls,
                missing_endpoint: false,
            },
            app.settings.clone(),
            None,
            &app.tx,
        );
        assert!(result.is_ok());
        assert_eq!(*calls.borrow(), ["scan-dns"]);
    }

    #[test]
    fn closing_app_respects_non_cancellable_operations() {
        for cancellable in [true, false] {
            let mut app = WarpForgeApp::blank(Lang::Ru);
            let cancel = Arc::new(AtomicBool::new(false));
            app.job = Some(Job {
                cancel: cancel.clone(),
                worker: thread::spawn(|| {}),
                label: "test",
                started: Instant::now(),
                cancellable,
            });
            drop(app);
            assert_eq!(cancel.load(Ordering::Acquire), cancellable);
        }
    }

    #[test]
    fn stale_results_follow_input_dependencies() {
        let mut app = WarpForgeApp::blank(Lang::Ru);
        app.account = Some(Account::default());
        app.preview = "old config".into();
        app.reveal = true;
        app.endpoints.push(EndpointResult {
            endpoint: "192.0.2.1:123".into(),
            colo: "".into(),
            loc: "".into(),
            exit_ip: "".into(),
            rtt_ms: 10,
            loss: 0.0,
        });
        let old = app.settings.clone();
        app.settings.endpoint = "192.0.2.2:456".into();
        app.on_settings_changed(&old);
        assert!(app.preview.is_empty() && !app.reveal);
        assert!(app.account.is_some() && app.endpoints.len() == 1);
        let old = app.settings.clone();
        app.settings.account_path = "different.json".into();
        app.on_settings_changed(&old);
        assert!(app.account.is_none() && app.endpoints.is_empty());
    }

    #[test]
    fn implicit_account_survives_failure_after_registration() {
        let mut app = WarpForgeApp::blank(Lang::En);
        app.tx.send(Message::Account(Account::default())).unwrap();
        app.tx
            .send(Message::Done(Box::new(Err("offline".into()))))
            .unwrap();
        app.poll_results();
        assert!(app.account.is_some());
        assert_eq!(app.tone, Tone::Error);
    }

    #[test]
    fn dns_without_tunnel_does_not_require_a_warp_endpoint() {
        let action = Action::Dns {
            key: "all".into(),
            providers: vec![],
            probes: 1,
            compare: false,
            direct: true,
        };
        let mut s = Settings::default();
        assert!(action.validate(&s, Lang::En).is_ok());
        assert!(Action::Smoke.validate(&s, Lang::En).is_err());
        s.endpoint = "not-an-endpoint".into();
        assert!(action.validate(&s, Lang::En).is_err());
    }

    #[test]
    fn unsaved_edits_survive_failed_saves_and_block_profile_changes() {
        let ctx = egui::Context::default();
        let mut app = WarpForgeApp::blank(Lang::En);
        app.ready = true;
        app.preview = "# manual edit".into();
        app.preview_edited = true;
        app.preview_dirty = true;
        let before = app.settings.clone();
        app.settings.endpoint = "192.0.2.1:123".into();
        app.on_settings_changed(&before);
        assert!(app.settings == before && app.preview == "# manual edit");
        let generation = app.preview_generation;
        app.start(
            &ctx,
            Action::Preset {
                version: "3.1".into(),
                profile: "sip".into(),
                input: String::new(),
                i1_only: false,
            },
        );
        assert!(app.job.is_none() && app.preview_dirty && app.preview_edited);
        app.tx
            .send(Message::Done(Box::new(Err("example save failure".into()))))
            .unwrap();
        app.poll_results();
        assert_eq!(app.tone, Tone::Error);
        assert_eq!(app.preview, "# manual edit");
        assert!(app.preview_dirty && app.preview_edited);
        app.confirm(&ctx, Confirmation::DiscardEdits);
        assert!(app.preview.is_empty() && !app.preview_dirty && !app.preview_edited && !app.reveal);
        assert_ne!(generation, app.preview_generation);
    }

    #[test]
    fn dns_scope_changes_require_explicit_selection() {
        let mut app = WarpForgeApp::blank(Lang::En);
        let calls = std::cell::RefCell::new(Vec::new());
        let dns = |direct| Action::Dns {
            key: "all".into(),
            providers: vec![],
            probes: 1,
            compare: false,
            direct,
        };
        let attempt = |direct, settings: &Settings| {
            dns(direct).run(
                Simulated {
                    calls: &calls,
                    missing_endpoint: false,
                },
                settings.clone(),
                None,
                &app.tx,
            )
        };
        assert!(attempt(false, &app.settings).is_err());
        let mut tunnel = app.settings.clone();
        tunnel.endpoint = "192.0.2.1:443".into();
        assert!(attempt(true, &tunnel).is_err());
        assert!(calls.borrow().is_empty());
        app.direct_dns = true;
        app.settings = tunnel.clone();
        app.on_settings_changed(&Settings::default());
        assert!(!app.direct_dns);
        app.compare_direct = true;
        app.settings.endpoint.clear();
        app.on_settings_changed(&tunnel);
        assert!(!app.compare_direct && !app.direct_dns);
        assert!(dns(false).validate(&app.settings, Lang::En).is_err());
    }

    #[test]
    fn offline_diagnosis_is_explicit_and_never_uses_stale_results() {
        let mut app = WarpForgeApp::blank(Lang::Ru);
        assert!(app.log_path.is_empty() && app.log_report.is_empty() && app.account.is_none());
        let action = Action::Diagnose { path: "  ".into() };
        assert!(action.validate(&app.settings, Lang::Ru).is_err());
        app.log_path = "example.log".into();
        let action = Action::Diagnose {
            path: app.log_path.clone(),
        };
        assert!(action.validate(&app.settings, Lang::En).is_ok());
        app.apply(ResultData::Diagnose {
            path: "previous.log".into(),
            report: "old".into(),
        });
        assert!(app.log_report.is_empty());
        app.apply(ResultData::Diagnose {
            path: app.log_path.clone(),
            report: "current".into(),
        });
        assert_eq!(app.log_report, "current");
        assert!(app.account.is_none());
    }
}
