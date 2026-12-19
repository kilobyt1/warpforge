#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod fonts;
mod i18n;
mod model;
mod ui;
#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::{self, Receiver};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use backend::{
    call_api, Account, EndpointResult, EnvInfo, Obfuscation, ProviderInfo, RenderOptions,
    RenderResponse, RouteInfo, SaveProvidersResponse, ServiceResult, SmokeResponse,
};
use eframe::egui;
use i18n::{tr, Lang};
use model::{valid_route, RightTab};
use serde::Serialize;

enum TaskResult {
    Env(Result<EnvInfo, String>),
    Route(Result<RouteInfo, String>),
    Register(Result<Account, String>),
    AccountReady(Account),
    Preset(Result<Obfuscation, String>, bool),
    SaveProviders(Result<(Vec<ProviderInfo>, String), String>),
    Endpoints(Result<Vec<EndpointResult>, String>),
    Dns(Result<Vec<ServiceResult>, String>),
    Smoke(Result<SmokeResponse, String>),
    Render(Result<(String, bool, String), String>),
}

pub(crate) struct WarpForgeApp {
    rx: Receiver<TaskResult>,
    tx: mpsc::Sender<TaskResult>,
    pub(crate) lang: Lang,
    pub(crate) busy: Option<String>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) env_pending: bool,
    pub(crate) status: String,
    pub(crate) is_error: bool,

    // Environment
    pub(crate) active_vpn: Vec<String>,
    pub(crate) can_bypass_mark: bool,
    pub(crate) providers: Vec<ProviderInfo>,
    pub(crate) current_route: Option<RouteInfo>,

    // WARP Account & Global
    pub(crate) account: Option<Account>,
    pub(crate) account_path: String,
    pub(crate) fresh_reg: bool,
    pub(crate) proxy_url: String,
    pub(crate) use_bypass_mark: bool,
    pub(crate) bypass_mark: String,

    // Config & Obfuscation Settings
    pub(crate) obf: Obfuscation,
    pub(crate) i1_input: String,
    pub(crate) endpoint: String,
    pub(crate) dns_input: String,
    pub(crate) selected_service: String,
    pub(crate) new_dns_label: String,
    pub(crate) new_dns_target: String,
    pub(crate) new_dns_standard: bool,
    pub(crate) mtu: i32,
    pub(crate) keepalive_enabled: bool,
    pub(crate) keepalive_sec: i32,
    pub(crate) ipv6: bool,
    pub(crate) allowed_ips: String,
    pub(crate) out_path: String,
    pub(crate) overwrite: bool,

    // Scan Tuning
    pub(crate) sample_per_pool: i32,
    pub(crate) workers: i32,
    pub(crate) all_ports: bool,
    pub(crate) dns_probes: i32,
    pub(crate) compare_direct: bool,
    pub(crate) scan_ipv6: bool,

    // Results
    pub(crate) tab: RightTab,
    pub(crate) endpoints: Vec<EndpointResult>,
    pub(crate) services: Vec<ServiceResult>,
    pub(crate) smoke: Option<SmokeResponse>,
    pub(crate) conf_preview: String,
    pub(crate) preview_edited: bool,
    pub(crate) previous_edit: Option<String>,
}

impl WarpForgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        fonts::install_cyrillic_fonts(&cc.egui_ctx);
        let mut app = Self::initial();
        // Only local environment and presets; never scan on startup.
        app.spawn_env(cc.egui_ctx.clone());
        app.spawn_preset(
            cc.egui_ctx.clone(),
            "2.0".into(),
            "quic".into(),
            String::new(),
            false,
            false,
        );
        app
    }

    pub(crate) fn initial() -> Self {
        let (tx, rx) = mpsc::channel();
        let lang = Lang::detect();

        Self {
            rx,
            tx,
            lang,
            busy: None,
            cancel: Arc::new(AtomicBool::new(false)),
            env_pending: true,
            status: tr(
                lang,
                "Готов. Настройте параметры, при необходимости просканируйте эндпоинты/DNS и сгенерируйте конфиг.",
                "Ready. Adjust settings, optionally scan endpoints/DNS, and generate your config.",
            )
            .into(),
            is_error: false,
            active_vpn: Vec::new(),
            can_bypass_mark: false,
            providers: Vec::new(),
            current_route: None,
            account: None,
            account_path: "warp-account.json".into(),
            fresh_reg: false,
            proxy_url: String::new(),
            use_bypass_mark: false,
            bypass_mark: "0xca6c".into(),
            obf: Obfuscation::default(),
            i1_input: String::new(),
            endpoint: String::new(),
            dns_input: "1.1.1.1, 1.0.0.1".into(),
            selected_service: "all".into(),
            new_dns_label: String::new(),
            new_dns_target: String::new(),
            new_dns_standard: false,
            mtu: 1280,
            keepalive_enabled: true,
            keepalive_sec: 25,
            ipv6: false,
            allowed_ips: String::new(),
            out_path: "awg-warp.conf".into(),
            overwrite: false,
            sample_per_pool: 4,
            workers: 16,
            all_ports: false,
            dns_probes: 3,
            compare_direct: false,
            scan_ipv6: false,
            tab: RightTab::Endpoints,
            endpoints: Vec::new(),
            services: Vec::new(),
            smoke: None,
            conf_preview: String::new(),
            preview_edited: false,
            previous_edit: None,
        }
    }

    pub(crate) fn t(&self, ru: &'static str, en: &'static str) -> &'static str {
        tr(self.lang, ru, en)
    }

    pub(crate) fn effective_bypass_mark(&self) -> String {
        if self.use_bypass_mark {
            self.bypass_mark.trim().to_string()
        } else {
            String::new()
        }
    }

    pub(crate) fn parsed_dns(&self) -> Vec<String> {
        self.dns_input
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub(crate) fn render_options(&self) -> RenderOptions {
        RenderOptions {
            endpoint: self.endpoint.trim().to_string(),
            dns: self.parsed_dns(),
            ipv6: self.ipv6,
            mtu: self.mtu,
            keepalive: if self.keepalive_enabled {
                self.keepalive_sec.max(1)
            } else {
                0
            },
            allowed_ips: self.allowed_ips.trim().to_string(),
        }
    }

    pub(crate) fn spawn_task<F>(&mut self, ctx: egui::Context, label: &str, f: F)
    where
        F: FnOnce(&AtomicBool) -> TaskResult + Send + 'static,
    {
        if self.busy.is_some() {
            return;
        }
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        self.busy = Some(label.to_string());
        self.is_error = false;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let res = f(&cancel);
            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }

    fn spawn_env(&self, ctx: egui::Context) {
        let tx = self.tx.clone();
        let lang_code = self.lang.code().to_string();
        std::thread::spawn(move || {
            let res = call_api::<(), EnvInfo>(&AtomicBool::new(false), "env", &lang_code, None);
            let _ = tx.send(TaskResult::Env(res));
            ctx.request_repaint();
        });
    }

    pub(crate) fn spawn_route(&mut self, ctx: egui::Context) {
        #[derive(Serialize)]
        struct Req {
            bypass_mark: String,
        }
        let mark = self.effective_bypass_mark();
        let lang_code = self.lang.code().to_string();
        let label = self.t("Проверка текущей сети...", "Checking current network...");
        self.spawn_task(ctx, label, move |cancel| {
            TaskResult::Route(call_api(
                cancel,
                "route",
                &lang_code,
                Some(&Req { bypass_mark: mark }),
            ))
        });
    }

    pub(crate) fn spawn_preset(
        &mut self,
        ctx: egui::Context,
        version: String,
        i1_profile: String,
        i1_input: String,
        randomize_awg30: bool,
        i1_only: bool,
    ) {
        #[derive(Serialize)]
        struct Req {
            version: String,
            i1_profile: String,
            i1_input: String,
            randomize_awg30: bool,
        }
        let lang_code = self.lang.code().to_string();
        let label = self.t("Загрузка пресета...", "Loading preset...");
        self.spawn_task(ctx, label, move |cancel| {
            let res = call_api(
                cancel,
                "preset",
                &lang_code,
                Some(&Req {
                    version,
                    i1_profile,
                    i1_input,
                    randomize_awg30,
                }),
            );
            TaskResult::Preset(res, i1_only)
        });
    }

    pub(crate) fn spawn_save_providers(
        &mut self,
        ctx: egui::Context,
        providers: Vec<ProviderInfo>,
        selected: String,
    ) {
        #[derive(Serialize)]
        struct Req {
            path: String,
            providers: Vec<ProviderInfo>,
        }
        if providers.is_empty() {
            self.fail(
                "Оставьте хотя бы один DNS-сервис.",
                "Keep at least one DNS service.",
            );
            return;
        }
        let lang_code = self.lang.code().to_string();
        let label = self.t(
            "Сохранение dns-providers.json...",
            "Saving dns-providers.json...",
        );
        self.spawn_task(ctx, label, move |cancel| {
            let request = Req {
                path: "dns-providers.json".into(),
                providers,
            };
            let res: Result<SaveProvidersResponse, String> =
                call_api(cancel, "save-providers", &lang_code, Some(&request));
            TaskResult::SaveProviders(res.and_then(|r| {
                if r.saved == request.providers.len() {
                    Ok((request.providers, selected))
                } else {
                    Err("Incomplete DNS list".into())
                }
            }))
        });
    }

    fn spawn_account_task<F>(&mut self, ctx: egui::Context, label: &str, reuse: bool, action: F)
    where
        F: FnOnce(&AtomicBool, Account) -> TaskResult + Send + 'static,
    {
        #[derive(Serialize)]
        struct RegReq {
            account_path: String,
            fresh: bool,
            reuse: bool,
            rotate: bool,
            proxy: String,
            bypass_mark: String,
        }
        let request = RegReq {
            account_path: self.account_path.trim().into(),
            fresh: self.fresh_reg,
            reuse,
            rotate: !reuse && !self.fresh_reg,
            proxy: self.proxy_url.clone(),
            bypass_mark: self.effective_bypass_mark(),
        };
        let lang = self.lang;
        let tx = self.tx.clone();
        let cached = self.account.clone().filter(|_| reuse && !request.fresh);
        self.spawn_task(ctx, label, move |cancel| {
            let account = if let Some(account) = cached {
                account
            } else {
                match call_api::<_, Account>(cancel, "register", lang.code(), Some(&request)) {
                    Ok(account) => {
                        // Keep the key even when the subsequent scan or render fails.
                        if reuse {
                            let _ = tx.send(TaskResult::AccountReady(account.clone()));
                        }
                        account
                    }
                    Err(e) => return TaskResult::Register(Err(e)),
                }
            };
            if reuse && cancel.load(Ordering::Relaxed) {
                return TaskResult::Register(Err(if lang == Lang::Ru {
                    "Задача отменена. Аккаунт уже подготовлен.".into()
                } else {
                    "Task cancelled. Account already prepared.".into()
                }));
            }
            action(cancel, account)
        });
    }

    pub(crate) fn fail(&mut self, ru: &'static str, en: &'static str) -> bool {
        self.status = self.t(ru, en).into();
        self.is_error = true;
        false
    }

    pub(crate) fn valid_endpoint(&mut self) -> bool {
        self.endpoint
            .trim()
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.port() != 0 && addr.is_ipv4() && usable_ip(addr.ip()))
            || self.fail(
                "Укажите Endpoint в формате IPv4:порт.",
                "Enter an IPv4:port endpoint.",
            )
    }

    pub(crate) fn valid_dns(&mut self) -> bool {
        let dns = self.parsed_dns();
        (!dns.is_empty() && dns.iter().all(|ip| ip.parse::<IpAddr>()
            .is_ok_and(|addr| usable_ip(addr) && (addr.is_ipv4() || self.ipv6))))
            || self.fail(
                "Проверьте адреса DNS. Для IPv6 DNS включите IPv6.",
                "Check DNS addresses. IPv6 DNS requires IPv6 enabled.",
            )
    }

    pub(crate) fn valid_awg(&mut self) -> bool {
        let o = &self.obf;
        if o.jmin > o.jmax {
            return self.fail(
                "Jmin не может превышать Jmax.",
                "Jmin must not exceed Jmax.",
            );
        }
        if o.awg31 != (o.version == "3.1")
            || o.awg30 != matches!(o.version.as_str(), "3.0" | "3.1")
            || (o.version == "1.5" && (o.emit_s3_s4 || o.s3 != 0 || o.s4 != 0))
        {
            return self.fail(
                "Параметры не соответствуют версии AWG.",
                "Settings do not match the AWG version.",
            );
        }
        if o.i1.trim().contains(['\r', '\n']) || o.i2.trim().contains(['\r', '\n']) {
            return self.fail(
                "I1 и I2 должны занимать по одной строке.",
                "I1 and I2 must each fit on one line.",
            );
        }
        true
    }

    pub(crate) fn invalidate_config(&mut self) {
        if self.preview_edited && !self.conf_preview.is_empty() {
            self.previous_edit = Some(std::mem::take(&mut self.conf_preview));
        }
        self.conf_preview.clear();
        self.preview_edited = false;
        self.smoke = None;
    }

    pub(crate) fn clear_scans(&mut self) {
        self.endpoints.clear();
        self.services.clear();
        self.invalidate_config();
    }

    pub(crate) fn forget_account(&mut self) {
        self.account = None;
        self.clear_scans();
    }

    pub(crate) fn spawn_register(&mut self, ctx: egui::Context) {
        self.forget_account();
        let label = self.t("Регистрация WARP...", "Registering WARP...");
        self.spawn_account_task(ctx, label, false, |_, acct| TaskResult::Register(Ok(acct)));
    }

    pub(crate) fn spawn_scan_endpoints(&mut self, ctx: egui::Context) {
        if !self.valid_awg() {
            return;
        }
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            sample: i32,
            workers: i32,
            all_ports: bool,
            bypass_mark: String,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            #[serde(default, deserialize_with = "backend::de_null_default")]
            endpoints: Vec<EndpointResult>,
        }

        self.endpoints.clear();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let sample = self.sample_per_pool;
        let workers = self.workers;
        let all_ports = self.all_ports;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Endpoints;

        let label = self.t(
            "Сканирование WARP эндпоинтов...",
            "Scanning WARP endpoints...",
        );
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            let res: Result<Resp, String> = call_api(
                cancel,
                "scan-endpoints",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    sample,
                    workers,
                    all_ports,
                    bypass_mark: mark,
                }),
            );
            TaskResult::Endpoints(res.map(|r| r.endpoints))
        });
    }

    pub(crate) fn spawn_scan_dns(&mut self, ctx: egui::Context) {
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            endpoint: String,
            service_keys: Vec<String>,
            providers: Vec<ProviderInfo>,
            probes: i32,
            compare_direct: bool,
            scan_ipv6: bool,
            bypass_mark: String,
        }
        #[derive(serde::Deserialize)]
        struct Resp {
            #[serde(default, deserialize_with = "backend::de_null_default")]
            services: Vec<ServiceResult>,
        }

        if !self.valid_endpoint() || !self.valid_awg() {
            return;
        }
        self.services.clear();
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let endpoint = self.endpoint.trim().to_string();
        let service_key = self.selected_service.clone();
        let providers = self.providers.clone();
        let probes = self.dns_probes;
        let compare_direct = self.compare_direct;
        let scan_ipv6 = self.scan_ipv6;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Dns;

        let label = self.t("Проверка DNS-сеток...", "Checking DNS service grids...");
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            let keys = if service_key == "all" {
                vec![]
            } else {
                vec![service_key]
            };
            let res: Result<Resp, String> = call_api(
                cancel,
                "scan-dns",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    endpoint,
                    service_keys: keys,
                    providers,
                    probes,
                    compare_direct,
                    scan_ipv6,
                    bypass_mark: mark,
                }),
            );
            TaskResult::Dns(res.map(|r| r.services))
        });
    }

    pub(crate) fn spawn_smoke(&mut self, ctx: egui::Context) {
        if !self.valid_endpoint() || !self.valid_dns() || !self.valid_awg() {
            return;
        }
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            #[serde(flatten)]
            options: RenderOptions,
            scan_ipv6: bool,
            bypass_mark: String,
        }

        self.smoke = None;
        let mark = self.effective_bypass_mark();
        let obf = self.obf.clone();
        let options = self.render_options();
        let scan_ipv6 = self.scan_ipv6;
        let lang_code = self.lang.code().to_string();
        self.tab = RightTab::Smoke;

        let label = self.t(
            "Smoke Test в памяти (netstack)...",
            "Running in-memory smoke test...",
        );
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            TaskResult::Smoke(call_api(
                cancel,
                "smoke",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    options,
                    scan_ipv6,
                    bypass_mark: mark,
                }),
            ))
        });
    }

    pub(crate) fn spawn_render(&mut self, ctx: egui::Context, save_to_disk: bool) {
        #[derive(Serialize)]
        struct Req {
            account: Account,
            obfuscation: Obfuscation,
            options: RenderOptions,
            out_path: String,
            account_path: String,
            overwrite: bool,
        }
        #[derive(Serialize)]
        struct SavePreviewReq {
            account_path: String,
            out_path: String,
            text: String,
            overwrite: bool,
        }

        if !self.valid_endpoint() || !self.valid_dns() || !self.valid_awg() {
            return;
        }
        if self.ipv6 && self.mtu < 1280 {
            self.fail(
                "Для IPv6 нужен MTU не менее 1280.",
                "IPv6 requires MTU of at least 1280.",
            );
            return;
        }
        if !self.allowed_ips.trim().is_empty() && !self.allowed_ips.split(',').all(valid_route) {
            self.fail(
                "AllowedIPs: укажите сети в формате CIDR через запятую.",
                "AllowedIPs: enter comma-separated CIDR networks.",
            );
            return;
        }
        let obf = self.obf.clone();
        let options = self.render_options();
        let overwrite = self.overwrite;
        let out_path = if save_to_disk {
            self.out_path.trim().to_string()
        } else {
            String::new()
        };
        if save_to_disk && out_path.is_empty() {
            self.fail("Укажите путь к файлу.", "Enter an output path.");
            return;
        }
        if save_to_disk && out_path == self.account_path.trim() {
            self.fail(
                "Конфиг не должен перезаписывать аккаунт.",
                "Choose a file other than the account file.",
            );
            return;
        }
        let lang_code = self.lang.code().to_string();
        let account_path = self.account_path.trim().to_string();
        if save_to_disk && self.preview_edited {
            if self.conf_preview.trim().is_empty() {
                self.fail("Предпросмотр пуст.", "The preview is empty.");
                return;
            }
            let text = self.conf_preview.clone();
            let label = self.t("Сохранение конфига...", "Saving configuration...");
            self.spawn_task(ctx, label, move |cancel| {
                let res: Result<RenderResponse, String> = call_api(
                    cancel,
                    "save-preview",
                    &lang_code,
                    Some(&SavePreviewReq {
                        account_path,
                        out_path,
                        text,
                        overwrite,
                    }),
                );
                TaskResult::Render(res.map(|r| (r.conf, true, r.saved_path)))
            });
            return;
        }
        self.tab = RightTab::Preview;

        let label = self.t("Генерация конфига...", "Generating config...");
        self.spawn_account_task(ctx, label, true, move |cancel, acct| {
            if options.ipv6 && acct.ipv6.is_empty() {
                return TaskResult::Render(Err("WARP: IPv6 unavailable".into()));
            }
            let res: Result<RenderResponse, String> = call_api(
                cancel,
                "render",
                &lang_code,
                Some(&Req {
                    account: acct,
                    obfuscation: obf,
                    options,
                    out_path,
                    account_path,
                    overwrite,
                }),
            );
            TaskResult::Render(res.map(|r| (r.conf, save_to_disk, r.saved_path)))
        });
    }

    pub(crate) fn poll_results(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                TaskResult::Env(Ok(info)) => {
                    self.env_pending = false;
                    self.active_vpn = info.active_vpn;
                    self.can_bypass_mark = info.can_bypass_mark;
                    self.providers = info.providers;
                    if !self.active_vpn.is_empty() && self.can_bypass_mark {
                        self.use_bypass_mark = true;
                    }
                }
                TaskResult::Env(Err(e)) => {
                    self.env_pending = false;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t(
                            "Не удалось загрузить окружение",
                            "Failed to load environment"
                        )
                    );
                }
                TaskResult::Route(Ok(route)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = if route.available {
                        format!(
                            "{}: {} ({}, {}, {}ms)",
                            self.t("Текущая сеть", "Current network"),
                            route.loc,
                            route.colo,
                            route.warp,
                            route.trace_ms
                        )
                    } else {
                        self.t(
                            "Текущая сеть: Cloudflare trace недоступен",
                            "Current network: Cloudflare trace unavailable",
                        )
                        .into()
                    };
                    self.current_route = Some(route);
                }
                TaskResult::Route(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка проверки сети", "Network check error")
                    );
                }
                TaskResult::AccountReady(acct) => {
                    self.account = Some(acct);
                    self.fresh_reg = false;
                }
                TaskResult::Register(Ok(acct)) => {
                    self.fresh_reg = false;
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {} ({})",
                        self.t("WARP аккаунт готов", "WARP account ready"),
                        acct.ipv4,
                        acct.id
                    );
                    self.account = Some(acct);
                }
                TaskResult::Register(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка регистрации", "Registration error")
                    );
                }
                TaskResult::Preset(Ok(new_obf), i1_only) => {
                    self.busy = None;
                    let keep_env_err = self.is_error
                        && !i1_only
                        && self.status.starts_with(self.t(
                            "Не удалось загрузить окружение",
                            "Failed to load environment",
                        ));
                    if !keep_env_err {
                        self.is_error = false;
                    }
                    self.clear_scans();
                    if i1_only {
                        self.obf.profile = new_obf.profile;
                        self.obf.i1 = new_obf.i1;
                        self.obf.i2 = new_obf.i2;
                        if !keep_env_err {
                            self.status = format!(
                                "{} ({})",
                                self.t("Сгенерирован I1", "Generated I1"),
                                self.obf.profile
                            );
                        }
                    } else {
                        self.obf = new_obf;
                        if !keep_env_err {
                            self.status = format!(
                                "{} AWG {} (profile={})",
                                self.t("Применён пресет", "Applied preset"),
                                self.obf.version,
                                self.obf.profile
                            );
                        }
                    }
                }
                TaskResult::Preset(Err(e), _) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка генерации I1", "I1 generation error")
                    );
                }
                TaskResult::SaveProviders(Ok((providers, selected))) => {
                    let n = providers.len();
                    if n > self.providers.len() {
                        self.new_dns_label.clear();
                        self.new_dns_target.clear();
                    }
                    self.providers = providers;
                    self.selected_service = selected;
                    self.services.clear();
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {n}",
                        self.t(
                            "Сохранено DNS-сервисов в dns-providers.json",
                            "Saved DNS services to dns-providers.json"
                        )
                    );
                }
                TaskResult::SaveProviders(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t(
                            "Ошибка сохранения dns-providers.json",
                            "Failed to save dns-providers.json"
                        )
                    );
                }
                TaskResult::Endpoints(Ok(list)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {}",
                        self.t("Найдено рабочих эндпоинтов", "Working endpoints found"),
                        list.len()
                    );
                    if self.endpoint.is_empty() {
                        if let Some(first) = list.first() {
                            self.services.clear();
                            self.invalidate_config();
                            self.endpoint = first.endpoint.clone();
                        }
                    }
                    self.endpoints = list;
                }
                TaskResult::Endpoints(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка скана эндпоинтов", "Endpoint scan error")
                    );
                }
                TaskResult::Dns(Ok(list)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {}",
                        self.t("Проверено DNS-сервисов", "DNS services checked"),
                        list.len()
                    );
                    if list.len() == 1 {
                        if !list[0].healthy_ips.is_empty() {
                            self.invalidate_config();
                            self.dns_input = list[0].healthy_ips.join(", ");
                        } else if !list[0].healthy_v6_ips.is_empty() {
                            self.invalidate_config();
                            self.ipv6 = true;
                            self.dns_input = list[0].healthy_v6_ips.join(", ");
                        }
                    }
                    self.services = list;
                }
                TaskResult::Dns(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!("{}: {e}", self.t("Ошибка скана DNS", "DNS scan error"));
                }
                TaskResult::Smoke(Ok(resp)) => {
                    self.busy = None;
                    self.is_error = false;
                    self.status = format!(
                        "{}: {} ({}, {}, warp={}, {}ms)",
                        self.t("Smoke Test завершён", "Smoke test finished"),
                        resp.meta.colo,
                        resp.meta.loc,
                        resp.meta.exit_ip,
                        resp.meta.warp,
                        resp.meta.trace_ms
                    );
                    self.smoke = Some(resp);
                }
                TaskResult::Smoke(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!("{}: {e}", self.t("Smoke Test ошибка", "Smoke test error"));
                }
                TaskResult::Render(Ok((conf, saved, saved_path))) => {
                    self.busy = None;
                    self.is_error = false;
                    if !saved {
                        if self.preview_edited {
                            self.previous_edit = Some(std::mem::take(&mut self.conf_preview));
                        }
                        self.preview_edited = false;
                    }
                    self.conf_preview = conf;
                    if saved {
                        let shown = if saved_path.is_empty() {
                            self.out_path.trim()
                        } else {
                            saved_path.as_str()
                        };
                        self.status = format!(
                            "{} {}",
                            self.t("Конфиг сохранён в", "Config saved to"),
                            shown
                        );
                    } else {
                        self.status = self
                            .t("Предпросмотр конфига обновлён", "Config preview updated")
                            .into();
                    }
                }
                TaskResult::Render(Err(e)) => {
                    self.busy = None;
                    self.is_error = true;
                    self.status = format!(
                        "{}: {e}",
                        self.t("Ошибка генерации конфига", "Config generation error")
                    );
                }
            }
        }
    }

    pub(crate) fn switch_lang(&mut self, ctx: &egui::Context, target: Lang) {
        if self.lang == target {
            return;
        }
        self.lang = target;
        self.is_error = false;
        let title = tr(
            target,
            "warpforge — Генератор конфигов AmneziaWG WARP",
            "warpforge — AmneziaWG WARP Config Generator",
        );
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.to_string()));
        self.status = tr(
            target,
            "Язык переключён на русский.",
            "Language switched to English.",
        )
        .into();
    }
}

impl eframe::App for WarpForgeApp {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_results();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let options = self.render_options();
        let obf = self.obf.clone();
        let mark = self.effective_bypass_mark();
        let scan = (self.scan_ipv6, self.compare_direct, self.dns_probes, self.selected_service.clone());
        let sampling = (self.sample_per_pool, self.workers, self.all_ports);
        self.draw_top_bar(ui);

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(b) = &self.busy {
                    ui.spinner();
                    if self.cancel.load(Ordering::Relaxed) {
                        ui.label(self.t("Завершение текущей операции…", "Finishing current operation…"));
                    } else if ui.button(self.t("Отмена", "Cancel"))
                        .on_hover_text(self.t("Начатая запись или регистрация завершится.", "An ongoing write or registration will finish.")).clicked() {
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                    ui.label(b);
                } else if self.is_error {
                    ui.colored_label(egui::Color32::from_rgb(230, 95, 95), &self.status);
                } else {
                    ui.label(&self.status);
                }
            });
        });

        self.draw_left_settings(ui);
        self.draw_right_panel(ui);
        if scan.0 != self.scan_ipv6 {
            self.smoke = None;
        }
        if scan != (self.scan_ipv6, self.compare_direct, self.dns_probes, self.selected_service.clone()) {
            self.services.clear();
        }
        if sampling != (self.sample_per_pool, self.workers, self.all_ports) {
            self.endpoints.clear();
        }
        if self.obf != obf || self.effective_bypass_mark() != mark {
            self.clear_scans();
        } else if options != self.render_options() {
            if options.endpoint != self.endpoint.trim() {
                self.services.clear();
            }
            self.invalidate_config();
        }
    }
}

fn usable_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && match ip {
        IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast(),
        IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
    }
}

fn main() -> eframe::Result<()> {
    let lang = Lang::detect();
    let title = tr(
        lang,
        "warpforge — Генератор конфигов AmneziaWG WARP",
        "warpforge — AmneziaWG WARP Config Generator",
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([860.0, 560.0])
            .with_title(title),
        ..Default::default()
    };
    eframe::run_native(
        "warpforge-gui",
        options,
        Box::new(|cc| Ok(Box::new(WarpForgeApp::new(cc)))),
    )
}
