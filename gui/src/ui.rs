use super::*;
use egui::{vec2, Button, Color32, DragValue, Frame, RichText, ScrollArea, TextEdit, Ui};
use model::{mask_private_keys, new_provider};

const BG: Color32 = Color32::from_rgb(15, 21, 32);
const SURFACE: Color32 = Color32::from_rgb(23, 32, 46);
const EDGE: Color32 = Color32::from_rgb(49, 65, 85);
const ACCENT: Color32 = Color32::from_rgb(116, 218, 210);
const MUTED: Color32 = Color32::from_rgb(161, 181, 202);
const TEXT: Color32 = Color32::from_rgb(230, 238, 250);
const GREEN: Color32 = Color32::from_rgb(125, 225, 160);
const AMBER: Color32 = Color32::from_rgb(253, 195, 106);
const RED: Color32 = Color32::from_rgb(255, 142, 142);

impl Tone {
    fn color(self) -> Color32 {
        match self {
            Self::Info => MUTED,
            Self::Good => GREEN,
            Self::Warning => AMBER,
            Self::Error => RED,
        }
    }
}

pub(super) fn install_style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.global_style_mut(|style| {
        style.spacing.item_spacing = vec2(8.0, 7.0);
        style.spacing.button_padding = vec2(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
        style.spacing.text_edit_width = 160.0;
        style.spacing.indent = 14.0;
        let v = &mut style.visuals;
        v.panel_fill = BG;
        v.window_fill = SURFACE;
        v.extreme_bg_color = BG;
        v.selection.bg_fill = Color32::from_rgb(32, 86, 92);
        v.selection.stroke = egui::Stroke::new(1.0, ACCENT);
        v.weak_text_color = Some(MUTED);
        v.widgets.noninteractive.bg_stroke.color = EDGE;
        v.widgets.noninteractive.fg_stroke.color = TEXT;
        v.widgets.inactive.bg_fill = EDGE;
        v.widgets.inactive.weak_bg_fill = EDGE;
        v.widgets.inactive.fg_stroke.color = TEXT;
    });
}

fn panel(fill: Color32) -> Frame {
    Frame::new()
        .fill(fill)
        .inner_margin(egui::Margin::symmetric(16, 12))
}

fn card(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(SURFACE)
        .stroke((1.0, EDGE))
        .corner_radius(8)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            content(ui);
        });
}

fn title(ui: &mut Ui, section: &str) {
    ui.label(RichText::new(section).size(16.0).strong().color(TEXT));
}

fn key(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(MUTED));
}

fn primary(text: &str) -> Button<'_> {
    Button::new(RichText::new(text).strong().color(BG))
        .fill(ACCENT)
        .min_size(vec2(0., 31.))
        .corner_radius(6)
}

fn field(ui: &mut Ui, label: &str, value: &mut String, hint: &'static str) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.add(
            TextEdit::singleline(value)
                .hint_text(hint)
                .desired_width(f32::INFINITY),
        );
    });
}

fn category(lang: Lang, s: &str) -> &str {
    match s {
        "Standard (no geo-bypass)" => tr(lang, "Обычный DNS", "Standard DNS"),
        "SmartDNS [IPv4-clean]" => tr(lang, "SmartDNS · IPv4", "SmartDNS · IPv4"),
        "SmartDNS [IPv6/AAAA]" => "SmartDNS · IPv6/AAAA",
        "SmartDNS [Partial/Special]" => tr(lang, "SmartDNS · частично", "SmartDNS · partial"),
        "Unavailable / DoH-only" => {
            tr(lang, "Недоступен или только DoH", "Unavailable or DoH only")
        }
        _ => s,
    }
}

fn dns_details(ui: &mut Ui, lang: Lang, svc: &ServiceResult, tunnel: bool) {
    if svc.nodes.is_empty() {
        return;
    }
    let compare = svc.nodes.iter().any(|n| n.direct_ok.is_some());
    let lost = svc.dns_ok < svc.dns_total;
    let title = if compare {
        tr(
            lang,
            "По адресам · WARP и текущая сеть",
            "By address · WARP and current network",
        )
    } else {
        tr(lang, "По адресам", "By address")
    };
    egui::CollapsingHeader::new(title)
        .id_salt(("dns_nodes", &svc.key, compare, lost, tunnel))
        .default_open(compare || lost)
        .show(ui, |ui| {
            let ms = tr(lang, "мс", "ms");
            let route = if tunnel {
                "WARP"
            } else {
                tr(lang, "Текущая сеть", "Current network")
            };
            for n in &svc.nodes {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(&n.ip);
                    let color = if n.ok == 0 {
                        RED
                    } else if n.ok == n.total {
                        GREEN
                    } else {
                        AMBER
                    };
                    ui.colored_label(color, format!("{route} {}/{}", n.ok, n.total));
                    if n.ok > 0 {
                        key(ui, &format!("{} {ms}", n.median_ms));
                    }
                    if let Some(ok) = n.direct_ok {
                        let label = tr(lang, "Текущая сеть", "Current network");
                        if ok {
                            ui.label(format!("{label} 1/1 · {} {ms}", n.direct_ms));
                        } else {
                            ui.colored_label(AMBER, format!("{label} 0/1"));
                        }
                    }
                });
            }
        });
}

impl WarpForgeApp {
    pub(super) fn draw(&mut self, ui: &mut Ui) {
        self.poll_results();
        let before = self.settings.clone();
        let lang = self.lang;
        let ctx = ui.ctx().clone();
        egui::Panel::top("brand")
            .frame(panel(SURFACE))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("WarpForge").size(23.).strong().color(TEXT))
                        .on_hover_text(concat!("WarpForge ", env!("CARGO_PKG_VERSION")));
                    ui.separator();
                    ui.label(RichText::new("AmneziaWG").color(MUTED));
                    ui.add_enabled_ui(
                        self.ready
                            && self.job.is_none()
                            && self.confirmation.is_none()
                            && !self.preview_dirty,
                        |ui| {
                            ui.horizontal(|ui| {
                                for version in ["1.5", "2.0", "3.0", "3.1"] {
                                    let selected = self.settings.obf.version == version;
                                    if ui.selectable_label(selected, version).clicked() && !selected
                                    {
                                        self.start(
                                            &ctx,
                                            Action::Preset {
                                                version: version.into(),
                                                profile: String::new(),
                                                input: String::new(),
                                                i1_only: false,
                                            },
                                        );
                                    }
                                }
                            });
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        for (target, name) in [(Lang::En, "EN"), (Lang::Ru, "RU")] {
                            if ui
                                .add_enabled(
                                    self.job.is_none(),
                                    Button::selectable(lang == target, name),
                                )
                                .clicked()
                            {
                                if self.lang != target {
                                    self.log_report.clear();
                                }
                                self.lang = target;
                                if self.tone == Tone::Info {
                                    self.notify(
                                        Tone::Info,
                                        tr(target, "Язык интерфейса изменён", "Language changed"),
                                    );
                                }
                                ctx.send_viewport_cmd(egui::ViewportCommand::Title(
                                    tr(
                                        target,
                                        "WarpForge · Конфигурация WARP",
                                        "WarpForge · WARP configuration",
                                    )
                                    .into(),
                                ));
                            }
                        }
                        if ui.available_width() > 180. {
                            ui.colored_label(
                                if self.account.is_some() { GREEN } else { MUTED },
                                if self.account.is_some() {
                                    tr(lang, "Ключи готовы", "Keys ready")
                                } else {
                                    tr(lang, "Ключи не загружены", "Keys not loaded")
                                },
                            );
                        }
                    });
                });
            });
        egui::Panel::bottom("status")
            .frame(panel(SURFACE))
            .show(ui, |ui| {
                if let Some(job) = &self.job {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        let elapsed = job.started.elapsed().as_secs();
                        ui.label(format!(
                            "{}   {:02}:{:02}",
                            job.label,
                            elapsed / 60,
                            elapsed % 60
                        ));
                        if job.cancellable {
                            let cancel = job.cancel.load(Ordering::Acquire);
                            let text = if cancel {
                                tr(lang, "Остановка…", "Stopping…")
                            } else {
                                tr(lang, "Отменить", "Cancel")
                            };
                            if ui.add_enabled(!cancel, Button::new(text)).clicked() {
                                job.cancel.store(true, Ordering::Release);
                            }
                        }
                    });
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                } else {
                    if !self.ready
                        && ui
                            .button(tr(lang, "Повторить запуск", "Retry startup"))
                            .clicked()
                    {
                        self.start(&ctx, Action::Startup);
                    }
                    ui.horizontal_wrapped(|ui| {
                        if self.tone == Tone::Error {
                            ui.colored_label(RED, tr(lang, "Ошибка", "Error"));
                        }
                        ui.colored_label(self.tone.color(), &self.status);
                    });
                }
            });
        let max_side = (ui.available_width() * 0.49).max(340.);
        egui::Panel::left("settings")
            .default_size(404_f32.min(max_side))
            .resizable(true)
            .min_size(328.)
            .max_size(max_side)
            .frame(panel(SURFACE))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("left_scroll")
                    .show(ui, |ui| {
                        if !self.ready
                            || self.job.is_some()
                            || self.confirmation.is_some()
                            || self.preview_dirty
                        {
                            ui.disable();
                        }
                        self.draw_settings(ui);
                    });
            });
        self.on_settings_changed(&before);
        egui::CentralPanel::default()
            .frame(panel(BG))
            .show(ui, |ui| {
                if !self.ready || self.confirmation.is_some() {
                    ui.disable();
                }
                ui.horizontal_wrapped(|ui| {
                    if self.preview_dirty {
                        ui.disable();
                    }
                    for (tab, name) in [
                        (Tab::Endpoints, tr(lang, "Серверы", "Endpoints")),
                        (Tab::Dns, "DNS"),
                        (Tab::Smoke, tr(lang, "Проверка", "Checks")),
                        (Tab::Preview, tr(lang, "Экспорт", "Export")),
                    ] {
                        if ui.selectable_value(&mut self.tab, tab, name).changed() {
                            self.reveal = false;
                        }
                    }
                });
                ui.separator();
                ScrollArea::vertical()
                    .id_salt(("content", self.tab as u8))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        match self.tab {
                            Tab::Endpoints => self.draw_endpoints(ui),
                            Tab::Dns => self.draw_dns(ui),
                            Tab::Smoke => self.draw_smoke(ui),
                            Tab::Preview => self.draw_export(ui),
                        }
                    });
            });
        if let Some(choice) = self.confirmation {
            let dialog = egui::Modal::new(egui::Id::unique("confirmation"))
                .frame(panel(SURFACE).corner_radius(10).stroke((1.0, EDGE)))
                .show(&ctx, |ui| {
                    ui.set_width(430.);
                    title(ui, tr(lang, "Подтверждение", "Confirmation"));
                    ui.add_space(4.);
                    self.draw_confirm(ui, choice);
                });
            if dialog.should_close() {
                self.confirmation = None;
            }
        }
    }

    fn draw_confirm(&mut self, ui: &mut Ui, which: Confirmation) {
        let lang = self.lang;
        let prompt = match which {
            Confirmation::Overwrite => format!(
                "{} {}",
                tr(
                    lang,
                    "Заменить существующий файл?",
                    "Replace existing file?"
                ),
                backend::resolve_path(&self.out_path).display()
            ),
            Confirmation::DiscardEdits => tr(
                lang,
                "Отменить несохранённые правки и очистить предпросмотр?",
                "Discard unsaved edits and clear the preview?",
            )
            .into(),
            Confirmation::ExitWithEdits => tr(
                lang,
                "Закрыть WarpForge без сохранения правок?",
                "Close WarpForge without saving your edits?",
            )
            .into(),
            Confirmation::NewAccount => tr(
                lang,
                "Зарегистрировать новый аккаунт? Сохранённые для этого пути ключи будут заменены.",
                "Register a new account? This replaces any keys saved at this path.",
            )
            .into(),
            Confirmation::Rotate => tr(
                lang,
                "Обновить ключи? Старые конфигурации этого аккаунта могут перестать работать.",
                "Rotate keys? Existing configurations for this account may stop working.",
            )
            .into(),
            Confirmation::RemoveProvider => format!(
                "{} {}",
                tr(
                    lang,
                    "Удалить выбранного провайдера?",
                    "Remove this provider?"
                ),
                self.provider_label()
            ),
        };
        ScrollArea::vertical().max_height(160.).show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(prompt).color(AMBER)).wrap());
        });
        ui.add_space(8.);
        ui.horizontal(|ui| {
            if ui.button(tr(lang, "Отмена", "Cancel")).clicked() {
                self.confirmation = None;
            }
            if ui.button(tr(lang, "Подтвердить", "Confirm")).clicked() {
                self.confirm(ui.ctx(), which);
            }
        });
    }

    fn draw_settings(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let ctx = ui.ctx().clone();
        title(ui, tr(lang, "Подключение WARP", "WARP connection"));
        let required = if self.settings.obf.version == "1.5" {
            "1.0"
        } else {
            self.settings.obf.version.as_str()
        };
        key(
            ui,
            &format!("{} AmneziaWG {required}+", tr(lang, "Клиент", "Client")),
        );
        if !self.active_vpn.is_empty() {
            ui.colored_label(
                AMBER,
                format!(
                    "{} · {}",
                    tr(lang, "Активный VPN", "Active VPN"),
                    self.active_vpn.join(", ")
                ),
            );
            if self.can_bypass_mark {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.settings.use_bypass_mark, "SO_MARK");
                    if self.settings.use_bypass_mark {
                        ui.add(
                            TextEdit::singleline(&mut self.settings.bypass_mark).desired_width(95.),
                        );
                    }
                });
            }
        }
        ui.collapsing(
            tr(lang, "Аккаунт и кэш ключей", "Account and key cache"),
            |ui| {
                field(
                    ui,
                    tr(lang, "Кэш", "Cache"),
                    &mut self.settings.account_path,
                    tr(lang, "В памяти", "Memory only"),
                );
                if !self.settings.account_path.trim().is_empty() {
                    key(
                        ui,
                        &backend::resolve_path(&self.settings.account_path)
                            .display()
                            .to_string(),
                    );
                }
                ui.horizontal(|ui| {
                    ui.label(tr(lang, "Прокси API", "API proxy"));
                    ui.add(
                        TextEdit::singleline(&mut self.settings.proxy_url)
                            .password(true)
                            .desired_width(f32::INFINITY)
                            .hint_text(tr(lang, "Необязательно", "Optional")),
                    );
                });
                if let Some(account) = &self.account {
                    ui.monospace(format!("IPv4  {}", account.ipv4));
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr(lang, "Подключить", "Connect")).clicked() {
                        self.start(
                            &ctx,
                            Action::Account {
                                fresh: false,
                                rotate: false,
                            },
                        );
                    }
                    if ui
                        .add_enabled(
                            !self.settings.account_path.trim().is_empty(),
                            Button::new(tr(lang, "Обновить ключи", "Rotate keys")),
                        )
                        .clicked()
                    {
                        self.confirmation = Some(Confirmation::Rotate);
                    }
                    if ui
                        .button(tr(lang, "Новый аккаунт", "New account"))
                        .clicked()
                    {
                        self.confirmation = Some(Confirmation::NewAccount);
                    }
                });
                key(
                    ui,
                    tr(
                        lang,
                        "В кэше хранится приватный ключ. Оставьте путь пустым для работы без кэша.",
                        "The cache contains a private key. Clear the path to work in memory only.",
                    ),
                );
            },
        );
        ui.separator();
        title(ui, tr(lang, "Сервер и порт", "Endpoint"));
        ui.add(
            TextEdit::singleline(&mut self.settings.endpoint)
                .desired_width(f32::INFINITY)
                .hint_text(tr(
                    lang,
                    "IPv4:порт или [IPv6]:порт",
                    "IPv4:port or [IPv6]:port",
                )),
        );
        if self.settings.ipv6_endpoint() {
            key(
                ui,
                tr(
                    lang,
                    "Сервер IPv6 доступен для экспорта. Для проверки нужен сервер IPv4.",
                    "IPv6 endpoints can be exported. Tunnel checks require an IPv4 endpoint.",
                ),
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(tr(lang, "Найти серверы", "Find endpoints"))
                .clicked()
            {
                self.scan_endpoints(&ctx);
            }
            ui.checkbox(&mut self.settings.ipv6, "IPv6");
            ui.label("MTU");
            let min = if self.settings.ipv6 { 1280 } else { 576 };
            ui.add(DragValue::new(&mut self.settings.mtu).range(min..=1500));
        });
        ui.collapsing(tr(lang,"Параметры сети и поиска","Network and scan options"),|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.label(tr(lang,"Адресов на подсеть","IPs per subnet"));
                ui.add(DragValue::new(&mut self.sample).range(1..=15));
                ui.checkbox(&mut self.all_ports,tr(lang,"Все порты","All ports"));
            });
            ui.horizontal_wrapped(|ui|{
                ui.checkbox(&mut self.settings.keepalive_enabled,"PersistentKeepalive");
                if self.settings.keepalive_enabled {
                    ui.add(DragValue::new(&mut self.settings.keepalive_sec).range(1..=65535).suffix(tr(lang," с"," s")));
                }
            });
            let route=if self.settings.ipv6{"0.0.0.0/0, ::/0"}else{"0.0.0.0/0"};
            field(ui,"AllowedIPs",&mut self.settings.allowed_ips,route);
            key(ui,tr(lang,"Пустое поле направляет весь трафик выбранных семейств IP через туннель.",
                "A blank field routes all traffic for the selected IP families through the tunnel."));
        });
        ui.separator();
        title(ui, tr(lang, "DNS-серверы", "DNS servers"));
        ui.add(
            TextEdit::singleline(&mut self.settings.dns_input)
                .desired_width(f32::INFINITY)
                .hint_text(tr(lang, "IP-адреса через запятую", "Comma-separated IPs")),
        );
        let previous_key = self.selected_service.clone();
        let previous_probes = self.dns_probes;
        let previous_compare = self.compare_direct;
        let previous_direct = self.direct_dns;
        egui::ComboBox::from_id_salt("dns_service")
            .width(ui.available_width())
            .truncate()
            .selected_text(self.provider_label())
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut self.selected_service,
                    String::new(),
                    tr(lang, "Только обычные DNS", "Standard DNS only"),
                );
                ui.selectable_value(
                    &mut self.selected_service,
                    "all".to_owned(),
                    tr(lang, "Все провайдеры", "All providers"),
                );
                for p in &self.providers {
                    let response =
                        ui.selectable_value(&mut self.selected_service, p.key.clone(), &p.label);
                    if !p.note.is_empty() {
                        response.on_hover_text(&p.note);
                    }
                }
            });
        if self.settings.endpoint.trim().is_empty() {
            ui.checkbox(
                &mut self.direct_dns,
                tr(
                    lang,
                    "Проверять DNS через текущую сеть",
                    "Check DNS on current connection",
                ),
            );
        } else {
            ui.checkbox(
                &mut self.compare_direct,
                tr(
                    lang,
                    "Сравнить с текущей сетью",
                    "Compare with current connection",
                ),
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.dns_ready(),
                    Button::new(tr(lang, "Проверить DNS", "Check DNS")),
                )
                .clicked()
            {
                self.scan_dns(&ctx);
            }
            ui.label(tr(lang, "Запросов", "Probes"));
            ui.add(DragValue::new(&mut self.dns_probes).range(1..=10));
        });
        if self.selected_service != previous_key
            || self.dns_probes != previous_probes
            || self.compare_direct != previous_compare
            || self.direct_dns != previous_direct
        {
            self.services.clear();
        }
        ui.collapsing(
            tr(lang, "Редактор провайдеров", "Manage providers"),
            |ui| self.provider_editor(ui),
        );
        ui.separator();
        ui.collapsing(
            tr(lang, "Параметры AmneziaWG", "AmneziaWG parameters"),
            |ui| self.draw_advanced(ui),
        );
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.settings.connection_options(lang, false).is_ok(),
                    Button::new(tr(lang, "Проверить сервисы", "Check services")),
                )
                .clicked()
            {
                self.start(&ctx, Action::Smoke);
            }
            if ui
                .add(primary(tr(lang, "Экспорт .conf", "Export .conf")))
                .clicked()
            {
                self.tab = Tab::Preview;
                self.reveal = false;
            }
        });
        if self.account.is_none() {
            key(ui,tr(lang,"При первом запросе к WARP или экспорте программа загрузит ключи из кэша или зарегистрирует аккаунт.",
                "The first WARP request or export loads cached keys or registers an account."));
        }
        if let Err(e) = self.settings.render_options(lang) {
            ui.colored_label(
                if self.settings.endpoint.trim().is_empty() {
                    MUTED
                } else {
                    AMBER
                },
                e,
            );
        }
    }

    fn provider_label(&self) -> String {
        if self.selected_service.is_empty() {
            return tr(self.lang, "Только обычные DNS", "Standard DNS only").into();
        }
        self.providers
            .iter()
            .find(|p| p.key == self.selected_service)
            .map(|p| p.label.clone())
            .unwrap_or_else(|| tr(self.lang, "Все провайдеры", "All providers").into())
    }

    fn provider_editor(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        field(
            ui,
            tr(lang, "Название", "Name"),
            &mut self.new_dns_label,
            tr(lang, "Необязательно", "Optional"),
        );
        field(
            ui,
            tr(lang, "Домен или IP", "Domain or IPs"),
            &mut self.new_dns_target,
            "dns.example.org",
        );
        ui.checkbox(
            &mut self.new_dns_standard,
            tr(lang, "Обычный DNS", "Standard DNS"),
        );
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr(lang, "Добавить", "Add")).clicked() {
                match new_provider(
                    &self.new_dns_label,
                    &self.new_dns_target,
                    self.new_dns_standard,
                    &self.providers,
                    lang,
                ) {
                    Err(e) => self.notify(Tone::Error, e),
                    Ok(provider) => {
                        let key = provider.key.clone();
                        let mut providers = self.providers.clone();
                        providers.push(provider);
                        self.start(ui.ctx(), Action::SaveProviders(providers, key));
                    }
                }
            }
            if ui
                .add_enabled(
                    !self.selected_service.is_empty()
                        && self.selected_service != "all"
                        && self.providers.len() > 1,
                    Button::new(tr(lang, "Удалить выбранного", "Remove selected")),
                )
                .clicked()
            {
                self.confirmation = Some(Confirmation::RemoveProvider);
            }
        });
    }

    fn scan_endpoints(&mut self, ctx: &egui::Context) {
        self.start(
            ctx,
            Action::Endpoints {
                sample: self.sample,
                workers: self.workers,
                all_ports: self.all_ports,
            },
        );
    }

    fn dns_ready(&self) -> bool {
        self.settings.valid_endpoint()
            || self.settings.endpoint.trim().is_empty() && self.direct_dns
    }

    fn scan_dns(&mut self, ctx: &egui::Context) {
        self.start(
            ctx,
            Action::Dns {
                key: self.selected_service.clone(),
                providers: self.providers.clone(),
                probes: self.dns_probes,
                compare: self.compare_direct,
                direct: self.direct_dns && self.settings.endpoint.trim().is_empty(),
            },
        );
    }

    fn draw_advanced(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            ui.label(tr(lang, "Профиль I1", "I1 profile"));
            egui::ComboBox::from_id_salt("profile")
                .width(85.)
                .selected_text(&self.profile_input)
                .show_ui(ui, |ui| {
                    for value in ["quic", "dns", "sip", "raw", "none", "custom"] {
                        ui.selectable_value(&mut self.profile_input, value.into(), value);
                    }
                });
            if ui.button(tr(lang, "Применить", "Apply")).clicked() {
                if self.profile_input == "custom" {
                    self.settings.obf.profile = self.profile_input.clone();
                } else {
                    self.start(
                        ui.ctx(),
                        Action::Preset {
                            version: self.settings.obf.version.clone(),
                            profile: self.profile_input.clone(),
                            input: self.i1_input.clone(),
                            i1_only: true,
                        },
                    );
                }
            }
        });
        if !matches!(self.profile_input.as_str(), "none" | "custom") {
            field(
                ui,
                tr(lang, "Домен или текст", "Domain or text"),
                &mut self.i1_input,
                "example.org",
            );
        }
        key(
            ui,
            &format!(
                "{} · {}",
                tr(lang, "Используется", "In use"),
                self.settings.obf.profile
            ),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("Jc:");
            ui.add(egui::DragValue::new(&mut self.settings.obf.jc).range(0..=128));
            ui.label("Jmin:");
            ui.add(egui::DragValue::new(&mut self.settings.obf.jmin).range(0..=1500));
            ui.label("Jmax:");
            ui.add(egui::DragValue::new(&mut self.settings.obf.jmax).range(0..=1500));
        });
        for (name, input) in [
            ("I1", &mut self.settings.obf.i1),
            ("I2", &mut self.settings.obf.i2),
        ] {
            ui.label(name);
            if ui
                .add(
                    TextEdit::singleline(input)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                )
                .changed()
            {
                self.settings.obf.profile = "custom".into();
                self.profile_input = "custom".into();
            }
        }
        ui.collapsing(
            tr(
                lang,
                "Расширенные S1..S4 / H1..H4",
                "Advanced S1..S4 / H1..H4",
            ),
            |ui| {
                if self.settings.obf.version != "1.5" {
                    ui.checkbox(
                        &mut self.settings.obf.emit_s3_s4,
                        tr(lang, "Добавлять S3 и S4", "Include S3 and S4"),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label("S1:");
                    ui.add(egui::DragValue::new(&mut self.settings.obf.s1).range(0..=1500));
                    ui.label("S2:");
                    ui.add(egui::DragValue::new(&mut self.settings.obf.s2).range(0..=1500));
                    if self.settings.obf.emit_s3_s4 {
                        ui.label("S3:");
                        ui.add(egui::DragValue::new(&mut self.settings.obf.s3).range(0..=1500));
                        ui.label("S4:");
                        ui.add(egui::DragValue::new(&mut self.settings.obf.s4).range(0..=1500));
                    } else {
                        self.settings.obf.s3 = 0;
                        self.settings.obf.s4 = 0;
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("H1:");
                    ui.add(egui::DragValue::new(&mut self.settings.obf.h1));
                    ui.label("H2:");
                    ui.add(egui::DragValue::new(&mut self.settings.obf.h2));
                    ui.label("H3:");
                    ui.add(egui::DragValue::new(&mut self.settings.obf.h3));
                    ui.label("H4:");
                    ui.add(egui::DragValue::new(&mut self.settings.obf.h4));
                });
            },
        );

        ui.separator();

        // 5. AWG 3.0 & 3.1
        ui.horizontal_wrapped(|ui| {
            if (self.settings.obf.awg30 || self.settings.obf.awg31)
                && ui.button(tr(lang, "Случайно", "Randomize")).clicked()
            {
                randomize_awg30_fields(&mut self.settings.obf);
                self.status = tr(
                    lang,
                    "Сгенерированы случайные параметры AWG 3.0.",
                    "Randomized AWG 3.0 parameters.",
                )
                .into();
            }
        });
        if self.settings.obf.awg30 || self.settings.obf.awg31 {
            egui::Grid::new("awg3_grid").num_columns(2).show(ui, |ui| {
                ui.label("ContentPaddingAddition:");
                ui.add(
                    TextEdit::singleline(&mut self.settings.obf.content_padding_addition)
                        .desired_width(89.),
                );
                ui.end_row();

                ui.label("RekeyAfterTime:");
                ui.add(
                    TextEdit::singleline(&mut self.settings.obf.rekey_after_time)
                        .desired_width(89.),
                );
                ui.end_row();

                ui.label("RekeyTimeout:");
                ui.add(
                    TextEdit::singleline(&mut self.settings.obf.rekey_timeout).desired_width(89.),
                );
                ui.end_row();

                ui.label("RejectAfterTime:");
                ui.add(
                    TextEdit::singleline(&mut self.settings.obf.reject_after_time)
                        .desired_width(89.),
                );
                ui.end_row();

                ui.label("KeepaliveTimeout:");
                ui.add(
                    TextEdit::singleline(&mut self.settings.obf.keepalive_timeout)
                        .desired_width(89.),
                );
                ui.end_row();

                ui.label("MaxHandshakeAttempts:");
                ui.add(
                    TextEdit::singleline(&mut self.settings.obf.max_handshake_attempts)
                        .desired_width(89.),
                );
                ui.end_row();
            });
        }
        if self.settings.obf.awg31 {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.settings.obf.random_trailers,
                    "RandomTrailers = on",
                );
                ui.checkbox(
                    &mut self.settings.obf.disable_cookies,
                    "DisableCookies = on",
                );
            });
        }
    }

    fn draw_endpoints(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let idle = self.job.is_none();
        if self.endpoints.is_empty() {
            ui.add_space(12.);
            title(
                ui,
                tr(lang, "Настройка подключения", "Set up your connection"),
            );
            ui.add_space(4.);
            card(ui, |ui| {
                ui.colored_label(ACCENT, tr(lang, "Быстрая проверка", "Quick check"));
                self.quick_controls(ui);
            });
            ui.add_space(3.);
            title(ui, tr(lang, "Ручная настройка", "Manual setup"));
            card(ui, |ui| {
                ui.colored_label(ACCENT, tr(lang, "01    Сервер WARP", "01    WARP endpoint"));
                ui.label(tr(lang,"Введите адрес слева или найдите доступные серверы. В таблице появятся задержка и потери пакетов.",
                    "Enter an endpoint on the left or find reachable servers. The table shows latency and packet loss."));
                if ui
                    .add_enabled(
                        idle,
                        Button::new(tr(lang, "Найти серверы", "Find endpoints")),
                    )
                    .clicked()
                {
                    self.scan_endpoints(ui.ctx());
                }
            });
            card(ui, |ui| {
                ui.colored_label(ACCENT, tr(lang, "02    Выбор DNS", "02    Choose DNS"));
                ui.label(tr(lang,"Оставьте текущие адреса или сравните провайдеров. Вы можете сменить DNS после проверки.",
                    "Keep your current DNS addresses or compare providers. Choose a provider after the checks."));
                if ui.button(tr(lang, "Перейти к DNS", "View DNS")).clicked() {
                    self.tab = Tab::Dns;
                }
            });
            card(ui, |ui| {
                ui.colored_label(
                    ACCENT,
                    tr(lang, "03    Проверка и экспорт", "03    Check and export"),
                );
                ui.label(tr(lang,"Проверьте ответы сервисов через временный туннель. Затем сохраните .conf и импортируйте его в AmneziaWG.",
                    "Check service responses through a temporary tunnel. Then save the .conf and import it in AmneziaWG."));
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr(lang, "Проверка", "Service checks")).clicked() {
                        self.tab = Tab::Smoke;
                    }
                    if ui
                        .button(tr(lang, "Экспорт файла", "Export file"))
                        .clicked()
                    {
                        self.tab = Tab::Preview;
                    }
                });
            });
            return;
        }
        title(ui, tr(lang, "Серверы WARP", "WARP endpoints"));
        key(
            ui,
            tr(
                lang,
                "Страну выхода сообщает Cloudflare. Регион других сервисов может отличаться.",
                "Cloudflare reports the exit country. Other services may see a different region.",
            ),
        );
        let mut picked = None;
        ScrollArea::horizontal()
            .id_salt("ep_scroll")
            .show(ui, |ui| {
                egui::Grid::new("ep_table")
                    .striped(true)
                    .spacing([12., 6.])
                    .show(ui, |ui| {
                        for h in [
                            tr(lang, "Выбор", "Select"),
                            tr(lang, "Сервер", "Endpoint"),
                            "RTT",
                            tr(lang, "Потери", "Loss"),
                            tr(lang, "Узел", "Node"),
                            tr(lang, "Регион", "Region"),
                            "IP",
                        ] {
                            ui.strong(h);
                        }
                        ui.end_row();
                        for ep in &self.endpoints {
                            let chosen = self.settings.endpoint.trim() == ep.endpoint;
                            let pick_label = if chosen {
                                tr(lang, "Выбран", "Selected")
                            } else {
                                tr(lang, "Выбрать", "Select")
                            };
                            if ui
                                .add_enabled(idle, Button::selectable(chosen, pick_label))
                                .clicked()
                                && !chosen
                            {
                                picked = Some(ep.endpoint.clone());
                            }
                            ui.monospace(&ep.endpoint);
                            ui.label(format!("{} {}", ep.rtt_ms, tr(lang, "мс", "ms")));
                            ui.colored_label(
                                if ep.loss > 0. { AMBER } else { TEXT },
                                format!("{:.0}%", ep.loss * 100.),
                            );
                            ui.label(&ep.colo);
                            ui.label(&ep.loc);
                            ui.monospace(&ep.exit_ip);
                            ui.end_row();
                        }
                    });
            });
        if let Some(value) = picked {
            let before = self.settings.clone();
            self.settings.endpoint = value;
            self.on_settings_changed(&before);
            self.notify(Tone::Info, tr(lang, "Сервер выбран", "Endpoint selected"));
        }
    }

    fn draw_dns(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let idle = self.job.is_none();
        title(ui, tr(lang, "Сравнение DNS", "Compare DNS providers"));
        let target = if !self.dns_ready() {
            tr(
                lang,
                "Укажите сервер IPv4 или выберите проверку через текущую сеть.",
                "Select an IPv4 endpoint or opt in to a check on the current connection.",
            )
        } else if self.settings.endpoint.trim().is_empty() {
            tr(lang, "Текущая сеть", "Current network")
        } else {
            self.settings.endpoint.trim()
        };
        ui.colored_label(MUTED, format!("{}  ·  {}", self.provider_label(), target));
        let standard = self.selected_service.is_empty()
            || self
                .providers
                .iter()
                .any(|p| p.key == self.selected_service && p.standard);
        if standard {
            ui.label(tr(lang,"Ответы DNS подсчитаны по провайдерам. Адрес исключается, если он ответил менее чем на половину запросов.",
                "Each resolver is sampled repeatedly. Addresses with fewer than half of the DNS queries answered are excluded."));
            if self.selected_service.is_empty() {
                let labels = self
                    .providers
                    .iter()
                    .filter(|p| p.standard)
                    .map(|p| p.label.as_str())
                    .collect::<Vec<_>>()
                    .join("  ·  ");
                if labels.is_empty() {
                    ui.colored_label(AMBER, tr(lang,
                        "В каталоге нет обычных DNS. Добавьте адрес или выберите провайдера.",
                        "No standard DNS servers in this catalog. Add one or select a provider."));
                } else {
                    key(ui, &labels);
                }
            }
            if !self.active_vpn.is_empty() {
                key(
                    ui,
                    tr(
                        lang,
                        "VPN и кэш могут влиять на задержку. Сначала сравните долю ответов.",
                        "VPN and cache can affect timings. Compare response rates first.",
                    ),
                );
            }
        } else {
            ui.label(tr(lang,"В статистике HTTP учитывается любой ответ. В 2xx попадают только успешные запросы.",
                "HTTP counts every server response. Only successful requests count toward 2xx."));
        }
        if ui
            .add_enabled(
                idle && self.dns_ready(),
                primary(tr(lang, "Проверить DNS", "Check DNS")),
            )
            .clicked()
        {
            self.scan_dns(ui.ctx());
        }
        let mut picked = None;
        for svc in &self.services {
            card(ui, |ui| {
                let count = svc.healthy_ips.len();
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&svc.label);
                    ui.colored_label(
                        if count == 0 { AMBER } else { ACCENT },
                        format!(
                            "{}/{} {}",
                            count,
                            svc.total_nodes,
                            tr(lang, "узлов", "nodes")
                        ),
                    );
                    key(ui, category(lang, &svc.category));
                });
                ui.horizontal_wrapped(|ui| {
                    if svc.web_ms > 0 {
                        ui.label(format!("DNS  {} {}", svc.web_ms, tr(lang, "мс", "ms")));
                    }
                    if svc.dns_total > 0 {
                        ui.colored_label(
                            if svc.dns_ok == svc.dns_total {
                                GREEN
                            } else {
                                AMBER
                            },
                            format!(
                                "{} {}/{}",
                                tr(lang, "Ответы DNS", "DNS replies"),
                                svc.dns_ok,
                                svc.dns_total
                            ),
                        );
                    }
                    if svc.stab_total > 0 {
                        if let Some(reached) = svc.stab_reached {
                            ui.label(format!("HTTP  {}/{}", reached, svc.stab_total));
                            ui.colored_label(
                                if svc.stab_ok == svc.stab_total {
                                    GREEN
                                } else {
                                    AMBER
                                },
                                format!("2xx  {}/{}", svc.stab_ok, svc.stab_total),
                            );
                        } else {
                            ui.label(format!("HTTP  {}/{}", svc.stab_ok, svc.stab_total));
                        }
                        if svc.https_ms > 0 {
                            ui.label(format!("HTTPS  {} {}", svc.https_ms, tr(lang, "мс", "ms")));
                        }
                    }
                    if !svc.exit.is_empty() && svc.exit != "-" {
                        ui.label(&svc.exit);
                    }
                });
                if !standard && !svc.tags.is_empty() {
                    key(ui, &svc.tags.join("  ·  "));
                }
                dns_details(ui, lang, svc, !self.settings.endpoint.trim().is_empty());
                if count > 0 {
                    let list = svc.healthy_ips.join(", ");
                    ui.monospace(&list);
                    let chosen = self.settings.dns_input == list;
                    let label = if chosen {
                        tr(lang, "Используется", "In use")
                    } else {
                        tr(lang, "Использовать DNS", "Use these DNS servers")
                    };
                    if ui
                        .add_enabled(idle && !chosen, Button::new(label))
                        .clicked()
                    {
                        picked = Some(list);
                    }
                }
                if !svc.dead_ips.is_empty() {
                    ui.colored_label(
                        RED,
                        format!(
                            "{}  {}",
                            tr(lang, "Исключены", "Excluded"),
                            svc.dead_ips.join(", ")
                        ),
                    );
                }
            });
        }
        if let Some(value) = picked {
            let before = self.settings.clone();
            self.settings.dns_input = value;
            self.on_settings_changed(&before);
            self.notify(
                Tone::Info,
                tr(
                    lang,
                    "DNS выбран. Повторите проверку сервисов.",
                    "DNS selected. Run service checks again.",
                ),
            );
        }
    }

    fn summary(&self, ui: &mut Ui) {
        let s = &self.settings;
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(ACCENT, format!("AWG {}", s.obf.version));
            ui.monospace(if s.endpoint.trim().is_empty() {
                tr(lang, "Сервер не выбран", "No endpoint")
            } else {
                s.endpoint.trim()
            });
            ui.label(format!("MTU {}", s.mtu));
            if s.ipv6 {
                ui.label("IPv6");
            }
        });
        ui.monospace(format!("DNS  {}", s.dns_input.trim()));
        if let Err(e) = s.render_options(lang) {
            ui.colored_label(AMBER, e);
        }
    }

    fn quick_controls(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let idle = self.job.is_none();
        let automatic = self.settings.endpoint.trim().is_empty();
        let options = self.settings.connection_options(lang, true);
        let desc = if automatic {
            tr(
                lang,
                "Один стандартный сервер Cloudflare. Без поиска по списку и смены системного VPN.",
                "One default Cloudflare endpoint. No endpoint scan or changes to your system VPN.",
            )
        } else {
            tr(lang,"Сравните текущую сеть с выбранным сервером WARP. Маршруты системы останутся прежними.",
                "Compare your current network with the selected WARP endpoint. System routes stay unchanged.")
        };
        ui.label(desc);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    idle && options.is_ok(),
                    primary(tr(lang, "Проверить WARP", "Check WARP")),
                )
                .clicked()
            {
                self.start(ui.ctx(), Action::Quick);
            }
            if ui
                .add_enabled(
                    idle,
                    Button::new(tr(lang, "Только текущая сеть", "Current network only")),
                )
                .clicked()
            {
                self.start(ui.ctx(), Action::Current);
            }
        });
        if let Err(e) = options {
            ui.colored_label(AMBER, e);
        } else if self.account.is_none() {
            key(ui,tr(lang,"Для WARP нужны ключи. Если кэша нет, программа зарегистрирует устройство. Проверка текущей сети работает без регистрации.",
                "WARP needs keys. If there is no cache, the app registers a device. Current network only requires no registration."));
        }
    }

    fn draw_smoke(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        egui::CollapsingHeader::new(tr(
            lang,
            "Журнал Antigravity · локальная диагностика",
            "Antigravity log · offline diagnostics",
        ))
        .id_salt("antigravity_log")
        .show(ui, |ui| self.draw_diagnose(ui));
        ui.separator();
        let has_result = self.smoke.is_some() || self.baseline.is_some();
        if !has_result && !self.testing_connection {
            title(ui, tr(lang, "Проверка подключения", "Connection check"));
            self.quick_controls(ui);
            if self.settings.valid_endpoint() {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            self.job.is_none(),
                            Button::new(tr(lang, "Только через туннель", "Tunnel only")),
                        )
                        .clicked()
                    {
                        self.start(ui.ctx(), Action::Smoke);
                    }
                    key(
                        ui,
                        tr(
                            lang,
                            "Без сравнения с текущей сетью.",
                            "No current-network comparison.",
                        ),
                    );
                });
            }
        }
        if self.testing_connection {
            card(ui, |ui| {
                if let Some(job) = &self.job {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.strong(job.label);
                        key(
                            ui,
                            &format!("{} {}", job.started.elapsed().as_secs(), tr(lang, "с", "s")),
                        );
                        if ui
                            .add_enabled(
                                !job.cancel.load(Ordering::Acquire),
                                Button::new(tr(lang, "Отменить", "Cancel")),
                            )
                            .clicked()
                        {
                            job.cancel.store(true, Ordering::Release);
                        }
                    });
                    key(
                        ui,
                        tr(
                            lang,
                            "Другие приложения продолжают работать через текущую сеть.",
                            "Other applications keep using the current network.",
                        ),
                    );
                }
            });
        }
        if !self.check_error.is_empty() {
            card(ui, |ui| {
                ui.colored_label(RED, tr(lang, "Проверка прервана", "Check failed"));
                ui.label(&self.check_error);
                if self.check_error.contains("handshake timed out") {
                    key(ui,tr(lang,"Соединение с сервером WARP не установлено. Проверки DNS и HTTP внутри туннеля не запускались.",
                        "The WARP peer did not respond. DNS and HTTP checks inside the tunnel were not run."));
                }
            });
        }
        if has_result {
            title(
                ui,
                tr(
                    lang,
                    "Подключение по данным Cloudflare",
                    "Cloudflare connection report",
                ),
            );
            let ms = tr(lang, "мс", "ms");
            card(ui, |ui| {
                if let Some(base) = &self.baseline {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(tr(lang, "Текущая сеть", "Current network"));
                        if base.available {
                            ui.monospace(report::route_label(&base.loc, &base.colo));
                            ui.colored_label(MUTED, report::warp_label(&base.warp, lang));
                            key(ui, &format!("Trace {} {ms}", base.trace_ms));
                        } else {
                            ui.colored_label(
                                AMBER,
                                tr(
                                    lang,
                                    "Cloudflare Trace не ответил",
                                    "Cloudflare Trace unavailable",
                                ),
                            );
                        }
                    });
                }
                if let Some(smoke) = &self.smoke {
                    let meta = &smoke.meta;
                    if self.baseline.is_some() {
                        ui.separator();
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!(
                            "{} · AWG {}",
                            tr(lang, "Туннель", "Tunnel"),
                            self.settings.obf.version
                        ));
                        ui.monospace(report::route_label(&meta.loc, &meta.colo));
                        ui.colored_label(
                            if report::active(&meta.warp) {
                                GREEN
                            } else {
                                AMBER
                            },
                            report::warp_label(&meta.warp, lang),
                        );
                        key(ui, &format!("Trace {} {ms}", meta.trace_ms));
                    });
                    key(
                        ui,
                        &format!(
                            "{} {} {ms}  ·  MTU {}",
                            tr(lang, "Подключение за", "Connected in"),
                            meta.connect_ms,
                            self.settings.mtu
                        ),
                    );
                }
            });
            ui.horizontal_wrapped(|ui| {
                if !self.testing_connection {
                    let label = if self.smoke.is_none() {
                        tr(lang, "Проверить WARP", "Check WARP")
                    } else {
                        tr(lang, "Повторить", "Run again")
                    };
                    if ui
                        .add_enabled(self.job.is_none(), Button::new(label))
                        .clicked()
                    {
                        let action = if self.baseline.is_some() {
                            Action::Quick
                        } else {
                            Action::Smoke
                        };
                        self.start(ui.ctx(), action);
                    }
                    if self.smoke.is_some()
                        && ui
                            .add_enabled(
                                self.job.is_none(),
                                primary(tr(lang, "К экспорту", "Export profile")),
                            )
                            .clicked()
                    {
                        self.tab = Tab::Preview;
                    }
                    if ui
                        .button(tr(
                            lang,
                            "Копировать отчёт без IP",
                            "Copy report without IPs",
                        ))
                        .clicked()
                    {
                        let mut summary = report::summary(
                            lang,
                            self.baseline.as_ref(),
                            self.smoke.as_ref(),
                            &self.settings.obf.version,
                            self.settings.mtu,
                        );
                        if !self.check_error.is_empty() {
                            summary.push('\n');
                            summary.push_str(report::failure_label(lang, &self.check_error));
                        }
                        if let Some(recent) = self.recent.summary(lang) {
                            summary.push('\n');
                            summary.push_str(&recent);
                        }
                        ui.ctx().copy_text(summary);
                        self.notify(
                            Tone::Info,
                            tr(
                                lang,
                                "Отчёт скопирован без ключей и IP-адресов.",
                                "Report copied without keys or IP addresses.",
                            ),
                        );
                    }
                }
            });
            if self.smoke.is_none() && !self.testing_connection {
                if self.check_error.is_empty() {
                    key(ui,tr(lang,"Эта проверка не подключает WARP. Для WARP нужны ключи из кэша или регистрация устройства.",
                        "This check does not connect to WARP. Testing WARP requires cached keys or device registration."));
                }
                if ui
                    .add_enabled(
                        self.job.is_none(),
                        Button::new(tr(lang, "Обновить текущую сеть", "Refresh current network")),
                    )
                    .clicked()
                {
                    self.start(ui.ctx(), Action::Current);
                }
            }
        }
        if !self.testing_connection {
            if let Some(recent) = self.recent.summary(lang) {
                ui.separator();
                key(ui, &recent);
                if ui
                    .small_button(tr(lang, "Сбросить сводку", "Clear summary"))
                    .clicked()
                {
                    self.recent.clear();
                }
            }
        }
        if let Some(smoke) = &self.smoke {
            ui.add_space(3.);
            title(ui, tr(lang, "Доступность сервисов", "Service connectivity"));
            key(ui,tr(lang,"Анонимные запросы проверяют связь. Страну и доступ к модели Google определяет отдельно.",
                "Anonymous requests check connectivity. Google determines region and model access separately."));
            if smoke.checks.is_empty() {
                ui.colored_label(
                    AMBER,
                    tr(lang, "Нет результатов проверки.", "No checks returned."),
                );
            }
            for item in &smoke.checks {
                let (tone, label) = http_outcome(item, lang);
                card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(&item.target);
                        if item.code > 0 {
                            ui.colored_label(tone.color(), format!("HTTP {}", item.code));
                        }
                        ui.colored_label(tone.color(), label);
                        if report::expected_challenge(item) {
                            key(
                                ui,
                                tr(lang, "Ожидаемо без входа", "Expected without sign-in"),
                            );
                        }
                    });
                    let ms = tr(lang, "мс", "ms");
                    ui.horizontal_wrapped(|ui| {
                        if item.dns_attempts > 0 {
                            key(ui, &format!("DNS {} {ms}", item.dns_ms));
                            if item.dns_server > 1 {
                                ui.colored_label(
                                    AMBER,
                                    format!(
                                        "{} #{}",
                                        tr(lang, "Резервный DNS", "Fallback DNS"),
                                        item.dns_server
                                    ),
                                );
                            } else if item.dns_attempts > 1 {
                                key(
                                    ui,
                                    &format!(
                                        "{} {}",
                                        tr(lang, "Запросов DNS", "DNS queries"),
                                        item.dns_attempts
                                    ),
                                );
                            }
                        }
                        if item.rtt_ms > 0 {
                            key(ui, &format!("HTTPS {} {ms}", item.rtt_ms));
                        }
                    });
                    if !item.err.is_empty() {
                        ui.label(&item.err);
                    }
                });
            }
            ui.collapsing(
                tr(lang, "Показать IP-адреса", "Show IP addresses"),
                |ui| {
                    ui.monospace(format!("Cloudflare   {}", smoke.meta.exit_ip));
                    for item in &smoke.checks {
                        if !item.resolved.is_empty() {
                            ui.monospace(format!("{}   {}", item.target, item.resolved));
                        }
                    }
                },
            );
        }
    }

    fn draw_diagnose(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        key(ui, tr(lang,
            "Укажите путь к файлу. Разбор запускается по кнопке, без подключения к сети и регистрации WARP.",
            "Enter a file path and run the analysis locally. No network or WARP account required.",
        ));
        let idle = self.job.is_none();
        if ui
            .add_enabled(
                idle,
                TextEdit::singleline(&mut self.log_path)
                    .hint_text("language_server.log")
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            self.log_report.clear();
            #[cfg(windows)]
            if let Some(path) = self
                .log_path
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
            {
                self.log_path = path.to_owned();
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    idle && !self.log_path.trim().is_empty(),
                    Button::new(tr(
                        lang,
                        "Разобрать журнал Antigravity",
                        "Analyze Antigravity log",
                    )),
                )
                .clicked()
            {
                self.start(
                    ui.ctx(),
                    Action::Diagnose {
                        path: self.log_path.clone(),
                    },
                );
            }
            if !self.log_path.is_empty()
                && ui
                    .add_enabled(idle, Button::new(tr(lang, "Очистить", "Clear")))
                    .clicked()
            {
                self.log_path.clear();
                self.log_report.clear();
            }
        });
        if !self.log_report.is_empty() {
            card(ui, |ui| {
                ui.label(&self.log_report);
            });
        }
    }

    fn draw_export(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let ready = self.job.is_none() && self.settings.render_options(lang).is_ok();
        title(ui, tr(lang, "Экспорт AmneziaWG", "AmneziaWG export"));
        if !self.preview_edited {
            self.summary(ui);
        }
        if self.preview_edited {
            ui.colored_label(AMBER, tr(lang,
                "Сохраняется текст редактора. Ручные правки не проверены в туннеле.",
                "The editor text will be saved. Manual edits have not been tested in the tunnel."));
            if self.preview_dirty {
                key(
                    ui,
                    tr(
                        lang,
                        "Чтобы изменить параметры, сохраните или отмените правки.",
                        "Save or discard your edits to unlock the settings.",
                    ),
                );
            }
        } else if let Some(smoke) = &self.smoke {
            let passed = report::healthy(smoke);
            ui.colored_label(
                if passed { GREEN } else { AMBER },
                if passed {
                    tr(
                        lang,
                        "WARP подтверждён, сервисы ответили ожидаемо.",
                        "WARP confirmed. Services responded as expected.",
                    )
                } else {
                    tr(
                        lang,
                        "Есть замечания к проверке. Откройте вкладку «Проверка».",
                        "There are warnings on the Checks tab.",
                    )
                },
            );
        } else {
            key(
                ui,
                tr(
                    lang,
                    "Эта конфигурация ещё не проверена через WARP.",
                    "This configuration has not been tested through WARP.",
                ),
            );
        }
        if !self.preview_edited && !self.settings.allowed_ips.trim().is_empty() {
            key(
                ui,
                tr(
                    lang,
                    "Проверка туннеля не тестирует правила AllowedIPs в вашем клиенте.",
                    "The tunnel check does not verify your client's AllowedIPs rules.",
                ),
            );
        }
        ui.separator();
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            field(
                ui,
                tr(lang, "Файл", "File"),
                &mut self.out_path,
                "awg-warp.conf",
            );
        });
        if !self.out_path.trim().is_empty() {
            key(
                ui,
                &backend::resolve_path(&self.out_path).display().to_string(),
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    ready && !self.preview_dirty,
                    Button::new(if self.preview_edited {
                        tr(lang, "Из формы", "From settings")
                    } else {
                        tr(lang, "Предпросмотр", "Preview")
                    }),
                )
                .clicked()
            {
                self.start(
                    ui.ctx(),
                    Action::Render {
                        path: String::new(),
                        overwrite: false,
                    },
                );
            }
            if ui
                .add_enabled(
                    ready && !self.out_path.trim().is_empty(),
                    primary(tr(lang, "Сохранить .conf", "Save .conf")),
                )
                .clicked()
            {
                self.request_save(ui.ctx(), false);
            }
            if self.preview_dirty
                && ui
                    .add_enabled(
                        self.job.is_none(),
                        Button::new(tr(lang, "Отменить правки", "Discard edits")),
                    )
                    .clicked()
            {
                self.reveal = false;
                self.confirmation = Some(Confirmation::DiscardEdits);
            }
        });
        key(
            ui,
            tr(
                lang,
                "В файле есть приватный ключ. Не публикуйте его и не отправляйте другим людям.",
                "The file includes a private key. Keep it private and do not share it.",
            ),
        );
        if !self.preview.is_empty() || self.preview_edited {
            ui.separator();
            if self.job.is_some() {
                ui.disable();
            }
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.reveal,
                    tr(lang, "Показать ключ и редактировать", "Reveal key and edit"),
                );
                if ui
                    .add_enabled(
                        !self.preview.trim().is_empty(),
                        Button::new(tr(lang, "Копировать с ключом", "Copy with private key")),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(self.preview.clone());
                    self.notify(
                        Tone::Info,
                        tr(
                            lang,
                            "Файл с ключом скопирован в буфер обмена.",
                            "Configuration and private key copied to clipboard.",
                        ),
                    );
                }
            });
            if self.reveal {
                if ui
                    .add(
                        TextEdit::multiline(&mut self.preview)
                            .id(egui::Id::unique(("config-editor", self.preview_generation)))
                            .desired_rows(12)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    )
                    .changed()
                {
                    self.preview_edited = true;
                    self.preview_dirty = true;
                    self.notify(
                        Tone::Warning,
                        tr(lang, "Есть несохранённые правки", "Unsaved edits"),
                    );
                }
            } else if self.preview_edited {
                // Manual edits may have copied sensitive values into comments
                // or moved them to unrecognized fields. Hide the entire draft.
                key(
                    ui,
                    tr(
                        lang,
                        "Текст скрыт вместе с ключом.",
                        "The edited text is hidden along with the key.",
                    ),
                );
            } else {
                let masked = mask_private_keys(&self.preview);
                let mut shown = masked.as_str();
                ui.add(
                    TextEdit::multiline(&mut shown)
                        .desired_rows(12)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            }
        }
    }
}

fn randomize_awg30_fields(obf: &mut Obfuscation) {
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    if seed == 0 {
        seed = 0x9e3779b97f4a7c15;
    }
    let mut next_range = |lo_min: u64, lo_max: u64, hi_min: u64, hi_max: u64| -> String {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let lo = lo_min + (seed % (lo_max - lo_min + 1));
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let hi = hi_min + (seed % (hi_max - hi_min + 1));
        format!("{lo}-{hi}")
    };
    obf.awg30 = true;
    obf.content_padding_addition = next_range(5, 49, 50, 110);
    obf.max_handshake_attempts = next_range(5, 24, 25, 40);
    obf.keepalive_timeout = next_range(5, 10, 11, 25);
    obf.reject_after_time = next_range(50, 99, 100, 200);
    obf.rekey_after_time = next_range(50, 99, 100, 150);
    obf.rekey_timeout = next_range(3, 9, 10, 15);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw_text(app: &mut WarpForgeApp, ctx: &egui::Context, size: egui::Vec2) -> String {
        let frame = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |ui| app.draw(ui),
        );
        let mut text = String::new();
        for item in frame.shapes {
            if let egui::Shape::Text(label) = item.shape {
                text.push_str(label.galley.text());
                text.push('\n');
            }
        }
        text
    }

    #[test]
    fn compared_resolvers_show_both_routes_and_unrequested_checks_stay_blank() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = WarpForgeApp::blank(Lang::Ru);
        app.ready = true;
        app.tab = Tab::Dns;
        app.settings.endpoint = "192.0.2.1:2408".into();
        app.services = vec![serde_json::from_value(json!({
            "key":"test", "label":"Test DNS", "category":"Standard (no geo-bypass)",
            "healthy_ips":["192.0.2.2"],"dead_ips":["192.0.2.3"], "total_nodes":2, "web_ms":18,
            "dns_ok":3, "dns_total":6, "https_ms":0,"stab_ok":0,"stab_total":0,
            "nodes":[
                {"ip":"192.0.2.2","ok":3,"total":3,"median_ms":18,"direct_ok":false},
                {"ip":"192.0.2.3","ok":0,"total":3,"median_ms":0,"direct_ok":true,"direct_ms":31}
            ]
        }))
        .unwrap()];
        let size = vec2(1150., 780.);
        let text = draw_text(&mut app, &ctx, size);
        assert!(
            text.contains("WARP 3/3") && text.contains("Текущая сеть 0/1"),
            "{text}"
        );
        assert!(text.contains("WARP 0/3") && text.contains("Текущая сеть 1/1 · 31 мс"));
        for node in &mut app.services[0].nodes {
            node.direct_ok = None;
        }
        let text = draw_text(&mut app, &ctx, size);
        assert!(
            text.contains("WARP 3/3")
                && !text.contains("Текущая сеть 0/1")
                && !text.contains("31 мс")
        );
    }

    #[test]
    fn hidden_edits_do_not_leak_data_from_unrecognized_fields() {
        let ctx = egui::Context::default();
        install_style(&ctx);
        let mut app = WarpForgeApp::blank(Lang::En);
        app.ready = true;
        app.tab = Tab::Preview;
        app.settings.endpoint = "192.0.2.1:2408".into();
        app.preview = "[Interface]\n# example-private-comment\n".into();
        app.preview_edited = true;
        app.preview_dirty = true;
        let size = vec2(1150., 960.);
        let hidden = draw_text(&mut app, &ctx, size);
        assert!(hidden.contains("Discard edits") && !hidden.contains("example-private-comment"));
        app.reveal = true;
        let visible = draw_text(&mut app, &ctx, size);
        assert!(visible.contains("example-private-comment"));
        app.reveal = false;
        let hidden = draw_text(&mut app, &ctx, size);
        assert!(!hidden.contains("example-private-comment"));
        app.preview.clear();
        let empty = draw_text(&mut app, &ctx, size);
        assert!(empty.contains("Reveal key and edit") && empty.contains("Discard edits"));
    }

    #[test]
    fn english_and_russian_frames_render_without_network_or_secrets() {
        for lang in [Lang::En, Lang::Ru] {
            for size in [vec2(830., 540.), vec2(1150., 780.)] {
                let ctx = egui::Context::default();
                install_style(&ctx);
                let mut app = WarpForgeApp::blank(lang);
                app.ready = true;
                let intro = draw_text(&mut app, &ctx, size);
                assert!(intro.contains("WarpForge"));
                assert!(intro.contains(tr(
                    lang,
                    "Настройка подключения",
                    "Set up your connection"
                )));
                app.settings.endpoint = "192.0.2.1:443".into();
                app.preview = "[Interface]\nPrivateKey = test-secret\n".into();
                app.smoke = Some(
                    serde_json::from_value(json!({
                        "meta":{"exit_ip":"192.0.2.2","colo":"ABC","loc":"ZZ"},
                        "checks":[{"target":"API","resolved":"192.0.2.3","code":401,
                                   "rtt_ms":15,"status":"auth_required"}]
                    }))
                    .unwrap(),
                );
                app.services = vec![serde_json::from_value(json!({
                    "key":"test", "label":"Test provider", "category":"Standard (no geo-bypass)",
                    "healthy_ips":["192.0.2.1"], "total_nodes":1, "web_ms":8, "https_ms":22,
                    "stab_reached":5, "stab_ok":2,"stab_total":6
                }))
                .unwrap()];
                for tab in [Tab::Dns, Tab::Smoke, Tab::Preview] {
                    app.tab = tab;
                    let text = draw_text(&mut app, &ctx, size);
                    assert!(!text.contains("test-secret"));
                    match tab {
                        Tab::Dns => assert!(text.contains("5/6") && text.contains("2/6")),
                        Tab::Smoke => assert!(
                            text.contains("Antigravity")
                                && !text.contains("language_server.log")
                                && text.contains("401")
                                && text.contains(tr(lang, "Нужна авторизация", "Sign-in required"))
                        ),
                        Tab::Preview => assert!(text.contains("********")),
                        _ => unreachable!(),
                    }
                    assert!(app.job.is_none());
                }
                app.confirmation = Some(Confirmation::Overwrite);
                draw_text(&mut app, &ctx, size);
                let dialog = draw_text(&mut app, &ctx, size);
                assert!(dialog.contains(tr(lang, "Отмена", "Cancel")));
                assert!(dialog.contains(tr(lang, "Подтвердить", "Confirm")));
            }
        }
    }
}
