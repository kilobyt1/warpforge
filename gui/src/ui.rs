use eframe::egui;

use crate::backend::ProviderInfo;
use crate::i18n::{tr, Lang};
use crate::model::{
    provider_key, provider_target, randomize_awg30_fields, smoke_status_label, RightTab, SmokeTone,
};
use crate::WarpForgeApp;

impl WarpForgeApp {
    pub(crate) fn draw_top_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let lang = self.lang;
        egui::Panel::top("top_bar").show(ui, |ui| {
            if self.busy.is_some() || self.env_pending {
                ui.disable();
            }
            ui.horizontal_wrapped(|ui| {
                ui.heading("warpforge GUI");
                ui.separator();

                ui.label(tr(lang, "Тип конфига:", "Config type:"));
                for ver in ["1.5", "2.0", "3.0", "3.1"] {
                    let selected = self.obf.version == ver;
                    let tip = match ver {
                        "1.5" => tr(
                            lang,
                            "AmneziaWG 1.0+ (максимальная совместимость, без S3/S4)",
                            "AmneziaWG 1.0+ (max compatibility, no S3/S4)",
                        ),
                        "2.0" => tr(
                            lang,
                            "AmneziaWG 2.0+ (S1..S4 + QUIC I1)",
                            "AmneziaWG 2.0+ (S1..S4 + QUIC I1)",
                        ),
                        "3.0" => tr(
                            lang,
                            "AmneziaWG 3.0+ (ContentPaddingAddition и тайминги)",
                            "AmneziaWG 3.0+ (ContentPaddingAddition & timings)",
                        ),
                        _ => tr(
                            lang,
                            "AmneziaWG 3.1+ (RandomTrailers + DisableCookies)",
                            "AmneziaWG 3.1+ (RandomTrailers + DisableCookies)",
                        ),
                    };
                    if ui
                        .selectable_label(selected, format!("WARP {ver}"))
                        .on_hover_text(tip)
                        .clicked()
                        && !selected
                    {
                        // Keep the current version and its hint until the preset succeeds.
                        let prof = if ver == "3.0" || ver == "3.1" {
                            "sip"
                        } else {
                            "quic"
                        };
                        self.spawn_preset(
                            ctx.clone(),
                            ver.to_string(),
                            prof.to_string(),
                            self.i1_input.clone(),
                            ver == "3.0" || ver == "3.1",
                            false,
                        );
                    }
                }

                ui.separator();
                let is_busy = self.busy.is_some();
                if ui
                    .add_enabled(
                        !is_busy,
                        egui::Button::new(tr(lang, "Предпросмотр .conf", "Preview .conf")),
                    )
                    .clicked()
                {
                    self.spawn_render(ctx.clone(), false);
                }
                if ui
                    .add_enabled(
                        !is_busy,
                        egui::Button::new(tr(lang, "Сохранить .conf", "Save .conf")),
                    )
                    .clicked()
                {
                    self.spawn_render(ctx.clone(), true);
                }
                if !self.conf_preview.is_empty()
                    && ui.button(tr(lang, "Копировать", "Copy")).clicked()
                {
                    ctx.copy_text(self.conf_preview.clone());
                    self.is_error = false;
                    self.status = tr(
                        lang,
                        "Конфиг скопирован в буфер обмена.",
                        "Config copied to clipboard.",
                    )
                    .into();
                }

                ui.separator();
                if ui.selectable_label(lang == Lang::Ru, "RU").clicked() {
                    self.switch_lang(&ctx, Lang::Ru);
                }
                if ui.selectable_label(lang == Lang::En, "EN").clicked() {
                    self.switch_lang(&ctx, Lang::En);
                }
            });

            let compat_hint = match self.obf.version.as_str() {
                "1.5" => tr(
                    lang,
                    "Режим WARP 1.5 -> нужен клиент AmneziaWG 1.0+ (не обычный WireGuard)",
                    "Mode WARP 1.5 -> requires AmneziaWG client 1.0+ (not plain WireGuard)",
                ),
                "2.0" => tr(
                    lang,
                    "Режим WARP 2.0 -> нужен клиент AmneziaWG 2.0+ (S1..S4 + QUIC I1, не обычный WireGuard)",
                    "Mode WARP 2.0 -> requires AmneziaWG client 2.0+ (S1..S4 + QUIC I1, not plain WireGuard)",
                ),
                "3.0" => tr(
                    lang,
                    "Режим WARP 3.0 -> нужен клиент AmneziaWG 3.0+ (для старых клиентов выберите 2.0 или 1.5)",
                    "Mode WARP 3.0 -> requires AmneziaWG client 3.0+ (use 2.0 or 1.5 for older clients)",
                ),
                _ => tr(
                    lang,
                    "Режим WARP 3.1 -> нужен клиент AmneziaWG 3.1+ (для старых клиентов выберите 2.0 или 1.5)",
                    "Mode WARP 3.1 -> requires AmneziaWG client 3.1+ (use 2.0 or 1.5 for older clients)",
                ),
            };
            ui.small(compat_hint);

            if !self.active_vpn.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(235, 180, 70),
                        format!(
                            "{}: {} —",
                            tr(lang, "Активный VPN", "Active VPN"),
                            self.active_vpn.join(", ")
                        ),
                    );
                    if self.can_bypass_mark {
                        ui.checkbox(
                            &mut self.use_bypass_mark,
                            tr(lang, "Обход через SO_MARK", "Bypass via SO_MARK"),
                        );
                        if self.use_bypass_mark {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.bypass_mark)
                                    .desired_width(70.0),
                            );
                        }
                    } else {
                        ui.small(tr(
                            lang,
                            "нет прав на SO_MARK: работа пойдёт через VPN (для чистого канала запустите с sudo -E или выключите VPN)",
                            "no SO_MARK permission: traffic goes over VPN (run with sudo -E or disable VPN for a direct scan)",
                        ));
                    }
                });
            }
        });
    }

    pub(crate) fn draw_left_settings(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let is_busy = self.busy.is_some();
        let lang = self.lang;

        egui::Panel::left("settings_panel")
            .default_size(430.0)
            .min_size(360.0)
            .show(ui, |ui| {
                if is_busy || self.env_pending {
                    ui.disable();
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    // 1. WARP Account
                    ui.collapsing(
                        tr(
                            lang,
                            "1. Аккаунт WARP (локальные ключи)",
                            "1. WARP Account (local keys)",
                        ),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Файл кэша:", "Cache file:"));
                                if ui.text_edit_singleline(&mut self.account_path).changed() {
                                    self.forget_account();
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Proxy API (опц.):", "Proxy API (opt.):"));
                                ui.text_edit_singleline(&mut self.proxy_url);
                            });
                            ui.horizontal(|ui| {
                                if ui
                                    .checkbox(
                                        &mut self.fresh_reg,
                                        tr(lang, "Свежая регистрация", "Fresh registration"),
                                    )
                                    .changed()
                                {
                                    self.forget_account();
                                }
                                if ui
                                    .add_enabled(
                                        !is_busy,
                                        egui::Button::new(tr(
                                            lang,
                                            "Регистрация / Обновить ключи",
                                            "Register / Rotate Keys",
                                        )),
                                    )
                                    .clicked()
                                {
                                    self.spawn_register(ctx.clone());
                                }
                            });
                            if let Some(a) = &self.account {
                                ui.small(format!("ID: {} | IPv4: {}", a.id, a.ipv4));
                            } else {
                                ui.small(tr(
                                    lang,
                                    "Ключи будут зарегистрированы автоматически при первом действии.",
                                    "Keys will be registered automatically on first action.",
                                ));
                            }
                        },
                    );

                    ui.separator();

                    // 2. Network & Endpoint
                    ui.heading(tr(lang, "2. Сеть и Endpoint", "2. Network & Endpoint"));
                    ui.horizontal(|ui| {
                        ui.label("Endpoint:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.endpoint).hint_text(tr(
                                lang,
                                "IP:port (например 162.159.192.248:2408)",
                                "IP:port (e.g. 162.159.192.248:2408)",
                            )),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Сэмпл/подсеть:", "Sample/subnet:"));
                        ui.add(egui::DragValue::new(&mut self.sample_per_pool).range(1..=15));
                        ui.checkbox(&mut self.all_ports, tr(lang, "Все порты", "All ports"));
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(tr(
                                    lang,
                                    "Сканировать эндпоинты",
                                    "Scan Endpoints",
                                )),
                            )
                            .clicked()
                        {
                            self.spawn_scan_endpoints(ctx.clone());
                        }
                    });

                    ui.horizontal(|ui| {
                        ui.label("MTU:");
                        ui.add(egui::DragValue::new(&mut self.mtu).range(576..=1500));
                        ui.checkbox(&mut self.keepalive_enabled, "Keepalive:");
                        if self.keepalive_enabled {
                            ui.add(egui::DragValue::new(&mut self.keepalive_sec).range(5..=120));
                            ui.label(tr(lang, "сек", "sec"));
                        }
                        ui.checkbox(&mut self.ipv6, "IPv6 (::/0)");
                    });
                    ui.horizontal(|ui| {
                        ui.label("AllowedIPs:");
                        let routes = if self.ipv6 {
                            "0.0.0.0/0, ::/0"
                        } else {
                            "0.0.0.0/0"
                        };
                        ui.add(egui::TextEdit::singleline(&mut self.allowed_ips).hint_text(routes));
                    });

                    ui.separator();

                    // 3. DNS grid
                    ui.heading(tr(lang, "3. DNS-сетка сервиса", "3. DNS Service Grid"));
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Сервис:", "Service:"));
                        let all_label = tr(lang, "Все сервисы (сравнить)", "All services (compare)");
                        let current_label = if self.selected_service == "all" {
                            all_label.to_string()
                        } else {
                            self.providers
                                .iter()
                                .find(|p| p.key == self.selected_service)
                                .map(|p| p.label.clone())
                                .unwrap_or_else(|| self.selected_service.clone())
                        };
                        egui::ComboBox::from_id_salt("dns_service_combo")
                            .selected_text(current_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.selected_service,
                                    "all".to_string(),
                                    all_label,
                                );
                                for p in &self.providers {
                                    let mut text = p.label.clone();
                                    if p.standard {
                                        text.push_str(" (Standard)");
                                    } else if !p.static_ips.is_empty() {
                                        let unit = tr(lang, "узлов", "nodes");
                                        text.push_str(&format!(" ({} {})", p.static_ips.len(), unit));
                                    }
                                    if !p.note.is_empty() {
                                        text.push_str(&format!(" — {}", p.note));
                                    }
                                    ui.selectable_value(
                                        &mut self.selected_service,
                                        p.key.clone(),
                                        text,
                                    );
                                }
                            });
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr(lang, "Запросов:", "Probes:"));
                        ui.add(egui::DragValue::new(&mut self.dns_probes).range(1..=10));
                        ui.checkbox(
                            &mut self.compare_direct,
                            tr(lang, "Сравнить с прямым", "Compare direct"),
                        );
                        ui.checkbox(
                            &mut self.scan_ipv6,
                            tr(lang, "Доп. скан IPv6", "Also scan IPv6"),
                        )
                        .on_hover_text(tr(
                            lang,
                            "Дополнительно искать IPv6 DNS-узлы и проверять AAAA (IPv6) ответы сервисов по HTTPS (например dns.malw.link)",
                            "Also resolve IPv6 DNS nodes and test AAAA (IPv6) answers over HTTPS (e.g. dns.malw.link)",
                        ));
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(tr(
                                    lang,
                                    "Проверить DNS-сетку",
                                    "Check DNS Grid",
                                )),
                            )
                            .clicked()
                        {
                            self.spawn_scan_dns(ctx.clone());
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("DNS =");
                        ui.text_edit_singleline(&mut self.dns_input);
                    });

                    ui.collapsing(
                        tr(
                            lang,
                            "Редактор списка DNS (dns-providers.json)",
                            "Edit DNS List (dns-providers.json)",
                        ),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Название:", "Name:"));
                                ui.text_edit_singleline(&mut self.new_dns_label);
                            });
                            ui.horizontal(|ui| {
                                ui.label(tr(lang, "Домен или IP:", "Domain or IPs:"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.new_dns_target).hint_text(
                                        tr(
                                            lang,
                                            "dns.example.com или 1.2.3.4, 5.6.7.8",
                                            "dns.example.com or 1.2.3.4, 5.6.7.8",
                                        ),
                                    ),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.checkbox(
                                    &mut self.new_dns_standard,
                                    tr(lang, "Обычный (без обхода)", "Standard (no geo-bypass)"),
                                );
                                if ui.button(tr(lang, "Добавить", "Add")).clicked()
                                    && !self.new_dns_target.trim().is_empty()
                                {
                                    let target = self.new_dns_target.trim().to_string();
                                    let label = if self.new_dns_label.trim().is_empty() {
                                        target.clone()
                                    } else {
                                        self.new_dns_label.trim().to_string()
                                    };
                                    let Some(key) = provider_key(&label, &self.providers) else {
                                        self.fail("Название уже занято.", "Name already in use.");
                                        return;
                                    };
                                    let Some((host, static_ips)) = provider_target(&target) else {
                                        self.fail(
                                            "Укажите домен или список IP.",
                                            "Enter a domain or IP list.",
                                        );
                                        return;
                                    };
                                    let mut providers = self.providers.clone();
                                    providers.push(ProviderInfo {
                                        key: key.clone(),
                                        label,
                                        host,
                                        static_ips,
                                        standard: self.new_dns_standard,
                                        note: String::new(),
                                    });
                                    self.spawn_save_providers(ctx.clone(), providers, key);
                                }
                                if self.selected_service != "all"
                                    && ui
                                        .button(tr(lang, "Удалить выбранный", "Delete Selected"))
                                        .clicked()
                                {
                                    let mut providers = self.providers.clone();
                                    if let Some(i) = providers
                                        .iter()
                                        .position(|p| p.key == self.selected_service)
                                    {
                                        providers.remove(i);
                                        self.spawn_save_providers(
                                            ctx.clone(),
                                            providers,
                                            "all".into(),
                                        );
                                    }
                                }
                            });
                        },
                    );

                    ui.separator();

                    // 4. Obfuscation I1 / I2 / Jc
                    ui.heading(tr(lang, "4. Обфускация (AWG)", "4. Obfuscation (AWG)"));
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Профиль I1:", "I1 Profile:"));
                        egui::ComboBox::from_id_salt("i1_profile_combo")
                            .selected_text(&self.obf.profile)
                            .show_ui(ui, |ui| {
                                for p in ["quic", "dns", "sip", "raw", "none", "custom"] {
                                    ui.selectable_value(&mut self.obf.profile, p.to_string(), p);
                                }
                            });
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(tr(lang, "Сгенерировать I1", "Generate I1")),
                            )
                            .clicked()
                        {
                            self.spawn_preset(
                                ctx.clone(),
                                self.obf.version.clone(),
                                self.obf.profile.clone(),
                                self.i1_input.clone(),
                                false,
                                true,
                            );
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Домен / текст для I1:", "Domain / text for I1:"));
                        ui.add(egui::TextEdit::singleline(&mut self.i1_input).hint_text(tr(
                            lang,
                            "vk.com / google.com / текст (для raw)",
                            "example.com / google.com / text (for raw)",
                        )));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Jc:");
                        ui.add(egui::DragValue::new(&mut self.obf.jc).range(0..=128));
                        ui.label("Jmin:");
                        ui.add(egui::DragValue::new(&mut self.obf.jmin).range(0..=1000));
                        ui.label("Jmax:");
                        ui.add(egui::DragValue::new(&mut self.obf.jmax).range(0..=1280));
                    });
                    ui.label(tr(
                        lang,
                        "I1 (CPS / свой пакет):",
                        "I1 (CPS / custom packet):",
                    ));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.obf.i1)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.label(tr(
                        lang,
                        "I2 (опционально, например SIP 100 Trying):",
                        "I2 (optional, e.g. SIP 100 Trying):",
                    ));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.obf.i2)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );

                    ui.collapsing(
                        tr(lang, "Расширенные S1..S4 / H1..H4", "Advanced S1..S4 / H1..H4"),
                        |ui| {
                            ui.checkbox(
                                &mut self.obf.emit_s3_s4,
                                tr(lang, "Включить S3/S4 (AWG 2.0+)", "Enable S3/S4 (AWG 2.0+)"),
                            );
                            ui.horizontal(|ui| {
                                ui.label("S1:");
                                ui.add(egui::DragValue::new(&mut self.obf.s1));
                                ui.label("S2:");
                                ui.add(egui::DragValue::new(&mut self.obf.s2));
                                ui.label("S3:");
                                ui.add(egui::DragValue::new(&mut self.obf.s3));
                                ui.label("S4:");
                                ui.add(egui::DragValue::new(&mut self.obf.s4));
                            });
                            ui.horizontal(|ui| {
                                ui.label("H1:");
                                ui.add(egui::DragValue::new(&mut self.obf.h1));
                                ui.label("H2:");
                                ui.add(egui::DragValue::new(&mut self.obf.h2));
                                ui.label("H3:");
                                ui.add(egui::DragValue::new(&mut self.obf.h3));
                                ui.label("H4:");
                                ui.add(egui::DragValue::new(&mut self.obf.h4));
                            });
                        },
                    );

                    ui.separator();

                    // 5. AWG 3.0 & 3.1
                    ui.heading(tr(
                        lang,
                        "5. Настройки AWG 3.0 и 3.1",
                        "5. AWG 3.0 & 3.1 Settings",
                    ));
                    ui.horizontal(|ui| {
                        ui.label(format!("AWG {}", self.obf.version));
                        if (self.obf.awg30 || self.obf.awg31)
                            && ui.button(tr(lang, "Случайно", "Randomize")).clicked()
                        {
                            randomize_awg30_fields(&mut self.obf);
                            self.status = tr(
                                lang,
                                "Сгенерированы случайные параметры AWG 3.0.",
                                "Randomized AWG 3.0 parameters.",
                            )
                            .into();
                        }
                    });
                    if self.obf.awg30 || self.obf.awg31 {
                        egui::Grid::new("awg3_grid").num_columns(2).show(ui, |ui| {
                            ui.label("ContentPaddingAddition:");
                            ui.text_edit_singleline(&mut self.obf.content_padding_addition);
                            ui.end_row();

                            ui.label("RekeyAfterTime:");
                            ui.text_edit_singleline(&mut self.obf.rekey_after_time);
                            ui.end_row();

                            ui.label("RekeyTimeout:");
                            ui.text_edit_singleline(&mut self.obf.rekey_timeout);
                            ui.end_row();

                            ui.label("RejectAfterTime:");
                            ui.text_edit_singleline(&mut self.obf.reject_after_time);
                            ui.end_row();

                            ui.label("KeepaliveTimeout:");
                            ui.text_edit_singleline(&mut self.obf.keepalive_timeout);
                            ui.end_row();

                            ui.label("MaxHandshakeAttempts:");
                            ui.text_edit_singleline(&mut self.obf.max_handshake_attempts);
                            ui.end_row();
                        });
                    }
                    if self.obf.awg31 {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.obf.random_trailers, "RandomTrailers = on");
                            ui.checkbox(&mut self.obf.disable_cookies, "DisableCookies = on");
                        });
                    }

                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, "Сохранить в:", "Output file:"));
                        ui.text_edit_singleline(&mut self.out_path);
                        ui.checkbox(
                            &mut self.overwrite,
                            tr(lang, "Перезаписывать", "Overwrite"),
                        )
                        .on_hover_text(tr(
                            lang,
                            "Если выключено и файл существует, сохраняет с суффиксом -1, -2...",
                            "When unchecked, existing files get a -1, -2 suffix instead of overwriting.",
                        ));
                    });
                });
            });
    }

    pub(crate) fn draw_right_panel(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let is_busy = self.busy.is_some();
        let lang = self.lang;

        egui::CentralPanel::default().show(ui, |ui| {
            if is_busy || self.env_pending {
                ui.disable();
            }
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.tab,
                    RightTab::Endpoints,
                    tr(lang, "Эндпоинты", "Endpoints"),
                );
                ui.selectable_value(
                    &mut self.tab,
                    RightTab::Dns,
                    tr(lang, "DNS-сетки", "DNS Grids"),
                );
                ui.selectable_value(&mut self.tab, RightTab::Smoke, "Smoke Test");
                ui.selectable_value(
                    &mut self.tab,
                    RightTab::Preview,
                    tr(lang, "Предпросмотр .conf", "Config Preview"),
                );
            });
            ui.separator();

            match self.tab {
                RightTab::Endpoints => self.draw_endpoints_tab(ui),
                RightTab::Dns => self.draw_dns_tab(ui),
                RightTab::Smoke => self.draw_smoke_tab(ui, ctx, is_busy),
                RightTab::Preview => {
                    if self.previous_edit.is_some() {
                        ui.label(self.t("Есть ручные правки из предыдущей версии. Проверьте ключ и настройки перед сохранением.",
                            "Previous manual edits available. Check key and settings before saving."));
                        if ui.button(self.t("Восстановить правки", "Restore edits")).clicked() {
                            let old = self.previous_edit.take().unwrap();
                            if self.preview_edited {
                                self.previous_edit = Some(std::mem::take(&mut self.conf_preview));
                            }
                            self.conf_preview = old;
                            self.preview_edited = true;
                        }
                        if ui.button(self.t("Удалить резервную копию", "Discard backup")).clicked() {
                            self.previous_edit = None;
                        }
                    }
                    if self.conf_preview.is_empty() && !self.preview_edited {
                        ui.label(self.t(
                            "Нажмите «Предпросмотр .conf» или «Сохранить .conf» сверху.",
                            "Click \"Preview .conf\" or \"Save .conf\" in the top bar.",
                        ));
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            if ui
                                .add(
                                    egui::TextEdit::multiline(&mut self.conf_preview)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(26)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.preview_edited = true;
                            }
                        });
                    }
                }
            }
        });
    }

    fn draw_endpoints_tab(&mut self, ui: &mut egui::Ui) {
        if self.endpoints.is_empty() {
            ui.label(self.t(
                "Сканирование не запускалось. Нажмите «Сканировать эндпоинты» слева или введите Endpoint вручную.",
                "No endpoint scan run yet. Click \"Scan Endpoints\" on the left or enter an Endpoint manually.",
            ));
            return;
        }
        let lbl_select = self.t("Выбрать", "Select");
        let lbl_selected = self.t("Выбран", "Selected");
        let lbl_chosen = self.t("Выбран эндпоинт", "Selected endpoint");
        let mut picked: Option<String> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("ep_table")
                .striped(true)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("#");
                    ui.strong("Endpoint");
                    ui.strong("Ping");
                    ui.strong("Loss");
                    ui.strong("Node");
                    ui.strong("Loc");
                    ui.strong("Exit IP");
                    ui.strong("");
                    ui.end_row();

                    for (idx, ep) in self.endpoints.iter().enumerate() {
                        let is_cur = self.endpoint == ep.endpoint;
                        ui.label(format!("{}", idx + 1));
                        ui.monospace(&ep.endpoint);
                        ui.label(format!("{}ms", ep.rtt_ms));
                        ui.label(format!("{:.0}%", ep.loss * 100.0));
                        ui.label(&ep.colo);
                        ui.label(&ep.loc);
                        ui.monospace(&ep.exit_ip);
                        let btn = if is_cur { lbl_selected } else { lbl_select };
                        if ui.button(btn).clicked() {
                            picked = Some(ep.endpoint.clone());
                        }
                        ui.end_row();
                    }
                });
        });

        if let Some(ep) = picked {
            self.status = format!("{lbl_chosen}: {ep}");
            self.endpoint = ep;
        }
    }

    fn draw_dns_tab(&mut self, ui: &mut egui::Ui) {
        if self.services.is_empty() {
            ui.label(self.t(
                "Выберите Endpoint и нажмите «Проверить DNS-сетку» слева.",
                "Choose an endpoint and click \"Check DNS Grid\" on the left.",
            ));
            return;
        }
        let lbl_nodes = self.t("узлов", "nodes");
        let lbl_use = self.t("Использовать сетку", "Use Grid");
        let lbl_use_v6 = self.t("Использовать v4+v6", "Use v4+v6");
        let lbl_use_v6_only = self.t("Использовать IPv6", "Use IPv6");
        let lbl_tags = self.t("Теги", "Tags");
        let lbl_healthy = self.t("Живые IP", "Healthy IPs");
        let lbl_dead = self.t("Мёртвые (исключены)", "Dead (excluded)");
        let lbl_healthy_v6 = self.t("Живые IPv6", "Healthy IPv6");
        let lbl_dead_v6 = self.t("Мёртвые IPv6", "Dead IPv6");
        let lbl_chosen = self.t("Выбрана сетка", "Selected grid");
        let mut picked: Option<(String, String, bool)> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            for svc in &self.services {
                ui.group(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(&svc.label);
                        ui.label(format!("[{}]", svc.category));
                        ui.label(format!(
                            "{}: {}/{}",
                            lbl_nodes,
                            svc.healthy_ips.len() + svc.healthy_v6_ips.len(),
                            svc.total_nodes
                        ));
                        ui.label(format!("web={}ms", svc.web_ms));
                        if svc.stab_total > 0 {
                            ui.label(format!(
                                "stab={}/{} ({}ms)",
                                svc.stab_ok, svc.stab_total, svc.https_ms
                            ));
                        }
                        if svc.exit != "-" && !svc.exit.is_empty() {
                            ui.label(format!("exit={}", svc.exit));
                        }
                        if !svc.healthy_ips.is_empty() && ui.button(lbl_use).clicked() {
                            picked = Some((svc.label.clone(), svc.healthy_ips.join(", "), false));
                        }
                        if !svc.healthy_v6_ips.is_empty() {
                            let btn_lbl = if svc.healthy_ips.is_empty() {
                                lbl_use_v6_only
                            } else {
                                lbl_use_v6
                            };
                            if ui.button(btn_lbl).clicked() {
                                let mut combined = svc.healthy_ips.clone();
                                combined.extend(svc.healthy_v6_ips.clone());
                                picked = Some((svc.label.clone(), combined.join(", "), true));
                            }
                        }
                    });
                    if svc.v6_stab_total > 0 || (svc.v6_exit != "-" && !svc.v6_exit.is_empty()) {
                        let v6_stab = if svc.v6_stab_total > 0 {
                            format!("{}/{} ({}ms)", svc.v6_stab_ok, svc.v6_stab_total, svc.v6_https_ms)
                        } else {
                            "-".into()
                        };
                        let v6_exit = if svc.v6_exit.is_empty() { "-" } else { svc.v6_exit.as_str() };
                        ui.colored_label(
                            egui::Color32::from_rgb(130, 195, 240),
                            format!("IPv6 HTTPS: stab={v6_stab} | exit={v6_exit}"),
                        );
                    }
                    if !svc.tags.is_empty() {
                        ui.small(format!("{lbl_tags}: {}", svc.tags.join(", ")));
                    }
                    if !svc.healthy_ips.is_empty() {
                        ui.monospace(format!("{lbl_healthy}: {}", svc.healthy_ips.join(", ")));
                    }
                    if !svc.healthy_v6_ips.is_empty() {
                        ui.monospace(format!("{lbl_healthy_v6}: {}", svc.healthy_v6_ips.join(", ")));
                    }
                    if !svc.dead_ips.is_empty() {
                        ui.colored_label(
                            egui::Color32::from_rgb(220, 100, 100),
                            format!("{lbl_dead}: {}", svc.dead_ips.join(", ")),
                        );
                    }
                    if !svc.dead_v6_ips.is_empty() {
                        ui.colored_label(
                            egui::Color32::from_rgb(220, 100, 100),
                            format!("{lbl_dead_v6}: {}", svc.dead_v6_ips.join(", ")),
                        );
                    }
                });
            }
        });

        if let Some((label, ips, enable_ipv6)) = picked {
            self.dns_input = ips.clone();
            if enable_ipv6 {
                self.ipv6 = true;
            }
            self.status = format!("{lbl_chosen} {label}: {ips}");
        }
    }

    fn draw_smoke_tab(&mut self, ui: &mut egui::Ui, ctx: egui::Context, is_busy: bool) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !is_busy,
                    egui::Button::new(tr(
                        lang,
                        "Запустить Smoke Test в памяти",
                        "Run In-Memory Smoke Test",
                    )),
                )
                .clicked()
            {
                self.spawn_smoke(ctx.clone());
            }
            if ui
                .add_enabled(
                    !is_busy,
                    egui::Button::new(tr(
                        lang,
                        "Проверить текущую сеть",
                        "Current Network",
                    )),
                )
                .clicked()
            {
                self.spawn_route(ctx);
            }
            ui.checkbox(
                &mut self.scan_ipv6,
                tr(lang, "Доп. скан IPv6", "Also scan IPv6"),
            );
        });
        ui.add_space(6.0);

        if let Some(route) = &self.current_route {
            if route.available {
                ui.colored_label(
                    egui::Color32::from_rgb(130, 195, 240),
                    format!(
                        "{}: loc={} | colo={} | warp={} | {}ms",
                        tr(lang, "Текущая сеть", "Current network"),
                        route.loc,
                        route.colo,
                        route.warp,
                        route.trace_ms
                    ),
                );
            } else {
                ui.colored_label(
                    egui::Color32::from_rgb(235, 180, 70),
                    tr(
                        lang,
                        "Текущая сеть: Cloudflare trace недоступен",
                        "Current network: Cloudflare trace unavailable",
                    ),
                );
            }
            ui.add_space(4.0);
        }

        if let Some(smoke) = &self.smoke {
            let warp_ok = smoke.meta.warp == "on" || smoke.meta.warp == "plus";
            let meta_color = if warp_ok {
                egui::Color32::from_rgb(90, 200, 120)
            } else {
                egui::Color32::from_rgb(235, 180, 70)
            };
            ui.colored_label(
                meta_color,
                format!(
                    "WARP exit: ip={} | colo={} | loc={} | warp={} | connect={}ms | trace={}ms",
                    smoke.meta.exit_ip,
                    smoke.meta.colo,
                    smoke.meta.loc,
                    if smoke.meta.warp.is_empty() {
                        "-"
                    } else {
                        smoke.meta.warp.as_str()
                    },
                    smoke.meta.connect_ms,
                    smoke.meta.trace_ms
                ),
            );
            ui.add_space(6.0);
            let h_srv = tr(lang, "Сервис", "Service");
            let h_route = tr(lang, "SmartDNS/Регион", "SmartDNS/Region");
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("smoke_grid")
                    .striped(true)
                    .spacing([14.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong(h_srv);
                        ui.strong("Resolved IP");
                        ui.strong("DNS");
                        ui.strong("HTTPS");
                        ui.strong(h_route);
                        ui.end_row();
                        for c in &smoke.checks {
                            ui.label(&c.target);
                            let ip_label = if c.resolved.is_empty() {
                                "-"
                            } else {
                                c.resolved.as_str()
                            };
                            ui.monospace(ip_label);

                            if c.status == "dns_error" {
                                let resp = ui.colored_label(
                                    egui::Color32::from_rgb(220, 90, 90),
                                    format!("DNS err ({}ms)", c.dns_ms),
                                );
                                if !c.err.is_empty() {
                                    resp.on_hover_text(&c.err);
                                }
                            } else if c.dns_ms > 0 || c.dns_attempts > 0 {
                                let dns_text = if c.dns_attempts > 1 {
                                    format!("{}ms (x{})", c.dns_ms, c.dns_attempts)
                                } else {
                                    format!("{}ms", c.dns_ms)
                                };
                                let resp = ui.label(dns_text);
                                if c.dns_server > 0 {
                                    resp.on_hover_text(format!("DNS #{}", c.dns_server));
                                }
                            } else {
                                ui.label("-");
                            }

                            let (status_text, tone) = smoke_status_label(c, lang);
                            let color = match tone {
                                SmokeTone::Ok => egui::Color32::from_rgb(90, 200, 120),
                                SmokeTone::Warn => egui::Color32::from_rgb(235, 180, 70),
                                SmokeTone::Error => egui::Color32::from_rgb(220, 90, 90),
                            };
                            let https_text = if c.err.is_empty() && c.rtt_ms > 0 {
                                format!("{status_text} · {}ms", c.rtt_ms)
                            } else {
                                status_text
                            };
                            let resp = ui.colored_label(color, https_text);
                            if !c.err.is_empty() {
                                resp.on_hover_text(&c.err);
                            } else if !c.detail.is_empty() {
                                resp.on_hover_text(&c.detail);
                            }

                            if c.via_smart_dns {
                                let route_txt = if c.detail.is_empty() {
                                    "SmartDNS".to_string()
                                } else {
                                    format!("SmartDNS ({})", c.detail)
                                };
                                ui.colored_label(egui::Color32::from_rgb(90, 200, 120), route_txt);
                            } else if !c.detail.is_empty() {
                                ui.label(&c.detail);
                            } else if c.status == "dns_error" {
                                ui.label("-");
                            } else {
                                ui.label(tr(lang, "Прямой", "Direct"));
                            }
                            ui.end_row();
                        }
                    });
            });
        } else {
            ui.label(tr(
                lang,
                "Тест проверяет реальную связку Endpoint + DNS через изолированный netstack (YouTube, Telegram, Discord, Instagram, Gemini, Antigravity API, ChatGPT, Claude).",
                "Verifies your actual Endpoint + DNS combination inside an isolated netstack tunnel (YouTube, Telegram, Discord, Instagram, Gemini, Antigravity API, ChatGPT, Claude).",
            ));
        }
    }
}
