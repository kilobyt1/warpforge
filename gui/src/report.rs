use crate::backend::{RouteInfo, SmokeCheck, SmokeResponse};
use crate::i18n::{tr, Lang};
use crate::model::{http_outcome, Tone};
use std::collections::VecDeque;
use std::fmt::Write as _;

pub fn active(value: &str) -> bool {
    matches!(value, "on" | "plus")
}

pub fn failure_label(lang: Lang, error: &str) -> &'static str {
    if error.contains("handshake timed out") {
        tr(
            lang,
            "Сервер WARP не ответил вовремя.",
            "WARP handshake timed out.",
        )
    } else if error.contains("cdn-cgi/trace") {
        tr(
            lang,
            "Нет ответа Cloudflare Trace в туннеле.",
            "No Cloudflare Trace response inside the tunnel.",
        )
    } else {
        tr(
            lang,
            "Проверка WARP не завершена.",
            "The WARP test did not complete.",
        )
    }
}

pub fn expected_challenge(c: &SmokeCheck) -> bool {
    c.target == "Antigravity API"
        && c.code == 401
        && c.err.is_empty()
        && c.status != "network_error"
        && c.status != "dns_error"
}

pub fn healthy(response: &SmokeResponse) -> bool {
    active(&response.meta.warp)
        && !response.checks.is_empty()
        && response
            .checks
            .iter()
            .all(|c| http_outcome(c, Lang::En).0 == Tone::Good || expected_challenge(c))
}

// Keep only counters for the current profile. No IPs, raw errors or keys.
#[derive(Default)]
struct Attempt {
    confirmed: bool,
    passed: bool,
    fallback: bool,
    connect_ms: Option<i64>,
}

#[derive(Default)]
pub struct RecentChecks(VecDeque<Attempt>);

impl RecentChecks {
    pub fn clear(&mut self) {
        self.0.clear();
    }

    // None is a failed smoke request, not a cancellation or a registration error.
    pub fn record(&mut self, response: Option<&SmokeResponse>) {
        if self.0.len() == 5 {
            self.0.pop_front();
        }
        let attempt = response.map_or_else(Attempt::default, |result| {
            let confirmed = active(&result.meta.warp);
            let time = result.meta.connect_ms;
            Attempt {
                confirmed,
                passed: healthy(result),
                fallback: result.checks.iter().any(|c| c.dns_server > 1),
                connect_ms: (confirmed && time > 0).then_some(time),
            }
        });
        self.0.push_back(attempt);
    }

    pub fn summary(&self, lang: Lang) -> Option<String> {
        let n = self.0.len();
        if n < 2 {
            return None;
        }
        let confirmed = self.0.iter().filter(|a| a.confirmed).count();
        let passed = self.0.iter().filter(|a| a.passed).count();
        let fallback = self.0.iter().filter(|a| a.fallback).count();
        let mut line = format!(
            "{} · {} {confirmed}/{n} · {} {passed}/{n}",
            tr(lang, "Последние проверки", "Recent checks"),
            tr(lang, "WARP подтверждён", "WARP confirmed"),
            tr(lang, "без ошибок", "passed")
        );
        let mut times: Vec<_> = self.0.iter().filter_map(|a| a.connect_ms).collect();
        if times.len() >= 2 {
            times.sort_unstable();
            let mid = times.len() / 2;
            let ms = times[(times.len() - 1) / 2].midpoint(times[mid]);
            let _ = write!(
                line,
                " · {} {ms} {}",
                tr(lang, "медиана подключения", "median connection"),
                tr(lang, "мс", "ms")
            );
        }
        if fallback > 0 {
            let _ = write!(
                line,
                " · {} {fallback}/{n}",
                tr(lang, "резервный DNS", "fallback DNS")
            );
        }
        Some(line)
    }
}

pub fn warp_label(value: &str, lang: Lang) -> &'static str {
    match value {
        "on" => tr(lang, "WARP активен", "WARP active"),
        "plus" => tr(lang, "WARP+ активен", "WARP+ active"),
        "off" => tr(lang, "Без WARP", "WARP off"),
        _ => tr(lang, "WARP не подтверждён", "WARP unconfirmed"),
    }
}

fn code(value: &str, length: usize) -> &str {
    if value.len() == length && value.bytes().all(|c| c.is_ascii_uppercase()) {
        value
    } else {
        "—"
    }
}

pub fn route_label(loc: &str, colo: &str) -> String {
    format!("{} / {}", code(loc, 2), code(colo, 3))
}

// Only pass known labels and counters to the clipboard. No raw error messages,
// device IDs, addresses, local paths, private keys or unfiltered backend text.
pub fn summary(
    lang: Lang,
    baseline: Option<&RouteInfo>,
    response: Option<&SmokeResponse>,
    version: &str,
    mtu: i32,
) -> String {
    let mut report = format!("WarpForge {}\n", env!("CARGO_PKG_VERSION"));
    if let Some(base) = baseline {
        let title = tr(lang, "Текущая сеть", "Current network");
        if base.available {
            let _ = writeln!(
                report,
                "{title} · {} · {} · {} ms",
                route_label(&base.loc, &base.colo),
                warp_label(&base.warp, lang),
                base.trace_ms
            );
        } else {
            let _ = writeln!(
                report,
                "{title} · {}",
                tr(lang, "нет данных Cloudflare", "Cloudflare unavailable")
            );
        }
    }
    if let Some(smoke) = response {
        let version = if matches!(version, "1.5" | "2.0" | "3.0" | "3.1") {
            version
        } else {
            "—"
        };
        let meta = &smoke.meta;
        let _ = writeln!(
            report,
            "AWG {version} · MTU {mtu} · {} · {} · {} {} ms · Trace {} ms",
            route_label(&meta.loc, &meta.colo),
            warp_label(&meta.warp, lang),
            tr(lang, "подключение", "connection"),
            meta.connect_ms,
            meta.trace_ms
        );
        for c in &smoke.checks {
            let name = match c.target.as_str() {
                "Telegram" | "YouTube" | "Gemini" | "Antigravity API" => c.target.as_str(),
                _ => tr(lang, "Сервис", "Service"),
            };
            let _ = write!(report, "{name} · {}", http_outcome(c, lang).1);
            if (100..600).contains(&c.code) {
                let _ = write!(report, " · HTTP {}", c.code);
            }
            let _ = write!(report, " · DNS {} ms", c.dns_ms);
            if c.dns_server > 1 {
                let _ = write!(report, " · DNS #{}", c.dns_server);
            }
            if c.rtt_ms > 0 {
                let _ = write!(report, " · HTTPS {} ms", c.rtt_ms);
            }
            report.push('\n');
        }
        report.push_str(tr(
            lang,
            "Проверки без входа. Доступ к модели не проверялся.",
            "Anonymous probes. Model access was not tested.",
        ));
    }
    report.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rolling_window_keeps_failures_and_only_times_confirmed_connections() {
        let mut recent = RecentChecks::default();
        let mut smoke: SmokeResponse = serde_json::from_value(json!({
            "meta":{"loc":"ZZ","colo":"ABC","warp":"on","exit_ip":"192.0.2.1","connect_ms":100},
            "checks":[{"target":"Antigravity API","status":"auth_required","code":401,"rtt_ms":20,"dns_server":2}]
        })).unwrap();
        recent.record(Some(&smoke));
        assert!(recent.summary(Lang::Ru).is_none());
        recent.record(None);
        smoke.meta.connect_ms = 250;
        smoke.checks[0].code = 503;
        smoke.checks[0].err = "private data".to_owned();
        smoke.checks[0].dns_server = 0;
        recent.record(Some(&smoke));
        smoke.meta.warp = "off".to_owned();
        smoke.meta.connect_ms = 9999;
        recent.record(Some(&smoke));
        let report = recent.summary(Lang::En).unwrap();
        assert!(report.contains("WARP confirmed 2/4") && report.contains("passed 1/4"));
        assert!(report.contains("175 ms") && report.contains("fallback DNS 1/4"));
        assert!(!report.contains("private") && !report.contains("192.0.2."));
        smoke.meta.warp = "on".to_owned();
        smoke.meta.connect_ms = 400;
        recent.record(Some(&smoke));
        assert!(recent.summary(Lang::Ru).unwrap().contains("250 мс"));
        recent.record(None);
        let report = recent.summary(Lang::Ru).unwrap();
        assert!(report.contains("без ошибок 0/5") && !report.contains("резервный DNS"));
        recent.clear();
        assert!(recent.summary(Lang::En).is_none());
    }

    #[test]
    fn report_omits_raw_data_and_recognizes_anonymous_challenge() {
        assert!(
            !failure_label(Lang::En, "handshake timed out with 192.0.2.15:2408")
                .contains("192.0.2.")
        );
        let mut smoke:SmokeResponse=serde_json::from_value(json!({
            "meta":{"loc":"ZZ","colo":"ABC","warp":"on","exit_ip":"192.0.2.1","trace_ms":74},
            "checks":[{"target":"Antigravity API","status":"auth_required","resolved":"192.0.2.2","code":401,"rtt_ms":35,"dns_server":2}]
        })).unwrap();
        assert!(healthy(&smoke));
        let s = summary(Lang::Ru, None, Some(&smoke), "2.0", 1280);
        assert!(
            s.contains("ZZ / ABC")
                && s.contains("401")
                && s.contains("DNS #2")
                && !s.contains("192.0.2.")
        );
        smoke.meta.warp = "off".to_owned();
        assert!(!healthy(&smoke));
        smoke.meta.warp = "on".to_owned();
        smoke.checks[0].err = "secret-account-id".to_owned();
        assert!(!healthy(&smoke));
        smoke.checks[0].target = "unexpected-private-target".to_owned();
        smoke.meta.colo = "secret-ip".to_owned();
        let s = summary(Lang::En, None, Some(&smoke), "secret-version", 1280);
        assert!(!s.contains("secret") && !s.contains("private") && !s.contains("192.0.2."));
    }
}
