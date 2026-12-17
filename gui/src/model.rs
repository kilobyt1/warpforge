use std::net::{IpAddr, SocketAddrV4, SocketAddrV6};

use crate::backend::{Obfuscation, ProviderInfo, RenderOptions, SmokeCheck};
use crate::i18n::{tr, Lang};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Info,
    Good,
    Warning,
    Error,
}

pub fn http_outcome(check: &SmokeCheck, lang: Lang) -> (Tone, &'static str) {
    use Tone::*;
    // Use the numeric response as ground truth, including with old backends.
    if check.status == "dns_error" {
        return (Error, tr(lang, "Ошибка DNS", "DNS failed"));
    }
    if check.status == "network_error" || !check.err.is_empty() || check.code <= 0 {
        return (Error, tr(lang, "Нет ответа", "No response"));
    }
    match check.code {
        200..=299 => (Good, tr(lang, "Ответ получен", "Request succeeded")),
        300..=399 => (Warning, tr(lang, "Перенаправление", "Redirect")),
        401 => (Warning, tr(lang, "Нужна авторизация", "Sign-in required")),
        403 => (Error, tr(lang, "Доступ запрещён", "Forbidden")),
        429 => (Warning, tr(lang, "Лимит запросов", "Rate limited")),
        500..=599 => (Error, tr(lang, "Ошибка сервера", "Server error")),
        _ => (Error, tr(lang, "Ошибка HTTP", "HTTP error")),
    }
}

fn is_secret(key: &str) -> bool {
    key.trim().eq_ignore_ascii_case("privatekey") || key.trim().eq_ignore_ascii_case("presharedkey")
}

pub fn validate_preview(text: &str, lang: Lang) -> Result<(), &'static str> {
    if text.trim().is_empty() {
        return Err(tr(lang, "Предпросмотр пуст.", "The preview is empty."));
    }
    if text.lines().any(|line| {
        let content = line.split(['#', ';']).next().unwrap_or_default();
        content.split_once('=').is_some_and(|(key, value)| {
            is_secret(key) && (value.trim().is_empty() || value.contains('*'))
        })
    }) {
        return Err(tr(
            lang,
            "Вместо ключа указана маска или пустое значение.",
            "The preview contains a masked or empty key.",
        ));
    }
    Ok(())
}

pub fn mask_private_keys(text: &str) -> String {
    text.lines()
        .map(|line| match line.split_once('=') {
            Some((k, _)) if is_secret(k) => {
                format!("{k}= ********")
            }
            _ => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn usable_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return false;
    }
    match ip {
        IpAddr::V4(addr) => !addr.is_link_local() && !addr.is_broadcast(),
        IpAddr::V6(addr) => !addr.is_unicast_link_local(),
    }
}

fn parse_ips(text: &str) -> Option<Vec<String>> {
    let mut list = Vec::new();
    for group in text.split([',', ';']) {
        if group.trim().is_empty() {
            return None;
        }
        for part in group.split_whitespace() {
            let ip = part.parse::<IpAddr>().ok()?.to_canonical();
            if !usable_ip(ip) {
                return None;
            }
            let ip = ip.to_string();
            if !list.contains(&ip) {
                list.push(ip);
            }
        }
    }
    Some(list)
}

fn valid_hostname(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.contains('.')
        && name.len() <= 253
        && name.bytes().any(|c| c.is_ascii_alphabetic())
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub fn new_provider(
    label: &str,
    target: &str,
    standard: bool,
    providers: &[ProviderInfo],
    lang: Lang,
) -> Result<ProviderInfo, &'static str> {
    let target = target.trim();
    let name = if label.trim().is_empty() {
        target
    } else {
        label.trim()
    };
    let (host, static_ips) = if let Some(ips) = parse_ips(target) {
        (String::new(), ips)
    } else if valid_hostname(target) {
        (
            target.trim_end_matches('.').to_ascii_lowercase(),
            Vec::new(),
        )
    } else {
        return Err(tr(
            lang,
            "Укажите домен или IP-адреса через запятую.",
            "Enter a domain or comma-separated IP addresses.",
        ));
    };
    // Keep the readable part of international labels and reject ambiguous
    // names instead of silently assigning them unrelated numeric keys.
    let name_lower = name.to_lowercase();
    let key = name_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if name.chars().any(char::is_control)
        || key.is_empty()
        || key == "all"
        || providers.iter().any(|p| {
            [&p.key, &p.label, &p.host].iter().any(|value| {
                let existing = value.to_lowercase();
                existing == name_lower || existing == key
            })
        })
    {
        return Err(tr(
            lang,
            "Укажите другое название DNS.",
            "Choose another DNS name.",
        ));
    }
    Ok(ProviderInfo {
        key,
        label: name.to_string(),
        standard,
        static_ips,
        host,
        note: String::new(),
    })
}

#[derive(Clone, PartialEq)]
pub struct Settings {
    pub obf: Obfuscation,
    pub endpoint: String,
    pub dns_input: String,
    pub mtu: i32,
    pub ipv6: bool,
    pub allowed_ips: String,
    pub keepalive_enabled: bool,
    pub keepalive_sec: i32,
    pub bypass_mark: String,
    pub use_bypass_mark: bool,
    pub account_path: String,
    pub proxy_url: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            obf: Obfuscation::default(),
            endpoint: String::new(),
            dns_input: "1.1.1.1, 1.0.0.1".into(),
            mtu: 1280,
            ipv6: false,
            allowed_ips: String::new(),
            keepalive_enabled: true,
            keepalive_sec: 25,
            bypass_mark: "0xca6c".into(),
            use_bypass_mark: false,
            account_path: "warp-account.json".into(),
            proxy_url: String::new(),
        }
    }
}

impl Settings {
    pub fn mark(&self) -> &str {
        if self.use_bypass_mark {
            self.bypass_mark.trim()
        } else {
            ""
        }
    }

    pub fn network_changed(&self, before: &Self) -> bool {
        self.obf != before.obf
            || self.mtu != before.mtu
            || self.ipv6 != before.ipv6
            || self.mark() != before.mark()
            || self.account_path != before.account_path
    }

    pub fn valid_endpoint(&self) -> bool {
        self.endpoint
            .trim()
            .parse::<SocketAddrV4>()
            .is_ok_and(|addr| addr.port() != 0 && usable_ip(IpAddr::V4(*addr.ip())))
    }

    pub fn ipv6_endpoint(&self) -> bool {
        self.endpoint
            .trim()
            .parse::<SocketAddrV6>()
            .is_ok_and(|addr| {
                addr.port() != 0
                    && addr.scope_id() == 0
                    && !self.endpoint.contains('%')
                    && addr.ip().to_ipv4_mapped().is_none()
                    && usable_ip(IpAddr::V6(*addr.ip()))
            })
    }

    pub fn validate_tunnel(&self, lang: Lang) -> Result<(), &'static str> {
        if self.mtu < 576 || self.mtu > 1500 || (self.ipv6 && self.mtu < 1280) {
            return Err(tr(
                lang,
                "Проверьте MTU. Для IPv6 нужно минимум 1280.",
                "Check MTU. IPv6 requires at least 1280.",
            ));
        }
        let o = &self.obf;
        if !matches!(o.version.as_str(), "1.5" | "2.0" | "3.0" | "3.1")
            || o.awg31 != (o.version == "3.1")
            || o.awg30 != matches!(o.version.as_str(), "3.0" | "3.1")
            || (o.version == "1.5" && o.emit_s3_s4)
            || (!o.emit_s3_s4 && (o.s3 != 0 || o.s4 != 0))
            || (!o.awg31 && (o.random_trailers || o.disable_cookies))
        {
            return Err(tr(
                lang,
                "Параметры не соответствуют версии AWG.",
                "Settings do not match the AWG version.",
            ));
        }
        if !(0..=128).contains(&o.jc)
            || [o.jmin, o.jmax, o.s1, o.s2, o.s3, o.s4]
                .iter()
                .any(|n| !(0..=1500).contains(n))
        {
            return Err(tr(
                lang,
                "Проверьте диапазоны Jc, Jmin, Jmax и S1–S4.",
                "Check Jc, Jmin, Jmax and S1–S4 ranges.",
            ));
        }
        if self.obf.jmin > self.obf.jmax {
            return Err(tr(
                lang,
                "Jmin не может превышать Jmax.",
                "Jmin cannot exceed Jmax.",
            ));
        }
        let mut headers = [self.obf.h1, self.obf.h2, self.obf.h3, self.obf.h4];
        for (index, header) in headers.iter_mut().enumerate() {
            if *header == 0 {
                *header = index as u32 + 1;
            }
        }
        headers.sort_unstable();
        if headers.windows(2).any(|p| p[0] == p[1]) {
            return Err(tr(
                lang,
                "Значения H1–H4 должны различаться.",
                "H1–H4 values must be distinct.",
            ));
        }
        if [&self.obf.i1, &self.obf.i2]
            .iter()
            .any(|v| v.len() > 8192 || v.chars().any(char::is_control))
        {
            return Err(tr(
                lang,
                "I1 и I2 должны занимать по одной строке до 8192 байт.",
                "I1 and I2 must each fit on one line of up to 8192 bytes.",
            ));
        }
        for field in [
            &self.obf.content_padding_addition,
            &self.obf.rekey_after_time,
            &self.obf.rekey_timeout,
            &self.obf.reject_after_time,
            &self.obf.keepalive_timeout,
            &self.obf.max_handshake_attempts,
        ] {
            if field.is_empty() {
                continue;
            }
            if !o.awg30 {
                return Err(tr(
                    lang,
                    "Выберите AWG 3.0 или 3.1 для расширенных параметров.",
                    "Advanced timing settings require AWG 3.0 or 3.1.",
                ));
            }
            let (lo, hi) = field.split_once('-').unwrap_or((field, field));
            if !matches!((lo.parse::<u32>(),hi.parse::<u32>()), (Ok(a),Ok(b)) if a<=b)
                || !field.chars().all(|c| c.is_ascii_digit() || c == '-')
            {
                return Err(tr(
                    lang,
                    "В AWG 3 укажите целые числа или диапазоны от меньшего к большему.",
                    "AWG 3 values must be unsigned integers or ascending ranges.",
                ));
            }
        }
        if self.use_bypass_mark && self.mark().is_empty() {
            return Err(tr(lang, "Введите метку SO_MARK.", "Enter a SO_MARK value."));
        }
        Ok(())
    }

    pub fn render_options(&self, lang: Lang) -> Result<RenderOptions, &'static str> {
        if !self.valid_endpoint() && !self.ipv6_endpoint() {
            return Err(tr(
                lang,
                "Введите IPv4:порт или [IPv6]:порт.",
                "Enter an endpoint as IPv4:port or [IPv6]:port.",
            ));
        }
        self.options(lang)
    }

    pub fn connection_options(
        &self,
        lang: Lang,
        allow_default: bool,
    ) -> Result<RenderOptions, &'static str> {
        if !(self.valid_endpoint() || allow_default && self.endpoint.trim().is_empty()) {
            return Err(tr(
                lang,
                "Укажите IPv4 и порт от 1 до 65535 или выберите сервер из списка.",
                "Enter an IPv4 address and a port from 1 to 65535, or select a server.",
            ));
        }
        self.options(lang)
    }

    fn options(&self, lang: Lang) -> Result<RenderOptions, &'static str> {
        self.validate_tunnel(lang)?;
        if self.keepalive_enabled && !(1..=65535).contains(&self.keepalive_sec) {
            return Err(tr(
                lang,
                "Проверьте интервал PersistentKeepalive.",
                "Check the PersistentKeepalive interval.",
            ));
        }
        let dns = parse_ips(&self.dns_input).ok_or(tr(
            lang,
            "Нужны IP-адреса DNS через запятую.",
            "Enter comma-separated DNS IP addresses.",
        ))?;
        if !self.ipv6 && dns.iter().any(|s| s.contains(':')) {
            return Err(tr(
                lang,
                "Включите IPv6 или укажите DNS с IPv4.",
                "Enable IPv6 or enter IPv4 DNS addresses.",
            ));
        }
        let allowed = self.allowed_ips.trim();
        if !allowed.is_empty() {
            for cidr in allowed.split(',') {
                let valid = cidr
                    .trim()
                    .split_once('/')
                    .is_some_and(|(address, prefix)| {
                        match (address.parse::<IpAddr>(), prefix.parse::<u8>()) {
                            (Ok(IpAddr::V4(ip)), Ok(n)) => {
                                n <= 32 && u32::from(ip).trailing_zeros() >= 32 - u32::from(n)
                            }
                            (Ok(IpAddr::V6(ip)), Ok(n)) => {
                                self.ipv6
                                    && ip.to_ipv4_mapped().is_none()
                                    && n <= 128
                                    && u128::from(ip).trailing_zeros() >= 128 - u32::from(n)
                            }
                            _ => false,
                        }
                    });
                if !valid {
                    return Err(tr(
                        lang,
                        "Проверьте сети AllowedIPs в формате CIDR и настройку IPv6.",
                        "Check AllowedIPs CIDR ranges and IPv6 settings.",
                    ));
                }
            }
        }
        Ok(RenderOptions {
            endpoint: self.endpoint.trim().to_string(),
            dns,
            mtu: self.mtu,
            ipv6: self.ipv6,
            keepalive: if self.keepalive_enabled {
                self.keepalive_sec
            } else {
                0
            },
            allowed_ips: allowed.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_preview_hides_secrets_preserving_public_fields() {
        assert!(validate_preview("PrivateKey = value # * comment", Lang::En).is_ok());
        assert!(validate_preview("PrivateKey = ; hidden", Lang::En).is_err());
        assert!(validate_preview("PresharedKey = **", Lang::Ru).is_err());
        let result = mask_private_keys(" PrivateKey = x\r\nPublicKey = pub\r\npresharedkey=y\r\n");
        assert_eq!(
            result,
            " PrivateKey = ********\nPublicKey = pub\npresharedkey= ********"
        );
    }

    #[test]
    fn incompatible_awg_fields_are_rejected_before_registration() {
        let mut s = Settings::default();
        s.obf.version = "1.5".into();
        assert!(s.validate_tunnel(Lang::Ru).is_err());
        s.obf.emit_s3_s4 = false;
        assert!(s.validate_tunnel(Lang::En).is_ok());
        s.obf.s3 = 4;
        assert!(s.validate_tunnel(Lang::En).is_err());
        s.obf.s3 = 0;
        s.obf.content_padding_addition = "1-5".into();
        assert!(s.validate_tunnel(Lang::En).is_err());
        s.obf.version = "3.0".into();
        s.obf.awg30 = true;
        assert!(s.validate_tunnel(Lang::En).is_ok());
        s.obf.random_trailers = true;
        assert!(s.validate_tunnel(Lang::En).is_err());
        s.obf.version = "3.1".into();
        s.obf.awg31 = true;
        assert!(s.validate_tunnel(Lang::En).is_ok());
        s.obf.i1 = "input\nvalue".into();
        assert!(s.validate_tunnel(Lang::En).is_err());
    }

    #[test]
    fn controls_reject_unusable_configuration() {
        let mut settings = Settings::default();
        for bad in [
            "",
            "192.0.2.1:0",
            "192.0.2.1:65536",
            "127.0.0.1:5000",
            "169.254.3.4:4242",
            "255.255.255.255:1111",
            "example.org:443",
            "2001:db8::1",
            "[2001:db8::1]:0",
            "[2001:db8::1%1]:443",
            "[::ffff:192.0.2.1]:443",
            "[::1]:443",
        ] {
            settings.endpoint = bad.into();
            assert!(settings.render_options(Lang::Ru).is_err());
        }
        settings.endpoint = "192.0.2.1:444".into();
        for dns in ["", "192.0.2.1, ", "a.b", "192.0.2.456", "2001:db8::1"] {
            settings.dns_input = dns.into();
            assert!(settings.render_options(Lang::En).is_err());
        }
        settings.ipv6 = true;
        settings.dns_input = "2001:db8::1, 2001:db8::1".into();
        let dual = settings.render_options(Lang::En).unwrap();
        assert_eq!(dual.dns, ["2001:db8::1"]);
        assert!(dual.allowed_ips.is_empty()); // let Go derive a dual-stack default
        settings.allowed_ips = "192.0.2.0/33".into();
        assert!(settings.render_options(Lang::En).is_err());
        settings.allowed_ips = "192.0.2.7/24".into();
        assert!(settings.render_options(Lang::En).is_err());
        settings.allowed_ips = "192.0.2.0/24, ::/0".into();
        assert!(settings.render_options(Lang::En).is_ok());
        settings.mtu = 1200;
        assert!(settings.render_options(Lang::En).is_err());
    }

    #[test]
    fn international_names_produce_distinct_keys() {
        let a = new_provider("Пример", "192.0.2.1", false, &[], Lang::Ru).unwrap();
        assert_eq!(a.key, "пример");
        let b = new_provider(
            "Провайдер",
            "example.org",
            false,
            std::slice::from_ref(&a),
            Lang::En,
        )
        .unwrap();
        assert_ne!(a.key, b.key);
        for bad in [
            "",
            "256.0.0.1",
            "https://dns.org",
            "192.0.2.1, dns.example",
            "-bad.com",
        ] {
            assert!(new_provider("DNS", bad, false, &[], Lang::En).is_err());
        }
    }

    #[test]
    fn only_2xx_get_green_even_without_status() {
        for (code, tone) in [
            (0, Tone::Error),
            (200, Tone::Good),
            (302, Tone::Warning),
            (401, Tone::Warning),
            (403, Tone::Error),
            (429, Tone::Warning),
            (503, Tone::Error),
        ] {
            let item: SmokeCheck = serde_json::from_value(serde_json::json!({
                "target":"API", "code":code, "rtt_ms":1
            }))
            .unwrap();
            assert_eq!(http_outcome(&item, Lang::Ru).0, tone);
        }
    }
}
