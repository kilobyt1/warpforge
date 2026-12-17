#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Ru,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Ru => "ru",
            Lang::En => "en",
        }
    }

    pub fn detect() -> Self {
        for key in ["WARPFORGE_LANG", "LC_ALL", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                let v = val.to_lowercase();
                if v.starts_with("ru") {
                    return Lang::Ru;
                }
                if v.starts_with("en") {
                    return Lang::En;
                }
            }
        }
        // A Windows shortcut does not normally set LC_ALL or LANG.
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetUserDefaultUILanguage() -> u16;
            }
            // SAFETY: this read-only Win32 call takes no arguments or buffers.
            if unsafe { GetUserDefaultUILanguage() } & 0x03ff == 0x19 {
                return Lang::Ru;
            }
        }
        Lang::En
    }
}

#[inline]
pub fn tr(lang: Lang, ru: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Ru => ru,
        Lang::En => en,
    }
}
