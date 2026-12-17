use std::path::Path;
use std::process::Command;

use eframe::egui;

pub fn install_cyrillic_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    if let Some(bytes) = find_font_bytes(&[
        "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
        "/usr/share/fonts/gnu-free/FreeSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "C:\\Windows\\Fonts\\segoeui.ttf",
    ]) {
        fonts.font_data.insert(
            "cyrillic_sans".to_owned(),
            egui::FontData::from_owned(bytes).into(),
        );
        if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            list.insert(0, "cyrillic_sans".to_owned());
        }
    }

    if let Some(mono_bytes) = find_font_bytes(&[
        "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Regular.ttf",
        "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf",
        "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
        "C:\\Windows\\Fonts\\consola.ttf",
    ]) {
        fonts.font_data.insert(
            "cyrillic_mono".to_owned(),
            egui::FontData::from_owned(mono_bytes).into(),
        );
        if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            list.insert(0, "cyrillic_mono".to_owned());
        }
    } else if fonts.font_data.contains_key("cyrillic_sans") {
        if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            list.push("cyrillic_sans".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

fn find_font_bytes(candidates: &[&str]) -> Option<Vec<u8>> {
    for p in candidates {
        if Path::new(p).exists() {
            if let Ok(data) = std::fs::read(p) {
                return Some(data);
            }
        }
    }
    if let Ok(out) = Command::new("fc-match")
        .args(["-f", "%{file}\n", ":lang=ru"])
        .output()
    {
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !path.is_empty() && Path::new(&path).exists() {
            if let Ok(data) = std::fs::read(&path) {
                return Some(data);
            }
        }
    }
    None
}
