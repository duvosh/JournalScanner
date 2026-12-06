//! Alt bilgi paneli (seçili satırın ayrıntısı) ve düz metin görüntüleyici.
//! Uygulama durumuna bağlı değildir; yalnızca tema ve bileşenleri kullanır.

use crate::api::{basename, fold};
use crate::icons::Icon;
use crate::theme::{self, sb};
use crate::widgets::{self, Kind};
use egui::{vec2, Align, Color32, Layout, RichText, Sense, TextStyle, Ui};

pub fn text_view(ui: &mut Ui, lines: &[String], id: impl std::hash::Hash) {
    let rh = ui.text_style_height(&TextStyle::Monospace) + 3.0;
    egui::ScrollArea::both()
        .id_salt(id)
        .auto_shrink([false, false])
        .show_rows(ui, rh, lines.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for i in range {
                let ln = &lines[i];
                let (c, bold) = line_style(ln);
                let shown = if ln.is_empty() {
                    " ".to_string()
                } else {
                    ln.replace('\t', "    ")
                };
                let mut t = RichText::new(shown).monospace().color(c);
                if bold {
                    t = t.strong();
                }
                ui.add(egui::Label::new(t).wrap_mode(egui::TextWrapMode::Extend));
            }
        });
}

pub fn line_style(ln: &str) -> (Color32, bool) {
    let f = fold(ln);
    let s = f.trim_start_matches(' ');
    let has = |x: &str| f.contains(x);
    if s.starts_with("[KESIN HILE]") || has("GENEL KARAR : KESIN") || has("DISK KARARI : KESIN") {
        (theme::BAD, false)
    } else if s.starts_with("[YASAKLI ISLEV]") || has("GENEL KARAR : YASAKLI") {
        (theme::WARN, false)
    } else if s.starts_with("[SUPHELI]") || has("GENEL KARAR : SUPHELI") {
        (theme::SUS, false)
    } else if s.starts_with("[OK]")
        || s.starts_with("[TEMIZ")
        || has("GENEL KARAR : TEMIZ")
        || has("DISK KARARI : TEMIZ")
    {
        (theme::OK, false)
    } else if s.starts_with(">>") {
        (theme::INFO, false)
    } else if s.starts_with("[ ") || s.starts_with("===") {
        (theme::INFO, true)
    } else if s.starts_with("OLAY 50") {
        (theme::WARN, false)
    } else {
        (theme::TEXT, false)
    }
}

pub fn verdict_col(key: &str) -> Color32 {
    let f = fold(key);
    if f.contains("KESIN") {
        theme::BAD
    } else if f.contains("YASAKLI") {
        theme::WARN
    } else if f.contains("SUPHELI") {
        theme::SUS
    } else if f.contains("TEMIZ") {
        theme::OK
    } else {
        theme::INFO
    }
}

struct Parsed {
    head: Option<(String, String)>,
    kv: Vec<(String, String)>,
    bullets: Vec<(String, Vec<String>)>,
    raw: Vec<String>,
}

fn kv_of(line: &str) -> Option<(String, String)> {
    let ind = line.len() - line.trim_start().len();
    let t = line.trim();
    if ind >= 5 || t.starts_with(">>") || t.starts_with('-') || t.starts_with('[') {
        return None;
    }
    let i = t.find(" : ")?;
    let k = t[..i].trim();
    if k.is_empty() || k.chars().count() > 20 || k.contains(':') {
        return None;
    }
    Some((k.to_string(), t[i + 3..].trim().to_string()))
}

fn parse(lines: &[String]) -> Parsed {
    let mut p = Parsed {
        head: None,
        kv: Vec::new(),
        bullets: Vec::new(),
        raw: Vec::new(),
    };
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        if i == 0 && t.starts_with('[') {
            if let Some(e) = t.find(']') {
                p.head = Some((t[1..e].to_string(), t[e + 1..].trim().to_string()));
                continue;
            }
        }
        let ind = l.len() - l.trim_start().len();
        if let Some(rest) = t.strip_prefix(">>") {
            p.bullets.push((rest.trim().to_string(), Vec::new()));
        } else if let Some(kv) = kv_of(l) {
            p.kv.push(kv);
        } else if (ind >= 5 || t.starts_with('-')) && !p.bullets.is_empty() {
            if let Some(b) = p.bullets.last_mut() {
                b.1.push(t.to_string());
            }
        } else {
            p.raw.push(l.replace('\t', "    "));
        }
    }
    p
}

pub struct DetailAct {
    pub open: bool,
    pub copy: bool,
    pub inspect: bool,
}

/// Bulgu başlığının sonundaki "[KESİN HİLE]" etiketinden rengi bulur.
fn bullet_col(txt: &str, fallback: Color32) -> Color32 {
    match txt.rfind('[') {
        Some(i) => {
            let c = verdict_col(&txt[i..]);
            if c == theme::INFO {
                fallback
            } else {
                c
            }
        }
        None => fallback,
    }
}

/// Bulgunun alt satırı: anahtar ("Kısaca", "Kod yeri" ...) ve kanıt satırları ayrı biçimlerde çizilir.
fn sub_line(ui: &mut Ui, s: &str, col: Color32) {
    let key_val = |s: &str| -> Option<(String, String)> {
        let i = s.find(" : ")?;
        let k = s[..i].trim();
        (k.chars().count() <= 12 && !k.starts_with('-')).then(|| (k.to_string(), s[i + 3..].trim().to_string()))
    };
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if let Some(rest) = s.strip_prefix('↳') {
            ui.add_space(44.0);
            ui.add(egui::Label::new(RichText::new(format!("↳ {}", rest.trim())).size(12.5).color(theme::SUB)).wrap());
            return;
        }
        ui.add_space(20.0);
        if let Some((k, v)) = key_val(s) {
            ui.add_sized(
                vec2(76.0, 18.0),
                egui::Label::new(RichText::new(k.as_str()).size(12.0).color(theme::FAINT)),
            );
            let t = match k.as_str() {
                "Kısaca" => RichText::new(v).size(13.0).color(theme::TEXT),
                "Kod yeri" => RichText::new(v).monospace().size(12.0).color(theme::ACCENT_HI),
                "Bu sınıf" => RichText::new(v).size(12.5).color(col),
                _ => RichText::new(v).size(12.5).color(theme::SUB),
            };
            ui.add(egui::Label::new(t).wrap());
        } else {
            ui.add(egui::Label::new(RichText::new(s).monospace().size(12.0).color(theme::MUTED)).wrap());
        }
    });
}

pub fn detail_view(
    ui: &mut Ui,
    lines: &[String],
    id: impl std::hash::Hash + Copy,
    can_open: bool,
    can_inspect: bool,
) -> DetailAct {
    let p = parse(lines);
    let mut act = DetailAct {
        open: false,
        copy: false,
        inspect: false,
    };
    let structured = p.head.is_some() || !p.kv.is_empty() || !p.bullets.is_empty();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        match &p.head {
            Some((v, name)) => {
                let c = verdict_col(v);
                widgets::badge(ui, v, c, theme::SURFACE);
                let n = if name.contains(['\\', '/']) {
                    basename(name)
                } else {
                    name.clone()
                };
                ui.add(egui::Label::new(RichText::new(n).font(sb(15.0)).color(theme::TEXT)).truncate());
            }
            None => widgets::section_label(ui, "KANIT / AYRINTI"),
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(ui, Some(Icon::Copy), "Kopyala", Kind::Small)
                .on_hover_text("Ayrıntı metnini panoya kopyala")
                .clicked()
            {
                act.copy = true;
            }
            if can_open
                && widgets::button(ui, Some(Icon::Folder), "Klasörü aç", Kind::Small)
                    .on_hover_text("Dosyayı Gezgin'de göster")
                    .clicked()
            {
                act.open = true;
            }
            if can_inspect
                && widgets::button(ui, Some(Icon::Search), "Kodu incele", Kind::Small)
                    .on_hover_text(
                        "Java decompiler (JD-GUI / Recaf benzeri): dosyanın içindeki sınıfları ve kodu açar; \
                         kesin / yasaklı / şüpheli bulguya neden olan satırları renkli gösterir",
                    )
                    .clicked()
            {
                act.inspect = true;
            }
        });
    });
    ui.add_space(4.0);
    if !structured {
        text_view(ui, lines, (id, "raw"));
        return act;
    }
    let dot_col = p.head.as_ref().map_or(theme::INFO, |(v, _)| verdict_col(v));
    egui::ScrollArea::vertical()
        .id_salt((id, "card"))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            if !p.kv.is_empty() {
                egui::Grid::new((id, "kv"))
                    .num_columns(2)
                    .spacing([16.0, 5.0])
                    .min_row_height(22.0)
                    .show(ui, |ui| {
                        for (k, v) in &p.kv {
                            ui.label(RichText::new(k).size(12.5).color(theme::FAINT));
                            let mono = matches!(k.as_str(), "Yol" | "SHA-256" | "Konum");
                            let t = if mono {
                                RichText::new(v).monospace().size(12.0).color(theme::TEXT)
                            } else if k == "Özet" {
                                RichText::new(v).size(13.5).color(dot_col)
                            } else {
                                RichText::new(v).size(13.0).color(theme::TEXT)
                            };
                            ui.add(egui::Label::new(t).wrap());
                            ui.end_row();
                        }
                    });
            }
            for (txt, subs) in &p.bullets {
                let col = bullet_col(txt, dot_col);
                ui.add_space(4.0);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (r, _) = ui.allocate_exact_size(vec2(8.0, 18.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.0, col);
                    ui.add(egui::Label::new(RichText::new(txt).font(sb(13.5)).color(theme::TEXT)).wrap());
                });
                for s in subs {
                    sub_line(ui, s, col);
                }
            }
            if !p.raw.is_empty() {
                ui.add_space(4.0);
                egui::CollapsingHeader::new(RichText::new("Teknik ayrıntı").size(12.5).color(theme::SUB))
                    .id_salt((id, "tech"))
                    .show(ui, |ui| {
                        for l in &p.raw {
                            ui.add(
                                egui::Label::new(RichText::new(l).monospace().size(12.0).color(theme::MUTED))
                                    .wrap_mode(egui::TextWrapMode::Extend),
                            );
                        }
                    });
            }
        });
    act
}
