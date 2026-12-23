//! Bir bulgunun ayrıntı metnini parçalara ayırır (özet, dosya bilgisi, bulgular, kanıt satırları) ve düz metni gösterir.

use crate::api::fold;
use crate::theme;
use egui::{Color32, RichText, TextStyle, Ui};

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

/// Ayrıntı metnindeki tek bir bulgu (">> ..." satırı ve altındakiler).
#[derive(Clone, Default)]
pub struct Bulgu {
    pub ad: String,
    pub renk: Color32,
    pub kisaca: String,
    pub ne: String,
    /// Kanıtın bulunduğu yerler ve o sınıfın görevi.
    pub yerler: Vec<(String, String)>,
    pub kanit: Vec<Kanit>,
    pub diger: Vec<String>,
}

#[derive(Clone, Default)]
pub struct Kanit {
    pub tur: String,
    pub metin: String,
    pub not: String,
}

#[derive(Clone, Default)]
pub struct Ayrinti {
    pub bas: Option<(String, String)>,
    pub kv: Vec<(String, String)>,
    pub bulgular: Vec<Bulgu>,
    pub ham: Vec<String>,
}

fn kv_of(line: &str) -> Option<(String, String)> {
    let ind = line.len() - line.trim_start().len();
    let t = line.trim();
    if ind >= 5 || t.starts_with(['-', '[', '>', '=', '└', '↳']) {
        return None;
    }
    let i = t.find(": ")?;
    let (k, v) = (t[..i].trim(), t[i + 1..].trim());
    let n = k.chars().count();
    let ok = (2..=28).contains(&n) && k.chars().next().is_some_and(char::is_uppercase) && !k.contains(['(', '|', '.']);
    (ok && !v.is_empty()).then(|| (k.to_string(), v.to_string()))
}

/// Bulgu başlığının sonundaki "[KESİN HİLE]" etiketini ayırır.
fn etiketli(t: &str) -> (String, Color32) {
    if let Some(i) = t.rfind('[') {
        let c = verdict_col(&t[i..]);
        if c != theme::INFO && t.ends_with(']') {
            return (t[..i].trim().to_string(), c);
        }
    }
    (t.to_string(), theme::INFO)
}

pub fn ayir(lines: &[String]) -> Ayrinti {
    let mut p = Ayrinti::default();
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.is_empty() || t.chars().all(|c| c == '=' || c == '-') {
            continue;
        }
        if i == 0 && t.starts_with('[') {
            if let Some(e) = t.find(']') {
                p.bas = Some((t[1..e].to_string(), t[e + 1..].trim().to_string()));
                continue;
            }
        }
        let ind = l.len() - l.trim_start().len();
        if let Some(rest) = t.strip_prefix(">>") {
            let (ad, renk) = etiketli(rest.trim());
            p.bulgular.push(Bulgu {
                ad,
                renk,
                ..Default::default()
            });
            continue;
        }
        if ind < 5 {
            if let Some(kv) = kv_of(l) {
                p.kv.push(kv);
                continue;
            }
        }
        let Some(b) = p.bulgular.last_mut().filter(|_| ind >= 5) else {
            p.ham.push(l.replace('\t', "    "));
            continue;
        };
        if let Some(n) = t.strip_prefix('↳') {
            if let Some(k) = b.kanit.last_mut() {
                k.not = n.trim().to_string();
                continue;
            }
        }
        if let Some(r) = t.strip_prefix("- [") {
            if let Some((tur, m)) = r.split_once(']') {
                b.kanit.push(Kanit {
                    tur: tur.to_string(),
                    metin: m.trim().to_string(),
                    not: String::new(),
                });
                continue;
            }
        }
        match t.split_once(" : ").map(|(k, v)| (k.trim(), v.trim().to_string())) {
            Some(("Kısaca", v)) => b.kisaca = v,
            Some(("Ne yapıyor", v)) => {
                let (ne, ek) = v.split_once(">>").unwrap_or((&v, ""));
                b.ne = ne.trim().to_string();
                b.diger.extend((!ek.trim().is_empty()).then(|| ek.trim().to_string()));
            }
            Some(("Kod yeri", v)) => b.yerler.push((v, String::new())),
            Some(("Bu sınıf", v)) if !b.yerler.is_empty() => {
                if let Some(y) = b.yerler.last_mut() {
                    y.1 = v;
                }
            }
            _ => b.diger.push(t.to_string()),
        }
    }
    p
}

impl Ayrinti {
    pub fn deger(&self, k: &str) -> Option<&str> {
        self.kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }

    /// Bulgunun tek cümlelik sebebi.
    pub fn neden(&self) -> String {
        for k in ["Özet", "Neden", "Açıklama", "Karar"] {
            if let Some(v) = self.deger(k) {
                return v.to_string();
            }
        }
        if let Some(b) = self.bulgular.first() {
            return if b.kisaca.is_empty() {
                b.ad.clone()
            } else {
                b.kisaca.clone()
            };
        }
        self.ham
            .first()
            .filter(|s| !s.trim_end().ends_with(':'))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    /// Ayrıntıdaki gerçek zaman kayıtları (en eski önce).
    pub fn zamanlar(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = Vec::new();
        for (k, d) in &self.kv {
            let ad = match k.as_str() {
                "Son çalışmalar" => "Çalıştırıldı",
                "Son ziyaret" => "Site ziyaret edildi",
                "Zaman" => self.deger("Eylem").unwrap_or("Kaydedildi"),
                "Tarih" => "Tarih",
                k => k,
            };
            for z in d.split(", ") {
                let z = z.trim();
                if tarih_mi(z) {
                    v.push((z.to_string(), ad.to_string()));
                }
            }
        }
        v.sort_by_key(|z| siralama(&z.0));
        v.dedup();
        v
    }
}

fn tarih_mi(s: &str) -> bool {
    let b = s.as_bytes();
    let r = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let iso = (0..4).all(r) && b.get(4) == Some(&b'-') && r(5) && r(6) && b.get(7) == Some(&b'-');
    let tr = r(0) && r(1) && b.get(2) == Some(&b'.') && r(3) && r(4) && b.get(5) == Some(&b'.') && (6..10).all(r);
    (iso || tr) && s.chars().count() <= 24
}

/// "gg.aa.yyyy ss:dd" biçimini de yıl başta olacak şekilde sıralanabilir yapar.
fn siralama(s: &str) -> String {
    match (s.get(..2), s.get(3..5), s.get(6..10)) {
        (Some(g), Some(a), Some(y)) if s.as_bytes().get(2) == Some(&b'.') => format!("{y}-{a}-{g}{}", &s[10..]),
        _ => s.to_string(),
    }
}
