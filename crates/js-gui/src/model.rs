use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Page {
    Sum,
    Mod,
    Disk,
    Log,
    Client,
    Dev,
    Pf,
    Evt,
    Dll,
    Str,
    Brow,
    Jrnl,
    Env,
}

pub const PAGES: [Page; 13] = [
    Page::Sum,
    Page::Mod,
    Page::Disk,
    Page::Log,
    Page::Client,
    Page::Dev,
    Page::Pf,
    Page::Evt,
    Page::Dll,
    Page::Str,
    Page::Brow,
    Page::Jrnl,
    Page::Env,
];

impl Page {
    pub fn idx(self) -> usize {
        self as usize
    }
    pub fn name(self) -> &'static str {
        match self {
            Page::Sum => "Özet",
            Page::Mod => "Mod Taraması",
            Page::Disk => "Genel Tarama",
            Page::Log => "Log Taraması",
            Page::Client => "Aktif Client",
            Page::Dev => "Bluetooth / USB",
            Page::Pf => "Prefetch",
            Page::Evt => "Olay Görüntüleyicisi",
            Page::Dll => "DLL / Yerel Modül",
            Page::Str => "String Scanner",
            Page::Brow => "Tarayıcı Geçmişi",
            Page::Jrnl => "Journal Geçmişi",
            Page::Env => "Diğer Hesaplar / VM",
        }
    }
    /// Sayfa başlığı (sekmeye girince görünen tam ad).
    pub fn title(self) -> &'static str {
        match self {
            Page::Disk => "Genel Tarama (Disk Taraması)",
            Page::Env => "Diğer Hesaplar / Sanal Ortam",
            _ => self.name(),
        }
    }
    pub fn has_list(self) -> bool {
        !matches!(self, Page::Sum | Page::Evt)
    }
    pub fn heads(self) -> [&'static str; 3] {
        match self {
            Page::Mod => ["Mod dosyası", "Karar", "Konum"],
            Page::Disk => ["Bulunan dosya / bütünlük bulgusu", "Karar", "Konum"],
            Page::Log => ["Log dosyası", "Karar", "Konum"],
            Page::Client => ["Süreç / bulgu", "Karar / durum", "Ayrıntı / yol"],
            Page::Dev => ["Aygıt", "Durum", "Tarih / ayrıntı"],
            Page::Pf => ["Program / prefetch kaydı", "Karar", "Konum"],
            Page::Dll => ["DLL / yerel modül", "Karar", "Konum / nerede"],
            Page::Str => ["Bellek izi (string kalıntısı)", "Karar", "Nerede (bellek bölgesi)"],
            Page::Brow => ["İndirme / ziyaret", "Karar", "Kaynak / dosya yolu"],
            Page::Jrnl => ["Dosya (eylem)", "Karar", "Konum"],
            Page::Env => ["Bulgu / ortam", "Karar", "Konum"],
            _ => ["", "", ""],
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TRow {
    pub iid: String,
    pub parent: String,
    pub text: String,
    pub v1: String,
    pub v2: String,
    pub tag: char,
}

impl TRow {
    pub fn new(
        iid: impl Into<String>,
        parent: impl Into<String>,
        text: impl Into<String>,
        v1: impl Into<String>,
        v2: impl Into<String>,
        tag: char,
    ) -> Self {
        TRow {
            iid: iid.into(),
            parent: parent.into(),
            text: text.into(),
            v1: v1.into(),
            v2: v2.into(),
            tag,
        }
    }
}

pub fn match_expr(value: &str, expr: &str) -> bool {
    let v = value.to_lowercase();
    let e = expr.trim().to_lowercase();
    if e.is_empty() {
        return true;
    }
    if e.contains("||") {
        return e.split("||").any(|p| match_expr(value, p));
    }
    if e.contains("!!") {
        let parts: Vec<&str> = e.split("!!").collect();
        if !match_expr(value, parts[0]) {
            return false;
        }
        for p in &parts[1..] {
            let p = p.trim();
            if !p.is_empty() && v.contains(p) {
                return false;
            }
        }
        return true;
    }
    if e.contains("&&") {
        for p in e.split("&&") {
            let q = p.trim();
            if !q.is_empty() && !v.contains(q) {
                return false;
            }
        }
        return true;
    }
    v.contains(&e)
}

#[derive(Default)]
pub struct ListDetail {
    pub rows: Vec<TRow>,
    /// Satır sırası ve ağaçtaki derinliği.
    pub shown: Vec<(usize, usize)>,
    pub selected: String,
    /// Satır yokken gösterilen kategori metni.
    pub detail: Vec<String>,
    /// Satırlar her değiştiğinde artar.
    pub surum: u64,
}

/// Arama: "ad:", "karar:", "yol:" önekleri, ";" ile birden çok koşul, "&&", "||", "!!" (hariç) desteklenir.
pub fn satir_uyar(r: &TRow, sorgu: &str) -> bool {
    if sorgu.trim().is_empty() {
        return true;
    }
    let karar = format!("{} {}", r.v1, crate::api::goster(&r.v1));
    let hepsi = format!("{}\n{}\n{}", r.text, karar, r.v2);
    sorgu.split(';').map(str::trim).filter(|s| !s.is_empty()).all(|parca| {
        let (alan, ifade) = match parca.split_once(':') {
            Some((c, x)) => match c.trim().to_lowercase().as_str() {
                "ad" => (r.text.as_str(), x),
                "karar" => (karar.as_str(), x),
                "yol" => (r.v2.as_str(), x),
                _ => (hepsi.as_str(), parca),
            },
            None => (hepsi.as_str(), parca),
        };
        match_expr(alan, ifade)
    })
}

impl ListDetail {
    pub fn refresh(&mut self) {
        self.surum += 1;
        let ust: HashMap<&str, &str> = self.rows.iter().map(|r| (r.iid.as_str(), r.parent.as_str())).collect();
        self.shown = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let (mut d, mut p) = (0, r.parent.as_str());
                while !p.is_empty() && ust.contains_key(p) && d < 6 {
                    d += 1;
                    p = ust.get(p).copied().unwrap_or("");
                }
                (i, d)
            })
            .collect();
    }

    pub fn set_rows(&mut self, rows: Vec<TRow>) {
        self.rows = rows;
        self.refresh();
    }

    pub fn satir(&self, iid: &str) -> Option<&TRow> {
        self.rows.iter().find(|r| r.iid == iid)
    }
}
