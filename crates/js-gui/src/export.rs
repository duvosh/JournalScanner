use crate::model::TRow;

pub struct Sekme<'a> {
    pub ad: &'static str,
    pub basliklar: [&'static str; 3],
    pub satirlar: &'a [TRow],
}

pub struct Rapor<'a> {
    pub surum: &'a str,
    pub tarih: String,
    pub genel_karar: Option<String>,
    pub genel_etiket: char,
    pub sayilar: [String; 5],
    pub sekmeler: Vec<Sekme<'a>>,
    /// İşaretli satırların tam ayrıntısı ve kodları (yalnızca HTML raporda kullanılır).
    pub ayrintilar: Vec<js_core::htmlrep::Ayrinti>,
    pub metin: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bicim {
    Html,
    Csv,
    Json,
    Txt,
}

impl Bicim {
    pub fn uzantidan(yol: &std::path::Path) -> Bicim {
        match yol
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("csv") => Bicim::Csv,
            Some("json") => Bicim::Json,
            Some("txt") | Some("log") => Bicim::Txt,
            _ => Bicim::Html,
        }
    }
}

fn etiket(tag: char) -> (&'static str, &'static str) {
    match tag {
        'k' => ("Kesin hile", "k"),
        'y' => ("Yasaklı işlev", "y"),
        's' => ("Şüpheli", "s"),
        't' => ("Temiz", "t"),
        'x' => ("Temiz", "t"),
        'i' => ("Bilgi", "i"),
        _ => ("", "n"),
    }
}

fn agac(satirlar: &[TRow]) -> Vec<(&TRow, usize)> {
    use std::collections::HashMap;
    let mut cocuk: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut var: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for r in satirlar {
        var.insert(r.iid.as_str());
    }
    let mut kok = Vec::new();
    for (i, r) in satirlar.iter().enumerate() {
        if r.parent.is_empty() || !var.contains(r.parent.as_str()) {
            kok.push(i);
        } else {
            cocuk.entry(r.parent.as_str()).or_default().push(i);
        }
    }
    let mut out = Vec::with_capacity(satirlar.len());
    let mut yigin: Vec<(usize, usize)> = kok.into_iter().rev().map(|i| (i, 0)).collect();
    let mut gorulen = vec![false; satirlar.len()];
    while let Some((i, d)) = yigin.pop() {
        if std::mem::replace(&mut gorulen[i], true) {
            continue;
        }
        let r = &satirlar[i];
        out.push((r, d));
        if let Some(c) = cocuk.get(r.iid.as_str()) {
            for &j in c.iter().rev() {
                yigin.push((j, d + 1));
            }
        }
    }
    out
}

pub fn uret(r: &Rapor<'_>, b: Bicim) -> Vec<u8> {
    match b {
        Bicim::Html => html(r).into_bytes(),
        Bicim::Csv => bom(&csv(r)),
        Bicim::Json => json(r).into_bytes(),
        Bicim::Txt => bom(&r.metin.replace("\r\n", "\n").replace('\n', "\r\n")),
    }
}

fn bom(s: &str) -> Vec<u8> {
    let mut v = vec![0xEF, 0xBB, 0xBF];
    v.extend_from_slice(s.as_bytes());
    v
}

fn csv(r: &Rapor<'_>) -> String {
    fn hucre(s: &str) -> String {
        let s = s.replace("\r\n", " ").replace(['\n', '\r'], " ");
        let s = if s.starts_with(['=', '+', '-', '@']) {
            format!("'{s}")
        } else {
            s
        };
        if s.contains([';', '"']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s
        }
    }
    let mut o = String::from("Sekme;Seviye;Ad;Karar;Durum;Konum / ayrıntı\r\n");
    for s in &r.sekmeler {
        for (row, d) in agac(s.satirlar) {
            let (et, _) = etiket(row.tag);
            o.push_str(&format!(
                "{};{};{};{};{};{}\r\n",
                hucre(s.ad),
                d,
                hucre(&row.text),
                hucre(&row.v1),
                hucre(et),
                hucre(&row.v2)
            ));
        }
    }
    o
}

fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn json(r: &Rapor<'_>) -> String {
    let mut o = String::from("{\n");
    o.push_str(&format!(
        "  \"program\": {},\n",
        jstr(&format!("JournalScanner v{}", r.surum))
    ));
    o.push_str(&format!("  \"tarih\": {},\n", jstr(&r.tarih)));
    match &r.genel_karar {
        Some(k) => o.push_str(&format!("  \"genel_karar\": {},\n", jstr(k))),
        None => o.push_str("  \"genel_karar\": null,\n"),
    }
    let ad = ["toplam", "kesin", "yasakli", "supheli", "temiz"];
    let say: Vec<String> = ad
        .iter()
        .zip(&r.sayilar)
        .map(|(a, v)| match v.parse::<i64>() {
            Ok(n) => format!("\"{a}\": {n}"),
            Err(_) => format!("\"{a}\": null"),
        })
        .collect();
    o.push_str(&format!("  \"sayilar\": {{{}}},\n", say.join(", ")));
    o.push_str("  \"sekmeler\": [\n");
    for (si, s) in r.sekmeler.iter().enumerate() {
        o.push_str(&format!("    {{\"ad\": {}, \"satirlar\": [", jstr(s.ad)));
        for (i, (row, d)) in agac(s.satirlar).into_iter().enumerate() {
            let (et, _) = etiket(row.tag);
            o.push_str(if i == 0 { "\n" } else { ",\n" });
            o.push_str(&format!(
                "      {{\"seviye\": {d}, \"ad\": {}, \"karar\": {}, \"durum\": {}, \"konum\": {}}}",
                jstr(&row.text),
                jstr(&row.v1),
                jstr(et),
                jstr(&row.v2)
            ));
        }
        o.push_str(if s.satirlar.is_empty() { "]}" } else { "\n    ]}" });
        o.push_str(if si + 1 < r.sekmeler.len() { ",\n" } else { "\n" });
    }
    o.push_str("  ],\n");
    o.push_str(&format!("  \"metin_rapor\": {}\n", jstr(&r.metin)));
    o.push_str("}\n");
    o
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

/// Kaydedilen HTML rapor: js_core::htmlrep tek dosyalık, ayrıntılı (kanıtlar + kod) raporu üretir.
fn html(r: &Rapor<'_>) -> String {
    use js_core::htmlrep as h;
    let rap = h::Rapor {
        surum: r.surum.to_string(),
        tarih: r.tarih.clone(),
        genel_karar: r.genel_karar.clone(),
        genel_etiket: r.genel_etiket,
        sayilar: r.sayilar.clone(),
        sekmeler: r
            .sekmeler
            .iter()
            .map(|s| h::Sekme {
                ad: s.ad.to_string(),
                basliklar: s.basliklar.map(str::to_string),
                satirlar: s
                    .satirlar
                    .iter()
                    .map(|t| h::Satir {
                        iid: t.iid.clone(),
                        parent: t.parent.clone(),
                        text: t.text.clone(),
                        v1: t.v1.clone(),
                        v2: t.v2.clone(),
                        tag: t.tag,
                    })
                    .collect(),
            })
            .collect(),
        ayrintilar: r.ayrintilar.clone(),
        metin: r.metin.clone(),
        logo_b64: base64(include_bytes!("../assets/icon.png")),
        yazilar: vec![
            (
                400,
                false,
                base64(include_bytes!("../assets/font/InstrumentSans-Regular.woff")),
            ),
            (
                700,
                false,
                base64(include_bytes!("../assets/font/InstrumentSans-Bold.woff")),
            ),
            (
                400,
                true,
                base64(include_bytes!("../assets/font/InstrumentSans-Italic.woff")),
            ),
            (
                700,
                true,
                base64(include_bytes!("../assets/font/InstrumentSans-BoldItalic.woff")),
            ),
        ],
        halka: include_str!("halka.frag").to_string(),
    };
    h::html(&rap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ornek() -> Vec<TRow> {
        vec![
            TRow::new("a", "", "hile.jar", "KESİN HİLE", "C:\\x\\hile.jar", 'k'),
            TRow::new("a1", "a", "alt <b>", "", "detay \"tırnak\"; noktalı", 'i'),
            TRow::new("b", "", "=cmd", "Temiz", "C:\\y", 't'),
        ]
    }

    fn rapor(s: &[TRow]) -> Rapor<'_> {
        Rapor {
            surum: "23.0",
            tarih: "2026-11-01 12:00".into(),
            genel_karar: Some("Kesin hile".into()),
            genel_etiket: 'k',
            sayilar: ["3".into(), "1".into(), "0".into(), "0".into(), "1".into()],
            sekmeler: vec![Sekme {
                ad: "Mod Taraması",
                basliklar: ["Ad", "Karar", "Yol"],
                satirlar: s,
            }],
            ayrintilar: vec![js_core::htmlrep::Ayrinti {
                sekme: "Mod Taraması".into(),
                iid: "a".into(),
                ek_iid: vec!["a1".into()],
                baslik: "hile.jar".into(),
                karar: "Kesin hile".into(),
                tag: 'k',
                yol: "C:\\x\\hile.jar".into(),
                detay: vec!["[KESİN HİLE] hile.jar".into(), "  >> TriggerBot  [KESİN HİLE]".into()],
                kod: None,
            }],
            metin: "satır 1\nsatır 2".into(),
        }
    }

    #[test]
    fn agac_sirasi_ve_derinlik() {
        let s = ornek();
        let a: Vec<(String, usize)> = agac(&s).into_iter().map(|(r, d)| (r.iid.clone(), d)).collect();
        assert_eq!(a, vec![("a".into(), 0), ("a1".into(), 1), ("b".into(), 0)]);
    }

    #[test]
    fn html_kacis_ve_icerik() {
        let s = ornek();
        let h = html(&rapor(&s));
        assert!(h.contains("alt &lt;b&gt;"));
        assert!(!h.contains("alt <b>"));
        assert!(h.contains("Genel karar: Kesin hile"));
        assert!(h.contains("data:image/png;base64,"));
        assert!(h.contains("href=\"#d-Mod_Taramas_-a\""));
        assert!(h.contains("TriggerBot"));
    }

    #[test]
    fn csv_ayirici_tirnak_ve_formul() {
        let s = ornek();
        let c = csv(&rapor(&s));
        assert!(c.starts_with("Sekme;"));
        assert!(c.contains("\"detay \"\"tırnak\"\"; noktalı\""));
        assert!(c.contains(";'=cmd;"));
    }

    #[test]
    fn json_gecerli_kacis() {
        let s = ornek();
        let j = json(&rapor(&s));
        assert!(j.contains("\"toplam\": 3"));
        assert!(j.contains("detay \\\"tırnak\\\"; noktalı"));
        assert!(j.contains("\"metin_rapor\": \"satır 1\\nsatır 2\""));
    }

    #[test]
    fn base64_dogru() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn uzanti_bicim() {
        use std::path::Path;
        assert_eq!(Bicim::uzantidan(Path::new("a.CSV")), Bicim::Csv);
        assert_eq!(Bicim::uzantidan(Path::new("a.json")), Bicim::Json);
        assert_eq!(Bicim::uzantidan(Path::new("a.txt")), Bicim::Txt);
        assert_eq!(Bicim::uzantidan(Path::new("a")), Bicim::Html);
    }
}
