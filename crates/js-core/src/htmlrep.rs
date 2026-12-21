//! Kaydedilen HTML raporu: tek dosya, dışarıdan hiçbir şey yüklemez (yazı tipi, betik, resim gömülü).
//!
//! Raporu alan kişi programı açmadan her şeyi görebilsin diye her işaretli satır için:
//! bulgunun tam açıklaması (ne yaptığı, neden işaretlendiği, kanıtlar), dosyanın kimliği ve
//! dosya içinde hile işlevinin bulunduğu sınıfların KODU yazılır. Kodda bulguya neden olan satırlar
//! renklidir; her kanıttan ilgili satıra bağlantı vardır.

use crate::inspect::{category, sev_name, Inspect, Mark, VLine, View};
use crate::jar::ScanResult;
use std::fmt::Write as _;

/// Tablo satırı (arayüzdeki liste satırı).
#[derive(Clone, Debug, Default)]
pub struct Satir {
    pub iid: String,
    pub parent: String,
    pub text: String,
    pub v1: String,
    pub v2: String,
    pub tag: char,
}

/// Arayüzdeki bir sekme (liste).
#[derive(Clone, Debug, Default)]
pub struct Sekme {
    pub ad: String,
    pub basliklar: [String; 3],
    pub satirlar: Vec<Satir>,
}

/// İşaretli bir satırın tam ayrıntısı.
#[derive(Clone, Debug, Default)]
pub struct Ayrinti {
    pub sekme: String,
    pub iid: String,
    /// Aynı ayrıntıyı gösteren diğer satırlar (ör. bir dosyanın alt satırları); tablodan buraya bağlanır.
    pub ek_iid: Vec<String>,
    pub baslik: String,
    pub karar: String,
    pub tag: char,
    pub yol: String,
    /// Ayrıntı panelindeki satırlar (arayüzdeki "neden işaretlendi" metni).
    pub detay: Vec<String>,
    /// Dosyanın kod incelemesi (dosya okunabildiyse).
    pub kod: Option<KodRapor>,
}

/// Dosyanın kod incelemesi: hile işlevinin bulunduğu ve onlarla bağlantılı öğeler.
#[derive(Clone, Debug, Default)]
pub struct KodRapor {
    pub dosya: String,
    pub hata: String,
    /// Dosyadaki toplam öğe (sınıf, iç jar, yapılandırma ...).
    pub toplam: usize,
    pub ogeler: Vec<KodOge>,
    /// Sınıfa bağlanamayan (dosya geneli) kanıtlar.
    pub dosya_kanit: Vec<Mark>,
    /// Yer kısıtı yüzünden kodu rapora konmayan işaretli / bağlantılı öğeler (yol, önem, bağlantı önemi).
    pub atlanan: Vec<(String, i8, i8)>,
}

#[derive(Clone, Debug, Default)]
pub struct KodOge {
    pub yol: String,
    /// En yüksek kanıt önemi (-1 = kanıt yok).
    pub sev: i8,
    /// Bağlı olduğu bulgunun önemi (-1 = bağlantı yok).
    pub rel_sev: i8,
    pub tur: String,
    pub view: View,
    /// Kod satırları kısaltıldıysa gösterilen satır aralıkları (boş = tamamı).
    pub kisaltma: Vec<(usize, usize)>,
}

#[derive(Clone, Debug, Default)]
pub struct Rapor {
    pub surum: String,
    pub tarih: String,
    pub genel_karar: Option<String>,
    pub genel_etiket: char,
    /// toplam, kesin, yasaklı, şüpheli, temiz
    pub sayilar: [String; 5],
    pub sekmeler: Vec<Sekme>,
    pub ayrintilar: Vec<Ayrinti>,
    pub metin: String,
    /// PNG logo (base64); boşsa logo konmaz.
    pub logo_b64: String,
}

/// Raporun tamamına yazılacak en fazla kod satırı (rapor ~8 MB'ı geçmesin; Discord vb. ile gönderilebilsin).
pub const KOD_BUTCESI: usize = 50_000;
/// Tek bir dosyaya ayrılabilecek en fazla kod satırı (bir dosya bütün bütçeyi tüketmesin).
const DOSYA_BUTCESI: usize = 16_000;
/// Bir dosyada en fazla kaç işaretli öğenin kodu yazılır.
const ISARETLI_AZAMI: usize = 60;
/// Bir dosyada en fazla kaç bağlantılı (kanıtsız ama hile koduyla çalışan) öğenin kodu yazılır.
const BAGLI_AZAMI: usize = 20;
/// Bir öğenin kodu bundan uzunsa yalnızca işaretli satırların çevresi yazılır.
const TAM_KOD_AZAMI: usize = 1500;
/// İşaretli satırın çevresinde gösterilen satır.
const CEVRE: usize = 14;

/// Dosyanın kod incelemesini çıkarır. `butce`: raporun tamamı için kalan kod satırı; her yazılan
/// satır düşülür (rapor dosyası aşırı büyümesin).
pub fn kod_raporu(path: &str, res: Option<&ScanResult>, butce: &mut usize) -> KodRapor {
    if *butce == 0 {
        return KodRapor {
            dosya: path.to_string(),
            hata: "raporun kod sınırı doldu; bu dosyanın kodu programdaki \"Kodu incele\" ile görülebilir".into(),
            ..Default::default()
        };
    }
    let ins = Inspect::open(path, res);
    let mut dosya = (*butce).min(DOSYA_BUTCESI);
    let bas = dosya;
    let k = kod_raporu_ins(&ins, &mut dosya);
    *butce -= bas - dosya;
    k
}

pub fn kod_raporu_ins(ins: &Inspect, butce: &mut usize) -> KodRapor {
    let mut k = KodRapor {
        dosya: ins.file.clone(),
        hata: ins.error.clone(),
        toplam: ins.entries.len(),
        dosya_kanit: ins.file_marks.clone(),
        ..Default::default()
    };
    if !ins.error.is_empty() {
        return k;
    }
    // işaretliler (önem sırasıyla), sonra bağlantılılar
    let mut isaretli: Vec<usize> = (0..ins.entries.len()).filter(|&i| ins.entries[i].sev >= 0).collect();
    isaretli.sort_by(|&a, &b| {
        let (x, y) = (&ins.entries[a], &ins.entries[b]);
        y.sev
            .cmp(&x.sev)
            .then(y.marks.len().cmp(&x.marks.len()))
            .then(x.path.cmp(&y.path))
    });
    let mut bagli: Vec<usize> = (0..ins.entries.len())
        .filter(|&i| ins.entries[i].sev < 0 && ins.entries[i].rel_sev >= 1)
        .collect();
    bagli.sort_by(|&a, &b| {
        let (x, y) = (&ins.entries[a], &ins.entries[b]);
        y.rel_sev.cmp(&x.rel_sev).then(x.path.cmp(&y.path))
    });
    let mut ekle = |i: usize, k: &mut KodRapor| {
        let e = &ins.entries[i];
        if *butce == 0 {
            k.atlanan.push((e.path.clone(), e.sev, e.rel_sev));
            return;
        }
        let v = ins.view(i);
        let kisa = kisalt(&v.lines);
        let yazilan: usize = if kisa.is_empty() {
            v.lines.len()
        } else {
            kisa.iter().map(|(a, b)| b - a).sum()
        };
        *butce = butce.saturating_sub(yazilan);
        k.ogeler.push(KodOge {
            yol: e.path.clone(),
            sev: e.sev,
            rel_sev: e.rel_sev,
            tur: category(e).1.to_string(),
            view: v,
            kisaltma: kisa,
        });
    };
    for (n, &i) in isaretli.iter().enumerate() {
        if n < ISARETLI_AZAMI {
            ekle(i, &mut k);
        } else {
            let e = &ins.entries[i];
            k.atlanan.push((e.path.clone(), e.sev, e.rel_sev));
        }
    }
    for (n, &i) in bagli.iter().enumerate() {
        if n < BAGLI_AZAMI {
            ekle(i, &mut k);
        } else {
            let e = &ins.entries[i];
            k.atlanan.push((e.path.clone(), e.sev, e.rel_sev));
        }
    }
    k
}

/// Uzun kodda gösterilecek satır aralıkları: işaretli / bağlantılı satırların çevresi ve başlık.
/// Kısa kodda boş (tamamı gösterilir).
fn kisalt(lines: &[VLine]) -> Vec<(usize, usize)> {
    if lines.len() <= TAM_KOD_AZAMI {
        return Vec::new();
    }
    let n = lines.len();
    let mut ar: Vec<(usize, usize)> = vec![(0, 12.min(n))];
    for (i, l) in lines.iter().enumerate() {
        if l.sev >= 0 || l.link >= 0 {
            ar.push((i.saturating_sub(CEVRE), (i + CEVRE + 1).min(n)));
        }
    }
    ar.sort();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (a, b) in ar {
        match out.last_mut() {
            Some(l) if a <= l.1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            '\t' => o.push_str("    "),
            c => o.push(c),
        }
    }
    o
}

/// HTML kimliği için güvenli parça.
fn kimlik(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            o.push(c);
        } else {
            o.push('_');
        }
    }
    o
}

/// Karar etiketinden sınıf harfi ve görünen ad.
fn etiket(tag: char) -> (&'static str, &'static str) {
    match tag {
        'k' => ("Kesin hile", "k"),
        'y' => ("Yasaklı işlev", "y"),
        's' => ("Şüpheli", "s"),
        't' | 'x' => ("Temiz", "t"),
        'i' => ("Bilgi", "i"),
        _ => ("", "n"),
    }
}

fn sev_sinif(s: i8) -> &'static str {
    match s {
        3 => "k",
        2 => "y",
        1 => "s",
        0 => "i",
        _ => "n",
    }
}

/// Metindeki karar sözcüğünden sınıf harfi.
fn karar_sinif(s: &str) -> &'static str {
    let f: String = s
        .chars()
        .map(|c| match c {
            'İ' | 'ı' | 'i' => 'I',
            'Ş' | 'ş' => 'S',
            'Ü' | 'ü' => 'U',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    if f.contains("KESIN") {
        "k"
    } else if f.contains("YASAKLI") {
        "y"
    } else if f.contains("SUPHELI") {
        "s"
    } else if f.contains("TEMIZ") {
        "t"
    } else {
        "i"
    }
}

fn agac(satirlar: &[Satir]) -> Vec<(&Satir, usize)> {
    use std::collections::{HashMap, HashSet};
    let var: HashSet<&str> = satirlar.iter().map(|r| r.iid.as_str()).collect();
    let mut cocuk: HashMap<&str, Vec<usize>> = HashMap::new();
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
        out.push((&satirlar[i], d));
        if let Some(c) = cocuk.get(satirlar[i].iid.as_str()) {
            for &j in c.iter().rev() {
                yigin.push((j, d + 1));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- ayrıntı metni ayrıştırma

/// Ayrıntı panelinin yapısı: başlık, anahtar-değer satırları, bulgular (alt satırlarıyla), kalan metin.
struct Panel {
    bas: Option<(String, String)>,
    kv: Vec<(String, String)>,
    madde: Vec<(String, Vec<String>)>,
    ham: Vec<String>,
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

fn panel(lines: &[String]) -> Panel {
    let mut p = Panel {
        bas: None,
        kv: Vec::new(),
        madde: Vec::new(),
        ham: Vec::new(),
    };
    // bulgu alt satırları yalnızca bulgu başlığından hemen sonra gelir; araya giren başka bir başlık
    // ("Mixin listesi:", "İç içe ... kütüphane:") sonrasındaki girintili satırlar ham bölüme gider.
    let mut madde_ici = false;
    let mut ham_blok = false;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        if i == 0 && t.starts_with('[') {
            if let Some(e) = t.find(']') {
                p.bas = Some((t[1..e].to_string(), t[e + 1..].trim().to_string()));
                continue;
            }
        }
        let ind = l.len() - l.trim_start().len();
        if ham_blok && ind >= 5 {
            p.ham.push(l.clone());
            continue;
        }
        if let Some(rest) = t.strip_prefix(">>") {
            p.madde.push((rest.trim().to_string(), Vec::new()));
            madde_ici = true;
            ham_blok = false;
        } else if let Some(kv) = kv_of(l) {
            p.kv.push(kv);
            madde_ici = false;
            ham_blok = false;
        } else if madde_ici && (ind >= 5 || t.starts_with('-')) {
            if let Some(b) = p.madde.last_mut() {
                b.1.push(t.to_string());
            }
        } else {
            p.ham.push(l.clone());
            madde_ici = false;
            ham_blok = true;
        }
    }
    p
}

// ---------------------------------------------------------------- HTML

const CSS: &str = r#"
:root{--bg:#f5f6f8;--sf:#ffffff;--sf2:#f0f2f5;--bd:#dde1e7;--tx:#1b2130;--sub:#5b6474;--faint:#8a93a3;--k:#c62828;--y:#d9480f;--s:#b7791f;--t:#2f855a;--i:#2b6cb0;--ac:#2b6cb0;
--kb:rgba(198,40,40,.10);--yb:rgba(217,72,15,.10);--sb:rgba(183,121,31,.12);--ib:rgba(43,108,176,.08);--lnk:rgba(120,90,200,.10);--code:#f8f9fb}
@media (prefers-color-scheme:dark){:root{--bg:#12141a;--sf:#1a1d25;--sf2:#20242e;--bd:#2c313c;--tx:#e6e8ec;--sub:#a0a8b6;--faint:#7c8596;--k:#ff6b6b;--y:#ff922b;--s:#f2c94c;--t:#51cf66;--i:#74c0fc;--ac:#74c0fc;
--kb:rgba(255,107,107,.13);--yb:rgba(255,146,43,.13);--sb:rgba(242,201,76,.12);--ib:rgba(116,192,252,.10);--lnk:rgba(170,140,255,.12);--code:#161920}}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.55 "Segoe UI",system-ui,sans-serif}
a{color:var(--ac);text-decoration:none}a:hover{text-decoration:underline}
.w{max-width:1280px;margin:0 auto;padding:24px 18px 60px}
header{display:flex;align-items:center;gap:14px;margin-bottom:16px}header img{width:46px;height:46px}
h1{font-size:23px;font-weight:650;margin:0}.meta{color:var(--sub);font-size:13px}
h2{font-size:18px;font-weight:650;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--bd)}h2 small{color:var(--sub);font-weight:400;font-size:13px}
h3{font-size:16px;margin:0}h4{font-size:14.5px;margin:22px 0 8px}
.kart{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:14px 0 6px}
.c{background:var(--sf);border:1px solid var(--bd);border-radius:12px;padding:12px 14px}.c b{display:block;font-size:26px;font-weight:650}
.c span{font-size:12px;color:var(--sub);letter-spacing:.04em}.c.k b{color:var(--k)}.c.y b{color:var(--y)}.c.s b{color:var(--s)}.c.t b{color:var(--t)}
.genel{background:var(--sf);border:1px solid var(--bd);border-left:6px solid var(--sub);border-radius:12px;padding:14px 18px;font-size:20px;font-weight:650}
.genel.k{border-left-color:var(--k);color:var(--k)}.genel.y{border-left-color:var(--y);color:var(--y)}.genel.s{border-left-color:var(--s);color:var(--s)}.genel.t{border-left-color:var(--t);color:var(--t)}
.kutu{background:var(--sf);border:1px solid var(--bd);border-radius:12px;padding:14px 18px;margin:12px 0}
.kutu p{margin:6px 0}.kutu ul{margin:6px 0;padding-left:20px}
.lej{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:8px;margin-top:8px}
.lej div{padding:8px 10px;border-radius:8px;background:var(--sf2);font-size:13px}
.b{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:650;border:1px solid currentColor;white-space:nowrap}
.b.k{color:var(--k)}.b.y{color:var(--y)}.b.s{color:var(--s)}.b.t{color:var(--t)}.b.i{color:var(--i)}.b.n{color:var(--sub)}
.arac{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:20px 0 4px}
.ara{flex:1;min-width:240px;padding:9px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--sf);color:var(--tx);font:inherit}
button{padding:8px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--sf);color:var(--tx);font:inherit;cursor:pointer}button:hover{border-color:var(--ac)}
table{width:100%;border-collapse:collapse;background:var(--sf);border:1px solid var(--bd);border-radius:10px;overflow:hidden;table-layout:fixed}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--bd);vertical-align:top;overflow-wrap:anywhere}
th{font-size:12px;color:var(--sub);font-weight:650;background:var(--sf2)}tr:last-child td{border-bottom:0}

td.yol,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px}td.yol{color:var(--sub)}
tr.k td:first-child{color:var(--k);font-weight:650}tr.y td:first-child{color:var(--y);font-weight:650}tr.s td:first-child{color:var(--s)}
.git{font-size:12px;margin-left:6px;white-space:nowrap}
.bos{color:var(--sub);font-style:italic;padding:6px 0}
.dosya{background:var(--sf);border:1px solid var(--bd);border-left:6px solid var(--sub);border-radius:14px;padding:16px 20px;margin:18px 0 26px}
.dosya.k{border-left-color:var(--k)}.dosya.y{border-left-color:var(--y)}.dosya.s{border-left-color:var(--s)}
.dbas{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.dbas .yolu{flex-basis:100%;color:var(--sub);font-family:Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
dl.kv{display:grid;grid-template-columns:150px 1fr;gap:4px 16px;margin:12px 0}dl.kv dt{color:var(--faint);font-size:13px}dl.kv dd{margin:0;overflow-wrap:anywhere}
.madde{border:1px solid var(--bd);border-radius:10px;padding:10px 14px;margin:10px 0;background:var(--sf2)}
.madde .mt{font-weight:650;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.madde dl.kv{grid-template-columns:110px 1fr;margin:8px 0 4px}
.yer{margin:10px 0 4px;padding:8px 10px;border-radius:8px;background:var(--sf)}.yer table.kanit{margin-top:6px}
.kanitlar{margin:6px 0 0;padding:0;list-style:none}.kanitlar li{font-family:Consolas,monospace;font-size:12px;color:var(--sub);padding:2px 0 2px 14px;position:relative;overflow-wrap:anywhere}
.kanitlar li:before{content:"";position:absolute;left:2px;top:9px;width:5px;height:5px;border-radius:50%;background:var(--faint)}
.kanitlar li.alt{padding-left:30px;color:var(--faint)}
details>summary{cursor:pointer}details.teknik{margin-top:10px}details.teknik>summary{color:var(--sub);font-size:13px}
pre.ham{background:var(--code);border:1px solid var(--bd);border-radius:10px;padding:12px;overflow:auto;font:12px/1.45 Consolas,monospace;white-space:pre-wrap;max-height:520px}
.kodbas{margin-top:22px;padding-top:14px;border-top:1px dashed var(--bd)}
.oge{border:1px solid var(--bd);border-radius:12px;margin:12px 0;background:var(--sf);overflow:hidden}
.oge>summary{list-style:none;padding:10px 14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:var(--sf2)}
.oge>summary::-webkit-details-marker{display:none}.oge>summary:before{content:"\25B6";font-size:10px;color:var(--faint);transition:transform .15s}
.oge[open]>summary:before{transform:rotate(90deg)}
.oge .ic{padding:12px 16px}.oge .ad{font-family:Consolas,monospace;font-size:13px;font-weight:650;overflow-wrap:anywhere}
.etiketler{color:var(--sub);font-size:12.5px}
.grup{border-left:4px solid var(--sub);padding:6px 0 6px 12px;margin:12px 0}
.grup.k{border-left-color:var(--k)}.grup.y{border-left-color:var(--y)}.grup.s{border-left-color:var(--s)}.grup.i{border-left-color:var(--i)}
.grup .gt{font-weight:650;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.grup p{margin:4px 0}.grup .ne{color:var(--sub)}
table.kanit{margin-top:8px;font-size:12.5px}
.baglar{margin:8px 0;padding-left:18px;color:var(--sub);font-size:13px}
.kod{background:var(--code);border:1px solid var(--bd);border-radius:10px;margin-top:10px;overflow:auto;max-height:760px;font:12px/1.5 Consolas,"Cascadia Mono",monospace}
.kod .l{display:grid;grid-template-columns:54px 1fr;white-space:pre}.kod .l>span:first-child{color:var(--faint);text-align:right;padding-right:12px;user-select:none;border-right:1px solid var(--bd)}
.kod .l>span:last-child{padding-left:10px}
.kod .l.k{background:var(--kb)}.kod .l.y{background:var(--yb)}.kod .l.s{background:var(--sb)}.kod .l.i{background:var(--ib)}.kod .l.bag{background:var(--lnk)}
.kod .l.k>span:first-child{color:var(--k);font-weight:700}.kod .l.y>span:first-child{color:var(--y);font-weight:700}.kod .l.s>span:first-child{color:var(--s);font-weight:700}
.kod .l:target{outline:2px solid var(--ac);outline-offset:-2px}
.kod .not{white-space:normal;font-family:"Segoe UI",system-ui,sans-serif;font-size:12px;padding:2px 10px 6px 66px;color:var(--sub)}
.kod .not.k{color:var(--k)}.kod .not.y{color:var(--y)}.kod .not.s{color:var(--s)}
.kod .bosluk{color:var(--faint);padding:2px 0 2px 66px;font-style:italic;background:var(--sf2)}
.kod .Header{font-weight:700}.kod .Annot{color:#8e5bd8}.kod .Comment{color:var(--faint)}.kod .Method{font-weight:650}
.uyari{color:var(--sub);font-size:12.5px;margin:6px 0}
footer{margin-top:40px;color:var(--sub);font-size:12px;border-top:1px solid var(--bd);padding-top:12px}
@media print{.arac{display:none}details{display:block}details>*{display:block}.kod{max-height:none}body{background:#fff}}
"#;

const JS: &str = r#"
(function(){
const a=document.getElementById('ara');
if(a){a.addEventListener('input',()=>{const q=a.value.toLocaleLowerCase('tr');
document.querySelectorAll('table.liste tbody tr').forEach(r=>{r.style.display=!q||r.textContent.toLocaleLowerCase('tr').includes(q)?'':'none'});
document.querySelectorAll('.dosya').forEach(d=>{d.style.display=!q||d.textContent.toLocaleLowerCase('tr').includes(q)?'':'none'});});}
const ac=document.getElementById('hepsiac'),ka=document.getElementById('hepsikapa');
ac&&ac.addEventListener('click',()=>document.querySelectorAll('details.oge').forEach(d=>d.open=true));
ka&&ka.addEventListener('click',()=>document.querySelectorAll('details.oge').forEach(d=>d.open=false));
function ac_satir(){const h=location.hash;if(!h)return;const el=document.getElementById(h.slice(1));if(!el)return;
let p=el.parentElement;while(p){if(p.tagName==='DETAILS')p.open=true;p=p.parentElement;}el.scrollIntoView({block:'center'});}
window.addEventListener('hashchange',ac_satir);ac_satir();
})();
"#;

pub fn html(r: &Rapor) -> String {
    let mut o = String::with_capacity(r.metin.len() * 2 + 256 * 1024);
    o.push_str("<!doctype html>\n<html lang=\"tr\"><head><meta charset=\"utf-8\">");
    o.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    let _ = write!(o, "<title>JournalScanner raporu - {}</title>", esc(&r.tarih));
    if !r.logo_b64.is_empty() {
        let _ = write!(o, "<link rel=\"icon\" href=\"data:image/png;base64,{}\">", r.logo_b64);
    }
    o.push_str("<style>");
    o.push_str(CSS);
    o.push_str("</style></head><body><div class=\"w\">");
    let logo = if r.logo_b64.is_empty() {
        String::new()
    } else {
        format!("<img alt=\"\" src=\"data:image/png;base64,{}\">", r.logo_b64)
    };
    let _ = write!(
        o,
        "<header>{logo}<div><h1>JournalScanner tarama raporu</h1><div class=\"meta\">v{} &middot; {}</div></div></header>",
        esc(&r.surum),
        esc(&r.tarih)
    );
    let (gk, gc) = match &r.genel_karar {
        Some(k) => (k.as_str(), etiket(r.genel_etiket).1),
        None => ("Tarama tamamlanmadı", "n"),
    };
    let _ = write!(o, "<div class=\"genel {gc}\">Genel karar: {}</div>", esc(gk));
    let ad = [
        ("TOPLAM", ""),
        ("KESİN", "k"),
        ("YASAKLI", "y"),
        ("ŞÜPHELİ", "s"),
        ("TEMİZ", "t"),
    ];
    o.push_str("<div class=\"kart\">");
    for ((a, c), v) in ad.iter().zip(&r.sayilar) {
        let _ = write!(o, "<div class=\"c {c}\"><span>{a}</span><b>{}</b></div>", esc(v));
    }
    o.push_str("</div>");
    okuma_rehberi(&mut o);
    dizin(&mut o, r);
    o.push_str(
        "<div class=\"arac\"><input id=\"ara\" class=\"ara\" type=\"search\" \
         placeholder=\"Raporun tamamında ara (dosya adı, bulgu, sınıf, yol)\">\
         <button id=\"hepsiac\" type=\"button\">Tüm kodları aç</button>\
         <button id=\"hepsikapa\" type=\"button\">Tüm kodları kapat</button></div>",
    );
    // tablo satırından ayrıntıya bağlantı: (sekme, satır) -> ayrıntı kimliği
    let mut bag: std::collections::HashMap<(String, String), String> = std::collections::HashMap::new();
    for a in &r.ayrintilar {
        let id = ayrinti_id(a);
        for iid in std::iter::once(&a.iid).chain(&a.ek_iid) {
            bag.entry((a.sekme.clone(), iid.clone())).or_insert_with(|| id.clone());
        }
    }
    for s in &r.sekmeler {
        sekme(&mut o, s, &bag);
    }
    if !r.ayrintilar.is_empty() {
        let _ = write!(
            o,
            "<h2 id=\"ayrinti\">Ayrıntılı bulgular <small>({} dosya / kayıt)</small></h2>",
            r.ayrintilar.len()
        );
        for a in &r.ayrintilar {
            ayrinti(&mut o, a);
        }
    }
    o.push_str("<details class=\"teknik\" style=\"margin-top:34px\"><summary>Tam metin rapor (programın düz yazı çıktısı)</summary><pre class=\"ham\">");
    o.push_str(&esc(&r.metin));
    o.push_str("</pre></details>");
    let _ = write!(
        o,
        "<footer>JournalScanner v{} &middot; developer: jestron &middot; Tarama yalnızca okur; hiçbir dosya silinmez veya \
         değiştirilmez. Bu rapor tek dosyadır; internete bağlanmadan her bilgisayarda açılır.</footer>",
        esc(&r.surum)
    );
    o.push_str("</div><script>");
    o.push_str(JS);
    o.push_str("</script></body></html>\n");
    o
}

fn okuma_rehberi(o: &mut String) {
    o.push_str(
        "<div class=\"kutu\"><b>Bu rapor nasıl okunur?</b>\
         <p>Rapor; genel karar, bulgu dizini, her taramanın listesi ve en altta her işaretli dosyanın <b>ayrıntılı \
         incelemesinden</b> oluşur. Ayrıntılı incelemede bulgunun ne olduğu, neden işaretlendiği, kanıtları ve dosyanın \
         içinde hile işlevinin bulunduğu <b>kodun kendisi</b> yer alır. Renkli kod satırları bulguya neden olan satırlardır; \
         kanıt tablosundaki satır numarasına tıklayınca o satıra gidilir.</p>\
         <div class=\"lej\">\
         <div><span class=\"b k\">Kesin hile</span><br>Dosyanın içeriği hile olduğunu kanıtlıyor.</div>\
         <div><span class=\"b y\">Yasaklı işlev</span><br>Sunucuda yasak olan bir işlev var.</div>\
         <div><span class=\"b s\">Şüpheli</span><br>Tek başına kanıt değil; elle kontrol edilmeli.</div>\
         <div><span class=\"b i\">Bilgi</span><br>Karar değildir; yalnızca bilgi verir.</div>\
         </div>\
         <p class=\"uyari\">Kararlar dosya adına göre değil, dosyanın içeriğine (koduna) göre verilir. Kodda \"bağlantılı\" \
         işaretli satırlar, hile kodunun kullandığı ya da hile kodunu çağıran yerlerdir.</p></div>",
    );
}

fn dizin(o: &mut String, r: &Rapor) {
    if r.ayrintilar.is_empty() {
        return;
    }
    let _ = write!(
        o,
        "<h2>Bulgu dizini <small>({} kayıt; ada tıklayınca ayrıntısına gidilir)</small></h2>\
         <table class=\"liste\"><colgroup><col style=\"width:34%\"><col style=\"width:16%\"><col></colgroup>\
         <thead><tr><th>Dosya / kayıt</th><th>Karar</th><th>Bulgular (işlev)</th></tr></thead><tbody>",
        r.ayrintilar.len()
    );
    for a in &r.ayrintilar {
        let (_, c) = etiket(a.tag);
        let p = panel(&a.detay);
        let bulgular: Vec<String> = p
            .madde
            .iter()
            .map(|(t, _)| {
                let s = karar_sinif(t);
                format!(
                    "<span class=\"b {s}\" style=\"margin:1px 4px 1px 0\">{}</span>",
                    esc(madde_adi(t))
                )
            })
            .collect();
        let _ = write!(
            o,
            "<tr class=\"{c}\"><td><a href=\"#{}\">{}</a><div class=\"etiketler\">{}</div></td>\
             <td><span class=\"b {c}\">{}</span></td><td>{}</td></tr>",
            ayrinti_id(a),
            esc(&a.baslik),
            esc(&a.sekme),
            esc(if a.karar.is_empty() { etiket(a.tag).0 } else { &a.karar }),
            if bulgular.is_empty() {
                "<span class=\"etiketler\">ayrıntıya bakın</span>".to_string()
            } else {
                bulgular.join("")
            }
        );
    }
    o.push_str("</tbody></table>");
}

/// Bulgu başlığının sonundaki "[KESİN HİLE]" etiketi olmadan adı.
fn madde_adi(t: &str) -> &str {
    match t.rfind(" [") {
        Some(i) if t.ends_with(']') => t[..i].trim(),
        _ => t.trim(),
    }
}

fn ayrinti_id(a: &Ayrinti) -> String {
    format!("d-{}-{}", kimlik(&a.sekme), kimlik(&a.iid))
}

fn sekme(o: &mut String, s: &Sekme, bag: &std::collections::HashMap<(String, String), String>) {
    let satir = agac(&s.satirlar);
    let isaretli = s.satirlar.iter().filter(|x| matches!(x.tag, 'k' | 'y' | 's')).count();
    let _ = write!(
        o,
        "<h2>{} <small>({} satır{})</small></h2>",
        esc(&s.ad),
        s.satirlar.len(),
        if isaretli > 0 {
            format!(", {isaretli} bulgu")
        } else {
            String::new()
        }
    );
    if satir.is_empty() {
        o.push_str("<div class=\"bos\">Kayıt yok.</div>");
        return;
    }
    let _ = write!(
        o,
        "<table class=\"liste\"><colgroup><col style=\"width:34%\"><col style=\"width:16%\"><col></colgroup>\
         <thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        esc(&s.basliklar[0]),
        esc(&s.basliklar[1]),
        esc(&s.basliklar[2])
    );
    for (row, d) in satir {
        let (_, c) = etiket(row.tag);
        let girinti = if d > 0 {
            format!(" style=\"padding-left:{}px\"", 10 + d * 18)
        } else {
            String::new()
        };
        let karar = if row.v1.is_empty() {
            String::new()
        } else {
            format!("<span class=\"b {c}\">{}</span>", esc(&row.v1))
        };
        let git = match bag.get(&(s.ad.clone(), row.iid.clone())) {
            Some(id) => format!("<a class=\"git\" href=\"#{id}\">ayrıntı &darr;</a>"),
            None => String::new(),
        };
        let _ = write!(
            o,
            "<tr class=\"{c}\"><td{girinti}>{}{git}</td><td>{karar}</td><td class=\"yol\">{}</td></tr>",
            esc(&row.text),
            esc(&row.v2)
        );
    }
    o.push_str("</tbody></table>");
}

fn ayrinti(o: &mut String, a: &Ayrinti) {
    let (_, c) = etiket(a.tag);
    let p = panel(&a.detay);
    let _ = write!(o, "<div class=\"dosya {c}\" id=\"{}\">", ayrinti_id(a));
    let (karar, ad) = match &p.bas {
        Some((v, n)) => (v.clone(), if n.is_empty() { a.baslik.clone() } else { n.clone() }),
        None => (
            if a.karar.is_empty() {
                etiket(a.tag).0.to_string()
            } else {
                a.karar.clone()
            },
            a.baslik.clone(),
        ),
    };
    let ad_kisa = ad.rsplit(['\\', '/']).next().unwrap_or(&ad).to_string();
    let _ = write!(
        o,
        "<div class=\"dbas\"><span class=\"b {}\">{}</span><h3>{}</h3><span class=\"etiketler\">{}</span>",
        karar_sinif(&karar),
        esc(&karar),
        esc(&ad_kisa),
        esc(&a.sekme)
    );
    if !a.yol.is_empty() {
        let _ = write!(o, "<div class=\"yolu\">{}</div>", esc(&a.yol));
    }
    o.push_str("</div>");
    let did = ayrinti_id(a);
    let (notlar, kv): (Vec<_>, Vec<_>) = p.kv.iter().partition(|(k, _)| k == "Not");
    if !kv.is_empty() {
        o.push_str("<dl class=\"kv\">");
        for (k, v) in &kv {
            let mono = matches!(k.as_str(), "Yol" | "SHA-256" | "Konum" | "SHA1" | "MD5");
            let _ = write!(
                o,
                "<dt>{}</dt><dd{}>{}</dd>",
                esc(k),
                if mono { " class=\"mono\"" } else { "" },
                esc(v)
            );
        }
        o.push_str("</dl>");
    }
    if !p.madde.is_empty() {
        let _ = write!(
            o,
            "<h4>Neden işaretlendi <small class=\"etiketler\">({} bulgu; her bulgunun kanıtı ve kodda bulunduğu yer)</small></h4>",
            p.madde.len()
        );
    }
    for (t, alt) in &p.madde {
        madde(o, t, alt, a.kod.as_ref(), &did);
    }
    if !notlar.is_empty() {
        o.push_str("<h4>Tarayıcı notları</h4><ul class=\"kanitlar\">");
        for (_, v) in &notlar {
            let _ = write!(o, "<li>{}</li>", esc(v));
        }
        o.push_str("</ul>");
    }
    if !p.ham.is_empty() {
        // bulgu maddesi yoksa (günlük, prefetch, tarayıcı ... kayıtları) asıl içerik budur: açık gösterilir
        if p.madde.is_empty() {
            o.push_str("<h4>Ayrıntı</h4><pre class=\"ham\">");
        } else {
            o.push_str(
                "<details class=\"teknik\"><summary>Teknik ayrıntı (programın ek çıktısı)</summary><pre class=\"ham\">",
            );
        }
        for l in &p.ham {
            o.push_str(&esc(l));
            o.push('\n');
        }
        o.push_str(if p.madde.is_empty() {
            "</pre>"
        } else {
            "</pre></details>"
        });
    }
    if let Some(k) = &a.kod {
        kod(o, k, &ayrinti_id(a));
    }
    o.push_str("</div>");
}

/// Bir bulgunun alt satırları: sade açıklamalar ve her kod yeri ile o yerdeki kanıtlar.
struct KodYeri {
    yer: String,
    rol: String,
    /// (tür, kanıt, açıklama)
    kanit: Vec<(String, String, String)>,
}

fn madde(o: &mut String, t: &str, alt: &[String], kod: Option<&KodRapor>, did: &str) {
    let s = karar_sinif(t);
    let _ = write!(
        o,
        "<div class=\"madde\"><div class=\"mt\"><span class=\"b {s}\">{}</span>{}</div>",
        esc(t.rfind('[').map_or("bulgu", |i| t[i + 1..].trim_end_matches(']'))),
        esc(madde_adi(t))
    );
    let mut kv: Vec<(String, String)> = Vec::new();
    let mut yerler: Vec<KodYeri> = Vec::new();
    let mut diger: Vec<String> = Vec::new();
    for l in alt {
        if let Some(rest) = l.strip_prefix('↳') {
            match yerler.last_mut().and_then(|y| y.kanit.last_mut()) {
                Some(k) => {
                    if !k.2.is_empty() {
                        k.2.push(' ');
                    }
                    k.2.push_str(rest.trim());
                }
                None => diger.push(rest.trim().to_string()),
            }
            continue;
        }
        if let Some(rest) = l.strip_prefix('-') {
            let rest = rest.trim();
            let (tur, ic) = match (rest.starts_with('['), rest.find(']')) {
                (true, Some(e)) => (rest[1..e].to_string(), rest[e + 1..].trim().to_string()),
                _ => (String::new(), rest.to_string()),
            };
            match yerler.last_mut() {
                Some(y) => y.kanit.push((tur, ic, String::new())),
                None => diger.push(rest.to_string()),
            }
            continue;
        }
        match l.find(" : ") {
            Some(i) if l[..i].trim().chars().count() <= 12 => {
                let (k, v) = (l[..i].trim(), l[i + 3..].trim());
                match k {
                    "Kod yeri" => yerler.push(KodYeri {
                        yer: v.to_string(),
                        rol: String::new(),
                        kanit: Vec::new(),
                    }),
                    "Bu sınıf" if !yerler.is_empty() => {
                        if let Some(y) = yerler.last_mut() {
                            y.rol = v.to_string();
                        }
                    }
                    _ => kv.push((k.to_string(), v.to_string())),
                }
            }
            _ => diger.push(l.to_string()),
        }
    }
    if !kv.is_empty() {
        o.push_str("<dl class=\"kv\">");
        for (k, v) in &kv {
            let _ = write!(o, "<dt>{}</dt><dd>{}</dd>", esc(k), esc(v));
        }
        o.push_str("</dl>");
    }
    for y in &yerler {
        let git = kod.and_then(|k| kod_yeri_baglanti(k, &y.yer, did));
        let _ = write!(
            o,
            "<div class=\"yer\"><span class=\"etiketler\">Kod yeri</span> <span class=\"mono\">{}</span>{}",
            esc(&y.yer),
            match git {
                Some(h) => format!(" <a class=\"git\" href=\"#{h}\">koda git &rarr;</a>"),
                None => String::new(),
            }
        );
        if !y.rol.is_empty() {
            let _ = write!(o, "<div class=\"etiketler\">Bu sınıf: {}</div>", esc(&y.rol));
        }
        if !y.kanit.is_empty() {
            o.push_str(
                "<table class=\"kanit\"><colgroup><col style=\"width:12%\"><col style=\"width:46%\"><col></colgroup>\
                 <thead><tr><th>Tür</th><th>Kanıt (koddaki karşılığı)</th>\
                 <th>Bu kod parçası ne işe yarar</th></tr></thead><tbody>",
            );
            for (tur, ic, not) in &y.kanit {
                let _ = write!(
                    o,
                    "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    esc(tur),
                    esc(ic),
                    esc(not)
                );
            }
            o.push_str("</tbody></table>");
        }
        o.push_str("</div>");
    }
    if !diger.is_empty() {
        o.push_str("<ul class=\"kanitlar\">");
        for d in &diger {
            let _ = write!(o, "<li>{}</li>", esc(d));
        }
        o.push_str("</ul>");
    }
    o.push_str("</div>");
}

/// "a/B.class  ->  m() metodu" kod yerini rapordaki kod bölümüne (mümkünse metodun satırına) bağlar.
fn kod_yeri_baglanti(k: &KodRapor, yer: &str, did: &str) -> Option<String> {
    let (cls, metot) = match yer.find("->") {
        Some(i) => (yer[..i].trim(), Some(yer[i + 2..].trim())),
        None => (yer.trim(), None),
    };
    if !cls.ends_with(".class") {
        return None;
    }
    let (i, e) = k
        .ogeler
        .iter()
        .enumerate()
        .find(|(_, e)| e.yol == cls || e.yol.ends_with(&format!("!/{cls}")))?;
    let id = format!("{did}-o{i}");
    let ad = metot.and_then(|m| m.split('(').next()).map(str::trim).unwrap_or("");
    if !ad.is_empty() {
        let ara = format!(" {ad}(");
        let gorunur = |n: usize| e.kisaltma.is_empty() || e.kisaltma.iter().any(|&(a, b)| n >= a && n < b);
        if let Some(l) = e
            .view
            .lines
            .iter()
            .enumerate()
            .find(|(n, l)| l.kind == crate::disasm::LKind::Method && l.text.contains(&ara) && gorunur(*n))
        {
            return Some(format!("{id}-L{}", l.1.no + 1));
        }
    }
    Some(id)
}

fn kod(o: &mut String, k: &KodRapor, did: &str) {
    o.push_str("<div class=\"kodbas\"><h4>Kod incelemesi: hile işlevi dosyanın neresinde?</h4>");
    if !k.hata.is_empty() {
        let _ = write!(o, "<p class=\"uyari\">Kod açılamadı: {}</p></div>", esc(&k.hata));
        return;
    }
    let isaretli = k.ogeler.iter().filter(|e| e.sev >= 0).count();
    let bagli = k.ogeler.len() - isaretli;
    let _ = write!(
        o,
        "<p class=\"uyari\">Dosyada {} öğe var (sınıf, iç jar, yapılandırma ...). Aşağıda kanıt bulunan <b>{}</b> öğe ve \
         hile koduyla birlikte çalışan <b>{}</b> öğe kodlarıyla birlikte yer alıyor. Kod, Java sınıf dosyasından \
         okunmuş hâlidir (decompiler görünümü).</p>",
        k.toplam, isaretli, bagli
    );
    if !k.dosya_kanit.is_empty() {
        o.push_str("<div class=\"madde\"><div class=\"mt\">Dosyanın geneline ait kanıtlar</div>");
        kanit_gruplari(o, &k.dosya_kanit, &[], "");
        o.push_str("</div>");
    }
    if !k.ogeler.is_empty() {
        o.push_str(
            "<table class=\"kanit\" style=\"margin-top:6px\"><colgroup><col style=\"width:4%\"><col style=\"width:15%\">\
             <col style=\"width:11%\"><col style=\"width:34%\"><col><col style=\"width:7%\"></colgroup><thead><tr><th>#</th><th>Önem</th><th>Tür</th><th>Öğe</th>\
             <th>Bulgular</th><th>Kanıt</th></tr></thead><tbody>",
        );
        for (i, e) in k.ogeler.iter().enumerate() {
            let (s, ad) = if e.sev >= 0 {
                (sev_sinif(e.sev), sev_name(e.sev).to_string())
            } else {
                ("n", format!("bağlantılı ({})", sev_name(e.rel_sev)))
            };
            let _ = write!(
                o,
                "<tr><td>{}</td><td><span class=\"b {s}\">{}</span></td><td>{}</td><td class=\"mono\"><a href=\"#{did}-o{i}\">{}</a></td>\
                 <td>{}</td><td>{}</td></tr>",
                i + 1,
                esc(&ad),
                esc(&e.tur),
                esc(&e.yol),
                esc(&oge_etiketleri(e)),
                e.view.reasons.len()
            );
        }
        o.push_str("</tbody></table>");
    }
    for (i, e) in k.ogeler.iter().enumerate() {
        oge(o, e, &format!("{did}-o{i}"), i < 3 && e.sev >= 1);
    }
    if !k.atlanan.is_empty() {
        let _ = write!(
            o,
            "<details class=\"teknik\"><summary>Kodu rapora sığmayan {} öğe (rapor dosyası çok büyümesin diye; hepsi \
             programdaki \"Kodu incele\" ile görülebilir)</summary><table class=\"kanit\"><colgroup><col style=\"width:20%\"><col>\
             </colgroup><thead><tr><th>Önem</th>\
             <th>Öğe</th></tr></thead><tbody>",
            k.atlanan.len()
        );
        for (yol, sev, rel) in &k.atlanan {
            let (s, ad) = if *sev >= 0 {
                (sev_sinif(*sev), sev_name(*sev).to_string())
            } else {
                ("n", format!("bağlantılı ({})", sev_name(*rel)))
            };
            let _ = write!(
                o,
                "<tr><td><span class=\"b {s}\">{}</span></td><td class=\"mono\">{}</td></tr>",
                esc(&ad),
                esc(yol)
            );
        }
        o.push_str("</tbody></table></details>");
    }
    o.push_str("</div>");
}

/// Öğenin bulgularının kısa adları (tekrarsız).
fn oge_etiketleri(e: &KodOge) -> String {
    let mut v: Vec<&str> = Vec::new();
    for m in &e.view.reasons {
        if !v.contains(&m.label.as_str()) {
            v.push(&m.label);
        }
    }
    if v.is_empty() && !e.view.links.is_empty() {
        let mut f: Vec<&str> = Vec::new();
        for l in &e.view.links {
            if !f.contains(&l.finding.as_str()) {
                f.push(&l.finding);
            }
        }
        return format!("bağlı: {}", f.join(", "));
    }
    v.join(", ")
}

fn oge(o: &mut String, e: &KodOge, id: &str, acik: bool) {
    let v = &e.view;
    let (s, ad) = if e.sev >= 0 {
        (sev_sinif(e.sev), sev_name(e.sev).to_string())
    } else {
        ("n", "bağlantılı".to_string())
    };
    let _ = write!(
        o,
        "<details class=\"oge\" id=\"{id}\"{}><summary><span class=\"b {s}\">{}</span><span class=\"ad\">{}</span>\
         <span class=\"etiketler\">{}</span></summary><div class=\"ic\">",
        if acik { " open" } else { "" },
        esc(&ad),
        esc(&e.yol),
        esc(&oge_etiketleri(e))
    );
    if !v.role.is_empty() {
        let _ = write!(o, "<p><b>Bu öğe nedir:</b> {}</p>", esc(&v.role));
    }
    if !v.facts.is_empty() {
        o.push_str("<dl class=\"kv\">");
        for (k, x) in &v.facts {
            let _ = write!(o, "<dt>{}</dt><dd>{}</dd>", esc(k), esc(x));
        }
        o.push_str("</dl>");
    }
    if !v.reasons.is_empty() {
        kanit_gruplari(o, &v.reasons, &v.reason_line, id);
    }
    if !v.links.is_empty() {
        o.push_str("<b>Hile koduyla bağlantısı</b><ul class=\"baglar\">");
        for l in &v.links {
            let _ = write!(o, "<li>{}</li>", esc(&l.sentence()));
        }
        o.push_str("</ul>");
    }
    if !v.error.is_empty() {
        let _ = write!(o, "<p class=\"uyari\">{}</p>", esc(&v.error));
    }
    if !v.lines.is_empty() {
        kod_satirlari(o, e, id);
    }
    o.push_str("</div></details>");
}

/// Kanıtlar bulguya göre gruplanır: bulgunun adı, önemi, sade özeti, ne yaptığı ve kanıt tablosu.
fn kanit_gruplari(o: &mut String, marks: &[Mark], satir: &[Option<usize>], id: &str) {
    // bulgular ilk görüldükleri sırayla, önemi yüksek olan önce
    let mut gruplar: Vec<(i8, String, Vec<usize>)> = Vec::new();
    for (i, m) in marks.iter().enumerate() {
        match gruplar.iter_mut().find(|g| g.1 == m.label) {
            Some(g) => {
                g.0 = g.0.max(m.sev);
                g.2.push(i);
            }
            None => gruplar.push((m.sev, m.label.clone(), vec![i])),
        }
    }
    gruplar.sort_by_key(|g| std::cmp::Reverse(g.0));
    for (gsev, label, idx) in &gruplar {
        let m0 = &marks[idx[0]];
        let s = sev_sinif(*gsev);
        let _ = write!(
            o,
            "<div class=\"grup {s}\"><div class=\"gt\"><span class=\"b {s}\">{}</span>{}</div>",
            esc(sev_name(*gsev)),
            esc(label)
        );
        if !m0.summary.is_empty() {
            let _ = write!(o, "<p><b>Kısaca:</b> {}</p>", esc(&m0.summary));
        }
        if !m0.explain.is_empty() {
            let _ = write!(o, "<p class=\"ne\"><b>Ne yapıyor:</b> {}</p>", esc(&m0.explain));
        }
        o.push_str(
            "<table class=\"kanit\"><colgroup><col style=\"width:4%\"><col style=\"width:17%\"><col style=\"width:10%\">\
             <col style=\"width:33%\"><col><col style=\"width:7%\"></colgroup><thead><tr><th>#</th><th>Metot</th><th>Tür</th><th>Kanıt (koddaki karşılığı)</th>\
             <th>Bu kod parçası ne işe yarar</th><th>Satır</th></tr></thead><tbody>",
        );
        for (n, &i) in idx.iter().enumerate() {
            let m = &marks[i];
            let ln = satir.get(i).copied().flatten();
            let git = match ln {
                Some(no) if !id.is_empty() => format!("<a href=\"#{id}-L{n}\">{n}</a>", n = no + 1),
                Some(no) => (no + 1).to_string(),
                None => "&ndash;".to_string(),
            };
            let _ = write!(
                o,
                "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{git}</td></tr>",
                n + 1,
                esc(if m.method.is_empty() { "sınıf geneli" } else { &m.method }),
                esc(tur_adi(&m.kind)),
                esc(&m.detail),
                esc(&m.concept_tr)
            );
        }
        o.push_str("</tbody></table></div>");
    }
}

fn tur_adi(k: &str) -> &str {
    match k {
        "call" => "çağrı",
        "ref" => "sınıf kullanımı",
        "hook" => "kanca (mixin)",
        "mod" => "sonucu değiştirme",
        "access" => "erişimci",
        "write" => "değer yazma",
        "token" => "ad / metin",
        "hint" => "ipucu",
        "string" => "metin",
        x => x,
    }
}

fn kod_satirlari(o: &mut String, e: &KodOge, id: &str) {
    let v = &e.view;
    let araliklar: Vec<(usize, usize)> = if e.kisaltma.is_empty() {
        vec![(0, v.lines.len())]
    } else {
        e.kisaltma.clone()
    };
    if !e.kisaltma.is_empty() {
        let _ = write!(
            o,
            "<p class=\"uyari\">Kod {} satır; rapora bulgu satırlarının çevresi yazıldı (atlanan yerler belirtildi).</p>",
            v.lines.len()
        );
    }
    o.push_str("<div class=\"kod\">");
    let mut onceki = 0usize;
    for (a, b) in araliklar {
        if a > onceki {
            let _ = write!(o, "<div class=\"bosluk\">… {} satır atlandı …</div>", a - onceki);
        }
        for l in &v.lines[a..b.min(v.lines.len())] {
            let cls = if l.sev >= 0 {
                sev_sinif(l.sev)
            } else if l.link >= 0 {
                "bag"
            } else {
                ""
            };
            let _ = write!(
                o,
                "<div class=\"l {cls}\" id=\"{id}-L{n}\"><span>{n}</span><span class=\"{k:?}\">{t}</span></div>",
                n = l.no + 1,
                k = l.kind,
                t = if l.text.is_empty() {
                    " ".to_string()
                } else {
                    esc(&l.text)
                }
            );
            if !l.note.is_empty() {
                let _ = write!(
                    o,
                    "<div class=\"not {}\">&#9664; {}</div>",
                    if l.sev >= 0 { sev_sinif(l.sev) } else { "" },
                    esc(&l.note)
                );
            }
        }
        onceki = b;
    }
    if onceki < v.lines.len() {
        let _ = write!(
            o,
            "<div class=\"bosluk\">… {} satır atlandı …</div>",
            v.lines.len() - onceki
        );
    }
    o.push_str("</div>");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ornek() -> Rapor {
        Rapor {
            surum: "2.0.28".into(),
            tarih: "21.12.2026 09:00".into(),
            genel_karar: Some("KESİN HİLE".into()),
            genel_etiket: 'k',
            sayilar: ["3".into(), "1".into(), "0".into(), "0".into(), "2".into()],
            sekmeler: vec![Sekme {
                ad: "Mod Taraması".into(),
                basliklar: ["Mod dosyası".into(), "Karar".into(), "Konum".into()],
                satirlar: vec![
                    Satir {
                        iid: "0".into(),
                        text: "hile <x>.jar".into(),
                        v1: "Kesin hile".into(),
                        v2: "C:\\mods\\hile.jar".into(),
                        tag: 'k',
                        ..Default::default()
                    },
                    Satir {
                        iid: "1".into(),
                        text: "temiz.jar".into(),
                        v1: "Temiz".into(),
                        tag: 't',
                        ..Default::default()
                    },
                ],
            }],
            ayrintilar: vec![Ayrinti {
                sekme: "Mod Taraması".into(),
                iid: "0".into(),
                ek_iid: vec!["1".into()],
                baslik: "hile <x>.jar".into(),
                karar: "Kesin hile".into(),
                tag: 'k',
                yol: "C:\\mods\\hile.jar".into(),
                detay: vec![
                    "[KESİN HİLE] hile.jar".into(),
                    "Yol : C:\\mods\\hile.jar".into(),
                    ">> TriggerBot / otomatik vuruş [KESİN HİLE]".into(),
                    "     Kısaca : Kod otomatik vuruyor".into(),
                    "     Kod yeri : a/B.class".into(),
                    "     - çağrı: attackEntity".into(),
                ],
                kod: None,
            }],
            metin: "düz <metin>".into(),
            logo_b64: String::new(),
        }
    }

    #[test]
    fn rapor_ayrinti_ve_kacis() {
        let h = html(&ornek());
        assert!(h.contains("hile &lt;x&gt;.jar"));
        assert!(!h.contains("hile <x>.jar"));
        assert!(h.contains("id=\"d-Mod_Taramas_-0\""), "{}", &h[..200]);
        assert!(h.contains("href=\"#d-Mod_Taramas_-0\""));
        assert!(h.contains("TriggerBot / otomatik vuruş"));
        assert!(h.contains("<dt>Kısaca</dt><dd>Kod otomatik vuruyor</dd>"));
        assert!(h.contains("Bu rapor nasıl okunur?"));
        assert!(h.contains("düz &lt;metin&gt;"));
    }

    #[test]
    fn uzun_kod_kisaltilir() {
        let mut lines: Vec<VLine> = (0..3000)
            .map(|i| VLine {
                no: i,
                text: format!("satır {i}"),
                kind: crate::disasm::LKind::Code,
                sev: -1,
                marks: Vec::new(),
                note: String::new(),
                link: -1,
            })
            .collect();
        lines[1500].sev = 3;
        let k = kisalt(&lines);
        assert_eq!(k, vec![(0, 12), (1500 - CEVRE, 1500 + CEVRE + 1)]);
        assert!(kisalt(&lines[..100]).is_empty());
    }
}
