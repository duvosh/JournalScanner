//! Kod İnceleme modeli (JD-GUI / Recaf benzeri pencere için veri).
//!
//! Bir jar / zip / exe / dll dosyasını açar, içindeki öğeleri listeler ve taramanın bulduğu
//! kanıtları (KESİN / YASAKLI / ŞÜPHELİ) ilgili sınıfa ve o sınıfın KOD SATIRLARINA bağlar.
//! Öğeler önem sırasına göre dizilir; her satır kendi kanıt rengini taşır. Arayüzden bağımsızdır.

use crate::concepts::{concept_tr, kind_plain};
use crate::disasm::{clean_ident, disassemble, mc_class_name, LKind};
use crate::jar::{Finding, ScanResult};
use crate::plain::finding_summary;
use crate::zipr::ZipReader;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

pub const MAX_FILE: u64 = 512 << 20;
const MAX_ENTRIES: usize = 60_000;
const MAX_DEPTH: usize = 3;

/// Bulgu kategorisi -> önem (3 kesin, 2 yasaklı, 1 şüpheli, 0 bilgi).
pub fn sev_of(cat: &str) -> i8 {
    match cat {
        "KESIN_HILE" => 3,
        "YASAKLI_ISLEV" => 2,
        "SUPHELI" => 1,
        _ => 0,
    }
}

pub fn sev_name(s: i8) -> &'static str {
    match s {
        3 => "KESİN HİLE",
        2 => "YASAKLI İŞLEV",
        1 => "ŞÜPHELİ",
        0 => "BİLGİ",
        _ => "TEMİZ",
    }
}

#[derive(Debug, Clone, Default)]
pub struct Mark {
    pub sev: i8,
    pub category: String,
    pub key: String,
    pub label: String,
    /// Bulgunun herkesin anlayacağı özeti.
    pub summary: String,
    /// Bulgunun teknik açıklaması.
    pub explain: String,
    /// Kanıtın bulunduğu metot ("" = sınıfın geneli).
    pub method: String,
    pub kind: String,
    pub detail: String,
    pub concept: String,
    /// Kavramın sade açıklaması (bu kod parçası ne işe yarar).
    pub concept_tr: String,
    /// Kod satırlarıyla eşleştirme anahtarları (küçük harf).
    pub tokens: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EKind {
    Class,
    Archive,
    Native,
    Resource,
}

#[derive(Debug, Clone)]
pub struct Entry {
    /// Görünen tam yol: "META-INF/jars/x.jar!/a/B.class".
    pub path: String,
    /// İç içe arşiv zinciri (dıştan içe; en dıştaki dosyanın kendisi hariç).
    pub chain: Vec<String>,
    /// Arşiv içindeki ad.
    pub name: String,
    /// Sınıfın iç adı ("a/B"); sınıf değilse boş.
    pub cls: String,
    pub kind: EKind,
    pub size: u64,
    /// -1 = kanıt yok, 0..3 = en yüksek kanıt önemi.
    pub sev: i8,
    pub marks: Vec<Mark>,
    /// Bu sınıfın işaretli (hile / yasaklı) sınıflarla bağlantısı: onları kullanıyor ya da onlar bunu kullanıyor.
    pub rel: Vec<Rel>,
    /// Bağlı olduğu bulgunun en yüksek önemi (-1 = bağlantı yok).
    pub rel_sev: i8,
}

/// İşaretli bir sınıfla bağlantı.
#[derive(Debug, Clone)]
pub struct Rel {
    /// Bağlı olunan işaretli öğenin yolu (listede seçmek için).
    pub to_path: String,
    /// Bağlı olunan sınıfın kısa adı ("Feature").
    pub to_name: String,
    /// Bağlı olunan sınıfın iç adı ("a/b/Feature").
    pub to_cls: String,
    pub sev: i8,
    /// O sınıfın en önemli bulgusunun kısa adı.
    pub finding: String,
    /// true: bu sınıf işaretli sınıfı kullanıyor; false: işaretli sınıfın kanıt kodu bu sınıfı kullanıyor.
    pub uses: bool,
    /// Kullanılan üyeler (metot / alan adları; kendi kodundaki yerleri).
    pub members: Vec<String>,
}

impl Rel {
    /// Herkesin anlayacağı tek cümle.
    pub fn sentence(&self) -> String {
        let who = format!("{} bulgusu olan {} sınıfı", sev_name(self.sev), self.to_name);
        if self.uses {
            format!("Bu sınıf, {who}nı kullanıyor ({}).", self.finding)
        } else {
            let m = if self.members.is_empty() {
                String::new()
            } else {
                format!(
                    " ({})",
                    self.members.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                )
            };
            format!("{who}nın hile kodu bu sınıfı kullanıyor{m}. Bulgu: {}.", self.finding)
        }
    }
}

/// Öğenin türü: listede gruplamak için (sıra, başlık). Yalnızca görünüm içindir, tespitte kullanılmaz.
pub fn category(e: &Entry) -> (u8, &'static str) {
    if e.name.is_empty() {
        return (0, "Dosyanın kendisi");
    }
    match e.kind {
        EKind::Class => (1, "Java sınıfları"),
        EKind::Archive => (2, "İç jar'lar"),
        EKind::Native => (3, "DLL / EXE"),
        EKind::Resource => {
            let n = e.path.rsplit('/').next().unwrap_or(&e.path).to_ascii_lowercase();
            let ext = n.rsplit_once('.').map_or("", |x| x.1);
            match ext {
                "json" | "json5" | "mcmeta" | "toml" | "properties" | "cfg" | "conf" | "yml" | "yaml" | "mf"
                | "accesswidener" | "aw" | "xml" | "ini" | "txt" | "md" | "sf" | "rsa" | "dsa" | "lang" => {
                    (4, "Yapılandırma (JSON, manifest)")
                }
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "ico" | "ogg" | "wav" | "mp3" | "ttf" | "otf"
                | "fsh" | "vsh" | "glsl" | "shader" | "obj" | "nbt" | "bbmodel" => (5, "Resim ve ses"),
                _ => (6, "Diğer dosyalar"),
            }
        }
    }
}

pub struct Inspect {
    pub file: String,
    pub name: String,
    pub verdict: String,
    pub rank: i32,
    pub is_pe: bool,
    pub entries: Vec<Entry>,
    /// Belirli bir sınıfa bağlanamayan (dosya geneli) kanıtlar.
    pub file_marks: Vec<Mark>,
    pub error: String,
    data: Arc<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct VLine {
    pub no: usize,
    pub text: String,
    pub kind: LKind,
    /// -1 = işaretsiz; 0..3 = kanıt önemi; satır bu renkle boyanır.
    pub sev: i8,
    /// Bu satıra bağlanan kanıtların (View::reasons) sıraları.
    pub marks: Vec<usize>,
    /// Satırın yanına yazılacak kısa açıklama.
    pub note: String,
    /// Satır işaretli bir sınıfla bağlantılı çalışıyorsa o bulgunun önemi (-1 = yok).
    pub link: i8,
}

#[derive(Debug, Clone, Default)]
pub struct View {
    pub title: String,
    /// Bu öğe nedir (sade açıklama).
    pub role: String,
    pub facts: Vec<(String, String)>,
    pub lines: Vec<VLine>,
    pub reasons: Vec<Mark>,
    /// Her kanıtın koddaki ilk satırı (bulunamadıysa None).
    pub reason_line: Vec<Option<usize>>,
    pub error: String,
    /// Satırların dili (renklendirme için): "bytecode", "json", "manifest", "text", "hex", "pe".
    pub lang: &'static str,
    /// Çözülen şifreli metin sayısı (karartılmış sınıflarda).
    pub decoded: usize,
    /// İşaretli sınıflarla bağlantıları (sade cümleler).
    pub links: Vec<Rel>,
}

// ---------------------------------------------------------------- kanıt -> anahtar

fn push_tok(v: &mut Vec<String>, t: &str) {
    let t = t
        .trim()
        .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .to_lowercase();
    if t.len() >= 3 && !v.contains(&t) {
        v.push(t);
    }
}

/// Kanıt satırının metninden kodla eşleşecek anahtarları çıkarır.
fn tokens_of(detail: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    // Minecraft ara adları: method_2918, field_1765, class_3966, func_..., comp_...
    let b = detail.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let rest = &detail[i..];
        let pre = ["method_", "field_", "class_", "func_", "comp_"]
            .iter()
            .find(|p| rest.starts_with(**p));
        if let Some(p) = pre {
            let mut j = i + p.len();
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'_' || b[j].is_ascii_lowercase()) {
                j += 1;
            }
            if j > i + p.len() {
                push_tok(&mut v, &detail[i..j]);
                i = j;
                continue;
            }
        }
        i += detail[i..].chars().next().map_or(1, |c| c.len_utf8());
    }
    // tırnak içindeki terimler: 'triggerbot'
    let parts: Vec<&str> = detail.split('\'').collect();
    for (k, p) in parts.iter().enumerate() {
        if k % 2 == 1 {
            push_tok(&mut v, p);
            push_tok(&mut v, &p.replace(' ', ""));
        }
    }
    // "...: Owner.member" kalıbı -> member (ve owner)
    if let Some(pos) = detail.rfind(": ") {
        let seg = detail[pos + 2..].split([' ', '[', '(']).next().unwrap_or("");
        let mut segs: Vec<&str> = seg.split(['.', '/']).filter(|s| !s.is_empty()).collect();
        if let Some(last) = segs.pop() {
            push_tok(&mut v, last);
        }
    }
    // "-> Owner.member [..]" (mixin hedefi)
    if let Some(pos) = detail.find("-> ") {
        let seg = detail[pos + 3..].split([' ', '[', '(']).next().unwrap_or("");
        if let Some(last) = seg.rsplit(['.', '/']).next() {
            push_tok(&mut v, last);
        }
    }
    // "Sınıf (net/minecraft/class_x) [sınıf referansı]" -> Sınıf
    if detail.contains("[sınıf referansı]") {
        if let Some(first) = detail.split(' ').next() {
            push_tok(&mut v, first);
        }
    }
    v
}

fn mixin_method(detail: &str) -> Option<String> {
    let p = detail.find("mixin metodu: ")?;
    let rest = &detail[p + "mixin metodu: ".len()..];
    let n: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
        .collect();
    if n.is_empty() {
        None
    } else {
        Some(n)
    }
}

fn mark_of(f: &Finding, kind: &str, cls: &str, unit: &str, detail: &str, concept: &str) -> Mark {
    let dotted = cls.replace('/', ".");
    let mut method = String::new();
    if !dotted.is_empty() {
        if let Some(rest) = unit.strip_prefix(&format!("{dotted}.")) {
            if !rest.contains('.') {
                method = rest.to_string();
            }
        }
    }
    if let Some(m) = mixin_method(detail) {
        method = m;
    }
    let mut ctr = concept_tr(concept);
    if ctr.is_empty() && concept != "-" && !concept.is_empty() {
        ctr = format!("Kavram: {concept}");
    }
    Mark {
        sev: sev_of(&f.category),
        category: f.category.clone(),
        key: f.key.clone(),
        label: f.label.clone(),
        summary: finding_summary(f),
        explain: f.explain.clone(),
        method,
        kind: kind.to_string(),
        detail: detail.to_string(),
        concept: concept.to_string(),
        concept_tr: ctr,
        tokens: tokens_of(detail),
    }
}

/// Bir tarama sonucunun (ve iç içe sonuçlarının) kanıtlarını zincir yoluna göre toplar.
fn collect(res: &ScanResult, chain: &[String], out: &mut Vec<(Vec<String>, String, Mark)>) {
    for f in &res.findings {
        let mut any = false;
        for u in &f.units {
            for g in &u.groups {
                for h in g {
                    any = true;
                    let cls = if h.cls == "-" { String::new() } else { h.cls.clone() };
                    let m = mark_of(f, &h.kind, &cls, &u.unit, &h.detail, &h.concept);
                    let dup = out.iter().any(|(c, k, x)| {
                        c == chain && *k == cls && x.key == m.key && x.detail == m.detail && x.method == m.method
                    });
                    if !dup {
                        out.push((chain.to_vec(), cls, m));
                    }
                }
            }
        }
        if !any {
            let m = mark_of(f, "hint", "", "", "", "-");
            out.push((chain.to_vec(), String::new(), m));
        }
    }
    for sub in &res.nested {
        let inner = sub.file.rsplit(" !/ ").next().unwrap_or(&sub.name).to_string();
        let mut c = chain.to_vec();
        c.push(inner);
        collect(sub, &c, out);
    }
}

// ---------------------------------------------------------------- arşiv okuma

fn kind_by_name(n: &str) -> EKind {
    let l = n.to_lowercase();
    if l.ends_with(".class") {
        EKind::Class
    } else if l.ends_with(".jar") || l.ends_with(".zip") || l.ends_with(".litemod") {
        EKind::Archive
    } else if [".dll", ".exe", ".so", ".dylib", ".jnilib", ".sys"]
        .iter()
        .any(|e| l.ends_with(e))
    {
        EKind::Native
    } else {
        EKind::Resource
    }
}

/// "@1a2b+3c4.jar" -> (konum, uzunluk, uzantı): bir dosyanın içinden kesilmiş gömülü parça.
fn carved_name(name: &str) -> Option<(usize, usize, &str)> {
    let rest = name.strip_prefix('@')?;
    let (off, tail) = rest.split_once('+')?;
    let (len, ext) = tail.split_once('.')?;
    Some((
        usize::from_str_radix(off, 16).ok()?,
        usize::from_str_radix(len, 16).ok()?,
        ext,
    ))
}

/// Zincir öğesinin görünen adı (gömülü parçalar okunur biçimde).
fn disp(name: &str) -> String {
    match carved_name(name) {
        Some((off, _, ext)) => format!("gömülü-{off:x}.{ext}"),
        None => name.to_string(),
    }
}

fn entry_bytes(zip: &[u8], name: &str) -> Option<Vec<u8>> {
    if let Some((off, len, _)) = carved_name(name) {
        return zip.get(off..off.checked_add(len)?).map(|b| b.to_vec());
    }
    let mut zr = ZipReader::new();
    if !zr.open(zip) {
        return None;
    }
    let e = zr.entries().iter().find(|e| e.name == name)?.clone();
    let mut out: Vec<u8> = Vec::new();
    zr.read(&e, &mut out, None, None, MAX_FILE).then_some(out)
}

fn ungzip_if(b: Vec<u8>) -> Vec<u8> {
    if b.starts_with(b"\x1f\x8b") {
        let mut d: Vec<u8> = Vec::new();
        if crate::zipr::gunzip(&b, &mut d, MAX_FILE, None) && d.starts_with(b"PK\x03\x04") {
            return d;
        }
    }
    b
}

/// Dış dosyadan başlayıp zinciri izleyerek iç arşivin baytlarını verir.
/// Zincir boşsa dış dosyanın kendisi kopyalanmadan döner (büyük dosyalarda her tıklamada yüzlerce MB kopyalanmasın).
fn archive_at<'a>(top: &'a [u8], chain: &[String]) -> Option<Cow<'a, [u8]>> {
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(top);
    for n in chain {
        cur = Cow::Owned(ungzip_if(entry_bytes(&cur, n)?));
    }
    Some(cur)
}

fn list_archive(data: &[u8], chain: &[String], depth: usize, out: &mut Vec<Entry>) {
    let mut zr = ZipReader::new();
    if !zr.open(data) {
        return;
    }
    let prefix: String = chain.iter().map(|c| format!("{}!/", disp(c))).collect();
    let ents: Vec<_> = zr.entries().to_vec();
    for e in ents {
        if out.len() >= MAX_ENTRIES {
            return;
        }
        if e.name.ends_with('/') {
            continue;
        }
        let kind = kind_by_name(&e.name);
        let cls = if kind == EKind::Class {
            e.name.trim_end_matches(".class").to_string()
        } else {
            String::new()
        };
        out.push(Entry {
            rel: Vec::new(),
            rel_sev: -1,
            path: format!("{prefix}{}", e.name),
            chain: chain.to_vec(),
            name: e.name.clone(),
            cls,
            kind,
            size: e.usize,
            sev: -1,
            marks: Vec::new(),
        });
        if kind == EKind::Archive && depth < MAX_DEPTH && e.usize < (64 << 20) {
            let mut b: Vec<u8> = Vec::new();
            if zr.read(&e, &mut b, None, None, 64 << 20) {
                let b = ungzip_if(b);
                if b.starts_with(b"PK\x03\x04") {
                    let mut c = chain.to_vec();
                    c.push(e.name.clone());
                    list_archive(&b, &c, depth + 1, out);
                }
            }
        } else if kind == EKind::Native && depth < MAX_DEPTH && e.usize < (64 << 20) {
            // jar içindeki DLL'lerin gömülü içeriği (jar, sınıf, başka DLL)
            let mut b: Vec<u8> = Vec::new();
            if zr.read(&e, &mut b, None, None, 64 << 20) && b.starts_with(b"MZ") {
                let mut c = chain.to_vec();
                c.push(e.name.clone());
                list_blob(&b, &c, depth + 1, out);
            }
        }
    }
}

// ---------------------------------------------------------------- gömülü içerik (DLL / exe içi)

/// Bir dosyanın içine gömülmüş parça.
#[derive(Debug, Clone, PartialEq)]
pub struct Carved {
    pub off: usize,
    pub len: usize,
    /// "jar", "class", "dll"
    pub ext: &'static str,
    /// Sınıfsa iç adı ("a/b/C").
    pub cls: String,
}

fn find_from(d: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    let mut i = from;
    while i + pat.len() <= d.len() {
        // önce ilk bayt aranır (hızlı), sonra kalanı karşılaştırılır
        let p = i + d[i..=d.len() - pat.len()].iter().position(|&b| b == pat[0])?;
        if &d[p..p + pat.len()] == pat {
            return Some(p);
        }
        i = p + 1;
    }
    None
}

fn pe_len(d: &[u8]) -> Option<usize> {
    let pe = rd32(d, 0x3c) as usize;
    if !(0x40..=4096).contains(&pe) || d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = rd16(d, pe + 6) as usize;
    if nsec == 0 || nsec > 96 {
        return None;
    }
    let opt_size = rd16(d, pe + 20) as usize;
    let so = pe + 24 + opt_size;
    let mut end = so + 40 * nsec;
    for i in 0..nsec {
        let o = so + 40 * i;
        let (rs, rp) = (rd32(d, o + 16) as usize, rd32(d, o + 20) as usize);
        if rs > 0 {
            end = end.max(rp.checked_add(rs)?);
        }
    }
    (end <= d.len() && end > so).then_some(end)
}

/// İkili dosyanın içine gömülmüş jar/zip arşivlerini, Java sınıflarını ve başka Windows programlarını bulur.
/// İçerik imzasına ve yapısına bakar (uzunluklar dosya biçiminden okunur, tahmin edilmez).
pub fn carve(d: &[u8]) -> Vec<Carved> {
    let mut out: Vec<Carved> = Vec::new();
    let inside = |out: &Vec<Carved>, p: usize| out.iter().any(|c| p >= c.off && p < c.off + c.len);
    // 1) zip/jar: dosya sonu kaydından (EOCD) geriye doğru başlangıç hesaplanır
    let mut i = 0;
    while let Some(p) = find_from(d, i, b"PK\x05\x06") {
        i = p + 4;
        if out.len() >= 500 || p + 22 > d.len() {
            break;
        }
        let cd_size = rd32(d, p + 12) as usize;
        let cd_off = rd32(d, p + 16) as usize;
        let clen = rd16(d, p + 20) as usize;
        let Some(cd_start) = p.checked_sub(cd_size) else {
            continue;
        };
        let Some(start) = cd_start.checked_sub(cd_off) else {
            continue;
        };
        if d.get(start..start + 4) != Some(b"PK\x03\x04")
            || (cd_size > 0 && d.get(cd_start..cd_start + 4) != Some(b"PK\x01\x02"))
        {
            continue;
        }
        let end = (p + 22 + clen).min(d.len());
        if (start == 0 && end == d.len()) || inside(&out, start) {
            continue;
        }
        out.push(Carved {
            off: start,
            len: end - start,
            ext: "jar",
            cls: String::new(),
        });
    }
    // 2) gömülü Windows programları (ilk "MZ" dosyanın kendisidir)
    let mut i = 1;
    while let Some(p) = find_from(d, i, b"MZ") {
        i = p + 2;
        if out.len() >= 1000 {
            break;
        }
        if inside(&out, p) {
            continue;
        }
        if let Some(n) = pe_len(&d[p..]) {
            if n >= 1024 {
                out.push(Carved {
                    off: p,
                    len: n,
                    ext: "dll",
                    cls: String::new(),
                });
                i = p + n;
            }
        }
    }
    // 3) arşive girmemiş, düz duran Java sınıfları
    let mut i = 0;
    while let Some(p) = find_from(d, i, &[0xCA, 0xFE, 0xBA, 0xBE]) {
        i = p + 4;
        if out.len() >= 5000 {
            break;
        }
        if inside(&out, p) {
            continue;
        }
        if let Some(n) = crate::disasm::class_len(&d[p..]) {
            let cls = disassemble(&d[p..p + n]).name;
            out.push(Carved {
                off: p,
                len: n,
                ext: "class",
                cls,
            });
            i = p + n;
        }
    }
    out.sort_by_key(|c| c.off);
    out
}

/// DLL/exe içindeki gömülü parçaları listeye ekler (zincir: `chain` içindeki dosyanın kendisi).
fn list_blob(data: &[u8], chain: &[String], depth: usize, out: &mut Vec<Entry>) {
    let prefix: String = chain.iter().map(|c| format!("{}!/", disp(c))).collect();
    for c in carve(data) {
        if out.len() >= MAX_ENTRIES {
            return;
        }
        let name = format!("@{:x}+{:x}.{}", c.off, c.len, c.ext);
        let kind = kind_by_name(&name);
        let path = if kind == EKind::Class && !c.cls.is_empty() {
            format!("{prefix}gömülü sınıflar/{}.class", c.cls)
        } else {
            format!("{prefix}{}", disp(&name))
        };
        out.push(Entry {
            rel: Vec::new(),
            rel_sev: -1,
            path,
            chain: chain.to_vec(),
            name: name.clone(),
            cls: c.cls.clone(),
            kind,
            size: c.len as u64,
            sev: -1,
            marks: Vec::new(),
        });
        if depth > MAX_DEPTH {
            continue;
        }
        let part = &data[c.off..c.off + c.len];
        let mut sub = chain.to_vec();
        sub.push(name);
        match kind {
            EKind::Archive => list_archive(part, &sub, depth + 1, out),
            EKind::Native => list_blob(part, &sub, depth + 1, out),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- açma

impl Inspect {
    pub fn open(path: &str, res: Option<&ScanResult>) -> Inspect {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
        let mut ins = Inspect {
            file: path.to_string(),
            name,
            verdict: res.map(|r| r.verdict.clone()).unwrap_or_default(),
            rank: res.map_or(0, |r| r.rank),
            is_pe: false,
            entries: Vec::new(),
            file_marks: Vec::new(),
            error: String::new(),
            data: Arc::new(Vec::new()),
        };
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if size > MAX_FILE {
            ins.error = format!(
                "Dosya çok büyük ({} MB); inceleme penceresi en fazla 512 MB açar.",
                size >> 20
            );
            return ins;
        }
        match std::fs::read(path) {
            Ok(d) => ins.data = Arc::new(d),
            Err(e) => {
                ins.error = format!("Dosya okunamadı: {e}");
                return ins;
            }
        }
        ins.build(res);
        ins
    }

    /// Bellekteki baytlardan açar (testler ve gömülü dosyalar için).
    pub fn from_bytes(name: &str, data: Vec<u8>, res: Option<&ScanResult>) -> Inspect {
        let mut ins = Inspect {
            file: name.to_string(),
            name: name.to_string(),
            verdict: res.map(|r| r.verdict.clone()).unwrap_or_default(),
            rank: res.map_or(0, |r| r.rank),
            is_pe: false,
            entries: Vec::new(),
            file_marks: Vec::new(),
            error: String::new(),
            data: Arc::new(data),
        };
        ins.build(res);
        ins
    }

    fn build(&mut self, res: Option<&ScanResult>) {
        self.build_entries(res);
        self.link_related();
        // sıralama: önem, bağlantı, dosyanın kendisi, tür (sınıf, jar, dll, yapılandırma, resim), kanıt sayısı, yol
        self.entries.sort_by(|a, b| {
            b.sev
                .cmp(&a.sev)
                .then(b.rel_sev.cmp(&a.rel_sev))
                .then(b.name.is_empty().cmp(&a.name.is_empty()))
                .then(category(a).0.cmp(&category(b).0))
                .then(b.marks.len().cmp(&a.marks.len()))
                .then(a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        });
    }

    /// İşaretli sınıflarla birlikte çalışan sınıfları bulur: işaretli sınıfı kullananlar ve işaretli sınıfın
    /// kanıt kodunun kullandığı yardımcılar. Aynı arşiv içinde, yalnız görünüm içindir; tarama kararını değiştirmez.
    fn link_related(&mut self) {
        let mut by_chain: BTreeMap<Vec<String>, Vec<usize>> = BTreeMap::new();
        for (i, e) in self.entries.iter().enumerate() {
            if e.kind == EKind::Class && !e.cls.is_empty() && !e.name.is_empty() {
                by_chain.entry(e.chain.clone()).or_default().push(i);
            }
        }
        let mut found: Vec<(usize, Rel)> = Vec::new();
        for (chain, idxs) in by_chain {
            let flagged: Vec<usize> = idxs
                .iter()
                .copied()
                .filter(|&i| self.entries[i].sev >= 1 && !self.entries[i].marks.is_empty())
                .collect();
            if flagged.is_empty() || idxs.len() > 25_000 {
                continue;
            }
            let Some(arch) = archive_at(&self.data, &chain) else {
                continue;
            };
            let mut zr = ZipReader::new();
            let zip_ok = zr.open(&arch);
            let zidx: HashMap<&str, usize> = if zip_ok {
                zr.entries()
                    .iter()
                    .enumerate()
                    .map(|(i, z)| (z.name.as_str(), i))
                    .collect()
            } else {
                HashMap::new()
            };
            let read = |name: &str| -> Option<Vec<u8>> {
                match zidx.get(name) {
                    Some(&i) => {
                        let mut out: Vec<u8> = Vec::new();
                        zr.read(&zr.entries()[i], &mut out, None, None, 16 << 20).then_some(out)
                    }
                    None => entry_bytes(&arch, name),
                }
            };
            let own: HashMap<String, usize> = idxs.iter().map(|&i| (self.entries[i].cls.to_lowercase(), i)).collect();
            let fset: HashMap<String, usize> = flagged
                .iter()
                .map(|&i| (self.entries[i].cls.to_lowercase(), i))
                .collect();
            let rel_to = |f: usize, uses: bool, members: Vec<String>| -> Rel {
                let e = &self.entries[f];
                Rel {
                    to_path: e.path.clone(),
                    to_name: simple_name(&e.cls),
                    to_cls: e.cls.clone(),
                    sev: e.sev,
                    finding: e.marks.first().map(|m| short_label(&m.label)).unwrap_or_default(),
                    uses,
                    members,
                }
            };
            // 1) işaretli sınıfın kanıt kodunun (kanıtın bulunduğu metotların) kullandığı kendi sınıfları
            for &f in &flagged {
                let e = &self.entries[f];
                let Some(b) = read(&e.name) else { continue };
                let cl = disassemble(&b);
                let methods: Vec<&str> = e.marks.iter().map(|m| m.method.as_str()).collect();
                let all = methods.contains(&"");
                let mut per: BTreeMap<usize, Vec<String>> = BTreeMap::new();
                for l in &cl.lines {
                    if l.method.is_empty() || !(all || methods.contains(&l.method.as_str())) {
                        continue;
                    }
                    for r in &l.refs {
                        let Some(&t) = own.get(r.as_str()) else { continue };
                        if t == f || fset.contains_key(r.as_str()) {
                            continue;
                        }
                        let v = per.entry(t).or_default();
                        if let Some(m) = member_after(&l.text, &simple_name(&self.entries[t].cls)) {
                            if !v.contains(&m) && v.len() < 12 {
                                v.push(m);
                            }
                        }
                    }
                }
                for (t, members) in per.into_iter().take(80) {
                    found.push((t, rel_to(f, false, members)));
                }
            }
            // 2) işaretli sınıfı kullanan sınıflar (sabit havuzundaki sınıf adlarıyla hızlı ön eleme)
            for &i in &idxs {
                if found.len() > 20_000 {
                    break;
                }
                let ent = &self.entries[i];
                if fset.contains_key(&ent.cls.to_lowercase()) {
                    continue;
                }
                let Some(b) = read(&ent.name) else { continue };
                let Ok(raw) = crate::disasm::parse_raw(&b) else {
                    continue;
                };
                let mut hit: Vec<usize> = Vec::new();
                for c in &raw.cp.0 {
                    if let crate::disasm::Cp::Class(n) = c {
                        if let Some(&f) = fset.get(&raw.cp.utf(*n).to_lowercase()) {
                            if !hit.contains(&f) {
                                hit.push(f);
                            }
                        }
                    }
                }
                if hit.is_empty() {
                    continue;
                }
                let cl = disassemble(&b);
                for f in hit {
                    let key = self.entries[f].cls.to_lowercase();
                    let mut members: Vec<String> = Vec::new();
                    if raw.sup.eq_ignore_ascii_case(&self.entries[f].cls) {
                        members.push("türediği sınıf".into());
                    }
                    for l in &cl.lines {
                        if !l.method.is_empty() && l.refs.contains(&key) {
                            let m = format!("{}()", clean_ident(&l.method));
                            if !members.contains(&m) && members.len() < 12 {
                                members.push(m);
                            }
                        }
                    }
                    found.push((i, rel_to(f, true, members)));
                }
            }
        }
        for (i, r) in found {
            let e = &mut self.entries[i];
            if e.rel.iter().any(|x| x.to_cls == r.to_cls && x.uses == r.uses) {
                continue;
            }
            e.rel_sev = e.rel_sev.max(r.sev);
            e.rel.push(r);
        }
        for e in &mut self.entries {
            e.rel.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.to_name.cmp(&b.to_name)));
        }
    }

    fn build_entries(&mut self, res: Option<&ScanResult>) {
        let data = self.data.clone();
        if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
            list_archive(&data, &[], 0, &mut self.entries);
        } else if data.starts_with(b"MZ") {
            self.is_pe = true;
            self.entries.push(Entry {
                rel: Vec::new(),
                rel_sev: -1,
                path: self.name.clone(),
                chain: Vec::new(),
                name: String::new(),
                cls: String::new(),
                kind: EKind::Native,
                size: data.len() as u64,
                sev: -1,
                marks: Vec::new(),
            });
            list_blob(&data, &[], 0, &mut self.entries);
        } else if data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
            self.entries.push(Entry {
                rel: Vec::new(),
                rel_sev: -1,
                path: self.name.clone(),
                chain: Vec::new(),
                name: String::new(),
                cls: self.name.trim_end_matches(".class").to_string(),
                kind: EKind::Class,
                size: data.len() as u64,
                sev: -1,
                marks: Vec::new(),
            });
        } else {
            self.entries.push(Entry {
                rel: Vec::new(),
                rel_sev: -1,
                path: self.name.clone(),
                chain: Vec::new(),
                name: String::new(),
                cls: String::new(),
                kind: EKind::Resource,
                size: data.len() as u64,
                sev: -1,
                marks: Vec::new(),
            });
        }
        let Some(res) = res else {
            return;
        };
        let mut marks: Vec<(Vec<String>, String, Mark)> = Vec::new();
        collect(res, &[], &mut marks);
        // taramanın iç içe arşiv dediği ama adı .jar olmadığı için listelenmemiş öğeler (ör. "assets/core/core")
        let mut chains: Vec<Vec<String>> = Vec::new();
        for (c, _, _) in &marks {
            for k in 1..=c.len() {
                let pre = c[..k].to_vec();
                if !chains.contains(&pre) {
                    chains.push(pre);
                }
            }
        }
        for c in chains {
            if self.entries.iter().any(|e| e.chain == c) {
                continue;
            }
            let (outer, last) = c.split_at(c.len() - 1);
            let Some(pos) = self.entries.iter().position(|e| e.chain == outer && e.name == last[0]) else {
                continue;
            };
            if let Some(b) = archive_at(&data, &c).map(Cow::into_owned) {
                if b.starts_with(b"PK\x03\x04") {
                    self.entries[pos].kind = EKind::Archive;
                    list_archive(&b, &c, c.len(), &mut self.entries);
                }
            }
        }
        // sınıf adı -> öğe sırası (zincir + sınıf)
        let mut by_cls: BTreeMap<(Vec<String>, String), usize> = BTreeMap::new();
        for (i, e) in self.entries.iter().enumerate() {
            if !e.cls.is_empty() {
                by_cls.insert((e.chain.clone(), e.cls.clone()), i);
            }
        }
        // tek dosya (sınıf / kaynak / DLL): bir iç öğeye bağlanamayan kanıt dosyanın kendisine gider
        let single = self.entries.len() == 1 || self.is_pe;
        let mut hidden_tried = false;
        for (chain, cls, m) in marks {
            let mut target: Option<usize> = None;
            if !cls.is_empty() {
                target = by_cls.get(&(chain.clone(), cls.clone())).copied();
                if target.is_none() {
                    // uzantısı gizlenmiş sınıflar (.klass vb.): içerikteki sınıf adına bakılır
                    if !hidden_tried {
                        hidden_tried = true;
                        self.map_hidden_classes(&mut by_cls);
                    }
                    target = by_cls.get(&(chain.clone(), cls.clone())).copied();
                }
            }
            if target.is_none() && single && chain.is_empty() {
                target = Some(0);
            }
            if target.is_none() && !chain.is_empty() {
                // iç arşivin kendisine bağla
                let (outer, last) = chain.split_at(chain.len() - 1);
                target = self.entries.iter().position(|e| e.chain == outer && e.name == last[0]);
            }
            match target {
                Some(i) => self.entries[i].marks.push(m),
                None => self.file_marks.push(m),
            }
        }
        for e in &mut self.entries {
            e.sev = e.marks.iter().map(|m| m.sev).max().unwrap_or(-1);
            e.marks.sort_by_key(|m| std::cmp::Reverse(m.sev));
        }
        // iç arşivler kendi tarama kararının rengini alır
        let mut nested_rank: Vec<(Vec<String>, i8)> = Vec::new();
        fn walk(r: &ScanResult, chain: &[String], out: &mut Vec<(Vec<String>, i8)>) {
            for s in &r.nested {
                let inner = s.file.rsplit(" !/ ").next().unwrap_or(&s.name).to_string();
                let mut c = chain.to_vec();
                c.push(inner);
                if s.rank > 0 {
                    out.push((c.clone(), s.rank as i8));
                }
                walk(s, &c, out);
            }
        }
        walk(res, &[], &mut nested_rank);
        for (c, rk) in nested_rank {
            let (outer, last) = c.split_at(c.len() - 1);
            if let Some(e) = self.entries.iter_mut().find(|e| e.chain == outer && e.name == last[0]) {
                e.sev = e.sev.max(rk.min(3));
            }
        }
        self.file_marks.sort_by_key(|m| std::cmp::Reverse(m.sev));
    }

    fn map_hidden_classes(&self, by_cls: &mut BTreeMap<(Vec<String>, String), usize>) {
        let mut cache: BTreeMap<Vec<String>, Option<Cow<[u8]>>> = BTreeMap::new();
        let mut tries = 0;
        for (i, e) in self.entries.iter().enumerate() {
            if e.kind != EKind::Resource || e.size > (2 << 20) || tries > 3000 {
                continue;
            }
            tries += 1;
            let arch = cache
                .entry(e.chain.clone())
                .or_insert_with(|| archive_at(&self.data, &e.chain));
            let Some(arch) = arch.as_deref() else { continue };
            if let Some(b) = entry_bytes(arch, &e.name) {
                if b.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
                    let cl = disassemble(&b);
                    if !cl.name.is_empty() {
                        by_cls.insert((e.chain.clone(), cl.name), i);
                    }
                }
            }
        }
    }

    pub fn counts(&self) -> [usize; 4] {
        let mut c = [0usize; 4];
        for e in &self.entries {
            if (0..=3).contains(&e.sev) {
                c[e.sev as usize] += 1;
            }
        }
        c
    }

    pub fn bytes_of(&self, e: &Entry) -> Option<Vec<u8>> {
        if e.name.is_empty() {
            return Some(self.data.to_vec());
        }
        let arch = archive_at(&self.data, &e.chain)?;
        entry_bytes(&arch, &e.name)
    }

    /// Bir öğenin içerik görünümü: kod satırları + renkli kanıtlar.
    pub fn view(&self, idx: usize) -> View {
        let Some(e) = self.entries.get(idx) else {
            return View::default();
        };
        let mut v = View {
            title: e.path.clone(),
            reasons: e.marks.clone(),
            links: e.rel.clone(),
            ..Default::default()
        };
        let Some(bytes) = self.bytes_of(e) else {
            v.error = "Öğe arşivden okunamadı.".into();
            v.reason_line = vec![None; v.reasons.len()];
            return v;
        };
        v.facts.push(("Boyut".into(), human_size(bytes.len() as u64)));
        if let Some((off, _, _)) = carved_name(&e.name) {
            v.facts.push((
                "Konum".into(),
                format!("{:#x} (dosyanın içine gömülü; ayrı dosya olarak yazılmamış)", off),
            ));
        }
        if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
            // şifre çözücü, aynı arşivdeki diğer sınıfları da okuyabilmeli
            // çözücü çağrısı olan sınıflarda zip bir kez açılır; istenen sınıflar oradan okunur
            let arch = if e.name.is_empty() || !crate::jvm::has_decoder_calls(&bytes) {
                None
            } else {
                archive_at(&self.data, &e.chain)
            };
            let names: HashMap<&str, &str> = if arch.is_some() {
                self.entries
                    .iter()
                    .filter(|x| x.chain == e.chain && !x.cls.is_empty())
                    .map(|x| (x.cls.as_str(), x.name.as_str()))
                    .collect()
            } else {
                HashMap::new()
            };
            let mut zr = ZipReader::new();
            let zip_ok = arch.as_deref().is_some_and(|a| zr.open(a));
            let by_name: HashMap<&str, usize> = if zip_ok {
                zr.entries()
                    .iter()
                    .enumerate()
                    .map(|(i, z)| (z.name.as_str(), i))
                    .collect()
            } else {
                HashMap::new()
            };
            let cache: RefCell<HashMap<String, Option<Vec<u8>>>> = RefCell::new(HashMap::new());
            let loader = |n: &str| -> Option<Vec<u8>> {
                if n == e.cls {
                    return Some(bytes.clone());
                }
                if let Some(c) = cache.borrow().get(n) {
                    return c.clone();
                }
                let nm = names.get(n)?;
                let b = match by_name.get(nm) {
                    Some(&i) => {
                        let mut out: Vec<u8> = Vec::new();
                        zr.read(&zr.entries()[i], &mut out, None, None, 64 << 20).then_some(out)
                    }
                    None => arch.as_deref().and_then(|a| entry_bytes(a, nm)),
                };
                cache.borrow_mut().insert(n.to_string(), b.clone());
                b
            };
            class_view(&bytes, &mut v, &loader);
        } else if bytes.starts_with(b"MZ") {
            pe_view(&bytes, &mut v);
        } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"\x1f\x8b") {
            archive_view(self, e, &mut v);
        } else {
            resource_view(&bytes, &mut v);
        }
        v
    }
}

pub fn human_size(n: u64) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / (1 << 20) as f64)
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} bayt")
    }
}

// ---------------------------------------------------------------- görünümler

/// Çözülen bir stringi okunur hale getirir: Minecraft ara adları gerçek adlarına çevrilir.
fn decrypted_line(t: &str) -> (String, i8, String) {
    let core = t.trim_start_matches("()").trim_start_matches('L').trim_end_matches(';');
    if let Some(n) = mc_class_name(core) {
        return (
            format!("  \"{}\"   => Minecraft sınıfı {}", t, n),
            0,
            "Şifrelenmiş Minecraft sınıf adı: yerel kod bu sınıfa JNI ile erişiyor.".into(),
        );
    }
    if let Some(n) = crate::disasm::mc_member_name(core) {
        return (
            format!("  \"{}\"   => Minecraft üyesi {}", t, n),
            0,
            "Şifrelenmiş Minecraft metot/alan adı: yerel kod bunu JNI ile çağırıyor / okuyor.".into(),
        );
    }
    if core.starts_with("net/minecraft/") || core.starts_with("com/mojang/") {
        return (
            format!("  \"{}\"   => Minecraft", t),
            0,
            "Şifrelenmiş Minecraft adı.".into(),
        );
    }
    if t.starts_with("JNI_") || t.contains("jvm.dll") {
        return (
            format!("  \"{}\"   => Java'ya bağlanma", t),
            0,
            "Çalışan Java (Minecraft) sanal makinesini bulmak için kullanılır.".into(),
        );
    }
    (format!("  \"{}\"", t), -1, String::new())
}

fn class_role(cl: &crate::disasm::ClassListing) -> String {
    let ifs: Vec<String> = cl
        .interfaces
        .iter()
        .map(|i| i.rsplit('/').next().unwrap_or(i).to_string())
        .collect();
    let mut parts: Vec<String> = Vec::new();
    if !cl.mixin_targets.is_empty() {
        parts.push(format!(
            "Mixin sınıfı: oyun açılırken Minecraft'ın {} sınıfının koduna yerleştirilir ve oradaki davranışı değiştirir.",
            cl.mixin_targets.join(", ")
        ));
    }
    if ifs
        .iter()
        .any(|i| i.contains("ModInitializer") || i == "ClientModInitializer")
    {
        parts.push("Modun giriş noktası: oyun açılınca ilk çalışan sınıf.".into());
    }
    let sup = mc_class_name(&cl.super_).unwrap_or_else(|| cl.super_.rsplit('/').next().unwrap_or("").to_string());
    if sup.ends_with("Screen") {
        parts.push(format!(
            "Ekran / menü sınıfı ({sup}'dan türemiş): oyunda açılan bir arayüz çizer."
        ));
    }
    if cl.native_methods > 0 {
        parts.push(format!(
            "{} native metodu var: bu metotların kodu Java'da değil, gömülü bir DLL'de; içerikleri buradan görülemez (gizleme yöntemi).",
            cl.native_methods
        ));
    }
    if cl.access & 0x0200 != 0 {
        parts.push("Arayüz (interface): yalnızca metot tanımları içerir.".into());
    }
    if cl.name.contains('$') && parts.is_empty() {
        parts.push("İç sınıf: başka bir sınıfın parçası (ör. lambda veya olay dinleyicisi).".into());
    }
    if parts.is_empty() {
        parts.push("Modun kendi sınıfı.".into());
    }
    parts.join(" ")
}

/// Sınıfın tamamını niteleyen kanıtlar (bilinen hile paketi, native modül, karartma ...) koddaki tek tek
/// satırlara değil, sınıf bildirimine bağlanır.
fn class_level(m: &Mark) -> bool {
    m.method.is_empty() && m.key != "cheat_terms" && !crate::data::SIGNATURES.iter().any(|s| s.key == m.key)
}

fn line_matches(l: &crate::disasm::DLine, m: &Mark, any_method: bool) -> bool {
    if class_level(m) {
        return false;
    }
    if !any_method && !m.method.is_empty() && l.method != m.method {
        return false;
    }
    let decl = matches!(l.kind, LKind::Method | LKind::Annot) && !l.method.is_empty();
    if decl && (m.kind == "hook" || m.kind == "mod") && !m.method.is_empty() && l.method == m.method {
        return true;
    }
    if any_method && l.kind != LKind::Code {
        return false;
    }
    if m.tokens.is_empty() {
        return false;
    }
    l.refs.iter().any(|r| {
        m.tokens.iter().any(|t| {
            r == t || (t.len() >= 6 && r.len() > t.len() && r.replace([' ', '_', '-'], "").contains(t.as_str()))
        })
    })
}

/// Her kanıt için eşleşen satırlar. Önce kanıtın metodunda aranır; bulunamazsa (kanıt metodun çağırdığı
/// yardımcı / lambda içindeyse) sınıfın tüm kodunda aranır. Sınıf başvurusu (ref) kanıtları her metotta
/// yalnızca ilk satıra bağlanır, yoksa aynı sınıfa yapılan her erişim boyanırdı.
fn match_reasons(lines: &[crate::disasm::DLine], reasons: &[Mark]) -> Vec<Vec<usize>> {
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); reasons.len()];
    for (ri, m) in reasons.iter().enumerate() {
        for any in [false, true] {
            let mut seen_methods: Vec<&str> = Vec::new();
            for (no, l) in lines.iter().enumerate() {
                if !line_matches(l, m, any) {
                    continue;
                }
                if m.kind == "ref" {
                    if seen_methods.contains(&l.method.as_str()) {
                        continue;
                    }
                    seen_methods.push(l.method.as_str());
                }
                out[ri].push(no);
            }
            if !out[ri].is_empty() {
                break;
            }
        }
    }
    out
}

fn class_view(bytes: &[u8], v: &mut View, loader: &dyn Fn(&str) -> Option<Vec<u8>>) {
    v.lang = "bytecode";
    let cl = disassemble(bytes);
    // karartılmış metinler: çözücü metot güvenli sanal makinede çalıştırılır (dosya/ağ erişimi yok)
    let decoded = crate::jvm::decrypt_strings(bytes, loader, 20_000_000);
    let mut dec_at: HashMap<(i32, i32), &crate::jvm::Decoded> = HashMap::new();
    for d in &decoded {
        dec_at.insert((d.midx as i32, d.call_off), d);
    }
    if !cl.error.is_empty() {
        v.error = cl.error.clone();
    }
    v.role = class_role(&cl);
    if !decoded.is_empty() {
        v.decoded = decoded.len();
        v.role.push_str(&format!(
            " Karartılmış (obfuscated) kod: metinleri şifreli saklanıyor. {} şifreli metin güvenli sanal makinede çözüldü ve ilgili satırın yanına \u{2192} işaretiyle yazıldı.",
            decoded.len()
        ));
    }
    if !cl.name.is_empty() {
        v.facts.push(("Sınıf".into(), cl.name.replace('/', ".")));
    }
    if !decoded.is_empty() {
        v.facts
            .push(("Çözülen şifreli metin".into(), decoded.len().to_string()));
    }
    if !cl.super_.is_empty() && cl.super_ != "java/lang/Object" {
        let s = mc_class_name(&cl.super_).unwrap_or_else(|| cl.super_.replace('/', "."));
        v.facts.push(("Türediği".into(), s));
    }
    if !cl.mixin_targets.is_empty() {
        v.facts.push(("Mixin hedefi".into(), cl.mixin_targets.join(", ")));
    }
    let hits = match_reasons(&cl.lines, &v.reasons);
    let mut per_line: Vec<Vec<usize>> = vec![Vec::new(); cl.lines.len()];
    for (ri, ls) in hits.iter().enumerate() {
        for &no in ls {
            per_line[no].push(ri);
        }
    }
    // hiçbir satıra denk gelmeyen sınıf geneli kanıtlar -> sınıf bildirim satırı
    if let Some(hdr) = cl
        .lines
        .iter()
        .position(|l| l.kind == LKind::Header && l.text.ends_with('{'))
    {
        for (ri, ls) in hits.iter().enumerate() {
            if ls.is_empty() && v.reasons[ri].method.is_empty() {
                per_line[hdr].push(ri);
            }
        }
    }
    let mut reason_line: Vec<Option<usize>> = vec![None; v.reasons.len()];
    for (no, l) in cl.lines.iter().enumerate() {
        let ms = std::mem::take(&mut per_line[no]);
        let mut sev = ms.iter().map(|&i| v.reasons[i].sev).max().unwrap_or(-1);
        let dec = if l.off >= 0 {
            dec_at.get(&(l.midx, l.off)).copied()
        } else {
            None
        };
        // satır notu: en önemli kanıtın kısa adı + bu kodun ne yaptığı
        let best = ms.iter().copied().max_by_key(|&i| v.reasons[i].sev);
        let note = best
            .map(|i| {
                let m = &v.reasons[i];
                if m.concept_tr.is_empty() {
                    short_label(&m.label)
                } else {
                    format!("{} — {}", short_label(&m.label), m.concept_tr)
                }
            })
            .unwrap_or_default();
        for &i in &ms {
            if reason_line[i].is_none() {
                reason_line[i] = Some(no);
            }
        }
        let mut text = l.text.clone();
        let mut note = note;
        if let Some(d) = dec {
            let shown: String = d.text.chars().take(400).collect();
            let more = if d.text.chars().count() > 400 { "…" } else { "" };
            text = format!("{text}   \u{2192} {shown:?}{more}");
            let term = cheat_term_note(&d.text);
            if !term.is_empty() {
                sev = sev.max(0);
            }
            if note.is_empty() && !term.is_empty() {
                note = format!("Çözülen metin: {term}");
            }
        }
        v.lines.push(VLine {
            link: -1,
            no,
            text,
            kind: l.kind,
            sev,
            marks: ms,
            note,
        });
    }
    v.reason_line = reason_line;
    mark_links(&cl.lines, v);
}

/// Kanıtı olmayan ama işaretli sınıflarla birlikte çalışan satırları etiketler.
fn mark_links(lines: &[crate::disasm::DLine], v: &mut View) {
    if v.links.is_empty() {
        return;
    }
    let links = v.links.clone();
    for (no, l) in lines.iter().enumerate() {
        let Some(vl) = v.lines.get_mut(no) else { break };
        if vl.sev >= 1 {
            continue;
        }
        let mut best: Option<(&Rel, String)> = None;
        for r in &links {
            let note = if r.uses {
                let key = r.to_cls.to_lowercase();
                if l.kind == LKind::Header && l.text.ends_with('{') {
                    Some(format!(
                        "Bağlantı: {} ({}) sınıfıyla birlikte çalışıyor",
                        r.to_name, r.finding
                    ))
                } else if l.refs.contains(&key) {
                    Some(format!(
                        "Bağlantı: {} sınıfını kullanıyor — o sınıfta {} bulgusu var ({})",
                        r.to_name,
                        sev_name(r.sev),
                        r.finding
                    ))
                } else {
                    None
                }
            } else {
                let mname = clean_ident(&l.method);
                let hit = match l.kind {
                    LKind::Method => r.members.iter().any(|m| m.trim_end_matches("()") == mname),
                    LKind::Field => r
                        .members
                        .iter()
                        .any(|m| !m.ends_with("()") && l.text.split_whitespace().any(|w| w.trim_end_matches(';') == m)),
                    LKind::Header => l.text.ends_with('{'),
                    _ => false,
                };
                hit.then(|| {
                    if l.kind == LKind::Header {
                        format!(
                            "Bağlantı: {} sınıfının hile kodu bu sınıfı kullanıyor ({})",
                            r.to_name, r.finding
                        )
                    } else {
                        format!(
                            "Bağlantı: {} sınıfının hile kodu bunu kullanıyor — {} bulgusu: {}",
                            r.to_name,
                            sev_name(r.sev),
                            r.finding
                        )
                    }
                })
            };
            if let Some(n) = note {
                if best.as_ref().is_none_or(|b| r.sev > b.0.sev) {
                    best = Some((r, n));
                }
            }
        }
        if let Some((r, n)) = best {
            vl.link = r.sev;
            if vl.note.is_empty() {
                vl.note = n;
            }
        }
    }
    if v.reasons.is_empty() {
        let names: Vec<String> = links.iter().take(3).map(|r| r.to_name.clone()).collect();
        v.role.push_str(&format!(
            " Bu sınıfta doğrudan kanıt yok; ama işaretli sınıflarla ({}) birlikte çalışıyor. İlgili satırlar mor \"Bağlantı\" notuyla işaretli.",
            names.join(", ")
        ));
    }
}

/// "a/b/Feature$1" -> "Feature$1" (okunmaz karakterler temizlenmiş).
fn simple_name(cls: &str) -> String {
    clean_ident(cls.rsplit('/').next().unwrap_or(cls))
}

/// Bayt kodu satırında "Sinif.uye" geçiyorsa üyenin adı ("invokevirtual Helper.foo(...)" -> "foo()").
fn member_after(text: &str, simple: &str) -> Option<String> {
    let pat = format!("{simple}.");
    let mut from = 0;
    while let Some(p) = text[from..].find(&pat) {
        let at = from + p;
        let ok_before = at == 0 || !text[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$');
        let rest = &text[at + pat.len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$' || *c == '<' || *c == '>')
            .collect();
        if ok_before && !name.is_empty() {
            let call = rest[name.len()..].starts_with('(');
            return Some(if call { format!("{name}()") } else { name });
        }
        from = at + pat.len();
    }
    None
}

/// "KillAura (çevredeki ...)" -> "KillAura"; yalnızca sondaki açıklama parantezi atılır.
fn short_label(l: &str) -> String {
    if l.ends_with(')') {
        if let Some(p) = l.rfind(" (") {
            if p >= 3 {
                return l[..p].to_string();
            }
        }
    }
    l.to_string()
}

fn archive_view(ins: &Inspect, e: &Entry, v: &mut View) {
    let mut chain = e.chain.clone();
    chain.push(e.name.clone());
    let inner: Vec<&Entry> = ins.entries.iter().filter(|x| x.chain == chain).collect();
    v.lang = "text";
    v.role = "Gömülü arşiv (jar-in-jar): modun içine konmuş başka bir mod / kütüphane. İçindeki öğeler soldaki listede bu yolla başlar.".into();
    let classes = inner.iter().filter(|x| x.kind == EKind::Class).count();
    v.facts
        .push(("İçindeki öğe".into(), format!("{} ({} sınıf)", inner.len(), classes)));
    let mut sorted = inner.clone();
    sorted.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.name.cmp(&b.name)));
    for (no, x) in sorted.iter().take(5000).enumerate() {
        v.lines.push(VLine {
            link: -1,
            no,
            text: format!("{:<14} {}", sev_name(x.sev), x.name),
            kind: LKind::Code,
            sev: x.sev,
            marks: Vec::new(),
            note: x.marks.first().map(|m| short_label(&m.label)).unwrap_or_default(),
        });
    }
    v.reason_line = vec![None; v.reasons.len()];
}

/// JSON'u girintili hale getirir (metin içi karakterlere dokunmaz). Bozuk JSON'da da çökmez.
pub fn pretty_json(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let mut ind: usize = 0;
    let mut in_str = false;
    let mut esc = false;
    let nl = |out: &mut String, ind: usize| {
        out.push('\n');
        for _ in 0..ind.min(40) {
            out.push_str("  ");
        }
    };
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '{' | '[' => {
                // boş {} / [] tek satırda kalır
                let mut j = i + 1;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                    out.push(c);
                    out.push(chars[j]);
                    i = j + 1;
                    continue;
                }
                out.push(c);
                ind += 1;
                nl(&mut out, ind);
            }
            '}' | ']' => {
                ind = ind.saturating_sub(1);
                nl(&mut out, ind);
                out.push(c);
            }
            ',' => {
                out.push(c);
                nl(&mut out, ind);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// İçeriğe bakarak metin dosyasının ne olduğunu söyler (dosya adına göre değil).
fn text_role(t: &str) -> (&'static str, String) {
    let head = t.trim_start_matches('\u{feff}').trim_start();
    let json = (head.starts_with('{') || head.starts_with('[')) && {
        let tail = t.trim_end();
        tail.ends_with('}') || tail.ends_with(']')
    };
    if json {
        let role = if t.contains("\"schemaVersion\"") && t.contains("\"id\"") {
            "Fabric mod tanımı (fabric.mod.json): modun kimliği, sürümü, giriş noktaları (entrypoints), mixin dosyaları ve bağımlılıkları. Oyun modu bu dosyaya bakarak yükler."
        } else if t.contains("\"schema_version\"") && t.contains("\"quilt_loader\"") {
            "Quilt mod tanımı: modun kimliği, giriş noktaları ve mixin dosyaları."
        } else if t.contains("\"package\"") && (t.contains("\"mixins\"") || t.contains("\"client\"")) {
            "Mixin yapılandırması: oyun açılırken Minecraft koduna yerleştirilecek mixin sınıflarının listesi. 'package' paketin adı, 'client' / 'mixins' yerleştirilen sınıflar."
        } else if t.contains("\"pack\"") && t.contains("\"pack_format\"") {
            "Kaynak/veri paketi tanımı (pack.mcmeta)."
        } else if t.contains("\"parent\"") || t.contains("\"textures\"") || t.contains("\"elements\"") {
            "Model / doku tanımı (görsel kaynak)."
        } else {
            "JSON veri dosyası (ayar, dil, kaynak). Okunabilmesi için girintili gösteriliyor."
        };
        return ("json", role.into());
    }
    if head.starts_with("Manifest-Version") || head.contains("\nMain-Class:") || head.starts_with("Main-Class:") {
        return (
            "manifest",
            "Jar bildirimi (MANIFEST.MF): jar'ın ana sınıfı, sürümü ve özellikleri. 'Premain-Class' / 'Agent-Class' varsa jar bir Java ajanıdır (çalışan oyunun kodunu değiştirebilir).".into(),
        );
    }
    if head.starts_with("accessWidener") {
        return (
            "text",
            "Access widener: Minecraft'ın normalde erişilemeyen (private) alan ve metotlarını moda açar. Meşru modlarda da yaygındır.".into(),
        );
    }
    if head.starts_with("modLoader") || t.contains("[[mods]]") {
        return (
            "text",
            "Forge/NeoForge mod tanımı (mods.toml): modun kimliği, sürümü ve bağımlılıkları.".into(),
        );
    }
    ("text", "Metin dosyası (ayar, açıklama, kaynak).".into())
}

fn manifest_note(l: &str) -> &'static str {
    let k = l.split(':').next().unwrap_or("").trim();
    match k {
        "Premain-Class" => "Java ajanı: oyun başlamadan önce çalışır ve sınıfların kodunu değiştirebilir.",
        "Agent-Class" => "Java ajanı: çalışan oyuna sonradan bağlanabilir (attach) ve kodunu değiştirebilir.",
        "Launcher-Agent-Class" => "Java ajanı: jar başlatılırken ajan olarak çalışır.",
        "Can-Redefine-Classes" | "Can-Retransform-Classes" => "Ajanın yüklü sınıfları yeniden tanımlama izni.",
        "Main-Class" => "Jar doğrudan çalıştırıldığında başlayan sınıf.",
        _ => "",
    }
}

fn resource_view(bytes: &[u8], v: &mut View) {
    let text_like = bytes.iter().take(4096).filter(|&&b| b == 0 || (b < 9)).count() == 0;
    let mut reason_line: Vec<Option<usize>> = vec![None; v.reasons.len()];
    if text_like {
        let raw = String::from_utf8_lossy(bytes);
        let (lang, role) = text_role(&raw);
        v.role = role;
        v.lang = lang;
        let body = if lang == "json" && raw.len() < (8 << 20) {
            pretty_json(raw.trim_start_matches('\u{feff}'))
        } else {
            raw.to_string()
        };
        for (no, l) in body.lines().take(50_000).enumerate() {
            let low = l.to_lowercase();
            let ms: Vec<usize> = v
                .reasons
                .iter()
                .enumerate()
                .filter(|(_, m)| m.tokens.iter().any(|t| low.contains(t.as_str())))
                .map(|(i, _)| i)
                .collect();
            for &i in &ms {
                if reason_line[i].is_none() {
                    reason_line[i] = Some(no);
                }
            }
            let mut term = cheat_term_note(l);
            if term.is_empty() && lang == "manifest" {
                term = manifest_note(l).to_string();
            }
            let base = if term.is_empty() || term.starts_with("Jar doğrudan") {
                -1
            } else {
                0
            };
            v.lines.push(VLine {
                link: -1,
                no,
                text: l.chars().take(4000).collect(),
                kind: LKind::Code,
                sev: ms.iter().map(|&i| v.reasons[i].sev).max().unwrap_or(base),
                note: ms.first().map(|&i| short_label(&v.reasons[i].label)).unwrap_or(term),
                marks: ms,
            });
        }
    } else {
        v.lang = "hex";
        let shown = bytes.len().min(64 << 10);
        v.role = format!(
            "İkili (binary) veri: metin değil. {} onaltılık (hex) olarak gösteriliyor.",
            if shown < bytes.len() { "İlk 64 KB" } else { "Tamamı" }
        );
        for (no, ch) in bytes[..shown].chunks(16).enumerate() {
            let hex: Vec<String> = ch.iter().map(|b| format!("{b:02x}")).collect();
            let asc: String = ch
                .iter()
                .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                .collect();
            v.lines.push(VLine {
                link: -1,
                no,
                text: format!("{:08x}  {:<48} {}", no * 16, hex.join(" "), asc),
                kind: LKind::Code,
                sev: -1,
                marks: Vec::new(),
                note: String::new(),
            });
        }
    }
    v.reason_line = reason_line;
}

// ---------------------------------------------------------------- PE (exe / dll)

/// Hile araçlarında sık görülen Windows fonksiyonları ve sade açıklamaları.
/// Bunlar TEK BAŞINA kanıt değildir (meşru programlar da kullanır); yalnızca bilgi olarak işaretlenir.
static RISKY_API: &[(&str, &str)] = &[
    ("OpenProcess", "Başka bir programa (ör. Minecraft) erişim açar."),
    (
        "WriteProcessMemory",
        "Başka bir programın belleğine yazar (kod enjeksiyonunda kullanılır).",
    ),
    ("ReadProcessMemory", "Başka bir programın belleğini okur."),
    (
        "VirtualAllocEx",
        "Başka bir programın içinde bellek ayırır (enjeksiyonun ilk adımı).",
    ),
    (
        "CreateRemoteThread",
        "Başka bir programın içinde kod çalıştırır (klasik DLL enjeksiyonu).",
    ),
    ("NtCreateThreadEx", "Başka bir programın içinde gizlice kod çalıştırır."),
    (
        "RtlCreateUserThread",
        "Başka bir programın içinde gizlice kod çalıştırır.",
    ),
    (
        "QueueUserAPC",
        "Başka bir programın iş parçacığına kod sıraya sokar (enjeksiyon yöntemi).",
    ),
    (
        "SetThreadContext",
        "Bir iş parçacığının çalıştığı yeri değiştirir (iş parçacığı kaçırma).",
    ),
    ("SuspendThread", "Bir iş parçacığını durdurur."),
    (
        "SetWindowsHookExA",
        "Tüm programlara kanca takar (DLL enjeksiyonunda kullanılabilir).",
    ),
    (
        "SetWindowsHookExW",
        "Tüm programlara kanca takar (DLL enjeksiyonunda kullanılabilir).",
    ),
    ("LoadLibraryA", "Bir DLL yükler."),
    ("LoadLibraryW", "Bir DLL yükler."),
    (
        "GetAsyncKeyState",
        "Tuşların basılı olup olmadığını doğrudan okur (hile menüsü tuşları).",
    ),
    ("SendInput", "Sahte fare/klavye girdisi üretir (otomatik tıklama)."),
    ("mouse_event", "Sahte fare tıklaması üretir (otomatik tıklama)."),
    (
        "JNI_GetCreatedJavaVMs",
        "Çalışan Java sanal makinesine (Minecraft'a) içeriden bağlanır.",
    ),
    ("JNI_CreateJavaVM", "Java sanal makinesi oluşturur."),
    (
        "wglSwapBuffers",
        "Ekran çizimine kanca takmak için kullanılır (oyun üstü menü).",
    ),
    (
        "SwapBuffers",
        "Ekran çizimine kanca takmak için kullanılır (oyun üstü menü).",
    ),
    (
        "SetWindowLongPtrW",
        "Pencerenin girdi işleyicisini değiştirir (oyun içi menü).",
    ),
    (
        "NtQueryInformationProcess",
        "Programların gizli bilgilerini sorgular (hata ayıklayıcı tespiti).",
    ),
    (
        "IsDebuggerPresent",
        "Hata ayıklayıcıyla incelenip incelenmediğini kontrol eder (analizden kaçma).",
    ),
    (
        "NtUnmapViewOfSection",
        "Bir programın belleğini boşaltır (process hollowing).",
    ),
    (
        "CreateToolhelp32Snapshot",
        "Çalışan programları listeler (Minecraft'ı bulmak için).",
    ),
    ("Process32FirstW", "Çalışan programları tek tek gezer."),
    ("Process32NextW", "Çalışan programları tek tek gezer."),
    ("DeleteFileW", "Dosya siler (iz silme araçlarında kullanılır)."),
    (
        "NtDuplicateObject",
        "Başka programların açık tutamaçlarını kopyalar/kapatır (iz silme).",
    ),
];

struct Pe {
    is64: bool,
    is_dll: bool,
    machine: u16,
    timestamp: u32,
    secs: Vec<(String, u32, u32, u32, u32)>, // ad, rva, vsize, raw_ptr, raw_size
    imps: Vec<(String, String)>,
    exps: Vec<String>,
    /// Dijital imza (Authenticode) bloğunun boyutu; 0 = imzasız.
    cert: u32,
}

/// Unix zamanı -> "2026-08-31 12:04 UTC" (derleyicinin yazdığı değer; sahte olabilir).
fn unix_date(t: u32) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    // Howard Hinnant'ın takvim algoritması
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

fn rd16(d: &[u8], o: usize) -> u16 {
    d.get(o..o + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}
fn rd32(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn rd64(d: &[u8], o: usize) -> u64 {
    rd32(d, o) as u64 | (rd32(d, o + 4) as u64) << 32
}
fn cstr(d: &[u8], o: usize) -> String {
    let mut e = o;
    while e < d.len() && d[e] != 0 && e - o < 512 {
        e += 1;
    }
    d.get(o..e)
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_default()
}

fn parse_pe(d: &[u8]) -> Option<Pe> {
    let pe = rd32(d, 0x3c) as usize;
    if d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let machine = rd16(d, pe + 4);
    let nsec = rd16(d, pe + 6) as usize;
    let timestamp = rd32(d, pe + 8);
    let opt_size = rd16(d, pe + 20) as usize;
    let chars = rd16(d, pe + 22);
    let opt = pe + 24;
    let magic = rd16(d, opt);
    let is64 = magic == 0x20b;
    let dd = opt + if is64 { 112 } else { 96 };
    let so = opt + opt_size;
    let mut secs = Vec::new();
    for i in 0..nsec.min(96) {
        let o = so + 40 * i;
        let nm: String = d
            .get(o..o + 8)?
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as char)
            .collect();
        secs.push((nm, rd32(d, o + 12), rd32(d, o + 8), rd32(d, o + 20), rd32(d, o + 16)));
    }
    let r2o = |rva: u32| -> Option<usize> {
        for (_, va, vs, rp, rs) in &secs {
            if rva >= *va && rva < va + (*vs).max(*rs) {
                return Some((rva - va + rp) as usize);
            }
        }
        None
    };
    let mut exps = Vec::new();
    let erva = rd32(d, dd);
    if erva != 0 {
        if let Some(eo) = r2o(erva) {
            let n = (rd32(d, eo + 24) as usize).min(20_000);
            if let Some(an) = r2o(rd32(d, eo + 32)) {
                for i in 0..n {
                    if let Some(no) = r2o(rd32(d, an + 4 * i)) {
                        exps.push(cstr(d, no));
                    }
                }
            }
        }
    }
    let mut imps = Vec::new();
    let irva = rd32(d, dd + 8);
    if irva != 0 {
        if let Some(mut io) = r2o(irva) {
            for _ in 0..512 {
                let oft = rd32(d, io);
                let name = rd32(d, io + 12);
                let ft = rd32(d, io + 16);
                if name == 0 {
                    break;
                }
                let dll = r2o(name).map(|o| cstr(d, o)).unwrap_or_default();
                if let Some(mut t) = r2o(if oft != 0 { oft } else { ft }) {
                    for _ in 0..8192 {
                        let (v, ord) = if is64 {
                            let v = rd64(d, t);
                            (v, v >> 63 == 1)
                        } else {
                            let v = rd32(d, t) as u64;
                            (v, v >> 31 == 1)
                        };
                        if v == 0 {
                            break;
                        }
                        let f = if ord {
                            format!("#{}", v & 0xffff)
                        } else {
                            r2o((v & 0x7fff_ffff) as u32)
                                .map(|o| cstr(d, o + 2))
                                .unwrap_or_default()
                        };
                        imps.push((dll.clone(), f));
                        t += if is64 { 8 } else { 4 };
                    }
                }
                io += 20;
            }
        }
    }
    Some(Pe {
        is64,
        is_dll: chars & 0x2000 != 0,
        machine,
        timestamp,
        secs,
        imps,
        exps,
        cert: rd32(d, dd + 36),
    })
}

fn strings_of(d: &[u8], min: usize, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for &b in d {
        if (0x20..0x7f).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min {
                out.push(String::from_utf8_lossy(&cur).to_string());
                if out.len() >= cap {
                    return out;
                }
            }
            cur.clear();
        }
    }
    // UTF-16LE metinler
    let mut i = 0;
    let mut w: Vec<u16> = Vec::new();
    while i + 1 < d.len() && out.len() < cap {
        let c = u16::from_le_bytes([d[i], d[i + 1]]);
        if (0x20..0x7f).contains(&c) {
            w.push(c);
        } else {
            if w.len() >= min {
                out.push(format!("{}  (UTF-16)", String::from_utf16_lossy(&w)));
            }
            w.clear();
        }
        i += 2;
    }
    out
}

/// Metinde bilinen bir hile modülünün adı geçiyorsa bilgi notu (yalnızca bulmayı kolaylaştırır; karar değildir).
fn cheat_term_note(s: &str) -> String {
    let flat: String = s.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    match crate::data::STRONG_CHEAT_TERMS.iter().find(|t| flat.contains(*t)) {
        Some(t) => format!("Bilinen bir hile modülünün adı geçiyor ('{t}'). Tek başına karar değildir."),
        None => String::new(),
    }
}

/// DLL'in içe aktardığı fonksiyonlardan çıkan yetenekler: (ad, sade açıklama, fonksiyonlar, en az kaç tanesi).
/// Hepsi BİLGİDİR: meşru programlar da bu yetenekleri kullanır; tarama kararını değiştirmez.
static CAPS: &[(&str, &str, &[&str], usize)] = &[
    (
        "Başka bir programa kod yerleştirme (enjeksiyon)",
        "Başka bir programın belleğine yazıp orada kod çalıştırabilir. Hile enjektörlerinin temel işi budur.",
        &[
            "OpenProcess",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "RtlCreateUserThread",
            "QueueUserAPC",
            "SetThreadContext",
            "NtWriteVirtualMemory",
            "NtAllocateVirtualMemory",
        ],
        3,
    ),
    (
        "Başka bir programın belleğini okuma",
        "Başka bir programın (ör. Minecraft) belleğindeki verileri okuyabilir.",
        &["ReadProcessMemory", "NtReadVirtualMemory"],
        1,
    ),
    (
        "Java'ya (Minecraft'a) bağlanma",
        "Çalışan Java oyununa bağlanıp Java kodunu çağırabilir veya değiştirebilir.",
        &[
            "JNI_GetCreatedJavaVMs",
            "JNI_CreateJavaVM",
            "JNI_GetDefaultJavaVMInitArgs",
        ],
        1,
    ),
    (
        "Sahte fare / klavye girdisi",
        "Kullanıcı basmadan tıklama veya tuş basışı üretebilir (otomatik tıklayıcılar böyle çalışır).",
        &["SendInput", "mouse_event", "keybd_event"],
        1,
    ),
    (
        "Tuşları doğrudan okuma",
        "Klavye / fare tuşlarının durumunu oyundan bağımsız okuyabilir (hile menüsü tuşları).",
        &[
            "GetAsyncKeyState",
            "SetWindowsHookExA",
            "SetWindowsHookExW",
            "RegisterRawInputDevices",
        ],
        1,
    ),
    (
        "Oyunun ekran çizimine kanca (oyun üstü menü)",
        "Oyunun her karede ekranı çizdiği yere girip üstüne kendi menüsünü çizebilir.",
        &["wglSwapBuffers", "SwapBuffers"],
        1,
    ),
    (
        "Çalışan programları listeleme",
        "Bilgisayarda çalışan programları gezip birini (ör. javaw.exe) bulabilir.",
        &[
            "CreateToolhelp32Snapshot",
            "Process32FirstW",
            "Process32First",
            "EnumProcesses",
            "Module32FirstW",
        ],
        1,
    ),
    (
        "İncelemeden kaçma",
        "Bir hata ayıklayıcıyla incelenip incelenmediğini kontrol edebilir.",
        &[
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "NtSetInformationThread",
            "ZwQueryInformationProcess",
        ],
        1,
    ),
    (
        "Başka program başlatma",
        "Başka bir programı veya komutu çalıştırabilir.",
        &[
            "CreateProcessW",
            "CreateProcessA",
            "ShellExecuteW",
            "ShellExecuteA",
            "ShellExecuteExW",
            "WinExec",
        ],
        1,
    ),
    (
        "Dosya silme",
        "Dosya silebilir (iz silme araçlarında da kullanılır; meşru programlarda yaygındır).",
        &["DeleteFileW", "DeleteFileA", "NtDuplicateObject"],
        1,
    ),
    (
        "Ekran görüntüsü alma",
        "Ekranın görüntüsünü kopyalayabilir.",
        &["BitBlt", "CreateCompatibleBitmap", "GetDIBits"],
        2,
    ),
    (
        "Kayıt defterine yazma",
        "Windows kayıt defterine değer yazabilir.",
        &["RegSetValueExW", "RegSetValueExA", "RegCreateKeyExW", "RegCreateKeyExA"],
        1,
    ),
    (
        "Şifreli veri çözme",
        "Şifrelenmiş veriyi çözebilir (gizli ayar, lisans ya da gömülü kod).",
        &["CryptDecrypt", "BCryptDecrypt", "CryptUnprotectData"],
        1,
    ),
];

/// İnternet kitaplıkları (içe aktarılan DLL adı -> açıklama).
static NET_DLLS: &[&str] = &["ws2_32.dll", "winhttp.dll", "wininet.dll", "urlmon.dll", "wsock32.dll"];

/// Paketleyici / koruyucu bölüm adları.
static PACKERS: &[(&str, &str)] = &[
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".enigma1", "Enigma Protector"),
    (".enigma2", "Enigma Protector"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".MPRESS1", "MPRESS"),
    (".MPRESS2", "MPRESS"),
    (".petite", "Petite"),
    (".nsp0", "NsPack"),
    (".packed", "paketleyici"),
    (".obsidium", "Obsidium"),
];

/// Bir bayt dizisinin karmaşıklığı (0..8). 7.2 üstü: sıkıştırılmış ya da şifrelenmiş veri.
fn entropy(d: &[u8]) -> f64 {
    if d.is_empty() {
        return 0.0;
    }
    let mut f = [0u64; 256];
    for &b in d {
        f[b as usize] += 1;
    }
    let n = d.len() as f64;
    f.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Sürüm bilgisi (VS_VERSIONINFO) metinleri: ürün adı, şirket, açıklama, asıl dosya adı.
fn version_info(d: &[u8]) -> Vec<(&'static str, String)> {
    let keys: [(&str, &'static str); 5] = [
        ("ProductName", "Ürün adı"),
        ("FileDescription", "Açıklama"),
        ("CompanyName", "Şirket"),
        ("OriginalFilename", "Asıl dosya adı"),
        ("FileVersion", "Sürüm"),
    ];
    let mut out = Vec::new();
    for (k, label) in keys {
        let mut pat: Vec<u8> = k.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        pat.extend([0, 0]);
        let Some(pos) = find_from(d, 0, &pat) else { continue };
        if pos < 6 {
            continue;
        }
        let start = pos - 6;
        let mut p = pos + pat.len();
        p = start + ((p - start + 3) & !3);
        let mut w: Vec<u16> = Vec::new();
        while p + 1 < d.len() && w.len() < 120 {
            let c = u16::from_le_bytes([d[p], d[p + 1]]);
            if c == 0 {
                break;
            }
            w.push(c);
            p += 2;
        }
        let v = String::from_utf16_lossy(&w).trim().to_string();
        if !v.is_empty() && v.chars().all(|c| !c.is_control()) {
            out.push((label, v));
        }
    }
    out
}

/// "Java_ops_ec_Foo_bar__I" -> ("ops.ec.Foo", "bar"). JNI ad kodlaması: _1 = '_', _0xxxx = unicode.
fn decode_jni(sym: &str) -> Option<(String, String)> {
    let body = sym.strip_prefix("Java_")?;
    let body = body.split("__").next().unwrap_or(body);
    let mut parts: Vec<String> = vec![String::new()];
    let c: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '_' {
            match c.get(i + 1) {
                Some('1') => {
                    parts.last_mut()?.push('_');
                    i += 2;
                }
                Some('0') => {
                    let hex: String = c.iter().skip(i + 2).take(4).collect();
                    let ch = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)?;
                    parts.last_mut()?.push(ch);
                    i += 6;
                }
                Some('2') | Some('3') => i += 2,
                _ => {
                    parts.push(String::new());
                    i += 1;
                }
            }
        } else {
            parts.last_mut()?.push(c[i]);
            i += 1;
        }
    }
    if parts.len() < 2 {
        return None;
    }
    let m = parts.pop()?;
    Some((parts.join("."), m))
}

/// Metin Java / Minecraft koduna işaret ediyor mu? (sade açıklama, dikkat çekici mi)
fn java_string_note(s: &str) -> Option<String> {
    java_string_info(s).map(|x| x.0)
}

fn java_string_info(s: &str) -> Option<(String, bool)> {
    let t = s.trim();
    if t.contains("Ljava/lang/String;[BII)Ljava/lang/Class;") || t == "defineClass" || t == "defineAnonymousClass" {
        return Some((
            "Bellekten Java sınıfı yükleme (defineClass): DLL gizli Java kodunu çalışan oyuna yükleyebilir.".into(),
            true,
        ));
    }
    if let Some(c) = t
        .split(|c: char| !(c.is_alphanumeric() || c == '/' || c == '_' || c == '$'))
        .find(|w| w.starts_with("net/minecraft/") || w.starts_with("com/mojang/"))
    {
        let readable = mc_class_name(c).map(|r| format!(" ({r})")).unwrap_or_default();
        return Some((
            format!("Minecraft sınıfının adı{readable}: DLL bu sınıfa Java üzerinden erişebilir."),
            true,
        ));
    }
    let is_member = ["method_", "field_", "func_", "comp_"].iter().any(|p| {
        t.strip_prefix(p)
            .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
    });
    if is_member {
        let readable = crate::disasm::mc_member_name(t)
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        return Some((
            format!("Minecraft metot / alan adı{readable}: DLL bu koda Java üzerinden erişebilir."),
            true,
        ));
    }
    if t.starts_with('(') && t.contains(')') && t.contains("Lnet/minecraft/") {
        return Some((
            "Minecraft koduna ait metot imzası: DLL bu metodu Java üzerinden çağırabilir.".into(),
            true,
        ));
    }
    if t.starts_with('(') && t.contains(')') && t.contains("Ljava/") {
        return Some(("Java metot imzası (DLL Java kodunu çağırıyor).".into(), false));
    }
    if t.starts_with("java/lang/")
        || t.starts_with("java/util/")
        || t.starts_with("sun/")
        || t.starts_with("jdk/internal")
    {
        return Some(("Java'nın kendi sınıfının adı (DLL Java ile çalışıyor).".into(), false));
    }
    None
}

/// Dikkat çeken metin: internet adresi, Minecraft klasörü, kayıt defteri, Discord.
fn notable_string(s: &str) -> Option<&'static str> {
    let l = s.to_lowercase();
    if l.contains("discord.com/api/webhooks") || l.contains("discordapp.com/api/webhooks") {
        return Some("Discord'a veri gönderme adresi (webhook).");
    }
    if l.contains("http://") || l.contains("https://") {
        return Some("İnternet adresi: DLL bu adrese bağlanabilir.");
    }
    if l.contains(".minecraft") || l.contains("javaw.exe") || l.contains("lunarclient") || l.contains("badlion") {
        return Some("Minecraft ile ilgili dosya / program adı.");
    }
    if l.contains("software\\") || l.starts_with("hkey_") {
        return Some("Kayıt defteri yolu.");
    }
    if l.contains("\\prefetch") || l.contains("$usnjrnl") || l.contains("fsutil usn") || l.contains("recent\\") {
        return Some("Windows iz kayıtlarının yolu (iz silme araçlarında görülür).");
    }
    None
}

fn pe_view(bytes: &[u8], v: &mut View) {
    v.lang = "pe";
    let mut reason_line: Vec<Option<usize>> = vec![None; v.reasons.len()];
    let Some(pe) = parse_pe(bytes) else {
        v.error = "Windows programı başlığı okunamadı (bozuk ya da kasıtlı değiştirilmiş).".into();
        v.reason_line = reason_line;
        return;
    };
    let arch = match pe.machine {
        0x8664 => "64-bit (x64)",
        0x14c => "32-bit (x86)",
        0xaa64 => "ARM64",
        _ if pe.is64 => "64-bit",
        _ => "32-bit",
    };
    let ver = version_info(bytes);
    v.facts
        .push(("Tür".into(), if pe.is_dll { "DLL".into() } else { "EXE".into() }));
    v.facts.push(("Mimari".into(), arch.into()));
    v.facts.push(("Derleme zamanı".into(), unix_date(pe.timestamp)));
    v.facts.push((
        "Dijital imza".into(),
        if pe.cert > 0 {
            "var (imzalayan doğrulanmadı)".into()
        } else {
            "yok".into()
        },
    ));
    for (k, val) in ver.iter().filter(|(k, _)| matches!(*k, "Ürün adı" | "Şirket")) {
        v.facts.push(((*k).into(), val.clone()));
    }
    v.facts
        .push(("İçe aktarılan".into(), format!("{} fonksiyon", pe.imps.len())));

    let imp_names: Vec<&str> = pe.imps.iter().map(|(_, f)| f.as_str()).collect();
    let imp_dlls: Vec<String> = pe.imps.iter().map(|(d, _)| d.to_lowercase()).collect();
    let strs = strings_of(bytes, 6, 20_000);
    let packers: Vec<(&str, &str)> = pe
        .secs
        .iter()
        .filter_map(|(n, ..)| PACKERS.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).copied())
        .collect();
    let java_exports: Vec<&String> = pe
        .exps
        .iter()
        .filter(|x| x.starts_with("Java_") || x.starts_with("JNI_On") || x.starts_with("Agent_On"))
        .collect();

    let mut lines: Vec<(String, i8, String)> = Vec::new();
    // ---- isimden bağımsız işlev / yapı analizi (js-native)
    if bytes.len() <= (64 << 20) && crate::native::prefilter(bytes) {
        let a = crate::native::analyze(bytes);
        if !a.nb_notes.is_empty() || !a.sem_notes.is_empty() {
            let sev: i8 = if a.nb_level >= 3 {
                3
            } else if a.nb_level == 2 {
                1
            } else {
                0
            };
            lines.push((
                format!(
                    "// İŞLEV / YAPI ANALİZİ (isimlerden bağımsız)  —  {}",
                    js_native::score::verdict_name(a.verdict)
                ),
                -2,
                String::new(),
            ));
            if a.nb_level >= 2 {
                lines.push((format!("  KARAR: {}", a.nb_why), sev, a.vreason.clone()));
            }
            for n in &a.nb_notes {
                let t = n.trim_start();
                let main = !t.starts_with('-');
                lines.push((
                    format!("  {}", n),
                    if main { sev } else { sev.clamp(0, 1) },
                    if main {
                        "Dosyanın adı / modül adları ne olursa olsun bu yapı değişmez: kontrol işlevine bakılarak yapıldı.".into()
                    } else {
                        String::new()
                    },
                ));
            }
            if !a.sem_notes.is_empty() {
                lines.push((
                    format!("  Menü / ayar yazılarının anlattığı işlevler ({} savaş işlevi):", a.sem_classes),
                    if a.sem_classes >= 3 { sev.max(1) } else { 0 },
                    "Modül adları değiştirilse bile ayar yazıları (\"Reaction (ms)\", \"Skip teammates\" ...) işlevi ele verir.".into(),
                ));
                for n in &a.sem_notes {
                    lines.push((format!("    - {}", n), 0, String::new()));
                }
            }
            lines.push((String::new(), -1, String::new()));
            v.facts
                .push(("Yerel analiz".into(), js_native::score::verdict_name(a.verdict).into()));
        }
        if !a.decrypted.is_empty() {
            lines.push((
                format!(
                    "// ŞİFRESİ ÇÖZÜLEN STRINGLER ({}): dosyada düz metin olarak YOK; onları çözen kod sanal yürütülerek okundu",
                    a.decrypted.len()
                ),
                -2,
                String::new(),
            ));
            for t in a.decrypted.iter().take(300) {
                lines.push(decrypted_line(t));
            }
            lines.push((String::new(), -1, String::new()));
            v.facts
                .push(("Şifresi çözülen".into(), format!("{} string", a.decrypted.len())));
        }
    }
    // ---- özet: bu dosya ne yapabilir
    lines.push((
        "// ÖZET: BU DOSYA NE YAPABİLİR (içe aktardığı fonksiyonlardan; tek başına karar değildir)".into(),
        -2,
        String::new(),
    ));
    let mut ncap = 0;
    for (name, explain, funcs, min) in CAPS {
        let hits: Vec<&str> = funcs.iter().copied().filter(|f| imp_names.contains(f)).collect();
        if hits.len() >= *min {
            ncap += 1;
            lines.push((format!("  • {name}   [{}]", hits.join(", ")), 0, (*explain).into()));
        }
    }
    if !java_exports.is_empty() {
        ncap += 1;
        lines.push((
            format!(
                "  • Java kodunun çağırdığı yerel fonksiyonlar   [{} adet]",
                java_exports.len()
            ),
            0,
            "Java'daki bazı metotların asıl kodu bu dosyada (JNIC gibi yerel koda gizleme veya Java ajanı).".into(),
        ));
    }
    let net: Vec<&str> = NET_DLLS
        .iter()
        .copied()
        .filter(|d| imp_dlls.iter().any(|x| x == d))
        .collect();
    if !net.is_empty() {
        ncap += 1;
        lines.push((
            format!("  • İnternet bağlantısı   [{}]", net.join(", ")),
            0,
            "İnternete bağlanabilir (lisans, güncelleme veya veri gönderme).".into(),
        ));
    }
    let hooklib = strs
        .iter()
        .find(|s| s.contains("MH_CreateHook") || s.contains("MinHook") || s.contains("DetourAttach"));
    if let Some(h) = hooklib {
        ncap += 1;
        lines.push((
            format!("  • Fonksiyon kancalama kütüphanesi   [{}]", h.trim()),
            0,
            "Başka bir programın fonksiyonlarını yolundan saptırabilir (MinHook / Detours).".into(),
        ));
    }
    for (_, p) in &packers {
        ncap += 1;
        lines.push((
            format!("  • Paketlenmiş / korumalı: {p}"),
            0,
            "Kodu sıkıştırılmış ya da şifrelenmiş; içi incelemeyi zorlaştırmak için.".into(),
        ));
    }
    if let Some((_, orig)) = ver.iter().find(|(k, _)| *k == "Asıl dosya adı") {
        let cur = v.title.rsplit(['/', '\\']).next().unwrap_or(&v.title).to_lowercase();
        let o = orig.to_lowercase();
        if !cur.is_empty()
            && !cur.starts_with("gömülü")
            && !cur.contains(o.trim_end_matches(".dll").trim_end_matches(".exe"))
        {
            ncap += 1;
            lines.push((
                format!("  • Dosyanın asıl adı: {orig}"),
                0,
                "Derlenirken verilen ad şimdiki addan farklı: dosyanın adı değiştirilmiş olabilir.".into(),
            ));
        }
    }
    if ncap == 0 {
        lines.push(("  (dikkat çeken bir yetenek görülmedi)".into(), -1, String::new()));
    }
    v.facts.push(("Yetenek".into(), ncap.to_string()));
    if !ver.is_empty() {
        lines.push((String::new(), -1, String::new()));
        lines.push((
            "// SÜRÜM BİLGİSİ (dosyanın kendini nasıl tanıttığı)".into(),
            -2,
            String::new(),
        ));
        for (k, val) in &ver {
            lines.push((format!("    {k:<16} {val}"), -1, String::new()));
        }
    }
    // ---- bölümler (+ karmaşıklık)
    lines.push((String::new(), -1, String::new()));
    lines.push((
        "// BÖLÜMLER (sections) — karmaşıklık 7.2 üstü: sıkıştırılmış / şifreli".into(),
        -2,
        String::new(),
    ));
    for (n, rva, vs, rp, rs) in &pe.secs {
        let raw = bytes
            .get(*rp as usize..(*rp as usize).saturating_add(*rs as usize).min(bytes.len()))
            .unwrap_or(&[]);
        let ent = entropy(raw);
        let packer = PACKERS.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|x| x.1);
        let odd = !n.is_empty()
            && ![
                ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".tls", ".idata", ".edata", ".bss", ".CRT",
                ".gfids", ".00cfg", ".didat", "_RDATA", ".fptable", ".voltbl",
            ]
            .contains(&n.as_str());
        let note = if let Some(p) = packer {
            format!("{p} paketleyici / koruyucu bölümü.")
        } else if ent > 7.2 && raw.len() > 4096 {
            "Çok karmaşık veri: sıkıştırılmış ya da şifrelenmiş içerik (paketlenmiş kod olabilir).".into()
        } else if odd {
            "Alışılmadık bölüm adı: paketleyici / koruyucu izi olabilir.".into()
        } else {
            String::new()
        };
        lines.push((
            format!("    {n:<10} rva={rva:#010x}  bellek={vs:<10} disk={rs:<10} karmaşıklık={ent:.2}"),
            if note.is_empty() { -1 } else { 0 },
            note,
        ));
    }
    // ---- gömülü içerik
    let parts = carve(bytes);
    if !parts.is_empty() {
        v.facts.push(("Gömülü içerik".into(), format!("{} parça", parts.len())));
        lines.push((String::new(), -1, String::new()));
        lines.push((
            "// GÖMÜLÜ İÇERİK (dosyanın içine saklanmış; soldaki listede ayrı öğe olarak açılır)".into(),
            -2,
            String::new(),
        ));
        for c in &parts {
            let what = match c.ext {
                "jar" => "jar / zip arşivi".to_string(),
                "dll" => "Windows programı (DLL/exe)".to_string(),
                _ => format!("Java sınıfı  {}", c.cls.replace('/', ".")),
            };
            lines.push((
                format!("    {:#010x}  {:>10}  {what}", c.off, human_size(c.len as u64)),
                0,
                match c.ext {
                    "jar" => "DLL içine gömülü Java arşivi: DLL çalışınca oyuna yüklenebilir.".into(),
                    "class" => "DLL içine gömülü Java sınıfı: DLL çalışınca oyuna enjekte edilebilir.".into(),
                    _ => "DLL içine gömülü başka bir Windows programı.".into(),
                },
            ));
        }
    }
    // ---- Java / Minecraft bağlantıları
    // dikkat çekici olanlar (Minecraft adları, bellekten sınıf yükleme) önce ve işaretli; Java'nın genel adları sonra, işaretsiz
    let mut java_strs: Vec<(String, String, bool)> = strs
        .iter()
        .filter_map(|s| java_string_info(s).map(|(n, strong)| (s.clone(), n, strong)))
        .take(3000)
        .collect();
    java_strs.sort_by_key(|x| !x.2);
    if !java_exports.is_empty() || !java_strs.is_empty() {
        v.facts.push((
            "Java bağlantısı".into(),
            format!(
                "{} fonksiyon, {} Minecraft / yükleme adı",
                java_exports.len(),
                java_strs.iter().filter(|x| x.2).count()
            ),
        ));
        lines.push((String::new(), -1, String::new()));
        lines.push(("// JAVA / MINECRAFT BAĞLANTILARI".into(), -2, String::new()));
        for x in java_exports.iter().take(5000) {
            let (text, note) = if let Some((cls, m)) = decode_jni(x) {
                (
                    format!("    {x}   =>  {cls}.{m}()"),
                    format!("Java'daki {cls} sınıfının {m}() metodunun kodu bu dosyada çalışıyor."),
                )
            } else if x.starts_with("JNI_OnLoad") {
                (
                    format!("    {x}"),
                    "Java bu dosyayı yüklediği anda çalışan başlangıç fonksiyonu.".into(),
                )
            } else if x.as_str() == "Agent_OnAttach" {
                (
                    format!("    {x}"),
                    "Çalışan bir Java oyununa SONRADAN bağlanan Java ajanı (enjeksiyonla eklenebilir).".into(),
                )
            } else {
                (
                    format!("    {x}"),
                    "Java ajanı: oyun başlarken yüklenir ve Java kodunu değiştirebilir.".into(),
                )
            };
            lines.push((text, 0, note));
        }
        for (s, n, strong) in &java_strs {
            lines.push((
                format!("    {s}"),
                if *strong { 0 } else { -1 },
                if *strong { n.clone() } else { String::new() },
            ));
        }
    }
    // ---- içe aktarılanlar
    lines.push((String::new(), -1, String::new()));
    lines.push(("// İÇE AKTARILAN FONKSİYONLAR (imports)".into(), -2, String::new()));
    let mut last_dll = String::new();
    for (dll, f) in &pe.imps {
        if *dll != last_dll {
            lines.push((format!("  {dll}"), -3, String::new()));
            last_dll = dll.clone();
        }
        let risky = RISKY_API.iter().find(|(k, _)| k == f);
        lines.push((
            format!("      {f}"),
            if risky.is_some() { 0 } else { -1 },
            risky.map(|(_, e)| e.to_string()).unwrap_or_default(),
        ));
    }
    let other_exps: Vec<&String> = pe.exps.iter().filter(|x| !java_exports.contains(x)).collect();
    if !other_exps.is_empty() {
        lines.push((String::new(), -1, String::new()));
        lines.push(("// DIŞA AKTARILAN FONKSİYONLAR (exports)".into(), -2, String::new()));
        for x in other_exps.iter().take(5000) {
            lines.push((format!("    {x}"), -1, String::new()));
        }
    }
    // ---- metinler: önce dikkat çekenler
    let mut notable: Vec<(String, String)> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    for s in &strs {
        if java_strs.iter().any(|(j, ..)| j == s) {
            continue;
        }
        let term = cheat_term_note(s);
        if !term.is_empty() {
            notable.push((s.clone(), term));
        } else if let Some(n) = notable_string(s) {
            notable.push((s.clone(), n.into()));
        } else {
            rest.push(s.clone());
        }
    }
    if !notable.is_empty() {
        lines.push((String::new(), -1, String::new()));
        lines.push(("// DİKKAT ÇEKEN METİNLER".into(), -2, String::new()));
        for (s, n) in &notable {
            lines.push((format!("    {s}"), 0, n.clone()));
        }
    }
    lines.push((String::new(), -1, String::new()));
    lines.push(("// DİĞER METİNLER (strings)".into(), -2, String::new()));
    for s in rest {
        lines.push((format!("    {s}"), -1, String::new()));
    }
    v.role = if pe.is_dll {
        "Windows DLL'i: tek başına çalışmaz, başka bir programın (ör. Minecraft) içine yüklenir. En üstteki ÖZET, içe aktardığı fonksiyonlara göre ne yapabileceğini anlatır; hepsi bilgidir, karar değildir.".into()
    } else {
        "Windows programı (exe). En üstteki ÖZET, içe aktardığı fonksiyonlara göre ne yapabileceğini anlatır; hepsi bilgidir, karar değildir.".into()
    };
    for (no, (text, base, note)) in lines.into_iter().enumerate() {
        let low = text.to_lowercase();
        let ms: Vec<usize> = v
            .reasons
            .iter()
            .enumerate()
            .filter(|(_, m)| m.tokens.iter().any(|t| t.len() >= 5 && low.contains(t.as_str())))
            .map(|(i, _)| i)
            .collect();
        for &i in &ms {
            if reason_line[i].is_none() {
                reason_line[i] = Some(no);
            }
        }
        let sev = ms
            .iter()
            .map(|&i| v.reasons[i].sev)
            .max()
            .unwrap_or(if base >= 0 { base } else { -1 });
        let note = ms.first().map(|&i| short_label(&v.reasons[i].label)).unwrap_or(note);
        v.lines.push(VLine {
            link: -1,
            no,
            text,
            kind: match base {
                -2 => LKind::Comment,
                -3 => LKind::Header,
                _ => LKind::Code,
            },
            sev,
            marks: ms,
            note,
        });
    }
    v.reason_line = reason_line;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_from_details() {
        let t = tokens_of("çağrı/erişim: ClientPlayerInteractionManager.attackEntity [method_2918]");
        assert!(t.contains(&"method_2918".to_string()));
        assert!(t.contains(&"attackentity".to_string()));
        let t = tokens_of("'triggerbot' (kod içindeki metin)");
        assert!(t.contains(&"triggerbot".to_string()));
        let t = tokens_of("EntityHitResult (net/minecraft/class_3966) [sınıf referansı]");
        assert!(t.contains(&"class_3966".to_string()));
        assert!(t.contains(&"entityhitresult".to_string()));
        let d = "@Inject(cancellable) -> Entity.getTargetingMargin [method_5871]  (mixin metodu: getPickRadius; sonucu değiştiriyor)";
        assert_eq!(mixin_method(d).as_deref(), Some("getPickRadius"));
        assert!(tokens_of(d).contains(&"gettargetingmargin".to_string()));
    }

    #[test]
    fn pe_helpers() {
        assert_eq!(
            decode_jni("Java_ops_ec_base_Feature_onTick")
                .as_ref()
                .map(|(c, m)| (c.as_str(), m.as_str())),
            Some(("ops.ec.base.Feature", "onTick"))
        );
        assert_eq!(
            decode_jni("Java_a_b_1c_D_run__I")
                .as_ref()
                .map(|(c, m)| (c.as_str(), m.as_str())),
            Some(("a.b_c.D", "run"))
        );
        assert!(decode_jni("JNI_OnLoad").is_none());
        assert!(entropy(&[7u8; 1000]) < 0.01);
        let rnd: Vec<u8> = (0..65536u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        assert!(entropy(&rnd) > 7.5);
        assert!(java_string_note("net/minecraft/class_310").is_some());
        assert!(java_string_note("method_1551").is_some());
        assert!(java_string_note("method_").is_none());
        assert!(java_string_note("hello world").is_none());
        assert!(notable_string("https://example.com/x").is_some());
        // sürüm bilgisi: VS_VERSIONINFO String yapısı (uzunluk, değer uzunluğu, tür, anahtar, hizalama, değer)
        let mut b: Vec<u8> = vec![0u8; 10];
        let st = b.len();
        b.extend([0u8; 6]);
        b.extend("ProductName".encode_utf16().flat_map(|c| c.to_le_bytes()));
        b.extend([0, 0]);
        while (b.len() - st) % 4 != 0 {
            b.push(0);
        }
        b.extend("Prestige".encode_utf16().flat_map(|c| c.to_le_bytes()));
        b.extend([0, 0]);
        assert_eq!(version_info(&b), vec![("Ürün adı", "Prestige".to_string())]);
        let mk = |p: &str| Entry {
            rel: Vec::new(),
            rel_sev: -1,
            path: p.into(),
            chain: Vec::new(),
            name: p.into(),
            cls: String::new(),
            kind: EKind::Resource,
            size: 0,
            sev: -1,
            marks: Vec::new(),
        };
        assert_eq!(category(&mk("fabric.mod.json")).0, 4);
        assert_eq!(category(&mk("assets/x/icon.png")).0, 5);
        assert_eq!(category(&mk("x.bin")).0, 6);
        assert_eq!(
            category(&Entry {
                name: String::new(),
                ..mk("a.dll")
            })
            .0,
            0
        );
        assert_eq!(
            member_after("invokevirtual   Helper.foo(int) : void", "Helper").as_deref(),
            Some("foo()")
        );
        assert_eq!(
            member_after("getstatic  ModSettings.aimRange : float", "ModSettings").as_deref(),
            Some("aimRange")
        );
        assert_eq!(member_after("XHelper.foo()", "Helper"), None);
    }

    #[test]
    fn severity_order() {
        assert_eq!(sev_of("KESIN_HILE"), 3);
        assert_eq!(sev_of("YASAKLI_ISLEV"), 2);
        assert_eq!(sev_of("SUPHELI"), 1);
        assert_eq!(sev_of("BILGI"), 0);
    }

    #[test]
    fn junk_input_is_safe() {
        let i = Inspect::from_bytes("x.bin", vec![1, 2, 3], None);
        assert_eq!(i.entries.len(), 1);
        let v = i.view(0);
        assert!(!v.lines.is_empty());
        let i = Inspect::from_bytes("y.dll", b"MZ\0\0garbage".to_vec(), None);
        let v = i.view(0);
        assert!(!v.error.is_empty());
    }
}

#[cfg(test)]
mod tests2 {
    use super::*;

    #[test]
    fn carves_embedded_parts() {
        let class = include_bytes!("testdata/obf_Enc.class");
        let zip = include_bytes!("testdata/small.zip");
        let mut blob = b"MZ".to_vec();
        blob.extend(std::iter::repeat_n(0x90u8, 500));
        let c_off = blob.len();
        blob.extend_from_slice(class);
        blob.extend(std::iter::repeat_n(0u8, 77));
        let z_off = blob.len();
        blob.extend_from_slice(zip);
        blob.extend(b"tail-data");
        let parts = carve(&blob);
        assert!(
            parts
                .iter()
                .any(|p| p.ext == "class" && p.off == c_off && p.len == class.len() && p.cls == "obf/Enc"),
            "{parts:?}"
        );
        assert!(
            parts
                .iter()
                .any(|p| p.ext == "jar" && p.off == z_off && p.len == zip.len()),
            "{parts:?}"
        );
        // gömülü parça adından baytlar geri okunur
        let name = format!("@{:x}+{:x}.class", c_off, class.len());
        assert_eq!(entry_bytes(&blob, &name).as_deref(), Some(&class[..]));
        let jar = format!("@{:x}+{:x}.jar", z_off, zip.len());
        let inner = archive_at(&blob, &[jar]).unwrap();
        assert_eq!(entry_bytes(&inner, "a/Hello.txt").as_deref(), Some(&b"merhaba"[..]));
        // bozuk girdi
        assert!(carve(&[]).is_empty());
        assert!(carve(b"PK\x05\x06").is_empty());
        assert!(entry_bytes(&blob, "@ffffffff+10.class").is_none());
    }

    #[test]
    fn inspector_decrypts_in_jar() {
        let zip = include_bytes!("testdata/small.zip").to_vec();
        let ins = Inspect::from_bytes("t.jar", zip, None);
        let i = ins.entries.iter().position(|e| e.cls == "obf/Enc").unwrap();
        let v = ins.view(i);
        assert_eq!(v.lang, "bytecode");
        assert!(v.decoded >= 4, "{}", v.decoded);
        assert!(v.lines.iter().any(|l| l.text.contains("\u{2192} \"TriggerBot aktif\"")));
        // bilinen hile terimi geçen çözülmüş metin bilgi olarak işaretlenir (karar değil)
        assert!(v.lines.iter().any(|l| l.text.contains("\"KillAura\"") && l.sev == 0));
    }

    #[test]
    fn json_and_manifest() {
        let p = pretty_json(r#"{"a":[1,2,{}],"b":"x,{y}","c":{"d":true}}"#);
        assert_eq!(
            p,
            "{\n  \"a\": [\n    1,\n    2,\n    {}\n  ],\n  \"b\": \"x,{y}\",\n  \"c\": {\n    \"d\": true\n  }\n}"
        );
        assert_eq!(pretty_json("{{{{"), pretty_json("{{{{"));
        let (lang, role) = text_role(r#"{"schemaVersion":1,"id":"x"}"#);
        assert_eq!(lang, "json");
        assert!(role.contains("fabric.mod.json"));
        let (lang, _) = text_role("Manifest-Version: 1.0\nPremain-Class: a.B\n");
        assert_eq!(lang, "manifest");
        assert!(manifest_note("Premain-Class: a.B").contains("ajan"));
        assert_eq!(unix_date(0), "1970-01-01 00:00 UTC");
        assert_eq!(unix_date(1_788_258_266), "2026-09-01 10:24 UTC");
    }
}
