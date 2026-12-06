//! Kod İnceleme modeli (JD-GUI / Recaf benzeri pencere için veri).
//!
//! Bir jar / zip / exe / dll dosyasını açar, içindeki öğeleri listeler ve taramanın bulduğu
//! kanıtları (KESİN / YASAKLI / ŞÜPHELİ) ilgili sınıfa ve o sınıfın KOD SATIRLARINA bağlar.
//! Öğeler önem sırasına göre dizilir; her satır kendi kanıt rengini taşır. Arayüzden bağımsızdır.

use crate::concepts::{concept_tr, kind_plain};
use crate::disasm::{disassemble, mc_class_name, LKind};
use crate::jar::{Finding, ScanResult};
use crate::plain::finding_summary;
use crate::zipr::ZipReader;
use std::collections::BTreeMap;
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

fn entry_bytes(zip: &[u8], name: &str) -> Option<Vec<u8>> {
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
fn archive_at(top: &[u8], chain: &[String]) -> Option<Vec<u8>> {
    let mut cur: Vec<u8> = top.to_vec();
    for n in chain {
        cur = ungzip_if(entry_bytes(&cur, n)?);
    }
    Some(cur)
}

fn list_archive(data: &[u8], chain: &[String], depth: usize, out: &mut Vec<Entry>) {
    let mut zr = ZipReader::new();
    if !zr.open(data) {
        return;
    }
    let prefix: String = chain.iter().map(|c| format!("{c}!/")).collect();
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
        let data = self.data.clone();
        if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
            list_archive(&data, &[], 0, &mut self.entries);
        } else if data.starts_with(b"MZ") {
            self.is_pe = true;
            self.entries.push(Entry {
                path: self.name.clone(),
                chain: Vec::new(),
                name: String::new(),
                cls: String::new(),
                kind: EKind::Native,
                size: data.len() as u64,
                sev: -1,
                marks: Vec::new(),
            });
        } else if data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
            self.entries.push(Entry {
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
            if let Some(b) = archive_at(&data, &c) {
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
        let single = self.entries.len() == 1;
        let mut hidden_tried = false;
        for (chain, cls, m) in marks {
            let mut target: Option<usize> = None;
            if single {
                target = Some(0);
            } else if !cls.is_empty() {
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
        self.entries.sort_by(|a, b| {
            b.sev
                .cmp(&a.sev)
                .then(b.marks.len().cmp(&a.marks.len()))
                .then(a.path.cmp(&b.path))
        });
    }

    fn map_hidden_classes(&self, by_cls: &mut BTreeMap<(Vec<String>, String), usize>) {
        let mut cache: BTreeMap<Vec<String>, Option<Vec<u8>>> = BTreeMap::new();
        let mut tries = 0;
        for (i, e) in self.entries.iter().enumerate() {
            if e.kind != EKind::Resource || e.size > (2 << 20) || tries > 3000 {
                continue;
            }
            tries += 1;
            let arch = cache
                .entry(e.chain.clone())
                .or_insert_with(|| archive_at(&self.data, &e.chain))
                .clone();
            let Some(arch) = arch else { continue };
            if let Some(b) = entry_bytes(&arch, &e.name) {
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
            ..Default::default()
        };
        let Some(bytes) = self.bytes_of(e) else {
            v.error = "Öğe arşivden okunamadı.".into();
            v.reason_line = vec![None; v.reasons.len()];
            return v;
        };
        v.facts.push(("Boyut".into(), human_size(bytes.len() as u64)));
        if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
            class_view(&bytes, &mut v);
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

fn class_view(bytes: &[u8], v: &mut View) {
    let cl = disassemble(bytes);
    if !cl.error.is_empty() {
        v.error = cl.error.clone();
    }
    v.role = class_role(&cl);
    if !cl.name.is_empty() {
        v.facts.push(("Sınıf".into(), cl.name.replace('/', ".")));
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
        let sev = ms.iter().map(|&i| v.reasons[i].sev).max().unwrap_or(-1);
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
        v.lines.push(VLine {
            no,
            text: l.text.clone(),
            kind: l.kind,
            sev,
            marks: ms,
            note,
        });
    }
    v.reason_line = reason_line;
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
    v.role = "Gömülü arşiv (jar-in-jar): modun içine konmuş başka bir mod / kütüphane. İçindeki öğeler soldaki listede bu yolla başlar.".into();
    let classes = inner.iter().filter(|x| x.kind == EKind::Class).count();
    v.facts
        .push(("İçindeki öğe".into(), format!("{} ({} sınıf)", inner.len(), classes)));
    let mut sorted = inner.clone();
    sorted.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.name.cmp(&b.name)));
    for (no, x) in sorted.iter().take(5000).enumerate() {
        v.lines.push(VLine {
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

fn resource_view(bytes: &[u8], v: &mut View) {
    let text_like = bytes.iter().take(4096).filter(|&&b| b == 0 || (b < 9)).count() == 0;
    let mut reason_line: Vec<Option<usize>> = vec![None; v.reasons.len()];
    if text_like {
        v.role = "Metin dosyası (ayar, açıklama, kaynak).".into();
        for (no, l) in String::from_utf8_lossy(bytes).lines().take(20_000).enumerate() {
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
            let term = cheat_term_note(l);
            let base = if term.is_empty() { -1 } else { 0 };
            v.lines.push(VLine {
                no,
                text: l.chars().take(2000).collect(),
                kind: LKind::Code,
                sev: ms.iter().map(|&i| v.reasons[i].sev).max().unwrap_or(base),
                note: ms.first().map(|&i| short_label(&v.reasons[i].label)).unwrap_or(term),
                marks: ms,
            });
        }
    } else {
        v.role = "İkili (binary) veri: metin değil. İlk 4 KB onaltılık (hex) olarak gösteriliyor.".into();
        for (no, ch) in bytes.chunks(16).take(256).enumerate() {
            let hex: Vec<String> = ch.iter().map(|b| format!("{b:02x}")).collect();
            let asc: String = ch
                .iter()
                .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                .collect();
            v.lines.push(VLine {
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

fn pe_view(bytes: &[u8], v: &mut View) {
    let mut reason_line: Vec<Option<usize>> = vec![None; v.reasons.len()];
    let Some(pe) = parse_pe(bytes) else {
        v.error = "Windows programı başlığı okunamadı (bozuk ya da kasıtlı değiştirilmiş).".into();
        v.reason_line = reason_line;
        return;
    };
    v.role = if pe.is_dll {
        "Windows DLL'i: tek başına çalışmaz, başka bir programın (ör. Minecraft) içine yüklenir.".into()
    } else {
        "Windows programı (exe).".into()
    };
    v.facts.push((
        "Mimari".into(),
        format!("{} ({:#06x})", if pe.is64 { "64-bit" } else { "32-bit" }, pe.machine),
    ));
    v.facts
        .push(("Derleme zamanı".into(), format!("{} (unix)", pe.timestamp)));
    v.facts
        .push(("İçe aktarılan".into(), format!("{} fonksiyon", pe.imps.len())));
    let mut lines: Vec<(String, i8, String)> = Vec::new();
    lines.push(("// BÖLÜMLER (sections)".into(), -2, String::new()));
    for (n, rva, vs, _, rs) in &pe.secs {
        let odd = !n.is_empty()
            && ![
                ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".tls", ".idata", ".edata", ".bss", ".CRT",
            ]
            .contains(&n.as_str());
        lines.push((
            format!("    {n:<10} rva={rva:#010x}  bellek={vs:<10} disk={rs}"),
            if odd { 0 } else { -1 },
            if odd {
                "Alışılmadık bölüm adı: paketleyici/koruyucu (VMProtect, Themida vb.) izi olabilir.".into()
            } else {
                String::new()
            },
        ));
    }
    lines.push((String::new(), -1, String::new()));
    lines.push(("// İÇE AKTARILAN FONKSİYONLAR (imports)".into(), -2, String::new()));
    for (dll, f) in &pe.imps {
        let risky = RISKY_API.iter().find(|(k, _)| k == f);
        lines.push((
            format!("    {dll} ! {f}"),
            if risky.is_some() { 0 } else { -1 },
            risky.map(|(_, e)| e.to_string()).unwrap_or_default(),
        ));
    }
    if !pe.exps.is_empty() {
        lines.push((String::new(), -1, String::new()));
        lines.push(("// DIŞA AKTARILAN FONKSİYONLAR (exports)".into(), -2, String::new()));
        for x in pe.exps.iter().take(5000) {
            let java = x.starts_with("Java_") || x.starts_with("JNI_") || x == "Agent_OnLoad" || x == "Agent_OnAttach";
            lines.push((
                format!("    {x}"),
                if java { 0 } else { -1 },
                if java {
                    "Java'ya bağlanan yerel fonksiyon (Java kodu bu DLL'i çağırır).".into()
                } else {
                    String::new()
                },
            ));
        }
    }
    lines.push((String::new(), -1, String::new()));
    lines.push(("// İÇİNDEKİ METİNLER (strings)".into(), -2, String::new()));
    for s in strings_of(bytes, 6, 20_000) {
        let note = cheat_term_note(&s);
        let base = if note.is_empty() { -1 } else { 0 };
        lines.push((format!("    {s}"), base, note));
    }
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
            no,
            text,
            kind: if base == -2 { LKind::Comment } else { LKind::Code },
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
