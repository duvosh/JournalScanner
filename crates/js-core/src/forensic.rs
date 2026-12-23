//! Bütünlük ve iz analizi.
//!
//! Genel Tarama (Disk Taraması) içinde çalışanlar - `scan_integrity`:
//!   1. Kütüphane bütünlüğü: Minecraft / mod yükleyici kütüphaneleri ve oyun jar'ı sürüm
//!      dosyasındaki SHA1 ile; çıkarılmış native DLL'ler oyunun kendi native jar'larındaki
//!      orijinallerle karşılaştırılır.
//!   2. Java (JRE) bütünlüğü: başlatıcının Java'sının dosya listesi (SHA1), imza tutarlılığı,
//!      Java'ya eklenmiş DLL / jar, tüm Java programlarına ajan ekleyen ortam değişkenleri,
//!      başlatıcı profillerindeki -javaagent / -Xbootclasspath.
//!   5. Java çökme kayıtları (hs_err_pid*.log): çökme anında yüklü DLL'ler ve ajanlar.
//!   9. Adı değiştirilmiş Java süreçleri (JVM adından değil dışa aktarımından tanınır).
//!  10. Çekirdek sürücüleri: imzasız / kullanıcı klasöründen yüklenen sürücüler, test imzası
//!      modu, kullanıcı klasöründen kurulan sürücü hizmetleri.
//!
//! Journal Geçmişi içinde çalışanlar - `scan_traces`:
//!   3. Çalıştırma geçmişi: BAM, UserAssist, MUICache, Uyumluluk Yardımcısı, PCA, ShellBags,
//!      atlama listeleri. Dosya duruyorsa İÇERİĞİ taranır.
//!   4. İz silme: USN günlüğü silme / kapatma, olay günlüğü temizleme, Prefetch kapatma /
//!      temizleme, toplu silinen Prefetch / Son kullanılanlar / Minecraft logları. Kapatılmış
//!      hizmetler, boşaltılmış geçmiş, kendini silen program ve saat değişikliği: `wipe`.
//!
//! İlke: dosya ADI hiçbir zaman karar vermez. KESİN yalnızca içerik analizinden gelir;
//! kanıtlanmış bütünlük bozulması / iz silme ŞÜPHELİ, salt geçmiş kaydı BİLGİ'dir. Meşru
//! programların da üretebildiği durumlar (donanım araçlarının geçici sürücüleri, imzalı
//! başlatıcılar, eski sürüm kalıntıları ...) asla ŞÜPHELİ'ye yükseltilmez. Her bulgu kanıtıyla
//! (kaynak, zaman, yol, beklenen / bulunan değer) yazılır.

use crate::jar::verdict_by_rank;
use crate::json::*;
use crate::util::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone)]
pub struct FHit {
    pub id: String,
    pub group: String,
    pub title: String,
    pub path: String,
    pub when: String,
    pub t: f64,
    pub verdict: String,
    pub tag: char,
    pub rank: i32,
    pub reason: String,
    pub detail: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ForensicScan {
    pub ran: bool,
    pub kesin: i32,
    pub yasakli: i32,
    pub supheli: i32,
    pub info: i32,
    pub verdict: String,
    pub hits: Vec<FHit>,
    pub stats: StrList,
    pub notes: StrList,
    pub errors: StrList,
}

impl ForensicScan {
    pub fn rank(&self) -> i32 {
        self.hits.iter().map(|h| h.rank).max().unwrap_or(0)
    }
}

pub const G_LIB: &str = "Kütüphane bütünlüğü";
pub const G_JRE: &str = "Java (JRE) bütünlüğü";
pub const G_EXEC: &str = "Çalıştırma geçmişi";
pub const G_WIPE: &str = "İz silme";
pub const G_HSERR: &str = "Java çökme kaydı";
pub const G_PROC: &str = "Java süreçleri";
pub const G_DRV: &str = "Çekirdek sürücüleri";
pub const G_LINK: &str = "Minecraft'a bağlı programlar";

pub fn tag_of(rank: i32) -> (String, char) {
    match rank {
        r if r >= 3 => ("KESIN HILE".to_string(), 'k'),
        2 => ("YASAKLI ISLEV".to_string(), 'y'),
        1 => ("SUPHELI".to_string(), 's'),
        _ => ("BILGI".to_string(), 'i'),
    }
}

/// Bulgu toplayıcı (diğer tarama modülleri de kullanır).
#[derive(Default)]
pub struct Out {
    pub hits: Vec<FHit>,
    pub stats: StrList,
    pub notes: StrList,
    pub errors: StrList,
}

impl Out {
    pub fn add(&mut self, group: &str, rank: i32, title: &str, path: &str, t: f64, reason: &str, kanit: Vec<String>) {
        let rank = rank.clamp(0, 3);
        let (verdict, tag) = tag_of(rank);
        let mut d = vec![format!("[{}] {}", goster_buyuk(&verdict), title)];
        d.push(format!("  Bölüm    : {}", group));
        if !path.is_empty() {
            d.push(format!("  Yol      : {}", path));
        }
        if t > 0.0 {
            d.push(format!("  Zaman    : {}", fmt_dt(Some(t))));
        }
        d.push(format!("  Karar    : {}", reason));
        if !kanit.is_empty() {
            d.push("  Kanıt    :".to_string());
            for x in kanit {
                d.push(format!("    {}", x));
            }
        }
        self.hits.push(FHit {
            id: String::new(),
            group: group.to_string(),
            title: title.to_string(),
            path: path.to_string(),
            when: if t > 0.0 { fmt_dt(Some(t)) } else { String::new() },
            t,
            verdict,
            tag,
            rank,
            reason: reason.to_string(),
            detail: d,
        });
    }

    /// Sıralar, kimlik verir, sayar.
    pub fn finish(self, id_prefix: &str) -> ForensicScan {
        let mut s = ForensicScan {
            ran: true,
            stats: self.stats,
            notes: self.notes,
            errors: self.errors,
            ..Default::default()
        };
        let mut hits = self.hits;
        hits.sort_by(|a, b| {
            b.rank
                .cmp(&a.rank)
                .then(b.t.partial_cmp(&a.t).unwrap_or(std::cmp::Ordering::Equal))
        });
        for (i, h) in hits.iter_mut().enumerate() {
            h.id = format!("{}{}", id_prefix, i);
            match h.tag {
                'k' => s.kesin += 1,
                'y' => s.yasakli += 1,
                's' => s.supheli += 1,
                _ => s.info += 1,
            }
        }
        s.verdict = verdict_by_rank(hits.iter().map(|h| h.rank).max().unwrap_or(0));
        s.hits = hits;
        s
    }
}

// ---------------------------------------------------------------------------------------
// İçerik kontrolü (ad değil içerik karar verir)
// ---------------------------------------------------------------------------------------

/// Dosyanın içeriğini tam güçle tarar: jar / zip -> Mod Taraması motoru (hafızalı), DLL / EXE ->
/// yerel kod analizi (şifre çözme dahil). JournalScanner'ın kendi dosyaları atlanır.
/// Dönüş: (derece, özet, kanıt satırları).
pub type CcOut = Option<(i32, String, StrList)>;

/// İçerik kontrolü hafızası: aynı dosya (yol + boyut + zaman) bir oturumda bir kez taranır;
/// Genel Tarama, Journal, Prefetch ... aynı dosyaya tekrar tekrar bakmaz. Dosya değişirse
/// yeniden taranır (güç kaybı yok).
type CcMemo = HashMap<String, (u64, i64, CcOut)>;
static CC_MEMO: std::sync::LazyLock<std::sync::Mutex<CcMemo>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

pub fn content_check(path: &str) -> CcOut {
    let sz = file_size(path)?;
    let mt = (file_mtime(path).unwrap_or(0.0) * 1000.0) as i64;
    let key = py_lower(path);
    if let Ok(m) = CC_MEMO.lock() {
        if let Some((s, t, r)) = m.get(&key) {
            if *s == sz && *t == mt {
                return r.clone();
            }
        }
    }
    let r = content_check_uncached(path, sz);
    if let Ok(mut m) = CC_MEMO.lock() {
        if m.len() > 60_000 {
            m.clear();
        }
        m.insert(key, (sz, mt, r.clone()));
    }
    r
}

/// Çok dosyayı paralel tarar (sıra korunur). İş parçacıkları geniş yığınla açılır.
pub fn content_check_par(paths: &[String]) -> Vec<CcOut> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let n = paths.len();
    if n <= 1 {
        return paths.iter().map(|p| content_check(p)).collect();
    }
    let workers = (cpu_count() as usize).clamp(1, 4).min(n);
    let next = AtomicUsize::new(0);
    let slots: Vec<std::sync::Mutex<CcOut>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|sc| {
        for _ in 0..workers {
            let _ = std::thread::Builder::new()
                .stack_size(16 << 20)
                .spawn_scoped(sc, || loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    crate::load::background();
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| content_check(&paths[i])))
                        .unwrap_or(None);
                    if let Ok(mut s) = slots[i].lock() {
                        *s = r;
                    }
                });
        }
    });
    // Bir iş parçacığı açılamadıysa kalanlar burada sırayla taranır.
    let mut out = Vec::with_capacity(n);
    for (i, s) in slots.into_iter().enumerate() {
        let v = s.into_inner().unwrap_or(None);
        out.push(if v.is_none() && i >= next.load(Ordering::Relaxed) {
            content_check(&paths[i])
        } else {
            v
        });
    }
    out
}

fn content_check_uncached(path: &str, sz: u64) -> CcOut {
    if !(64..=(96u64 << 20)).contains(&sz) {
        return None;
    }
    let head = read_file(path, 512, 0)?;
    if head.starts_with(b"MZ") {
        let _permit = crate::load::permit(sz * 4);
        let data = read_file(path, -1, 0)?;
        if crate::selfid::is_own_component(&data) {
            return None;
        }
        let h = crate::native::native_assess(&data)?;
        if !h.proof && crate::native::trusted_signer(path).is_some() {
            return None;
        }
        return Some((h.rank, format!("yerel kod analizi: {}", h.label), h.rows));
    }
    let kind = crate::disk::sniff(&head);
    // Önüne veri eklenmiş / BOM'lu jar'lar da yakalansın: dosya sonunda zip dizini var mı?
    let zip_tail = || {
        let off = sz.saturating_sub(65_557);
        read_file(path, (sz - off) as i64, off as i64)
            .is_some_and(|t| memchr::memmem::find(&t, b"PK\x05\x06").is_some())
    };
    let findings = |r: &crate::jar::ScanResult| -> StrList {
        r.findings
            .iter()
            .take(6)
            .map(|f| format!("{} [{}]", f.label, crate::report::cat_tr(&f.category)))
            .collect()
    };
    if kind == "zip" || kind == "class" || zip_tail() {
        let r = crate::logs::scan_path_full(path);
        if r.rank >= 1 && r.verdict != "OKUNAMADI" {
            return Some((
                r.rank,
                format!("içerik taraması: {}", goster_buyuk(&r.verdict)),
                findings(&r),
            ));
        }
        return None;
    }
    if !kind.is_empty() {
        // Diğer arşivler (7z / RAR / gz / xz / bz2 / tar / cab ...): Genel Tarama motoru.
        let mut ds = crate::disk::DiskScanner::new(Vec::new(), None, None, 1, Vec::new());
        let d = ds.scan_paths(&[path.to_string()], "iz analizi");
        let best = d.results.iter().max_by_key(|r| r.rank)?;
        if best.rank >= 1 {
            return Some((
                best.rank,
                format!("arşiv içeriği taraması: {}", goster_buyuk(&best.verdict)),
                findings(best),
            ));
        }
    }
    None
}

pub fn push_content(ev: &mut StrList, what: &str, cev: StrList) {
    ev.push(format!("İçerik        : {}", what));
    ev.extend(cev.into_iter().map(|x| format!("  - {}", x)));
}

// ---------------------------------------------------------------------------------------
// Saf ayrıştırıcılar (Linux'ta da test edilir)
// ---------------------------------------------------------------------------------------

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

const KNOWN_FOLDERS: &[(&str, &str)] = &[
    ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "C:\\Windows\\System32"),
    ("{6D809377-6AF0-444B-8957-A3773F02200E}", "C:\\Program Files"),
    ("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", "C:\\Program Files (x86)"),
    ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "C:\\Windows"),
    ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", "C:\\Windows\\SysWOW64"),
];

/// UserAssist değeri: (yol, çalıştırma sayısı, son çalıştırma epoch).
pub fn parse_userassist(name_rot13: &str, data: &[u8]) -> Option<(String, u32, Option<f64>)> {
    let mut p = rot13(name_rot13);
    for (g, r) in KNOWN_FOLDERS {
        if p.len() >= g.len() && p.is_char_boundary(g.len()) && p[..g.len()].eq_ignore_ascii_case(g) {
            p = format!("{}{}", r, &p[g.len()..]);
        }
    }
    if data.len() < 68 {
        return None;
    }
    let count = rd32(&data[4..]);
    let ft = rd64(&data[60..]);
    Some((p, count, filetime_to_epoch(ft).filter(|t| *t > 946_684_800.0)))
}

#[derive(Debug, Default, Clone)]
pub struct HsErr {
    pub time: String,
    pub command_line: String,
    pub jvm_args: String,
    pub java_command: String,
    pub libs: StrList,
}

/// hs_err_pid*.log ayrıştırıcı.
pub fn parse_hs_err(text: &str) -> HsErr {
    let mut h = HsErr::default();
    let mut in_libs = false;
    for raw in text.lines() {
        let l = raw.trim_end();
        if let Some(x) = l.strip_prefix("Command Line:") {
            h.command_line = x.trim().to_string();
        } else if let Some(x) = l.strip_prefix("jvm_args:") {
            h.jvm_args = x.trim().to_string();
        } else if let Some(x) = l.strip_prefix("java_command:") {
            h.java_command = x.trim().to_string();
        } else if let Some(x) = l.strip_prefix("Time:") {
            if h.time.is_empty() {
                h.time = x.trim().to_string();
            }
        }
        if l.starts_with("Dynamic libraries:") {
            in_libs = true;
            continue;
        }
        if in_libs {
            if l.is_empty() {
                in_libs = false;
                continue;
            }
            // "0x00007ff6d4f80000 - 0x00007ff6d4f8e000 \tC:\path\javaw.exe"
            if let Some(k) = l.find(":\\") {
                let st = l[..k].rfind(char::is_whitespace).map(|i| i + 1).unwrap_or(0);
                h.libs.push(l[st..].trim().to_string());
            }
        }
    }
    h
}

/// Komut satırı / JVM argümanlarından ajan ve önyükleme yolları: (tür, yol).
pub fn agent_paths(args: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, kind) in [
        ("-javaagent:", "javaagent"),
        ("-agentpath:", "agentpath"),
        ("-Xbootclasspath/a:", "bootclasspath"),
        ("-Xbootclasspath/p:", "bootclasspath"),
        ("-Xbootclasspath:", "bootclasspath"),
    ] {
        let mut from = 0;
        while let Some(k) = args[from..].find(key) {
            let st = from + k + key.len();
            let rest = &args[st..];
            let (val, used) = if let Some(r) = rest.strip_prefix('"') {
                let e = r.find('"').unwrap_or(r.len());
                (r[..e].to_string(), (e + 2).min(rest.len()))
            } else {
                let e = rest.find([' ', '\t', '"', '\n', '\r']).unwrap_or(rest.len());
                (rest[..e].to_string(), e)
            };
            let val = if kind != "bootclasspath" {
                // "-javaagent:x.jar=opt" -> x.jar
                match val.find('=') {
                    Some(i) if i > 2 => val[..i].to_string(),
                    _ => val,
                }
            } else {
                val
            };
            for p in val.split(';') {
                let p = p.trim().trim_matches('"');
                if !p.is_empty() && !out.iter().any(|(_, q)| q == p) {
                    out.push((kind.to_string(), p.to_string()));
                }
            }
            from = (st + used).min(args.len());
        }
    }
    out
}

/// "grup:ad:sürüm[:sınıflandırıcı][@uzantı]" -> Maven yolu.
pub fn maven_path(name: &str) -> String {
    let (coord, ext) = match name.split_once('@') {
        Some((c, e)) => (c, e),
        None => (name, "jar"),
    };
    let p: Vec<&str> = coord.split(':').collect();
    if p.len() < 3 || p.iter().any(|x| x.is_empty()) {
        return String::new();
    }
    let g = p[0].replace('.', "/");
    let file = if p.len() >= 4 {
        format!("{}-{}-{}.{}", p[1], p[2], p[3], ext)
    } else {
        format!("{}-{}.{}", p[1], p[2], ext)
    };
    format!("{}/{}/{}/{}", g, p[1], p[2], file)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LibRef {
    pub name: String,
    pub path: String,
    pub sha1: String,
    pub size: i64,
    pub url_empty: bool,
    pub natives: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct VersionInfo {
    pub libs: Vec<LibRef>,
    /// Saf Mojang sürümü ise oyun jar'ının (sha1, boyut) değeri.
    pub client: Option<(String, i64)>,
    pub id: String,
}

fn is_sha1(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Sürüm JSON'undaki (Mojang / Fabric / Quilt / Forge / Prism) kütüphane özetleri ve
/// (saf Mojang sürümü ise) oyun jar'ının özeti.
pub fn parse_version_json(text: &str) -> VersionInfo {
    let mut vi = VersionInfo::default();
    let Some(root) = json_parse(text) else {
        return vi;
    };
    vi.id = jstr(root.get("id"));
    let mut push = |name: &str, a: &JVal, natives: bool| {
        let sha = jstr(a.get("sha1"));
        if !is_sha1(&sha) {
            return;
        }
        let mut path = jstr(a.get("path"));
        if path.is_empty() {
            path = maven_path(name);
        }
        if path.is_empty() || path.contains("..") {
            return;
        }
        let size = a.get("size").map(|v| v.i).unwrap_or(-1);
        let url_empty = a.get("url").is_some_and(|u| u.is_str() && u.s.is_empty());
        vi.libs.push(LibRef {
            name: name.to_string(),
            path,
            sha1: py_lower(&sha),
            size,
            url_empty,
            natives,
        });
    };
    let mut libs: Vec<&JVal> = Vec::new();
    if let Some(l) = root.get("libraries") {
        libs.extend(l.arr.iter().map(|x| &**x));
    }
    if let Some(m) = root.get("mainJar") {
        libs.push(m);
    }
    for lib in libs {
        let name = jstr(lib.get("name"));
        if let Some(d) = lib.get("downloads") {
            if let Some(a) = d.get("artifact") {
                push(&name, a, name.contains(":natives-"));
            }
            if let Some(c) = d.get("classifiers") {
                for (k, v) in &c.obj {
                    if k.starts_with("natives-windows") {
                        push(&format!("{}:{}", name, k), v, true);
                    }
                }
            }
        } else if lib.get("sha1").is_some() {
            push(&name, lib, false);
        }
    }
    let vanilla = root.get("inheritsFrom").is_none()
        && jstr(root.get("mainClass")) == "net.minecraft.client.main.Main"
        && root.get("downloads").and_then(|d| d.get("client")).is_some();
    if vanilla {
        vi.client = root
            .get("downloads")
            .and_then(|d| d.get("client"))
            .map(|c| (py_lower(&jstr(c.get("sha1"))), c.get("size").map(|v| v.i).unwrap_or(-1)))
            .filter(|(s, _)| is_sha1(s));
    }
    vi
}

/// Mojang çalışma zamanı (JRE) dosya listesi: "bin/java.exe /#// <sha1> <zaman>".
pub fn parse_runtime_manifest(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for l in text.lines() {
        let Some((p, rest)) = l.split_once(" /#// ") else {
            continue;
        };
        let sha = rest.split_whitespace().next().unwrap_or("");
        if is_sha1(sha) {
            out.push((p.trim().replace('/', "\\"), py_lower(sha)));
        }
    }
    out
}

/// ShellBag öğesinden klasör adı (uzun ad tercih edilir).
pub fn shellbag_name(item: &[u8]) -> Option<String> {
    if item.len() < 4 {
        return None;
    }
    let ty = item[2];
    if ty == 0x2F {
        let s: String = item[3..].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
        return if s.len() >= 2 && s.as_bytes()[1] == b':' {
            Some(s)
        } else {
            None
        };
    }
    if ty & 0x70 != 0x30 {
        return None;
    }
    // uzantı bloğu 0xBEEF0004 içindeki UTF-16 uzun ad
    if let Some(k) = memchr::memmem::find(item, &[0x04, 0x00, 0xEF, 0xBE]) {
        let blk = &item[k.saturating_sub(4)..];
        let mut i = 0x12;
        while i + 4 < blk.len() {
            let mut s = Vec::new();
            let mut j = i;
            while j + 1 < blk.len() {
                let c = u16::from_le_bytes([blk[j], blk[j + 1]]);
                if c == 0 {
                    break;
                }
                s.push(c);
                j += 2;
            }
            let t = String::from_utf16_lossy(&s);
            if t.chars().count() > 1 && !t.contains('\u{FFFD}') && t.chars().all(|c| !c.is_control()) {
                return Some(t);
            }
            i += 2;
        }
    }
    if item.len() > 14 {
        let s: String = item[14..].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
        if !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            return Some(s);
        }
    }
    None
}

/// Atlama listesi (AutomaticDestinations / CustomDestinations) içindeki kısayolların hedefleri.
pub fn jumplist_targets(data: &[u8]) -> StrList {
    const HDR: [u8; 8] = [0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0x00];
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(k) = memchr::memmem::find(&data[from..], &HDR) {
        let st = from + k;
        let t = crate::journal::lnk_target_path(&data[st..]);
        if t.len() > 3 && t.as_bytes().get(1) == Some(&b':') && !out.contains(&t) {
            out.push(t);
        }
        from = st + 8;
        if out.len() >= 500 {
            break;
        }
    }
    out
}

/// PCA (Windows 11) PcaAppLaunchDic.txt: "yol|tarih".
pub fn parse_pca(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (p, t) = l.split_once('|')?;
            let p = p.trim().trim_start_matches('\u{feff}');
            if p.len() > 3 && p.as_bytes().get(1) == Some(&b':') {
                Some((p.to_string(), t.trim().to_string()))
            } else {
                None
            }
        })
        .collect()
}

/// "2026-12-16 12:00:00(.fff)" / "2026-12-16T12:00:00Z" -> epoch (UTC).
pub fn iso_epoch(s: &str) -> Option<f64> {
    let b = s.trim().as_bytes();
    if b.len() < 19 {
        return None;
    }
    let n = |a: usize, l: usize| -> Option<i64> { std::str::from_utf8(&b[a..a + l]).ok()?.parse().ok() };
    let (y, mo, d, h, mi, se) = (n(0, 4)?, n(5, 2)?, n(8, 2)?, n(11, 2)?, n(14, 2)?, n(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((days * 86400 + h * 3600 + mi * 60 + se) as f64)
}

/// Verilen pencere (saniye) içindeki en büyük olay yoğunluğu.
pub fn max_burst(times: &[f64], window: f64) -> usize {
    let mut t: Vec<f64> = times.to_vec();
    t.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut best = 0;
    let mut j = 0;
    for i in 0..t.len() {
        while t[i] - t[j] > window {
            j += 1;
        }
        best = best.max(i - j + 1);
    }
    best
}

fn pe_header(path: &str) -> Option<(Bytes, usize, usize)> {
    let h = read_file(path, 4096, 0)?;
    if h.len() < 0x40 || !h.starts_with(b"MZ") {
        return None;
    }
    let pe = rd32(&h[0x3c..]) as usize;
    if pe + 0x108 > h.len() || &h[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let opt = pe + 24;
    let magic = u16::from_le_bytes([h[opt], h[opt + 1]]);
    let dd = opt + if magic == 0x20b { 0x70 } else { 0x60 };
    Some((h, pe, dd))
}

/// PE dosyasının dışa aktarma dizini (yalnızca başlık ve dizin okunur).
pub fn pe_export_blob(path: &str) -> Option<Bytes> {
    let (h, pe, dd) = pe_header(path)?;
    let nsec = u16::from_le_bytes([h[pe + 6], h[pe + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([h[pe + 20], h[pe + 21]]) as usize;
    let rva = rd32(&h[dd..]) as usize;
    let size = (rd32(&h[dd + 4..]) as usize).min(8 << 20);
    if rva == 0 || size == 0 {
        return None;
    }
    let st = pe + 24 + opt_sz;
    for i in 0..nsec {
        let s = st + i * 40;
        if s + 40 > h.len() {
            break;
        }
        let va = rd32(&h[s + 12..]) as usize;
        let vs = (rd32(&h[s + 8..]) as usize).max(rd32(&h[s + 16..]) as usize);
        let raw = rd32(&h[s + 20..]) as usize;
        if rva >= va && rva < va + vs {
            return read_file(path, size as i64, (raw + rva - va) as i64);
        }
    }
    None
}

/// PE dosyasında gömülü Authenticode imzası var mı (güvenlik dizini).
pub fn pe_has_embedded_sig(path: &str) -> bool {
    let Some((h, _, dd)) = pe_header(path) else {
        return false;
    };
    let sec = dd + 4 * 8;
    sec + 8 <= h.len() && rd32(&h[sec..]) != 0 && rd32(&h[sec + 4..]) != 0
}

/// Sürüm kaynağındaki OriginalFilename (dosyanın İÇİNDEN okunur, diskteki addan bağımsız).
pub fn pe_original_filename(data: &[u8]) -> Option<String> {
    crate::native::pe_version_value(data, "OriginalFilename")
}

pub fn utf16_or_utf8(b: &[u8]) -> String {
    let bom = b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE;
    if bom || (b.len() > 3 && b[1] == 0 && b[3] == 0) {
        let s = if bom { &b[2..] } else { b };
        let w: Vec<u16> = s.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return String::from_utf16_lossy(&w);
    }
    let s = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    String::from_utf8_lossy(s).into_owned()
}

pub fn win_dir() -> String {
    let w = env("SystemRoot");
    if w.is_empty() {
        "C:\\Windows".to_string()
    } else {
        w
    }
}

pub fn is_sys_path(p: &str) -> bool {
    let l = py_lower(p);
    l.starts_with(&py_lower(&win_dir())) && !l.contains("\\temp\\")
}

pub fn user_drop_path(p: &str) -> bool {
    let l = py_lower(p);
    [
        "\\users\\",
        "\\temp\\",
        "\\downloads\\",
        "\\desktop\\",
        "\\appdata\\",
        "\\$recycle.bin\\",
    ]
    .iter()
    .any(|x| l.contains(x))
}

pub fn user_home() -> String {
    let h = env("USERPROFILE");
    if h.is_empty() {
        home_dir()
    } else {
        h
    }
}

pub fn walk_files(root: &str, depth: i32, budget: &mut i32, skip: &dyn Fn(&str) -> bool, out: &mut Vec<DirEntry>) {
    if depth < 0 || *budget <= 0 {
        return;
    }
    let mut ents = Vec::new();
    if !list_dir(root, &mut ents) {
        return;
    }
    for e in ents {
        *budget -= 1;
        if *budget <= 0 {
            return;
        }
        if e.is_dir {
            if e.reparse || e.is_link || skip(&py_lower(&e.name)) {
                continue;
            }
            walk_files(&e.path, depth - 1, budget, skip, out);
        } else if e.is_file {
            out.push(e);
        }
    }
}

fn sha1_file(p: &str) -> Option<String> {
    read_file(p, -1, 0).map(|d| sha1_hex(&d))
}

fn zip_ok(p: &str) -> bool {
    read_file(p, -1, 0).is_some_and(|d| crate::zipr::ZipReader::new().open(&d))
}

pub fn when_txt(t: f64) -> String {
    if t > 0.0 {
        fmt_dt(Some(t))
    } else {
        "zaman yok".to_string()
    }
}

fn by_time_desc<T>(v: &mut [(f64, T)]) {
    v.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
}

// ---------------------------------------------------------------------------------------
// 1) Kütüphane bütünlüğü
// ---------------------------------------------------------------------------------------

struct Want {
    disp: String,
    shas: BTreeSet<String>,
    size: i64,
    srcs: BTreeSet<String>,
    name: String,
    url_empty: bool,
}

fn libs_root_of(json_path: &str) -> Option<String> {
    let mut d = path_dirname(json_path);
    for _ in 0..5 {
        let l = path_join(&d, "libraries");
        if is_dir(&l) {
            return Some(l);
        }
        let nd = path_dirname(&d);
        if nd == d {
            break;
        }
        d = nd;
    }
    None
}

fn check_libraries(o: &mut Out, roots: &[String], stop: &dyn Fn() -> bool) {
    let skip = |n: &str| {
        matches!(
            n,
            "assets"
                | "libraries"
                | "saves"
                | "resourcepacks"
                | "shaderpacks"
                | "screenshots"
                | "mods"
                | "config"
                | "logs"
                | "crash-reports"
                | "runtime"
                | "natives"
                | "cache"
                | "caches"
                | "backups"
                | ".git"
                | "jre"
                | "replay_recordings"
                | "texturepacks"
                | "node_modules"
        )
    };
    let mut jsons: Vec<String> = Vec::new();
    for r in roots {
        let mut budget = 40000;
        let mut files = Vec::new();
        walk_files(r, 6, &mut budget, &skip, &mut files);
        for f in files {
            if f.size > 64 && f.size < (4 << 20) && ends(&py_lower(&f.name), ".json") && !jsons.contains(&f.path) {
                jsons.push(f.path);
            }
        }
    }
    let mut want: BTreeMap<String, Want> = BTreeMap::new();
    let mut lib_roots: BTreeSet<String> = BTreeSet::new();
    for j in &jsons {
        if stop() {
            return;
        }
        let Some(b) = read_file(j, -1, 0) else { continue };
        if memchr::memmem::find(&b, b"\"sha1\"").is_none() {
            continue;
        }
        let vi = parse_version_json(&String::from_utf8_lossy(&b));
        if let Some((sha, size)) = &vi.client {
            // versions/<id>/<id>.json -> versions/<id>/<id>.jar
            let stem_path = &j[..j.len() - 5];
            if !vi.id.is_empty() && path_basename(stem_path) == vi.id {
                let jar = format!("{}.jar", stem_path);
                if is_file(&jar) {
                    let e = want.entry(path_norm(&jar)).or_insert(Want {
                        disp: jar.clone(),
                        shas: BTreeSet::new(),
                        size: *size,
                        srcs: BTreeSet::new(),
                        name: format!("Minecraft {} oyun jar'ı", vi.id),
                        url_empty: false,
                    });
                    e.shas.insert(sha.clone());
                    e.srcs.insert(j.clone());
                }
            }
        }
        if vi.libs.is_empty() {
            continue;
        }
        let Some(lr) = libs_root_of(j) else { continue };
        lib_roots.insert(lr.clone());
        for l in vi.libs {
            let p = path_join(&lr, &l.path.replace('/', "\\"));
            let e = want.entry(path_norm(&p)).or_insert(Want {
                disp: p.clone(),
                shas: BTreeSet::new(),
                size: l.size,
                srcs: BTreeSet::new(),
                name: l.name.clone(),
                url_empty: l.url_empty,
            });
            e.shas.insert(l.sha1);
            e.srcs.insert(j.clone());
            e.url_empty &= l.url_empty;
        }
    }
    let mut checked = 0;
    let mut bad = 0;
    for w in want.values() {
        if stop() {
            break;
        }
        let p = &w.disp;
        if !is_file(p) {
            continue;
        }
        checked += 1;
        let Some(got) = sha1_file(p) else { continue };
        if w.shas.contains(&got) {
            continue;
        }
        bad += 1;
        let real_size = file_size(p).unwrap_or(0);
        let t = file_mtime(p).unwrap_or(0.0);
        let mut ev = vec![
            format!("Kütüphane     : {}", w.name),
            format!(
                "Beklenen SHA1 : {}",
                w.shas.iter().cloned().collect::<Vec<_>>().join(" veya ")
            ),
            format!("Bulunan SHA1  : {}", got),
            format!(
                "Boyut         : beklenen {} bayt, bulunan {} bayt",
                if w.size >= 0 { w.size.to_string() } else { "?".into() },
                real_size
            ),
            format!("Değişme zamanı: {}", when_txt(t)),
        ];
        for s in w.srcs.iter().take(4) {
            ev.push(format!("Sürüm dosyası : {}", s));
        }
        let base = path_basename(p);
        // Yalnızca beklenenden KÜÇÜK ve açılamayan jar "yarım indirilmiş" sayılır.
        let partial = ends(&py_lower(p), ".jar") && w.size > 0 && (real_size as i64) < w.size && !zip_ok(p);
        match content_check(p) {
            Some((rank, what, cev)) => {
                push_content(&mut ev, &what, cev);
                o.add(
                    G_LIB,
                    rank.max(1),
                    &format!("Değiştirilmiş oyun dosyası: {}", base),
                    p,
                    t,
                    "orijinal dosya değil (SHA1 tutmuyor) ve içeriğinde hile / şüpheli kod var",
                    ev,
                );
            }
            None if partial => o.add(
                G_LIB,
                0,
                &format!("Yarım inmiş kütüphane: {}", base),
                p,
                t,
                "dosya beklenenden küçük ve açılamıyor (indirme yarım kalmış); içerikte hile bulunmadı",
                ev,
            ),
            None if w.url_empty => o.add(
                G_LIB,
                0,
                &format!("Yerelde üretilmiş kütüphane farklı: {}", base),
                p,
                t,
                "başlatıcının yerelde ürettiği dosya (ör. Forge kurulumu) kayıtlı özetle tutmuyor; kurulum yeniden yapılmış olabilir",
                ev,
            ),
            None => o.add(
                G_LIB,
                1,
                &format!("Değiştirilmiş oyun dosyası: {}", base),
                p,
                t,
                "dosya Mojang / mod yükleyicisinin yayınladığı orijinal dosya DEĞİL (SHA1 tutmuyor): oyunun kendi dosyası değiştirilmiş",
                ev,
            ),
        }
    }
    // Çıkarılmış native DLL'ler: orijinal native jar'larındaki DLL özetleri
    let mut orig: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut all_orig: BTreeSet<String> = BTreeSet::new();
    let mut njars = 0;
    for lr in &lib_roots {
        let mut budget = 60000;
        let mut files = Vec::new();
        for sub in ["org\\lwjgl", "net\\java", "com\\mojang"] {
            walk_files(&path_join(lr, sub), 6, &mut budget, &|_| false, &mut files);
        }
        for f in files {
            let low = py_lower(&f.name);
            if !ends(&low, ".jar") || !low.contains("natives-windows") || f.size > (64 << 20) {
                continue;
            }
            let Some(d) = read_file(&f.path, -1, 0) else { continue };
            let mut z = crate::zipr::ZipReader::new();
            if !z.open(&d) {
                continue;
            }
            njars += 1;
            for e in z.entries() {
                if !ends(&py_lower(&e.name), ".dll") {
                    continue;
                }
                let mut b = Vec::new();
                if z.read(e, &mut b, None, None, 64 << 20) {
                    let h = sha1_hex(&b);
                    all_orig.insert(h.clone());
                    orig.entry(py_lower(&path_basename(&e.name.replace('/', "\\"))))
                        .or_default()
                        .insert(h);
                }
            }
        }
    }
    let mut nat_dirs: StrList = Vec::new();
    for r in roots {
        let mut budget = 30000;
        let mut files = Vec::new();
        walk_files(
            r,
            5,
            &mut budget,
            &|n| {
                matches!(
                    n,
                    "assets" | "saves" | "mods" | "libraries" | "resourcepacks" | "runtime" | "jre"
                )
            },
            &mut files,
        );
        for f in files {
            if ends(&py_lower(&f.name), ".dll") {
                let d = path_dirname(&f.path);
                if !nat_dirs.contains(&d) {
                    nat_dirs.push(d);
                }
            }
        }
    }
    let tmp = env("TEMP");
    if !tmp.is_empty() {
        let mut ents = Vec::new();
        if list_dir(&tmp, &mut ents) {
            for e in ents.iter().filter(|e| e.is_dir && starts(&py_lower(&e.name), "lwjgl")) {
                let mut budget = 4000;
                let mut files = Vec::new();
                walk_files(&e.path, 3, &mut budget, &|_| false, &mut files);
                for f in files {
                    let d = path_dirname(&f.path);
                    if !nat_dirs.contains(&d) {
                        nat_dirs.push(d);
                    }
                }
            }
        }
    }
    let mut ndll = 0;
    for d in &nat_dirs {
        if stop() {
            break;
        }
        let mut ents = Vec::new();
        if !list_dir(d, &mut ents) {
            continue;
        }
        let dlls: Vec<&DirEntry> = ents
            .iter()
            .filter(|e| e.is_file && ends(&py_lower(&e.name), ".dll") && e.size <= (64 << 20))
            .collect();
        let shas: Vec<String> = dlls.iter().map(|e| sha1_file(&e.path).unwrap_or_default()).collect();
        // Bu klasör doğrulanmış bir çıkarım mı: en az 2 DLL oyunun native jar'larıyla birebir aynı.
        let verified = shas.iter().filter(|s| all_orig.contains(*s)).count();
        for (e, got) in dlls.iter().zip(shas.iter()) {
            ndll += 1;
            let known = orig.get(&py_lower(&e.name));
            let mismatch = verified >= 2 && known.is_some_and(|s| !s.contains(got));
            let cc = content_check(&e.path);
            if !mismatch && cc.is_none() {
                continue;
            }
            let mut ev = vec![format!("Dosya SHA1    : {}", got)];
            if mismatch {
                ev.push(format!(
                    "Klasör        : aynı klasördeki {} DLL oyunun native jar'larıyla birebir aynı; bu dosya DEĞİL",
                    verified
                ));
                if let Some(s) = known {
                    ev.push(format!(
                        "Orijinaller   : {}",
                        s.iter().cloned().collect::<Vec<_>>().join(", ")
                    ));
                }
            }
            match cc {
                Some((rank, what, cev)) => {
                    push_content(&mut ev, &what, cev);
                    o.add(
                        G_LIB,
                        rank.max(if mismatch { 1 } else { 0 }),
                        &format!("Oyunun native DLL'i: {}", e.name),
                        &e.path,
                        e.mtime,
                        "oyunun yüklediği native DLL'in içeriği hile / şüpheli",
                        ev,
                    );
                }
                None => o.add(
                    G_LIB,
                    1,
                    &format!("Değiştirilmiş native DLL: {}", e.name),
                    &e.path,
                    e.mtime,
                    "oyunun orijinal native DLL'i başka bir dosyayla değiştirilmiş (klasördeki diğer DLL'ler orijinal)",
                    ev,
                ),
            }
        }
    }
    o.stats.push(format!(
        "Kütüphane bütünlüğü: {} sürüm dosyası, {} kütüphane / oyun jar'ı SHA1 ile karşılaştırıldı ({} farklı); {} native jar, {} çıkarılmış DLL",
        jsons.len(),
        checked,
        bad,
        njars,
        ndll
    ));
}

// ---------------------------------------------------------------------------------------
// 2) Java (JRE) bütünlüğü
// ---------------------------------------------------------------------------------------

fn java_homes(roots: &[String]) -> StrList {
    let mut homes: StrList = Vec::new();
    let mut add = |h: String| {
        let ok = is_file(&path_join_all(&[&h, "bin", "server", "jvm.dll"]))
            || is_file(&path_join_all(&[&h, "bin", "client", "jvm.dll"]));
        if ok && !homes.iter().any(|x| path_norm(x) == path_norm(&h)) {
            homes.push(h);
        }
    };
    #[cfg(windows)]
    for p in crate::procs::list_processes() {
        if !p.path.is_empty() {
            let bin = path_dirname(&p.path);
            if py_lower(&path_basename(&bin)) == "bin" {
                add(path_dirname(&bin));
            }
        }
    }
    let jh = env("JAVA_HOME");
    if !jh.is_empty() {
        add(jh);
    }
    let mut search: StrList = roots.to_vec();
    for pf in [env("ProgramFiles"), env("ProgramFiles(x86)")] {
        if pf.is_empty() {
            continue;
        }
        for v in [
            "Java",
            "Eclipse Adoptium",
            "Microsoft",
            "Zulu",
            "BellSoft",
            "Amazon Corretto",
            "Semeru",
            "AdoptOpenJDK",
        ] {
            search.push(path_join(&pf, v));
        }
    }
    for s in search {
        let mut budget = 30000;
        let mut files = Vec::new();
        walk_files(
            &s,
            7,
            &mut budget,
            &|n| {
                matches!(
                    n,
                    "assets"
                        | "saves"
                        | "mods"
                        | "libraries"
                        | "resourcepacks"
                        | "shaderpacks"
                        | "screenshots"
                        | "logs"
                )
            },
            &mut files,
        );
        for f in files {
            if py_lower(&f.name) == "jvm.dll" {
                let bin = path_dirname(&path_dirname(&f.path));
                add(path_dirname(&bin));
            }
        }
    }
    homes
}

/// Java'ya eklenmiş / değiştirilmiş dosya: içerik varsa içerik derecesi, yoksa yapısal derece
/// (yapısal derece < 0 ise içerik temizken hiç yazılmaz).
fn jre_file_hit(o: &mut Out, title: &str, p: &str, mut ev: StrList, struct_rank: i32, reason_struct: &str) {
    let t = file_mtime(p).unwrap_or(0.0);
    match content_check(p) {
        Some((r, what, cev)) => {
            push_content(&mut ev, &what, cev);
            o.add(
                G_JRE,
                r.max(struct_rank),
                title,
                p,
                t,
                "Java dosyası değiştirilmiş / eklenmiş ve içeriği hile / şüpheli",
                ev,
            );
        }
        None if struct_rank >= 0 => o.add(G_JRE, struct_rank, title, p, t, reason_struct, ev),
        None => {}
    }
}

fn check_jre(o: &mut Out, roots: &[String], homes: &[String], stop: &dyn Fn() -> bool) {
    #[cfg(windows)]
    let mut sc = js_native::winutil::SigCache::new();
    let mut manifest_checked = 0;
    for h in homes {
        if stop() {
            break;
        }
        // Mojang çalışma zamanı dosya listesi: <home>.sha1
        let man = format!("{}.sha1", h.trim_end_matches(['\\', '/']));
        let listed: Vec<(String, String)> = read_file(&man, -1, 0)
            .map(|b| parse_runtime_manifest(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        if !listed.is_empty() {
            manifest_checked += 1;
            let man_t = file_mtime(&man).unwrap_or(0.0);
            let listed_set: BTreeSet<String> = listed.iter().map(|(p, _)| py_lower(p)).collect();
            for (rel, sha) in &listed {
                let p = path_join(h, rel);
                if !is_file(&p) {
                    continue;
                }
                let Some(got) = sha1_file(&p) else { continue };
                if &got != sha {
                    let ev = vec![
                        format!("Java          : {}", h),
                        format!("Dosya listesi : {}", man),
                        format!("Beklenen SHA1 : {}", sha),
                        format!("Bulunan SHA1  : {}", got),
                        format!("Değişme zamanı: {}", when_txt(file_mtime(&p).unwrap_or(0.0))),
                    ];
                    jre_file_hit(
                        o,
                        &format!("Değiştirilmiş Java dosyası: {}", rel),
                        &p,
                        ev,
                        1,
                        "başlatıcının Java'sındaki dosya orijinal değil (SHA1 tutmuyor)",
                    );
                }
            }
            // Listede olmayan çalıştırılabilir dosyalar (Java kurulduktan SONRA eklenmiş)
            let mut budget = 20000;
            let mut files = Vec::new();
            walk_files(h, 4, &mut budget, &|_| false, &mut files);
            for f in files {
                let low = py_lower(&f.name);
                if !(ends(&low, ".dll") || ends(&low, ".exe") || ends(&low, ".jar")) {
                    continue;
                }
                let rel =
                    py_lower(f.path.get(h.len()..).unwrap_or("").trim_start_matches(['\\', '/'])).replace('/', "\\");
                if listed_set.contains(&rel) {
                    continue;
                }
                let added_later = man_t > 0.0 && f.mtime > man_t + 3600.0;
                let ev = vec![
                    format!("Java          : {}", h),
                    format!("Dosya listesi : {} (bu dosya listede YOK)", man),
                    format!("Liste zamanı  : {}", when_txt(man_t)),
                    format!("Dosya zamanı  : {}", when_txt(f.mtime)),
                ];
                jre_file_hit(
                    o,
                    &format!("Java'ya eklenmiş dosya: {}", f.name),
                    &f.path,
                    ev,
                    if added_later { 1 } else { -1 },
                    "başlatıcının Java'sına kurulumdan SONRA program / kütüphane eklenmiş (orijinal listede yok)",
                );
            }
            continue;
        }
        // Dosya listesi olmayan Java: imza tutarlılığı (yalnızca imzasız + sonradan değişmiş dosya)
        #[cfg(windows)]
        {
            let bin = path_join(h, "bin");
            let mut files = Vec::new();
            let mut budget = 4000;
            walk_files(&bin, 1, &mut budget, &|_| false, &mut files);
            let mut sig: Vec<(DirEntry, bool, String)> = Vec::new();
            for f in files {
                let low = py_lower(&f.name);
                if ends(&low, ".dll") || ends(&low, ".exe") {
                    let s = sc.verify_cached(&f.path);
                    sig.push((f, s.valid, s.signer));
                }
            }
            let mut count: HashMap<String, usize> = HashMap::new();
            for (_, v, s) in &sig {
                if *v && !s.is_empty() {
                    *count.entry(s.clone()).or_insert(0) += 1;
                }
            }
            if let Some((maj, n)) = count.into_iter().max_by_key(|(_, n)| *n) {
                if sig.len() >= 5 && n * 10 >= sig.len() * 8 {
                    let max_signed = sig.iter().filter(|x| x.1).map(|x| x.0.mtime).fold(0.0, f64::max);
                    for (f, valid, _) in &sig {
                        if *valid {
                            continue;
                        }
                        let later = f.mtime > max_signed + 86400.0;
                        let ev = vec![
                            format!("Java          : {}", h),
                            format!("Diğer dosyalar: {} / {} dosya '{}' imzalı", n, sig.len(), maj),
                            "Bu dosya      : İMZASIZ".to_string(),
                            format!("İmzalı dosyaların en yeni zamanı: {}", when_txt(max_signed)),
                            format!("Bu dosyanın zamanı             : {}", when_txt(f.mtime)),
                        ];
                        jre_file_hit(
                            o,
                            &format!("İmzası bozulmuş Java dosyası: {}", f.name),
                            &f.path,
                            ev,
                            if later { 1 } else { -1 },
                            "Java'nın geri kalanı imzalıyken bu dosya imzasız ve kurulumdan sonra değiştirilmiş",
                        );
                    }
                }
            }
        }
        // lib altına eklenmiş jar'lar (JDK 9+)
        let modules = path_join_all(&[h, "lib", "modules"]);
        if let Some(mt) = file_mtime(&modules) {
            let mut ents = Vec::new();
            if list_dir(&path_join(h, "lib"), &mut ents) {
                for e in ents {
                    let low = py_lower(&e.name);
                    if e.is_file && ends(&low, ".jar") && low != "jrt-fs.jar" {
                        let later = e.mtime > mt + 86400.0;
                        let ev = vec![
                            format!("Java          : {}", h),
                            format!("Java kurulumu : {}", when_txt(mt)),
                            format!("Jar zamanı    : {}", when_txt(e.mtime)),
                        ];
                        jre_file_hit(
                            o,
                            &format!("Java'nın lib klasöründe jar: {}", e.name),
                            &e.path,
                            ev,
                            if later { 0 } else { -1 },
                            "Java'nın lib klasörüne kurulumdan sonra jar eklenmiş (içerik temiz)",
                        );
                    }
                }
            }
        }
    }
    // Tüm Java programlarına seçenek ekleyen ortam değişkenleri
    let mut envs: Vec<(String, String)> = Vec::new();
    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        for (root, path, label) in [
            (HKEY_CURRENT_USER, "Environment", "kullanıcı"),
            (
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                "sistem",
            ),
        ] {
            for (k, v) in crate::devices::reg_values(root, path) {
                let ku = k.to_uppercase();
                if ku == "JAVA_TOOL_OPTIONS" || ku == "_JAVA_OPTIONS" || ku == "JDK_JAVA_OPTIONS" {
                    envs.push((format!("{} ({} ortam değişkeni)", k, label), reg_sz(&v.data)));
                }
            }
        }
    }
    for v in ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"] {
        let x = env(v);
        if !x.is_empty() && !envs.iter().any(|(_, y)| y == &x) {
            envs.push((format!("{} (şu anki ortam)", v), x));
        }
    }
    for (name, val) in envs {
        let ag = agent_paths(&val);
        let mut ev = vec![format!("{} = {}", name, uslice(&val, 300))];
        let mut rank = 0;
        let mut reason = if ag.is_empty() {
            "Java seçenek değişkeni tanımlı (ajan / önyükleme yolu içermiyor)".to_string()
        } else {
            "her Java programına (Minecraft dahil) ajan / önyükleme yolu ekleniyor; ajan içeriği temiz".to_string()
        };
        for (kind, p) in &ag {
            match content_check(p) {
                Some((r, what, cev)) => {
                    rank = rank.max(r);
                    ev.push(format!("{} {} -> {}", kind, p, what));
                    ev.extend(cev.into_iter().map(|x| format!("  - {}", x)));
                    reason = "her Java programına (Minecraft dahil) içeriği hile / şüpheli olan ajan ekleniyor".into();
                }
                None if !is_file(p) && !is_dir(p) => {
                    rank = rank.max(1);
                    ev.push(format!("{} {} -> dosya YOK", kind, p));
                    reason = "her Java programına ajan ekleniyor ama ajan dosyası silinmiş (Java bu haliyle açılmaz: tarama öncesi silinmiş)".into();
                }
                None => ev.push(format!("{} {} -> içerik temiz", kind, p)),
            }
        }
        o.add(
            G_JRE,
            rank,
            "Tüm Java programlarına seçenek ekleyen ortam değişkeni",
            "",
            0.0,
            &reason,
            ev,
        );
    }
    // Başlatıcı profillerindeki JVM argümanları
    for r in roots {
        let mut budget = 20000;
        let mut files = Vec::new();
        walk_files(
            r,
            4,
            &mut budget,
            &|n| {
                matches!(
                    n,
                    "assets"
                        | "libraries"
                        | "saves"
                        | "mods"
                        | "versions"
                        | "resourcepacks"
                        | "runtime"
                        | "logs"
                        | "meta"
                )
            },
            &mut files,
        );
        for f in files {
            let low = py_lower(&f.name);
            let cfgish = low.starts_with("launcher_profiles")
                || low == "instance.cfg"
                || low == "minecraftinstance.json"
                || low == "launcher_settings.json";
            if !cfgish || f.size > (2 << 20) {
                continue;
            }
            let Some(b) = read_file(&f.path, -1, 0) else { continue };
            let text = String::from_utf8_lossy(&b).replace("\\\\", "\\");
            for (kind, p) in agent_paths(&text) {
                let mut ev = vec![
                    format!("Profil dosyası: {}", f.path),
                    format!("Argüman       : -{} {}", kind, p),
                ];
                let (rank, reason) = match content_check(&p) {
                    Some((rk, what, cev)) => {
                        push_content(&mut ev, &what, cev);
                        (
                            rk,
                            "başlatıcı profili oyuna ajan yüklüyor ve ajanın içeriği hile / şüpheli",
                        )
                    }
                    None if is_file(&p) => (
                        0,
                        "başlatıcı profili oyuna ajan / önyükleme yolu ekliyor (içerik temiz)",
                    ),
                    None => (0, "başlatıcı profili oyuna ajan ekliyor ama dosya artık yok"),
                };
                o.add(
                    G_JRE,
                    rank,
                    &format!("Başlatıcı profilinde {}", kind),
                    &p,
                    f.mtime,
                    reason,
                    ev,
                );
            }
        }
    }
    o.stats.push(format!(
        "Java bütünlüğü: {} Java kurulumu ({} tanesi başlatıcının dosya listesiyle SHA1 doğrulandı)",
        homes.len(),
        manifest_checked
    ));
}

#[cfg_attr(not(windows), allow(dead_code))]
fn reg_sz(d: &[u8]) -> String {
    let w: Vec<u16> = d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    String::from_utf16_lossy(&w).trim_end_matches('\0').to_string()
}

// ---------------------------------------------------------------------------------------
// 5) Java çökme kayıtları
// ---------------------------------------------------------------------------------------

fn check_hs_err(o: &mut Out, roots: &[String], homes: &[String]) {
    let home = user_home();
    let mut dirs: StrList = roots.to_vec();
    dirs.push(home.clone());
    for n in ["Desktop", "Downloads", "Documents", "Masaüstü"] {
        dirs.push(path_join(&home, n));
    }
    let tmp = env("TEMP");
    if !tmp.is_empty() {
        dirs.push(tmp);
    }
    let mut found: Vec<DirEntry> = Vec::new();
    for d in dirs {
        let mut budget = 30000;
        let mut files = Vec::new();
        walk_files(
            &d,
            5,
            &mut budget,
            &|n| {
                matches!(
                    n,
                    "assets"
                        | "libraries"
                        | "saves"
                        | "mods"
                        | "resourcepacks"
                        | "shaderpacks"
                        | "screenshots"
                        | "node_modules"
                        | ".git"
                        | "appdata"
                )
            },
            &mut files,
        );
        for f in files {
            let low = py_lower(&f.name);
            if (starts(&low, "hs_err_pid") || starts(&low, "replay_pid"))
                && ends(&low, ".log")
                && !found.iter().any(|x| x.path == f.path)
            {
                found.push(f);
            }
        }
    }
    let homes_low: Vec<String> = homes.iter().map(|h| py_lower(h)).collect();
    let mut n_mc = 0;
    for f in &found {
        let Some(b) = read_file(&f.path, 8 << 20, 0) else {
            continue;
        };
        let h = parse_hs_err(&String::from_utf8_lossy(&b));
        let args = format!("{} {}", h.jvm_args, h.command_line);
        let lw = h.libs.iter().any(|l| py_lower(l).contains("lwjgl"));
        let mc = lw
            || args.contains("net.minecraft")
            || h.java_command.contains("net.minecraft")
            || h.java_command.contains("net.fabricmc");
        if !mc {
            continue;
        }
        n_mc += 1;
        let mut ev = vec![
            format!("Çökme kaydı   : {}", f.path),
            format!(
                "Çökme zamanı  : {}",
                if h.time.is_empty() {
                    when_txt(f.mtime)
                } else {
                    h.time.clone()
                }
            ),
        ];
        if !h.java_command.is_empty() {
            ev.push(format!("Ana sınıf     : {}", uslice(&h.java_command, 200)));
        }
        let mut rank = -1;
        let mut reasons: StrList = Vec::new();
        for (kind, p) in agent_paths(&args) {
            match content_check(&p) {
                Some((r, what, cev)) => {
                    rank = rank.max(r);
                    ev.push(format!("{} {} -> {}", kind, p, what));
                    ev.extend(cev.into_iter().map(|x| format!("  - {}", x)));
                    reasons.push("çökme anında oyunda içeriği hile / şüpheli Java ajanı yüklüymüş".into());
                }
                None => {
                    rank = rank.max(0);
                    ev.push(format!(
                        "{} {} -> {}",
                        kind,
                        p,
                        if is_file(&p) {
                            "içerik temiz"
                        } else {
                            "dosya artık YOK"
                        }
                    ));
                }
            }
        }
        let mut gone: StrList = Vec::new();
        for l in &h.libs {
            let low = py_lower(l);
            if is_sys_path(l) || homes_low.iter().any(|x| low.starts_with(x.as_str())) {
                continue;
            }
            if !is_file(l) {
                gone.push(l.clone());
                continue;
            }
            if let Some((r, what, cev)) = content_check(l) {
                rank = rank.max(r);
                ev.push(format!("Yüklü DLL     : {} -> {}", l, what));
                ev.extend(cev.into_iter().map(|x| format!("  - {}", x)));
                reasons.push("çökme anında oyuna içeriği hile / şüpheli DLL yüklüymüş".into());
            }
        }
        if !gone.is_empty() {
            rank = rank.max(0);
            ev.push(format!(
                "Çökme anında oyunda yüklü olup artık diskte OLMAYAN {} DLL (geçici native klasörleri normalde silinir):",
                gone.len()
            ));
            for g in gone.iter().take(30) {
                ev.push(format!("  - {}", g));
            }
        }
        if rank < 0 {
            continue;
        }
        let reason = if reasons.is_empty() {
            "çökme kaydında oyuna eklenmiş ajan / artık olmayan DLL var (içerik kanıtı yok)".to_string()
        } else {
            reasons.join("; ")
        };
        o.add(
            G_HSERR,
            rank,
            &format!("Java çökme kaydı: {}", f.name),
            &f.path,
            f.mtime,
            &reason,
            ev,
        );
    }
    o.stats.push(format!(
        "Java çökme kayıtları: {} kayıt bulundu, {} tanesi Minecraft",
        found.len(),
        n_mc
    ));
}

// ---------------------------------------------------------------------------------------
// Windows'a özgü toplayıcılar
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
pub mod win {
    use super::*;
    use crate::devices::{reg_subkeys, reg_values, wide_z, KEY_FLAGS};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME};
    use windows::Win32::System::Registry::*;

    pub fn key_time(root: HKEY, path: &str) -> Option<f64> {
        let wp = wide_z(path);
        let mut k = HKEY::default();
        // SAFETY: wp NUL sonlu; k geçerli çıktı işaretçisi.
        if unsafe { RegOpenKeyExW(root, PCWSTR(wp.as_ptr()), None, KEY_FLAGS, &mut k) } != ERROR_SUCCESS {
            return None;
        }
        let mut ft = FILETIME::default();
        // SAFETY: k açık anahtar; ft geçerli çıktı.
        let r = unsafe {
            RegQueryInfoKeyW(
                k,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&mut ft),
            )
        };
        // SAFETY: k açık bir anahtardır ve bir kez kapatılır.
        let _ = unsafe { RegCloseKey(k) };
        if r != ERROR_SUCCESS {
            return None;
        }
        filetime_to_epoch(((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64)
    }

    pub fn dos_devices() -> Vec<(String, String)> {
        use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
        let mut out = Vec::new();
        for c in b'A'..=b'Z' {
            let d = format!("{}:", c as char);
            let wd = wide_z(&d);
            let mut buf = [0u16; 1024];
            // SAFETY: wd NUL sonlu; buf yazılabilir.
            let n = unsafe { QueryDosDeviceW(PCWSTR(wd.as_ptr()), Some(&mut buf)) };
            if n > 0 {
                let e = buf.iter().position(|&x| x == 0).unwrap_or(n as usize);
                out.push((py_lower(&narrow(&buf[..e])), d));
            }
        }
        out
    }

    pub fn nt_to_dos(map: &[(String, String)], p: &str) -> String {
        let l = py_lower(p);
        for (dev, drv) in map {
            if !dev.is_empty()
                && l.starts_with(dev.as_str())
                && l.as_bytes().get(dev.len()) == Some(&b'\\')
                && p.is_char_boundary(dev.len())
            {
                return format!("{}{}", drv, &p[dev.len()..]);
            }
        }
        p.to_string()
    }

    /// (yol, kaynak, zaman, ek bilgi) - BAM tüm kullanıcıları kapsar.
    pub fn exec_history(map: &[(String, String)]) -> Vec<(String, String, f64, String)> {
        let mut out = Vec::new();
        let now = now_epoch();
        for base in [
            "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
            "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
            "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings",
        ] {
            for sid in reg_subkeys(HKEY_LOCAL_MACHINE, base) {
                for (name, v) in reg_values(HKEY_LOCAL_MACHINE, &format!("{}\\{}", base, sid)) {
                    if !name.starts_with('\\') || v.data.len() < 8 {
                        continue;
                    }
                    let t = crate::devices::ft_dt(rd64(&v.data), now).unwrap_or(0.0);
                    out.push((
                        nt_to_dos(map, &name),
                        "BAM".to_string(),
                        t,
                        format!("kullanıcı {}", sid),
                    ));
                }
            }
        }
        let ua = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
        for g in reg_subkeys(HKEY_CURRENT_USER, ua) {
            for (name, v) in reg_values(HKEY_CURRENT_USER, &format!("{}\\{}\\Count", ua, g)) {
                if let Some((p, n, t)) = parse_userassist(&name, &v.data) {
                    if p.len() > 3 && p.as_bytes().get(1) == Some(&b':') {
                        out.push((
                            p,
                            "UserAssist".to_string(),
                            t.unwrap_or(0.0),
                            format!("{} kez açılmış", n),
                        ));
                    }
                }
            }
        }
        for (name, _) in reg_values(
            HKEY_CURRENT_USER,
            "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        ) {
            if let Some(p) = name
                .strip_suffix(".FriendlyAppName")
                .or_else(|| name.strip_suffix(".ApplicationCompany"))
            {
                if p.as_bytes().get(1) == Some(&b':') {
                    out.push((p.to_string(), "MUICache".to_string(), 0.0, String::new()));
                }
            }
        }
        for (name, _) in reg_values(
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
        ) {
            if name.as_bytes().get(1) == Some(&b':') {
                out.push((name, "Uyumluluk Yardımcısı".to_string(), 0.0, String::new()));
            }
        }
        let win = win_dir();
        for f in ["PcaAppLaunchDic.txt", "PcaGeneralDb0.txt", "PcaGeneralDb1.txt"] {
            let p = path_join_all(&[&win, "appcompat", "pca", f]);
            let Some(b) = read_file(&p, -1, 0) else { continue };
            let text = utf16_or_utf8(&b);
            if f.starts_with("PcaApp") {
                for (path, t) in parse_pca(&text) {
                    out.push((path, "PCA".to_string(), iso_epoch(&t).unwrap_or(0.0), String::new()));
                }
            } else {
                for l in text.lines() {
                    let t = iso_epoch(l.split('|').next().unwrap_or("")).unwrap_or(0.0);
                    for part in l.split('|') {
                        let part = part.trim();
                        let pl = py_lower(part);
                        if part.as_bytes().get(1) == Some(&b':') && (pl.ends_with(".exe") || pl.ends_with(".jar")) {
                            out.push((part.to_string(), "PCA".to_string(), t, String::new()));
                        }
                    }
                }
            }
        }
        let ad = env("APPDATA");
        for sub in [
            "Microsoft\\Windows\\Recent\\AutomaticDestinations",
            "Microsoft\\Windows\\Recent\\CustomDestinations",
        ] {
            let mut ents = Vec::new();
            if !list_dir(&path_join(&ad, sub), &mut ents) {
                continue;
            }
            for e in ents {
                if !e.is_file || e.size > (16 << 20) {
                    continue;
                }
                let Some(b) = read_file(&e.path, -1, 0) else { continue };
                for t in jumplist_targets(&b) {
                    out.push((t, "Atlama listesi".to_string(), e.mtime, String::new()));
                }
            }
        }
        out
    }

    /// Gezginde açılmış klasörler (ShellBags): (yol, zaman)
    pub fn shellbags() -> Vec<(String, f64)> {
        let base = "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU";
        let mut out = Vec::new();
        let mut stack: Vec<(String, String, i32)> = vec![(base.to_string(), String::new(), 0)];
        let mut n = 0;
        while let Some((key, prefix, depth)) = stack.pop() {
            n += 1;
            if n > 20000 {
                break;
            }
            if depth > 16 {
                continue;
            }
            for (name, v) in reg_values(HKEY_CURRENT_USER, &key) {
                if name.is_empty() || !name.bytes().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let path = match shellbag_name(&v.data) {
                    Some(s) if prefix.is_empty() => s,
                    Some(s) if prefix.ends_with('\\') => format!("{}{}", prefix, s),
                    Some(s) => format!("{}\\{}", prefix, s),
                    None => prefix.clone(),
                };
                let sub = format!("{}\\{}", key, name);
                if path.len() > 3 && path.as_bytes().get(1) == Some(&b':') {
                    out.push((path.clone(), key_time(HKEY_CURRENT_USER, &sub).unwrap_or(0.0)));
                }
                stack.push((sub, path, depth + 1));
            }
        }
        out
    }

    pub fn os_install_time() -> Option<f64> {
        let v = reg_values(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
        v.get("InstallDate")
            .filter(|x| x.data.len() >= 4)
            .map(|x| rd32(&x.data) as f64)
    }

    pub fn boot_time() -> f64 {
        // SAFETY: yan etkisiz sorgu.
        let ms = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() };
        now_epoch() - ms as f64 / 1000.0
    }

    pub fn prefetch_state() -> (Option<u32>, Option<u32>) {
        let v = reg_values(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
        );
        let en = v
            .get("EnablePrefetcher")
            .filter(|x| x.data.len() >= 4)
            .map(|x| rd32(&x.data));
        let sm = reg_values(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\SysMain")
            .get("Start")
            .filter(|x| x.data.len() >= 4)
            .map(|x| rd32(&x.data));
        (en, sm)
    }

    pub fn start_options() -> String {
        reg_values(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control")
            .get("SystemStartOptions")
            .map(|x| reg_sz(&x.data))
            .unwrap_or_default()
    }

    pub fn loaded_drivers(map: &[(String, String)]) -> StrList {
        use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
        let mut bases = vec![std::ptr::null_mut::<core::ffi::c_void>(); 4096];
        let mut need = 0u32;
        let bytes = std::mem::size_of_val(bases.as_slice()) as u32;
        // SAFETY: bases yazılabilir; boyut bayt olarak verilir.
        if unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), bytes, &mut need) }.is_err() {
            return Vec::new();
        }
        let n = (need as usize / std::mem::size_of::<*mut core::ffi::c_void>()).min(bases.len());
        let win = win_dir();
        let mut out = Vec::new();
        for &b in bases.iter().take(n) {
            if b.is_null() {
                continue;
            }
            let mut buf = [0u16; 1024];
            // SAFETY: b yalnızca sürücü kimliği olarak kullanılır; buf yazılabilir.
            let l = unsafe { GetDeviceDriverFileNameW(b, &mut buf) };
            if l == 0 {
                continue;
            }
            let p = narrow(&buf[..(l as usize).min(buf.len())]);
            let low = py_lower(&p);
            let p = if low.starts_with("\\systemroot\\") {
                path_join(&win, p.get(12..).unwrap_or(""))
            } else if low.starts_with("\\??\\") {
                p.get(4..).unwrap_or("").to_string()
            } else if low.starts_with("system32\\") {
                path_join(&win, &p)
            } else if low.starts_with("\\windows\\") {
                format!("{}{}", win.get(..2).unwrap_or("C:"), p)
            } else {
                nt_to_dos(map, &p)
            };
            out.push(p);
        }
        out
    }

    pub fn proc_modules(pid: u32) -> StrList {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::*;
        let mut out = Vec::new();
        // SAFETY: yalnızca anlık görüntü alınır.
        let Ok(s) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }) else {
            return out;
        };
        let mut me = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: s geçerli anlık görüntü; me boyutu ayarlı.
        let mut ok = unsafe { Module32FirstW(s, &mut me) }.is_ok();
        while ok {
            let e = me.szExePath.iter().position(|&c| c == 0).unwrap_or(me.szExePath.len());
            out.push(narrow(&me.szExePath[..e]));
            // SAFETY: yukarıdakiyle aynı.
            ok = unsafe { Module32NextW(s, &mut me) }.is_ok();
        }
        // SAFETY: s açık bir tutamaçtır.
        let _ = unsafe { CloseHandle(s) };
        out
    }

    /// Hedef süreç (`target`) üzerinde tutamaç açmış BAŞKA süreçler: (sahip PID, erişim hakları).
    /// Yalnızca `mask` haklarından (bellek okuma / yazma / iş parçacığı oluşturma) en az biri olanlar.
    /// Sistem tutamaç tablosundan (SystemExtendedHandleInformation) okunur; çekirdek nesne adresi
    /// gizliyse (yetki yok) her aday tutamaç kopyalanıp hedef PID'e eşitliği sorulur.
    /// `None`: tablo alınamadı.
    pub fn handle_holders(target: u32, mask: u32) -> Option<Vec<(u32, u32)>> {
        use windows::Win32::Foundation::{CloseHandle, DuplicateHandle, DUPLICATE_HANDLE_OPTIONS, HANDLE};
        use windows::Win32::System::Threading::{
            GetCurrentProcess, GetCurrentProcessId, GetProcessId, OpenProcess, PROCESS_DUP_HANDLE,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Ent {
            object: usize,
            pid: usize,
            handle: usize,
            access: u32,
            bt: u16,
            type_idx: u16,
            attr: u32,
            res: u32,
        }
        let qsi = js_native::winutil::init_nt().qsi?;
        // SAFETY: basit sorgu.
        let me = unsafe { GetCurrentProcessId() } as usize;
        // SAFETY: yalnızca sorgu hakkıyla açılır; aşağıda kapatılır.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, target) }.ok()?;
        let mut buf: Vec<u8> = vec![0u8; 8 << 20];
        let mut need = 0u32;
        let mut st: i32 = -1;
        for _ in 0..8 {
            // SAFETY: buf yazılabilir ve uzunluğu doğru bildiriliyor.
            st = unsafe {
                qsi(
                    0x40,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    buf.len() as u32,
                    &mut need,
                )
            };
            if st == 0xC000_0004u32 as i32 {
                let nl = (need as usize + (4 << 20)).max(buf.len() * 2);
                if nl > (768 << 20) {
                    break;
                }
                buf.resize(nl, 0);
                continue;
            }
            break;
        }
        let esz = std::mem::size_of::<Ent>();
        let res = (|| {
            if st < 0 || buf.len() < 16 {
                return None;
            }
            let count = usize::from_le_bytes(buf[..8].try_into().ok()?);
            let cnt = count.min((buf.len() - 16) / esz);
            // SAFETY: 16 + i * esz + esz <= buf.len() (cnt sınırlandı); hizasız okuma.
            let at =
                |i: usize| -> Ent { unsafe { std::ptr::read_unaligned(buf.as_ptr().add(16 + i * esz) as *const Ent) } };
            let mine = (0..cnt).map(at).find(|e| e.pid == me && e.handle == h.0 as usize)?;
            let mut out: Vec<(u32, u32)> = Vec::new();
            let mut srcs: HashMap<usize, Option<HANDLE>> = HashMap::new();
            for i in 0..cnt {
                let e = at(i);
                if e.type_idx != mine.type_idx
                    || e.pid == me
                    || e.pid == target as usize
                    || e.pid <= 4
                    || e.access & mask == 0
                {
                    continue;
                }
                let same = if mine.object != 0 {
                    e.object == mine.object
                } else {
                    let src = *srcs.entry(e.pid).or_insert_with(|| {
                        // SAFETY: yalnızca tutamaç kopyalama hakkı.
                        unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, e.pid as u32) }.ok()
                    });
                    let Some(src) = src else { continue };
                    let mut dup = HANDLE::default();
                    // SAFETY: süreç tutamacı yalnızca sorgu hakkıyla kopyalanır (bloklamaz), sonra kapatılır.
                    let ok = unsafe {
                        DuplicateHandle(
                            src,
                            HANDLE(e.handle as *mut core::ffi::c_void),
                            GetCurrentProcess(),
                            &mut dup,
                            PROCESS_QUERY_LIMITED_INFORMATION.0,
                            false,
                            DUPLICATE_HANDLE_OPTIONS(0),
                        )
                    }
                    .is_ok();
                    // SAFETY: dup geçerli bir süreç tutamacı.
                    let same = ok && !dup.is_invalid() && unsafe { GetProcessId(dup) } == target;
                    if ok && !dup.is_invalid() {
                        // SAFETY: kopyalanan tutamaç bize ait.
                        let _ = unsafe { CloseHandle(dup) };
                    }
                    same
                };
                if same {
                    match out.iter_mut().find(|(p, _)| *p as usize == e.pid) {
                        Some(x) => x.1 |= e.access,
                        None => out.push((e.pid as u32, e.access)),
                    }
                }
            }
            for hp in srcs.into_values().flatten() {
                // SAFETY: OpenProcess ile açıldı.
                let _ = unsafe { CloseHandle(hp) };
            }
            Some(out)
        })();
        // SAFETY: OpenProcess ile açıldı.
        let _ = unsafe { CloseHandle(h) };
        res
    }

    pub fn event_time(root: &crate::events::XNode) -> f64 {
        root.child("System")
            .and_then(|s| s.child("TimeCreated"))
            .map(|x| x.attr("SystemTime"))
            .and_then(|s| iso_epoch(&s))
            .unwrap_or(0.0)
    }

    pub fn walk_xml<'a>(n: &'a crate::events::XNode, out: &mut Vec<&'a crate::events::XNode>) {
        for k in &n.kids {
            out.push(k);
            walk_xml(k, out);
        }
    }
}

// ---------------------------------------------------------------------------------------
// 3) Çalıştırma geçmişi
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
fn check_exec_history(o: &mut Out, stop: &dyn Fn() -> bool) {
    let map = win::dos_devices();
    let recs = win::exec_history(&map);
    let mut by: BTreeMap<String, (String, BTreeSet<String>, f64, StrList)> = BTreeMap::new();
    for (p, src, t, extra) in recs {
        let e = by
            .entry(py_lower(&p))
            .or_insert((p.clone(), BTreeSet::new(), 0.0, Vec::new()));
        e.1.insert(src);
        if t > e.2 {
            e.2 = t;
        }
        if !extra.is_empty() && !e.3.contains(&extra) {
            e.3.push(extra);
        }
    }
    let cutoff = now_epoch() - 30.0 * 86400.0;
    let mut gone: Vec<(f64, String)> = Vec::new();
    let mut scanned = 0;
    // Mevcut dosyalar önce paralel taranır (sonuçlar hafızaya alınır).
    let existing: Vec<String> = by
        .values()
        .filter(|(p, ..)| !is_sys_path(p) && is_file(p))
        .map(|(p, ..)| p.clone())
        .collect();
    if !stop() {
        content_check_par(&existing);
    }
    for (p, srcs, t, extra) in by.values() {
        if stop() {
            break;
        }
        if is_sys_path(p) {
            continue;
        }
        let src = srcs.iter().cloned().collect::<Vec<_>>().join(" + ");
        if is_file(p) {
            scanned += 1;
            if let Some((rank, what, cev)) = content_check(p) {
                let mut ev = vec![
                    format!("Kayıt         : {}", src),
                    format!("Son çalıştırma: {}", when_txt(*t)),
                ];
                for x in extra {
                    ev.push(format!("Ek            : {}", x));
                }
                push_content(&mut ev, &what, cev);
                o.add(
                    G_EXEC,
                    rank,
                    &format!("Çalıştırılmış: {}", path_basename(p)),
                    p,
                    *t,
                    "bu bilgisayarda çalıştırılmış / açılmış dosyanın İÇERİĞİ hile / şüpheli",
                    ev,
                );
            }
        } else {
            let low = py_lower(p);
            let exe_like = [
                ".exe", ".jar", ".dll", ".bat", ".cmd", ".ps1", ".zip", ".rar", ".7z", ".msi", ".ahk",
            ]
            .iter()
            .any(|e| low.ends_with(e));
            if exe_like && (*t == 0.0 || *t >= cutoff) {
                gone.push((*t, format!("{}  [{}]", p, src)));
            }
        }
    }
    if !gone.is_empty() {
        by_time_desc(&mut gone);
        let ev: StrList = gone
            .iter()
            .take(250)
            .map(|(t, p)| format!("{}  {}", when_txt(*t), p))
            .collect();
        o.add(
            G_EXEC,
            0,
            &format!("Çalıştırılmış / açılmış ama artık diskte OLMAYAN {} dosya", gone.len()),
            "",
            gone[0].0,
            "Windows'un çalıştırma kayıtlarında var ama dosya silinmiş / taşınmış (adlar karar değildir; oyuncuya sorun)",
            ev,
        );
    }
    let bags = win::shellbags();
    let mut gone_dirs: Vec<(f64, String)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (p, t) in &bags {
        if (*t == 0.0 || *t >= cutoff) && !is_sys_path(p) && !is_dir(p) && seen.insert(py_lower(p)) {
            gone_dirs.push((*t, p.clone()));
        }
    }
    if !gone_dirs.is_empty() {
        by_time_desc(&mut gone_dirs);
        let ev: StrList = gone_dirs
            .iter()
            .take(200)
            .map(|(t, p)| format!("{}  {}", when_txt(*t), p))
            .collect();
        o.add(
            G_EXEC,
            0,
            &format!("Gezginde açılmış ama artık OLMAYAN {} klasör (ShellBags)", gone_dirs.len()),
            "",
            gone_dirs[0].0,
            "Windows Gezgini bu klasörlerin açıldığını hatırlıyor ama klasörler silinmiş / taşınmış (çıkarılmış USB de olabilir)",
            ev,
        );
    }
    o.stats.push(format!(
        "Çalıştırma geçmişi: {} benzersiz kayıt (BAM, UserAssist, MUICache, Uyumluluk, PCA, atlama listeleri), {} mevcut dosyanın içeriği tarandı, {} silinmiş (son 30 gün); {} ShellBags klasörü",
        by.len(),
        scanned,
        gone.len(),
        bags.len()
    ));
}

// ---------------------------------------------------------------------------------------
// 4) İz silme
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
fn check_wipes(o: &mut Out) {
    let now = now_epoch();
    let install = win::os_install_time().unwrap_or(0.0);
    let boot = win::boot_time();
    let old_system = install > 0.0 && now - install > 14.0 * 86400.0;
    let sysd = env("SystemDrive").chars().next().unwrap_or('C').to_ascii_uppercase();
    match crate::journal::usn_query(sysd) {
        Ok((id, first, next)) => {
            if let Some(c) = filetime_to_epoch(id).filter(|t| *t > 946_684_800.0 && *t < now + 86400.0) {
                if old_system && now - c < 3.0 * 86400.0 && c - install > 86400.0 {
                    o.add(
                        G_WIPE,
                        1,
                        &format!("{}: USN günlüğü yakın zamanda SİLİNİP yeniden oluşturulmuş", sysd),
                        &format!("{}:\\", sysd),
                        c,
                        "sistem sürücüsünün dosya hareket kaydı (USN) silinmiş: silinen / taşınan dosyaların izleri yok edilmiş",
                        vec![
                            format!("Günlük oluşturulma : {}", fmt_dt(Some(c))),
                            format!("Windows kurulumu   : {}", fmt_dt(Some(install))),
                            format!("Son açılış         : {}", fmt_dt(Some(boot))),
                            format!("İlk / sonraki USN  : {} / {}", first, next),
                        ],
                    );
                }
            }
        }
        Err(1179) => o.add(
            G_WIPE,
            1,
            &format!("{}: USN günlüğü KAPALI", sysd),
            &format!("{}:\\", sysd),
            0.0,
            "sistem sürücüsünün dosya hareket kaydı (USN) kapatılmış (Windows'ta her zaman açıktır)",
            vec!["FSCTL_QUERY_USN_JOURNAL -> ERROR_JOURNAL_NOT_ACTIVE (1179)".into()],
        ),
        Err(e) => o.errors.push(format!(
            "USN günlüğü sorgulanamadı (hata {}; yönetici olarak çalıştırın)",
            e
        )),
    }
    // Olay günlüğü temizleme
    for (ch, id, label) in [("System", 104, "Sistem"), ("Security", 1102, "Güvenlik")] {
        let mut evs = Vec::new();
        let mut err = String::new();
        if !crate::events::query_event_xml(ch, &[id], 30, 200, &mut evs, &mut err, None) {
            if id == 1102 && !err.is_empty() {
                o.errors.push(format!("Güvenlik günlüğü okunamadı ({})", err));
            }
            continue;
        }
        for ev in &evs {
            let Some(root) = ev.root.as_deref() else { continue };
            let t = win::event_time(root);
            let mut kanit = vec![format!("Olay          : {} günlüğü, olay kimliği {}", label, id)];
            let mut all = Vec::new();
            win::walk_xml(root, &mut all);
            for n in all {
                let tg = py_lower(&n.tag);
                let tx = n.text.trim();
                if matches!(
                    tg.as_str(),
                    "channel" | "subjectusername" | "subjectdomainname" | "backuppath"
                ) && !tx.is_empty()
                    && !kanit.iter().any(|k| k.ends_with(tx))
                {
                    kanit.push(format!("{:<14}: {}", n.tag, tx));
                }
            }
            o.add(
                G_WIPE,
                1,
                &format!("Olay günlüğü TEMİZLENMİŞ ({})", label),
                "",
                t,
                "Windows olay günlüğü elle temizlenmiş: program / hizmet / sürücü kurma izleri silinmiş olabilir",
                kanit,
            );
        }
    }
    // Prefetch
    let (en, sysmain) = win::prefetch_state();
    if let Some(v) = en.filter(|v| *v == 0) {
        o.add(
            G_WIPE,
            0,
            "Prefetch KAPALI",
            "",
            0.0,
            "program çalıştırma kaydı (Prefetch) kapatılmış; 'FPS artırma' araçları da kapatır, tek başına kanıt değildir",
            vec![format!("EnablePrefetcher = {} (Windows varsayılanı 3)", v)],
        );
    }
    if sysmain == Some(4) {
        o.add(
            G_WIPE,
            0,
            "SysMain hizmeti devre dışı",
            "",
            0.0,
            "Prefetch kaydını tutan hizmet kapatılmış (optimizasyon araçları da kapatır)",
            vec!["HKLM\\SYSTEM\\CurrentControlSet\\Services\\SysMain  Start = 4".into()],
        );
    }
    let pf = path_join(&win_dir(), "Prefetch");
    let mut ents = Vec::new();
    let mut pf_count = 0;
    if en.unwrap_or(3) != 0 && list_dir(&pf, &mut ents) {
        let created: Vec<f64> = ents
            .iter()
            .filter(|e| e.is_file && ends(&py_lower(&e.name), ".pf"))
            .filter_map(|e| std::fs::metadata(&e.path).ok()?.created().ok())
            .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .collect();
        pf_count = created.len();
        let oldest = created.iter().cloned().fold(f64::MAX, f64::min);
        if old_system && pf_count > 0 && pf_count < 60 && now - oldest < 86400.0 && oldest > boot + 600.0 {
            o.add(
                G_WIPE,
                1,
                "Prefetch klasörü yakın zamanda TEMİZLENMİŞ",
                &pf,
                oldest,
                "Prefetch'teki EN ESKİ kayıt bile bu açılıştan sonra oluşturulmuş: eski çalıştırma kayıtları silinmiş",
                vec![
                    format!(".pf sayısı     : {}", pf_count),
                    format!("En eski kayıt  : {}", fmt_dt(Some(oldest))),
                    format!("Son açılış     : {}", fmt_dt(Some(boot))),
                    format!("Windows kurulum: {}", fmt_dt(Some(install))),
                ],
            );
        }
    }
    // USN'de silinen izler (son 7 gün, tüm NTFS sürücüler)
    let mut drives: Vec<char> = vec![sysd];
    for r in crate::disk::default_roots("full") {
        if let Some(c) = r.chars().next().map(|c| c.to_ascii_uppercase()) {
            if c.is_ascii_alphabetic() && !drives.contains(&c) {
                drives.push(c);
            }
        }
    }
    let cutoff = now - 7.0 * 86400.0;
    // Kullanıcı klasöründen çalıştırılmış, artık diskte olmayan programlar: ne zaman silindikleri aranır.
    let gone_exe: BTreeSet<String> = win::exec_history(&win::dos_devices())
        .into_iter()
        .filter(|(p, _, t, _)| *t >= cutoff && user_drop_path(p) && !is_file(p))
        .map(|(p, ..)| py_lower(path_basename(&p).as_ref()))
        .filter(|n| n.ends_with(".exe"))
        .collect();
    let want = |name: &str, reason: u32| {
        if reason & 0x200 == 0 {
            return false;
        }
        let l = py_lower(name);
        if gone_exe.contains(&l) || (l.starts_with("$i") && l.len() >= 8) {
            return true;
        }
        l.ends_with(".pf") || l.ends_with(".lnk") || l.ends_with("-ms") || l.ends_with(".log") || l.ends_with(".log.gz")
    };
    let mut pf_del: Vec<(f64, String)> = Vec::new();
    let mut lnk_del: Vec<(f64, String)> = Vec::new();
    let mut mclog_del: Vec<(f64, String)> = Vec::new();
    let mut exe_del: Vec<(f64, String)> = Vec::new();
    let mut recycled: Vec<(f64, String)> = Vec::new();
    for d in &drives {
        for (p, act, t) in crate::journal::usn_collect(*d, cutoff, &want) {
            if act != "silindi" {
                continue;
            }
            let l = py_lower(&p);
            if l.contains("\\$recycle.bin\\") {
                recycled.push((t, p));
            } else if l.ends_with(".exe") {
                exe_del.push((t, p));
            } else if l.ends_with(".pf") && l.contains("\\prefetch\\") {
                pf_del.push((t, p));
            } else if (l.ends_with(".lnk") || l.ends_with("-ms")) && l.contains("\\recent\\") {
                lnk_del.push((t, p));
            } else if path_basename(&l).starts_with("hs_err_pid") {
                mclog_del.push((t, p));
            } else if (l.contains("\\.minecraft\\logs\\") || (l.contains("\\instances\\") && l.contains("\\logs\\")))
                && (l.ends_with(".log.gz") || (l.ends_with(".log") && !is_file(&format!("{}.gz", p))))
            {
                // Minecraft kendi logunu sıkıştırırken "tarih-n.log" dosyasını silip "tarih-n.log.gz"
                // bırakır: .gz kardeşi olan .log silinmesi normaldir ve sayılmaz.
                mclog_del.push((t, p));
            }
        }
    }
    let pf_burst = max_burst(&pf_del.iter().map(|x| x.0).collect::<Vec<_>>(), 120.0);
    let lnk_burst = max_burst(&lnk_del.iter().map(|x| x.0).collect::<Vec<_>>(), 120.0);
    let mc_burst = max_burst(&mclog_del.iter().map(|x| x.0).collect::<Vec<_>>(), 300.0);
    let report = |o: &mut Out, list: &mut Vec<(f64, String)>, rank: i32, title: &str, reason: &str, extra: String| {
        if list.is_empty() || rank < 0 {
            return;
        }
        by_time_desc(list);
        let mut ev = vec![extra];
        ev.extend(
            list.iter()
                .take(120)
                .map(|(t, p)| format!("{}  {}", fmt_dt(Some(*t)), p)),
        );
        o.add(
            G_WIPE,
            rank,
            &format!("{} ({})", title, list.len()),
            "",
            list[0].0,
            reason,
            ev,
        );
    };
    let pf_rank = if pf_burst >= 20 && pf_count < 900 {
        1
    } else if pf_del.len() >= 10 {
        0
    } else {
        -1
    };
    report(
        o,
        &mut pf_del,
        pf_rank,
        "Prefetch kayıtları silinmiş",
        if pf_rank == 1 {
            "Prefetch'ten program çalıştırma kayıtları kısa sürede toplu silinmiş (Windows kendisi yalnızca kayıt sınırı dolunca siler)"
        } else {
            "son 7 günde Prefetch kayıtları silinmiş"
        },
        format!(
            "2 dakika içinde en çok {} silme; klasörde şu an {} kayıt",
            pf_burst, pf_count
        ),
    );
    let lnk_rank = if lnk_burst >= 40 {
        1
    } else if lnk_del.len() >= 20 {
        0
    } else {
        -1
    };
    report(
        o,
        &mut lnk_del,
        lnk_rank,
        "Son kullanılan dosya kayıtları silinmiş",
        if lnk_rank == 1 {
            "'Son kullanılanlar' / atlama listesi kayıtları kısa sürede toplu silinmiş (Gezgin 'Temizle' ya da temizlik aracı)"
        } else {
            "son 7 günde 'Son kullanılanlar' kayıtları silinmiş (Windows eski kayıtları kendisi de siler)"
        },
        format!("2 dakika içinde en çok {} silme", lnk_burst),
    );
    let mc_rank = if mc_burst >= 3 { 1 } else { 0 };
    report(
        o,
        &mut mclog_del,
        mc_rank,
        "Minecraft log / Java çökme kayıtları silinmiş",
        if mc_rank == 1 {
            "Minecraft log dosyaları / Java çökme kayıtları kısa sürede toplu silinmiş (Minecraft eski loglarını kendisi silmez)"
        } else {
            "son 7 günde Minecraft log dosyası / Java çökme kaydı silinmiş"
        },
        format!("5 dakika içinde en çok {} silme", mc_burst),
    );
    crate::wipe::check(o, &exe_del, &pf_del, &recycled);
    o.stats.push(format!(
        "İz silme: sistem sürücüsü USN günlüğü, olay günlüğü temizleme (30 gün), Prefetch ({} kayıt); {} sürücüde son 7 günün silme kayıtları",
        pf_count,
        drives.len()
    ));
}

// ---------------------------------------------------------------------------------------
// 9) Java süreçleri
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
fn is_java_name(n: &str) -> bool {
    matches!(py_lower(&path_basename(n)).as_str(), "java.exe" | "javaw.exe")
}

/// Java motoru taşıyan süreçler (adından değil `JNI_CreateJavaVM` dışa aktarımından):
/// (süreç, Java motoru DLL'i, LWJGL yerel kodu, Minecraft mı).
#[cfg(windows)]
fn java_processes() -> Vec<(crate::client::ProcInfo, String, Option<String>, bool)> {
    let mut out = Vec::new();
    let mut exp_cache: HashMap<String, (bool, bool)> = HashMap::new();
    let mut exports = |m: &str| -> (bool, bool) {
        *exp_cache.entry(py_lower(m)).or_insert_with(|| match pe_export_blob(m) {
            Some(b) => (
                memchr::memmem::find(&b, b"JNI_CreateJavaVM\0").is_some(),
                memchr::memmem::find(&b, b"Java_org_lwjgl_").is_some(),
            ),
            None => (false, false),
        })
    };
    for p in crate::procs::list_processes() {
        if p.pid <= 4 || p.path.is_empty() {
            continue;
        }
        let mods = win::proc_modules(p.pid);
        if mods.is_empty() {
            continue;
        }
        let mut jvm: Option<String> = None;
        let mut lwjgl: Option<String> = None;
        for m in &mods {
            if is_sys_path(m) || !ends(&py_lower(m), ".dll") {
                continue;
            }
            let (j, l) = exports(m);
            if j && jvm.is_none() {
                jvm = Some(m.clone());
            }
            if l && lwjgl.is_none() {
                lwjgl = Some(m.clone());
            }
        }
        let Some(jvm) = jvm else { continue };
        let mc = lwjgl.is_some() || crate::client::is_minecraft_cmdline(&p.argv);
        out.push((p, jvm, lwjgl, mc));
    }
    out
}

#[cfg(windows)]
fn check_java_procs(o: &mut Out) {
    let mut sc = js_native::winutil::SigCache::new();
    let mut n_java = 0;
    for (p, jvm, lwjgl, mc) in java_processes() {
        n_java += 1;
        if !mc {
            continue;
        }
        let renamed_exe = !is_java_name(&p.path);
        let renamed_jvm = py_lower(&path_basename(&jvm)) != "jvm.dll";
        if !renamed_exe && !renamed_jvm {
            continue;
        }
        let s = sc.verify_cached(&p.path);
        let mut ev = vec![
            format!("Süreç         : {} (PID {})", p.name, p.pid),
            format!("Program       : {}", p.path),
            format!(
                "Program imzası: {}",
                if s.valid {
                    format!("geçerli ({})", s.signer)
                } else {
                    "YOK / geçersiz".into()
                }
            ),
            format!("Java motoru   : {} (JNI_CreateJavaVM dışa aktarıyor)", jvm),
            format!(
                "Minecraft izi : {}",
                match &lwjgl {
                    Some(l) => format!("LWJGL yerel kodu yüklü ({})", l),
                    None => "Minecraft başlatma argümanları".to_string(),
                }
            ),
            format!("Komut satırı  : {}", uslice(&p.cmdline, 300)),
        ];
        let mut rank = if s.valid && !renamed_jvm { 0 } else { 1 };
        if let Some((r, what, cev)) = content_check(&p.path) {
            rank = rank.max(r);
            push_content(&mut ev, &what, cev);
        }
        o.add(
            G_PROC,
            rank,
            &format!("Minecraft 'java' olmayan bir süreçte çalışıyor: {}", p.name),
            &p.path,
            p.created.unwrap_or(0.0),
            if renamed_jvm {
                "Java motoru adı değiştirilerek yüklenmiş; Minecraft adı değiştirilmiş bir süreçte çalışıyor (tarayıcılardan gizlenme)"
            } else if rank >= 1 {
                "Minecraft java/javaw olmayan, imzasız bir programın içinde çalışıyor (tarayıcılardan gizlenme yöntemi)"
            } else {
                "Minecraft imzalı bir başlatıcı programının içinde çalışıyor (bazı istemciler böyle çalışır)"
            },
            ev,
        );
    }
    o.stats.push(format!(
        "Java süreçleri: {} süreçte Java motoru bulundu (adından değil JNI_CreateJavaVM dışa aktarımından)",
        n_java
    ));
}

// ---------------------------------------------------------------------------------------
// 10) Çekirdek sürücüleri
// ---------------------------------------------------------------------------------------

/// Hile yükleyicilerinin sık kötüye kullandığı (meşru programların da kullandığı) sürücüler;
/// eşleşme dosyanın İÇİNDEKİ OriginalFilename ile yapılır, diskteki adla değil.
pub const ABUSED_DRIVERS: &[(&str, &str)] = &[
    (
        "iqvw64e.sys",
        "Intel ağ tanılama sürücüsü (kdmapper ile imzasız sürücü yüklemekte kullanılır)",
    ),
    ("capcom.sys", "Capcom sürücüsü (çekirdekte kod çalıştırma açığı)"),
    ("gdrv.sys", "Gigabyte sürücüsü (bellek okuma / yazma açığı)"),
    ("dbutil_2_3.sys", "Dell sürücüsü (bellek okuma / yazma açığı)"),
    ("mhyprot2.sys", "miHoYo koruma sürücüsü (süreç sonlandırma açığı)"),
    ("rtcore64.sys", "MSI Afterburner sürücüsü (bellek okuma / yazma açığı)"),
    ("winio64.sys", "WinIo (fiziksel bellek erişimi)"),
];

#[cfg(windows)]
fn check_drivers(o: &mut Out) {
    let mut sc = js_native::winutil::SigCache::new();
    let map = win::dos_devices();
    let drivers = win::loaded_drivers(&map);
    // Önce tüm imzalar: sistem klasöründeki pek çok sürücü birden "imzasız" çıkıyorsa sorun
    // sürücülerde değil bu bilgisayarın imza doğrulamasındadır (katalog veritabanı / hizmet).
    struct Drv {
        p: String,
        valid: bool,
        signer: String,
        embedded: bool,
    }
    let mut list: Vec<Drv> = Vec::new();
    for p in &drivers {
        if p.as_bytes().get(1) != Some(&b':') {
            continue;
        }
        if !is_file(p) {
            if user_drop_path(p) {
                o.add(
                    G_DRV,
                    0,
                    &format!("Dosyası silinmiş yüklü sürücü: {}", path_basename(p)),
                    p,
                    0.0,
                    "çekirdekte yüklü sürücünün dosyası diskte yok (CPU-Z / HWiNFO gibi donanım araçları da geçici sürücüyü böyle siler)",
                    vec![format!("Sürücü yolu   : {}", p)],
                );
            }
            continue;
        }
        let s = sc.verify_cached(p);
        list.push(Drv {
            p: p.clone(),
            valid: s.valid,
            signer: s.signer,
            embedded: pe_has_embedded_sig(p),
        });
    }
    let sys_unsigned = list
        .iter()
        .filter(|d| !d.valid && !d.embedded && is_sys_path(&d.p))
        .count();
    let verify_broken = sys_unsigned > 5;
    if verify_broken {
        o.errors.push(format!(
            "{} Windows sürücüsünün imzası doğrulanamadı: bu bilgisayarda imza doğrulama (katalog) düzgün çalışmıyor; sistem klasöründeki sürücüler için imza kararı verilmedi.",
            sys_unsigned
        ));
    }
    let mut unsigned = 0;
    for d in &list {
        let p = &d.p;
        let truly_unsigned = !d.valid && !d.embedded && !(verify_broken && is_sys_path(p));
        if truly_unsigned {
            unsigned += 1;
        }
        let t = file_mtime(p).unwrap_or(0.0);
        let unverified = !d.valid && !truly_unsigned;
        if truly_unsigned || unverified || user_drop_path(p) {
            let ev = vec![
                format!("Sürücü        : {}", p),
                format!(
                    "İmza          : {}",
                    if d.valid {
                        format!("geçerli ({})", d.signer)
                    } else if d.embedded {
                        "gömülü imza var ama bu bilgisayarda doğrulanamadı".to_string()
                    } else if truly_unsigned {
                        "HİÇ İMZA YOK (gömülü imza da katalog imzası da yok)".to_string()
                    } else {
                        "doğrulanamadı (bu bilgisayarda imza doğrulama çalışmıyor)".to_string()
                    }
                ),
                format!("Dosya zamanı  : {}", when_txt(t)),
            ];
            o.add(
                G_DRV,
                if truly_unsigned { 1 } else { 0 },
                &format!(
                    "{} çekirdek sürücüsü: {}",
                    if truly_unsigned { "İmzasız" } else { "Dikkat:" },
                    path_basename(p)
                ),
                p,
                t,
                if truly_unsigned {
                    "imzasız sürücü çekirdekte yüklü: Windows sürücü imza koruması atlatılmış (test modu / açıklı sürücü ile yükleme)"
                } else if unverified {
                    "sürücünün imzası bu bilgisayarda doğrulanamadı (eski sertifika zinciri / doğrulama sorunu olabilir)"
                } else {
                    "imzalı çekirdek sürücüsü kullanıcı / geçici klasöründen yüklenmiş"
                },
                ev,
            );
        }
        if let Some(of) = read_file(p, 64 << 20, 0).and_then(|d| pe_original_filename(&d)) {
            if let Some((n, what)) = ABUSED_DRIVERS.iter().find(|(n, _)| py_lower(&of) == *n) {
                o.add(
                    G_DRV,
                    0,
                    &format!("Kötüye kullanılabilen sürücü yüklü: {}", path_basename(p)),
                    p,
                    t,
                    "hile yükleyicilerinin kullandığı açıklı sürücü yüklü (meşru programlar da yükler; tek başına kanıt değildir)",
                    vec![format!("Dosyanın içindeki özgün ad: {}  -  {}", n, what)],
                );
            }
        }
    }
    let so = win::start_options().to_uppercase();
    for (flag, what) in [
        ("TESTSIGNING", "Test imzası modu AÇIK"),
        ("DISABLE_INTEGRITY_CHECKS", "Sürücü imza denetimi KAPALI"),
        ("NOINTEGRITYCHECKS", "Sürücü imza denetimi KAPALI"),
    ] {
        if so.contains(flag) {
            o.add(
                G_DRV,
                1,
                what,
                "",
                0.0,
                "Windows sürücü imza koruması zayıflatılmış: imzasız çekirdek sürücüleri (çekirdek seviyesi hileler) yüklenebilir",
                vec![format!("SystemStartOptions = {}", so.trim())],
            );
        }
    }
    let mut evs = Vec::new();
    let mut err = String::new();
    if crate::events::query_event_xml("System", &[7045], 30, 500, &mut evs, &mut err, None) {
        for ev in &evs {
            let Some(root) = ev.root.as_deref() else { continue };
            let mut data: BTreeMap<String, String> = BTreeMap::new();
            if let Some(ed) = root.child("EventData") {
                for k in &ed.kids {
                    data.insert(k.attr("Name"), k.text.trim().to_string());
                }
            }
            let img = data.get("ImagePath").cloned().unwrap_or_default();
            let ty = py_lower(&data.get("ServiceType").cloned().unwrap_or_default());
            let kernel = ty.contains("kernel") || ty.contains("çekirdek") || ends(&py_lower(&img), ".sys");
            let path = win::nt_to_dos(&map, img.trim_start_matches("\\??\\").trim_matches('"'));
            if !kernel || !user_drop_path(&path) {
                continue;
            }
            let exists = is_file(&path);
            let truly_unsigned = exists && !sc.verify_cached(&path).valid && !pe_has_embedded_sig(&path);
            let name = data.get("ServiceName").cloned().unwrap_or_default();
            o.add(
                G_DRV,
                if truly_unsigned { 1 } else { 0 },
                &format!("Kullanıcı klasöründen çekirdek sürücüsü kuruldu: {}", name),
                &path,
                win::event_time(root),
                if truly_unsigned {
                    "kullanıcı / geçici klasöründeki İMZASIZ .sys çekirdek sürücüsü olarak kurulmuş"
                } else {
                    "kullanıcı / geçici klasöründeki .sys çekirdek sürücüsü olarak kurulmuş (donanım araçları da yapar)"
                },
                vec![
                    format!("Hizmet adı    : {}", name),
                    format!(
                        "Dosya         : {} ({})",
                        img,
                        if exists { "duruyor" } else { "SİLİNMİŞ" }
                    ),
                    format!(
                        "Tür           : {}",
                        data.get("ServiceType").cloned().unwrap_or_default()
                    ),
                    "Olay          : Sistem günlüğü 7045 (hizmet kuruldu)".to_string(),
                ],
            );
        }
    }
    o.stats.push(format!(
        "Çekirdek sürücüleri: {} yüklü sürücünün imza / konumu denetlendi ({} imzasız)",
        drivers.len(),
        unsigned
    ));
}

// ---------------------------------------------------------------------------------------
// Giriş noktaları
// ---------------------------------------------------------------------------------------

fn guard(o: &mut Out, name: &str, f: &mut dyn FnMut(&mut Out)) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(o))).is_err() {
        o.errors.push(format!("{} bölümü tamamlanamadı", name));
    }
}

/// Erişim haklarının okunur özeti.
pub fn access_txt(a: u32) -> String {
    let mut v: Vec<&str> = Vec::new();
    if a & 0x1F_FFFF == 0x1F_FFFF {
        v.push("TAM ERİŞİM");
    } else {
        if a & 0x0020 != 0 {
            v.push("bellek YAZMA");
        }
        if a & 0x0008 != 0 {
            v.push("bellek düzenleme");
        }
        if a & 0x0002 != 0 {
            v.push("iş parçacığı OLUŞTURMA (enjeksiyon)");
        }
        if a & 0x0010 != 0 {
            v.push("bellek okuma");
        }
    }
    format!("0x{:X} ({})", a, v.join(", "))
}

/// Harici hile / enjektör: Minecraft'ın (javaw) belleğine okuma / yazma / iş parçacığı oluşturma
/// hakkıyla bağlanmış başka programlar. Karar yalnızca programın İÇERİĞİNDEN (KESİN / YASAKLI);
/// programın dosyası silinmişse (çalışırken kendini silmiş) ŞÜPHELİ; imzasız ve içerikte bulgu yoksa
/// BİLGİ. İmzalı / sistem / Minecraft'ı başlatan program için satır açılmaz (yalnızca sayılır).
#[cfg(windows)]
fn check_java_links(o: &mut Out) {
    const MASK: u32 = 0x0002 | 0x0008 | 0x0010 | 0x0020;
    let mut sc = js_native::winutil::SigCache::new();
    let all = crate::procs::list_processes();
    let by_pid: HashMap<u32, &crate::client::ProcInfo> = all.iter().map(|p| (p.pid, p)).collect();
    let (mut n_mc, mut n_hold, mut n_quiet, mut n_skip) = (0, 0, 0, 0);
    for (p, _jvm, _lw, mc) in java_processes() {
        if !mc {
            continue;
        }
        n_mc += 1;
        let Some(holders) = win::handle_holders(p.pid, MASK) else {
            o.notes.push(format!(
                "Minecraft'a bağlı programlar: PID {} için sistem tutamaç tablosu okunamadı (yönetici izni gerekebilir).",
                p.pid
            ));
            continue;
        };
        for (hpid, acc) in holders {
            n_hold += 1;
            let Some(hp) = by_pid.get(&hpid) else {
                n_skip += 1;
                continue;
            };
            if hp.path.is_empty() {
                n_skip += 1;
                continue;
            }
            let parent = hpid == p.ppid;
            let exists = is_file(&hp.path);
            let write = acc & (0x0002 | 0x0008 | 0x0020) != 0;
            let sig = if exists {
                sc.verify_cached(&hp.path)
            } else {
                Default::default()
            };
            // Windows klasöründeki İMZALI sistem süreçleri (csrss, svchost, Defender ...) sayılır, satır açılmaz.
            // İmzasız bir program Windows klasörüne konmuş olsa da aşağıdaki kontrollerden geçer.
            if exists && sig.valid && is_sys_path(&hp.path) {
                n_skip += 1;
                continue;
            }
            let mut ev = vec![
                format!("Minecraft      : {} (PID {})", p.name, p.pid),
                format!("Bağlanan süreç : {} (PID {})", hp.name, hpid),
                format!("Program        : {}", hp.path),
                format!("Erişim hakkı   : {}", access_txt(acc)),
                format!(
                    "Program imzası : {}",
                    if !exists {
                        "dosya yok".to_string()
                    } else if sig.valid {
                        format!("geçerli ({})", sig.signer)
                    } else {
                        "YOK / geçersiz".to_string()
                    }
                ),
                format!(
                    "Dosya şimdi    : {}",
                    if exists {
                        "DURUYOR"
                    } else {
                        "YOK (çalışırken silinmiş / taşınmış)"
                    }
                ),
            ];
            if parent {
                ev.push("İlişki         : Minecraft'ı başlatan program (başlatıcı)".into());
            }
            if !hp.cmdline.is_empty() {
                ev.push(format!("Komut satırı   : {}", uslice(&hp.cmdline, 300)));
            }
            let what = if write {
                "belleğine yazma / kod enjekte etme"
            } else {
                "belleğini okuma"
            };
            let cc = if exists { content_check(&hp.path) } else { None };
            let (rank, title, reason) = match cc {
                Some((r, w, cev)) if r >= 1 => {
                    push_content(&mut ev, &w, cev);
                    let (t, k) = match r {
                        3.. => ("Minecraft'a bağlı HİLE programı", "hile"),
                        2 => ("Minecraft'a bağlı yasaklı program", "yasaklı işlev"),
                        _ => ("Minecraft'a bağlı şüpheli program", "şüpheli"),
                    };
                    (
                        r,
                        format!("{}: {}", t, hp.name),
                        format!(
                            "Minecraft'ın {} hakkıyla bağlı programın İÇERİĞİ {} (harici hile / enjektör)",
                            what, k
                        ),
                    )
                }
                _ if !exists => (
                    1,
                    format!("Dosyası silinmiş program Minecraft'a bağlı: {}", hp.name),
                    format!(
                        "Program çalışırken kendi dosyasını silmiş / taşımış (iz gizleme) ve Minecraft'ın {} hakkıyla bağlı",
                        what
                    ),
                ),
                _ if !sig.valid && !parent => (
                    0,
                    format!("İmzasız program Minecraft'a bağlı: {}", hp.name),
                    format!(
                        "İmzasız bir program Minecraft'ın {} hakkıyla bağlı; içeriğinde hile bulunmadı (tek başına kanıt değil)",
                        what
                    ),
                ),
                _ => {
                    n_quiet += 1;
                    continue;
                }
            };
            o.add(G_LINK, rank, &title, &hp.path, hp.created.unwrap_or(0.0), &reason, ev);
        }
    }
    o.stats.push(format!(
        "Minecraft'a bağlı programlar: {} Minecraft süreci; {} bağlantı (okuma / yazma / enjeksiyon hakkı); {} imzalı program / başlatıcı; {} imzalı sistem / erişilemeyen süreç",
        n_mc, n_hold, n_quiet, n_skip
    ));
}

/// DLL / Yerel Modül taraması için: Minecraft'a bağlı harici programlar (yalnızca ŞÜPHELİ ve üstü;
/// BİLGİ satırları Genel Tarama'da kalır).
#[cfg(windows)]
pub fn java_link_findings() -> (Vec<crate::dllscan::DllFinding>, StrList) {
    let mut o = Out::default();
    guard(&mut o, G_LINK, &mut check_java_links);
    let s = o.finish("L");
    let mut notes = s.stats.clone();
    notes.extend(s.notes.iter().cloned());
    let f = s
        .hits
        .into_iter()
        .filter(|h| h.rank >= 1)
        .map(|h| crate::dllscan::DllFinding {
            name: h.title,
            verdict: h.verdict,
            tag: h.tag,
            path: h.path,
            r#where: "Minecraft'a bağlı harici süreç".to_string(),
            reason: h.reason,
            detail: h.detail,
            ..Default::default()
        })
        .collect();
    (f, notes)
}

/// Genel Tarama (Disk Taraması) bütünlük + derin analiz bölümü. `full`: tüm diskler taranıyor
/// (takılı USB diskler zaten kapsanır).
pub fn scan_integrity(progress: Option<StrProgress>, stop: Option<&StopFlag>, full: bool) -> ForensicScan {
    crate::load::background();
    let say = |m: &str| {
        if let Some(p) = progress {
            p(m);
        }
    };
    let stopped = || stop.is_some_and(|f| f.is_set());
    let mut o = Out::default();
    let roots = crate::logs::launcher_roots();
    say("Bütünlük: oyun kütüphaneleri ve native DLL'ler orijinal SHA1 özetleriyle karşılaştırılıyor...");
    guard(&mut o, G_LIB, &mut |o| check_libraries(o, &roots, &stopped));
    let homes = if stopped() { Vec::new() } else { java_homes(&roots) };
    if !stopped() {
        say("Bütünlük: Java kurulumları (dosya listesi, imza, eklenen dosyalar, ajanlar) denetleniyor...");
        guard(&mut o, G_JRE, &mut |o| check_jre(o, &roots, &homes, &stopped));
    }
    if !stopped() {
        say("Bütünlük: Java çökme kayıtları inceleniyor...");
        guard(&mut o, G_HSERR, &mut |o| check_hs_err(o, &roots, &homes));
    }
    #[cfg(windows)]
    {
        if !stopped() {
            say("Bütünlük: adı değiştirilmiş Java süreçleri aranıyor...");
            guard(&mut o, G_PROC, &mut check_java_procs);
        }
        if !stopped() {
            say("Bütünlük: Minecraft'a bağlanan harici programlar (okuma / yazma / enjeksiyon) aranıyor...");
            guard(&mut o, G_LINK, &mut check_java_links);
        }
        if !stopped() {
            say("Bütünlük: çekirdek sürücüleri denetleniyor...");
            guard(&mut o, G_DRV, &mut check_drivers);
        }
    }
    if !stopped() {
        crate::deep::scan_deep(&mut o, full, &stopped, &say);
    }
    if stopped() {
        o.notes.push("Bütünlük taraması durduruldu; sonuçlar eksik.".into());
    }
    o.notes.push(
        "SRUM veritabanı (ESE biçimi) bu sürümde okunmaz; AmCache ham NTFS ile okunur (bekleyen günlük kayıtları uygulanmaz)."
            .into(),
    );
    o.finish("I")
}

/// Journal Geçmişi iz bölümü: 3, 4.
pub fn scan_traces(progress: Option<StrProgress>, stop: Option<&StopFlag>) -> ForensicScan {
    let say = |m: &str| {
        if let Some(p) = progress {
            p(m);
        }
    };
    let stopped = || stop.is_some_and(|f| f.is_set());
    let mut o = Out::default();
    #[cfg(windows)]
    {
        say("Çalıştırma geçmişi (BAM, UserAssist, MUICache, PCA, ShellBags, atlama listeleri) okunuyor...");
        guard(&mut o, G_EXEC, &mut |o| check_exec_history(o, &stopped));
        if !stopped() {
            say("İz silme izleri (USN, olay günlüğü, Prefetch, toplu silinen kayıtlar) aranıyor...");
            guard(&mut o, G_WIPE, &mut check_wipes);
        }
    }
    #[cfg(not(windows))]
    say("Çalıştırma geçmişi yalnızca Windows'ta okunur.");
    if stopped() {
        o.notes.push("İz taraması durduruldu; sonuçlar eksik.".into());
    }
    o.notes.push(
        "AmCache.hve ve SRUM veritabanı Windows tarafından kilitli tutulur (kayıt dosyası / ESE biçimi); bu sürümde okunmaz."
            .into(),
    );
    o.finish("T")
}

/// Bölüm özeti (rapor ve sayfa için).
pub fn forensic_overview_lines(title: &str, s: &ForensicScan) -> StrList {
    let mut l = vec![
        title.to_string(),
        "-".repeat(70),
        format!(
            "Sonuç: {}  ·  {} kesin · {} yasaklı · {} şüpheli · {} bilgi",
            goster_buyuk(&s.verdict),
            s.kesin,
            s.yasakli,
            s.supheli,
            s.info
        ),
        "KESİN yalnızca dosya İÇERİĞİNDEN gelir; kanıtlı bütünlük bozulması / iz silme ŞÜPHELİ, meşru".to_string(),
        "programların da bırakabildiği izler BİLGİ'dir. Dosya adı hiçbir kararda kullanılmaz.".to_string(),
    ];
    for x in &s.stats {
        l.push(format!("  - {}", x));
    }
    for x in &s.notes {
        l.push(format!("  Not: {}", x));
    }
    for e in &s.errors {
        l.push(format!("  [!] {}", e));
    }
    l
}

/// Rapor bölümü (özet + tüm bulgular kanıtıyla).
pub fn forensic_report_lines(title: &str, s: &ForensicScan) -> StrList {
    let mut l = forensic_overview_lines(title, s);
    for h in &s.hits {
        l.push(String::new());
        l.extend(h.detail.iter().cloned());
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot13_and_userassist() {
        assert_eq!(rot13("P:\\Hfref\\n.rkr"), "C:\\Users\\a.exe");
        let mut d = vec![0u8; 72];
        d[4..8].copy_from_slice(&5u32.to_le_bytes());
        let ft: u64 = 133_000_000_000_000_000;
        d[60..68].copy_from_slice(&ft.to_le_bytes());
        let (p, n, t) = parse_userassist(&rot13("{6D809377-6AF0-444B-8957-A3773F02200E}\\X\\y.exe"), &d).unwrap();
        assert_eq!(p, "C:\\Program Files\\X\\y.exe");
        assert_eq!(n, 5);
        assert!(t.unwrap() > 1.6e9);
        assert!(parse_userassist("x", &[0u8; 10]).is_none());
    }

    #[test]
    fn hs_err_and_agents() {
        let txt = "#\n# A fatal error\nCommand Line: -Xmx2G -javaagent:C:\\x\\a.jar=opt -Xbootclasspath/a:C:\\b.jar;C:\\c.jar net.minecraft.client.main.Main\n\
Dynamic libraries:\n0x00007ff6d4f80000 - 0x00007ff6d4f8e000 \tC:\\Java\\bin\\javaw.exe\n0x00007ffd - 0x00007ffe \tC:\\Users\\u\\AppData\\Local\\Temp\\x.dll\n\nTime: Mon Dec 14 12:00:00 2026 elapsed time: 5\n";
        let h = parse_hs_err(txt);
        assert_eq!(
            h.libs,
            vec![
                "C:\\Java\\bin\\javaw.exe".to_string(),
                "C:\\Users\\u\\AppData\\Local\\Temp\\x.dll".to_string()
            ]
        );
        let a = agent_paths(&h.command_line);
        assert_eq!(a[0], ("javaagent".to_string(), "C:\\x\\a.jar".to_string()));
        assert!(a.iter().any(|x| x.1 == "C:\\c.jar"));
        assert!(h.time.starts_with("Mon Dec 14"));
        assert_eq!(
            agent_paths("-javaagent:\"C:\\a b\\x.jar\" -Xmx1G")[0].1,
            "C:\\a b\\x.jar"
        );
        assert!(agent_paths("-Xmx2G -XX:+UseG1GC").is_empty());
        assert!(agent_paths("-javaagent:").is_empty());
    }

    #[test]
    fn version_json_and_maven() {
        assert_eq!(
            maven_path("net.fabricmc:fabric-loader:0.15.0"),
            "net/fabricmc/fabric-loader/0.15.0/fabric-loader-0.15.0.jar"
        );
        assert_eq!(
            maven_path("org.lwjgl:lwjgl:3.3.1:natives-windows"),
            "org/lwjgl/lwjgl/3.3.1/lwjgl-3.3.1-natives-windows.jar"
        );
        assert_eq!(maven_path("bad"), "");
        let j = r#"{"id":"1.20.1","mainClass":"net.minecraft.client.main.Main","downloads":{"client":{"sha1":"0123456789abcdef0123456789abcdef01234567","size":5}},
"libraries":[{"name":"a:b:1","downloads":{"artifact":{"path":"a/b/1/b-1.jar","sha1":"1111111111111111111111111111111111111111","size":3,"url":"https://x"}}},
{"name":"org.lwjgl:lwjgl-glfw:3.3.1:natives-windows","downloads":{"artifact":{"path":"org/lwjgl/lwjgl-glfw/3.3.1/lwjgl-glfw-3.3.1-natives-windows.jar","sha1":"2222222222222222222222222222222222222222","size":3,"url":"https://x"}}},
{"name":"net.fabricmc:fabric-loader:0.15.0","url":"https://maven.fabricmc.net/","sha1":"3333333333333333333333333333333333333333","size":9},
{"name":"old:nat:1","downloads":{"classifiers":{"natives-windows-64":{"path":"old/nat/1/nat-1-natives-windows-64.jar","sha1":"4444444444444444444444444444444444444444"},"natives-osx":{"path":"x","sha1":"5555555555555555555555555555555555555555"}}}},
{"name":"x:y:2","url":"https://nohash/"}]}"#;
        let vi = parse_version_json(j);
        assert_eq!(vi.libs.len(), 4);
        assert!(vi.libs[1].natives);
        assert_eq!(
            vi.libs[2].path,
            "net/fabricmc/fabric-loader/0.15.0/fabric-loader-0.15.0.jar"
        );
        assert!(vi.libs[3].natives && vi.libs[3].path.ends_with("natives-windows-64.jar"));
        assert_eq!(vi.client.as_ref().unwrap().1, 5);
        assert_eq!(vi.id, "1.20.1");
        // Modlu sürüm (inheritsFrom) için oyun jar'ı karşılaştırılmaz.
        let m = r#"{"id":"fabric","inheritsFrom":"1.20.1","mainClass":"net.fabricmc.loader.impl.launch.knot.KnotClient","downloads":{"client":{"sha1":"0123456789abcdef0123456789abcdef01234567"}}}"#;
        assert!(parse_version_json(m).client.is_none());
        assert_eq!(parse_version_json("not json"), VersionInfo::default());
        let rm =
            parse_runtime_manifest("bin/java.exe /#// 0d3f0d3f0d3f0d3f0d3f0d3f0d3f0d3f0d3f0d3f 1669\nlib/x /#// bad\n");
        assert_eq!(
            rm,
            vec![(
                "bin\\java.exe".to_string(),
                "0d3f0d3f0d3f0d3f0d3f0d3f0d3f0d3f0d3f0d3f".to_string()
            )]
        );
    }

    #[test]
    fn misc_parsers() {
        assert_eq!(iso_epoch("1970-01-02T00:00:00Z"), Some(86400.0));
        assert_eq!(iso_epoch("2000-03-01 00:00:00"), Some(951_868_800.0));
        assert_eq!(iso_epoch("garbage"), None);
        assert_eq!(iso_epoch("2026-13-01 00:00:00"), None);
        assert_eq!(
            parse_pca("C:\\Users\\a\\Desktop\\x.exe|2026-12-01 10:00:00.000\nbad line\n").len(),
            1
        );
        let mut it = vec![0x19, 0x00, 0x2F];
        it.extend_from_slice(b"C:\\\0");
        assert_eq!(shellbag_name(&it), Some("C:\\".to_string()));
        assert_eq!(shellbag_name(&[1, 2]), None);
        assert_eq!(max_burst(&[0.0, 10.0, 20.0, 500.0, 505.0], 120.0), 3);
        assert_eq!(max_burst(&[], 120.0), 0);
        assert_eq!(utf16_or_utf8(&[0xFF, 0xFE, b'a', 0, b'b', 0]), "ab");
        assert_eq!(utf16_or_utf8(b"\xEF\xBB\xBFab"), "ab");
    }

    #[test]
    fn pe_helpers() {
        let mut v = b"\x01\x00".to_vec();
        v.extend("OriginalFilename\0".encode_utf16().flat_map(|c| c.to_le_bytes()));
        v.extend([0, 0]);
        v.extend("iQVW64.SYS\0".encode_utf16().flat_map(|c| c.to_le_bytes()));
        assert_eq!(pe_original_filename(&v).as_deref(), Some("iQVW64.SYS"));
        assert!(pe_original_filename(b"nothing").is_none());
    }

    #[test]
    fn out_finish_orders_and_counts() {
        let mut o = Out::default();
        o.add(G_LIB, 0, "a", "", 5.0, "r", vec![]);
        o.add(G_LIB, 3, "b", "", 1.0, "r", vec!["k".into()]);
        o.add(G_LIB, 1, "c", "", 9.0, "r", vec![]);
        let s = o.finish("I");
        assert_eq!(s.hits[0].title, "b");
        assert_eq!(s.hits[0].id, "I0");
        assert_eq!(s.hits[1].title, "c");
        assert_eq!((s.kesin, s.supheli, s.info), (1, 1, 1));
        assert_eq!(s.verdict, "KESIN HILE");
        assert_eq!(s.rank(), 3);
    }
}
