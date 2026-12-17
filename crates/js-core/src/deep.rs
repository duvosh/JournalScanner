//! Genel Tarama - derin analiz.
//!
//!  1. Gölge kopyalar (VSS): silinmiş / değiştirilmiş dosyaların eski halleri içerikten taranır.
//!  2. AmCache: çalışmış her programın SHA1'i ve sürüm bilgisi (dosya silinse bile kalır).
//!  3. Ham NTFS ($MFT): silinmiş dosyalar kümeleri boşsa birebir kurtarılıp taranır; hileli
//!     dosyalara zaman damgası oynanma kanıtı eklenir.
//!  5. javaw'ı başlatan süreç: hile yükleyicisi Minecraft'ı kendisi başlatır.
//!  8. Açılışta çalışanlar: Run anahtarları, Başlangıç klasörü, zamanlanmış görevler, hizmetler,
//!     WMI kalıcılığı.
//!  9. PowerShell geçmişi: hile indirme ve iz silme komutları.
//! 10. USB / harici disk geçmişi; takılı çıkarılabilir diskler taranır.
//! 11. Gizlenmiş dosyalar: MFT'de olup Windows'un göstermediği dosyalar.
//!  +  ExLoader: bulundurma ve son 5 günde silme (içerik / AmCache sürüm bilgisi kanıtıyla).
//!
//! Karar her zaman içerikten: kurtarılan / bulunan dosyanın KODU hile ise KESİN, bilinen hile
//! yükleyicinin sürüm bilgisi (AmCache / dosya) varsa KESİN. Ad, yol ve geçmiş yalnızca BİLGİ.

use crate::forensic::{content_check, push_content, when_txt, Out};
use crate::util::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const G_DEL: &str = "Silinmiş dosya (kurtarıldı)";
pub const G_HID: &str = "Gizlenmiş dosya";
pub const G_AMC: &str = "AmCache (çalıştırma kaydı)";
pub const G_EXL: &str = "Hile yükleyici (ExLoader)";
pub const G_VSS: &str = "Gölge kopya";
pub const G_PAR: &str = "Minecraft'ı başlatan program";
pub const G_AUTO: &str = "Açılışta çalışan";
pub const G_PS: &str = "PowerShell geçmişi";
pub const G_USB: &str = "USB / harici disk";
pub const G_ADS: &str = "Dosya içine gizlenmiş akış (ADS)";

/// Adlandırılmış akış (ADS) içerik adayı mı: boyut aralığı, NTFS meta dosyaları / `$` akışları
/// hariç; WOF sıkıştırması (CompactOS / compact /exe) yalnızca dosyada WOF etiketi VARSA atlanır
/// (etiket yoksa aynı adlı akış da incelenir: adla gizlenme işe yaramaz).
pub fn ads_candidate(num: u64, file_name: &str, stream: &str, size: u64, reparse_tag: u32) -> bool {
    if num < 24 || !(64..=(96u64 << 20)).contains(&size) || stream.is_empty() {
        return false;
    }
    if stream.starts_with('$') || file_name.starts_with('$') {
        return false;
    }
    !(stream == "WofCompressedData" && reparse_tag == crate::ntfs::REPARSE_WOF)
}

/// Akışın İÇİNDE yapısal olarak çalıştırılabilir kod var mı (ad / uzantıdan bağımsız):
/// geçerli PE başlığı, geçerli Java sınıf dosyası ya da içinde .class bulunan zip (jar).
pub fn ads_code_kind(d: &[u8]) -> Option<&'static str> {
    if d.len() >= 0x40 && d.starts_with(b"MZ") {
        let e = u32::from_le_bytes([d[0x3C], d[0x3D], d[0x3E], d[0x3F]]) as usize;
        if e >= 0x40 && e + 24 <= d.len() && &d[e..e + 4] == b"PE\0\0" {
            return Some("Windows programı / DLL");
        }
    }
    if d.len() >= 10 && d.starts_with(b"\xCA\xFE\xBA\xBE") {
        let major = u16::from_be_bytes([d[6], d[7]]);
        if (45..=80).contains(&major) {
            return Some("Java sınıf dosyası");
        }
    }
    if d.windows(4).take(64).any(|w| w == b"PK\x03\x04") || d.starts_with(b"\xEF\xBB\xBFPK") {
        let mut z = crate::zipr::ZipReader::new();
        if z.open(d) && z.entries().iter().any(|e| e.name.ends_with(".class")) {
            return Some("Java arşivi (jar)");
        }
    }
    None
}

/// PowerShell satırı: (metin, kaynak, zaman).
#[cfg_attr(not(windows), allow(dead_code))]
type PsLine = (String, String, f64);

/// Öncelik (yalnızca hangi kayıtlara önce bakılacağını seçer; karar içerikten).
pub fn interesting_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    [
        ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".class", ".sys", ".bat", ".cmd", ".ps1", ".msi",
    ]
    .iter()
    .any(|e| l.ends_with(e))
}

/// İçerik türü kurtarmaya değer mi (PE, zip / jar, sınıf, arşiv).
pub fn worth_content(head: &[u8]) -> bool {
    head.starts_with(b"MZ")
        || head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"\xEF\xBB\xBFPK")
        || head.starts_with(b"\xCA\xFE\xBA\xBE")
        || !crate::disk::sniff(head).is_empty()
}

/// ExLoader kimliği (AmCache alanlarından: yayıncı + ürün birlikte).
pub fn amcache_is_exloader(publisher: &str, product: &str, name: &str, original: &str) -> bool {
    let p = publisher.to_ascii_lowercase();
    let ex = |s: &str| {
        let l = s.to_ascii_lowercase();
        l == "exloader" || l.starts_with("exloader.") || l.starts_with("exloader ") || l.starts_with("exloader_")
    };
    p.contains("swiftsoft") && (ex(product) || ex(name) || ex(original))
}

/// PowerShell komut satırı sınıflandırması: (derece, açıklama).
pub fn ps_line_kind(line: &str) -> Option<(i32, &'static str)> {
    let l = line.to_ascii_lowercase();
    let wipe = (l.contains("fsutil") && l.contains("usn") && l.contains("deletejournal"))
        || (l.contains("wevtutil") && (l.contains(" cl ") || l.contains(" clear-log") || l.ends_with(" cl")))
        || l.contains("clear-eventlog")
        || (l.contains("vssadmin") && l.contains("delete") && l.contains("shadows"))
        || (l.contains("shadowcopy") && l.contains("delete"))
        || (l.contains("\\prefetch")
            && (l.contains("remove-item") || l.contains("del ") || l.contains("rm ") || l.contains("erase ")));
    if wipe {
        return Some((1, "iz silme komutu (USN / olay günlüğü / gölge kopya / Prefetch)"));
    }
    let dl = [
        "invoke-webrequest",
        "iwr ",
        "wget ",
        "curl ",
        "start-bitstransfer",
        "downloadfile",
        "downloaddata",
        "net.webclient",
        "bitsadmin",
    ]
    .iter()
    .any(|k| l.contains(k));
    let payload = [".jar", ".dll", ".exe", ".zip", ".rar", ".7z"]
        .iter()
        .any(|k| l.contains(k));
    if dl && payload {
        return Some((0, "komut satırından program / jar indirme"));
    }
    if l.contains("add-mppreference") && l.contains("exclusion") {
        return Some((0, "Windows Defender'a dışlama eklenmiş"));
    }
    None
}

/// Komut satırındaki Windows yolları (içerik kontrolü için).
pub fn paths_in(text: &str) -> StrList {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i + 3 < b.len() {
        if b[i].is_ascii_alphabetic()
            && b[i + 1] == b':'
            && b[i + 2] == b'\\'
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            let st = i;
            let mut j = i + 3;
            while j < b.len()
                && !matches!(
                    b[j],
                    b'"' | b'\'' | b'\n' | b'\r' | b'\0' | b'|' | b'>' | b'<' | b';' | b','
                )
            {
                j += 1;
            }
            let mut p = text[st..j].trim_end().to_string();
            // ".exe -arg" gibi devamları kes
            for ext in [
                ".exe", ".dll", ".jar", ".bat", ".cmd", ".ps1", ".vbs", ".zip", ".rar", ".7z",
            ] {
                if let Some(k) = p.to_ascii_lowercase().find(&format!("{} ", ext)) {
                    p.truncate(k + ext.len());
                }
            }
            if p.len() > 4 && !out.contains(&p) {
                out.push(p);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// Zamanlanmış görev XML'inden çalıştırılan komutlar.
pub fn task_commands(xml: &str) -> StrList {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(k) = xml[from..].find("<Command>") {
        let st = from + k + 9;
        let Some(e) = xml[st..].find("</Command>") else { break };
        let cmd = xml[st..st + e].trim().trim_matches('"').to_string();
        let args = xml[st + e..]
            .find("<Arguments>")
            .and_then(|a| {
                let s2 = st + e + a + 11;
                xml[s2..].find("</Arguments>").map(|b| xml[s2..s2 + b].to_string())
            })
            .unwrap_or_default();
        out.push(format!("{} {}", cmd, args).trim().to_string());
        from = st + e;
    }
    out
}

/// Bir yolun ortam değişkenlerini açar ve tırnaklarını atar.
fn norm_target(p: &str) -> String {
    let p = p.trim().trim_matches('"');
    let p = crate::envscan::expand_env(p);
    let low = p.to_ascii_lowercase();
    for ext in [".exe", ".dll", ".jar", ".bat", ".cmd", ".ps1", ".vbs"] {
        if let Some(k) = low.find(ext) {
            return p[..k + ext.len()].trim_matches('"').to_string();
        }
    }
    p
}

fn content_hit(o: &mut Out, group: &str, title: &str, path: &str, t: f64, reason: &str, mut ev: StrList) -> bool {
    match content_check(path) {
        Some((rank, what, cev)) => {
            push_content(&mut ev, &what, cev);
            o.add(group, rank, title, path, t, reason, ev);
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------------------
// Windows'a özgü bölümler
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::*;
    use crate::ntfs::{clusters_free, Data, Vol};

    /// Kurtarılan baytları geçici dosyaya yazıp tam içerik kontrolünden geçirir.
    fn check_bytes(tmp: &str, n: usize, name: &str, data: &[u8]) -> Option<(i32, String, StrList, String)> {
        let safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '_' })
            .collect();
        let p = path_join(tmp, &format!("{}_{}", n, safe));
        if !write_file(&p, data) {
            return None;
        }
        let r = content_check(&p).map(|(a, b, c)| (a, b, c, sha1_hex(data)));
        let _ = std::fs::remove_file(&p);
        r
    }

    struct AdsCand {
        num: u64,
        parent: u64,
        parent_seq: u16,
        file: String,
        stream: String,
        data: Data,
        size: u64,
        modified: u64,
    }

    pub struct NtfsCtx {
        pub vol: Option<Vol>,
        pub usn_del: HashMap<u64, (String, f64)>,
        pub usn_del_path: HashMap<String, f64>,
    }

    pub fn ntfs_ctx(o: &mut Out) -> NtfsCtx {
        let sysd = env("SystemDrive").chars().next().unwrap_or('C').to_ascii_uppercase();
        let vol = match Vol::open(sysd) {
            Ok(v) => Some(v),
            Err(e) => {
                o.errors.push(format!("Ham NTFS okuması yapılamadı: {}", e));
                None
            }
        };
        let cutoff = now_epoch() - 5.0 * 86400.0;
        let mut usn_del = HashMap::new();
        let mut usn_del_path = HashMap::new();
        let want = |_n: &str, reason: u32| reason & 0x200 != 0;
        for (p, act, t, frn) in crate::journal::usn_collect_frn(sysd, cutoff, &want) {
            if act == "silindi" {
                usn_del_path.insert(py_lower(&p), t);
                usn_del.insert(frn & 0xFFFF_FFFF_FFFF, (p, t));
            }
        }
        NtfsCtx {
            vol,
            usn_del,
            usn_del_path,
        }
    }

    /// 3 + 11: silinmiş dosya kurtarma ve gizlenmiş dosyalar.
    pub fn mft_checks(o: &mut Out, cx: &NtfsCtx, stop: &dyn Fn() -> bool) {
        let Some(vol) = &cx.vol else { return };
        let t0 = now_epoch();
        let size_ok = |s: u64| (64..=(96u64 << 20)).contains(&s);
        // Ad yalnızca önceliği belirler: son 30 günde silinen HER dosyanın başı okunup türü
        // içerikten anlaşılır (uzantısı değiştirilmiş hileler de).
        let recent = now_epoch() - 30.0 * 86400.0;
        // ADS: kullanımdaki dosya / klasörlerin adlandırılmış akışları (ham MFT'den, Windows'a sorulmadan).
        let ads: std::cell::RefCell<Vec<AdsCand>> = std::cell::RefCell::new(Vec::new());
        let ads_total = std::cell::Cell::new(0usize);
        let keep = |r: &crate::ntfs::Rec| {
            if r.in_use && !r.streams.is_empty() {
                for st in &r.streams {
                    ads_total.set(ads_total.get() + 1);
                    if !ads_candidate(r.num, &r.name, &st.name, st.size, r.reparse_tag) {
                        continue;
                    }
                    match &st.data {
                        Data::Resident(v) if !worth_content(&v[..v.len().min(512)]) => continue,
                        Data::None => continue,
                        _ => {}
                    }
                    let mut a = ads.borrow_mut();
                    if a.len() < 5000 {
                        a.push(AdsCand {
                            num: r.num,
                            parent: r.parent,
                            parent_seq: r.parent_seq,
                            file: r.name.clone(),
                            stream: st.name.clone(),
                            data: st.data.clone(),
                            size: st.size,
                            modified: r.si.modified,
                        });
                    }
                }
            }
            !r.is_dir
                && !r.in_use
                && size_ok(r.size)
                && (interesting_name(&r.name)
                    || cx.usn_del.contains_key(&r.num)
                    || filetime_to_epoch(r.si.mft_modified).unwrap_or(0.0) >= recent)
        };
        // Düğüm: dizinler (yol çözümü) + kullanımdaki öncelikli dosyalar (gizlenmiş dosya kontrolü).
        let node = |r: &crate::ntfs::Rec| r.in_use && interesting_name(&r.name);
        let idx = vol.index(stop, &keep, &node);
        let bitmap = vol.bitmap().unwrap_or_default();
        let tmp = make_temp_dir("jsrec");
        let win = py_lower(&crate::forensic::win_dir());
        // --- silinmiş dosyalar ---
        let mut cand: Vec<&crate::ntfs::Rec> = idx.full.values().collect();
        // önce USN'de son 5 günde silindiği görülenler
        cand.sort_by_key(|r| {
            (
                !cx.usn_del.contains_key(&r.num),
                !interesting_name(&r.name),
                std::cmp::Reverse(r.si.mft_modified),
            )
        });
        let (mut tried, mut recovered, mut read_bytes, mut sniffed) = (0usize, 0usize, 0u64, 0usize);
        for r in cand {
            if stop() || tried >= 4000 || sniffed >= 30000 || read_bytes > (3u64 << 30) || now_epoch() - t0 > 240.0 {
                break;
            }
            let path = cx
                .usn_del
                .get(&r.num)
                .map(|x| x.0.clone())
                .unwrap_or_else(|| idx.path_of(r.num));
            if py_lower(&path).starts_with(&win) {
                continue;
            }
            let free = match &r.data {
                Data::Resident(_) => true,
                Data::Runs(runs, _) => !bitmap.is_empty() && clusters_free(&bitmap, runs),
                Data::None => false,
            };
            if !free {
                continue;
            }
            sniffed += 1;
            let Some(head) = vol.read_head(&r.data, 512) else {
                continue;
            };
            if !worth_content(&head) {
                continue;
            }
            tried += 1;
            let Some(data) = vol.read_data(&r.data, 96 << 20) else {
                continue;
            };
            read_bytes += data.len() as u64;
            recovered += 1;
            if let Some((rank, what, cev, sha)) = check_bytes(&tmp, recovered, &r.name, &data) {
                let del = cx.usn_del.get(&r.num).map(|x| x.1).unwrap_or(0.0);
                let mut ev = vec![
                    format!("Silinmiş dosya : {}", path),
                    format!("MFT kaydı      : #{} (kullanımda DEĞİL = silinmiş)", r.num),
                    format!("Boyut / SHA1   : {} bayt / {}", data.len(), sha),
                    format!(
                        "Oluşturma      : {}",
                        when_txt(filetime_to_epoch(r.si.created).unwrap_or(0.0))
                    ),
                    format!(
                        "Son değişiklik : {}",
                        when_txt(filetime_to_epoch(r.si.modified).unwrap_or(0.0))
                    ),
                    format!(
                        "Silinme        : {}",
                        if del > 0.0 {
                            format!("{} (USN günlüğü)", fmt_dt(Some(del)))
                        } else {
                            "zaman bilinmiyor".into()
                        }
                    ),
                    "Kurtarma       : dosyanın diskteki kümeleri hâlâ BOŞ (üzerine yazılmamış); içerik birebir okundu"
                        .into(),
                ];
                push_content(&mut ev, &what, cev);
                o.add(
                    G_DEL,
                    rank,
                    &format!("Silinmiş dosya kurtarıldı: {}", path_basename(&path)),
                    &path,
                    if del > 0.0 {
                        del
                    } else {
                        filetime_to_epoch(r.si.modified).unwrap_or(0.0)
                    },
                    "dosya silinmiş ama diskten birebir kurtarıldı ve İÇERİĞİ hile / şüpheli",
                    ev,
                );
            }
        }
        remove_tree(&tmp);
        // --- dosya içine gizlenmiş akışlar (ADS) ---
        let ads = ads.into_inner();
        let (mut ads_read, mut ads_hits) = (0usize, 0usize);
        let tmp_ads = make_temp_dir("jsads");
        let t_ads = now_epoch();
        for c in &ads {
            if stop() || ads_read >= 3000 || ads_hits > 100 || now_epoch() - t_ads > 90.0 {
                break;
            }
            let head = match &c.data {
                Data::Resident(v) => v[..v.len().min(512)].to_vec(),
                d => match vol.read_head(d, 512) {
                    Some(h) => h,
                    None => continue,
                },
            };
            if !worth_content(&head) {
                continue;
            }
            let data = match &c.data {
                Data::Resident(v) => v.clone(),
                d => match vol.read_data(d, 96 << 20) {
                    Some(x) => x,
                    None => continue,
                },
            };
            ads_read += 1;
            let file_path = if idx.nodes.contains_key(&c.num) {
                idx.path_of(c.num)
            } else {
                let parent_ok = idx
                    .nodes
                    .get(&c.parent)
                    .is_some_and(|n| n.seq == c.parent_seq || c.parent == 5);
                let pp = idx.path_of(c.parent);
                let pp = if parent_ok {
                    pp
                } else {
                    format!("?\\{}", pp.trim_start_matches("?\\"))
                };
                format!("{}\\{}", pp.trim_end_matches('\\'), c.file)
            };
            let full = format!("{}:{}", file_path, c.stream);
            let cc = check_bytes(&tmp_ads, ads_read, &format!("{}_{}", c.file, c.stream), &data);
            let code = ads_code_kind(&data);
            let mut ev = vec![
                format!("Akış (ADS)     : {}", full),
                format!("Ana dosya      : {}", file_path),
                format!("Akış boyutu    : {} bayt", c.size),
                format!("MFT kaydı      : #{} (kullanımda)", c.num),
                "Görünürlük     : Gezgin'de / dosya listesinde ve boyutta GÖRÜNMEZ; ana dosya masum görünür".into(),
            ];
            if let Some(k) = code {
                ev.push(format!(
                    "Yapı           : akışın içinde {} var (içerikten, addan bağımsız)",
                    k
                ));
            }
            let (rank, title, reason) = match cc {
                Some((r, what, cev, sha)) if r >= 1 => {
                    ev.push(format!("SHA1           : {}", sha));
                    push_content(&mut ev, &what, cev);
                    (
                        r,
                        format!("Dosya içine gizlenmiş hile: {}", path_basename(&full)),
                        "dosyanın görünmez ek akışına (ADS) saklanmış içerik hile / şüpheli (tarayıcılardan gizleme)",
                    )
                }
                _ => match code {
                    Some(k) => (
                        1,
                        format!("Dosya içine gizlenmiş {}: {}", k, path_basename(&full)),
                        "çalıştırılabilir kod bir dosyanın görünmez ek akışına (ADS) saklanmış; meşru programlar kodu böyle saklamaz (gizleme)",
                    ),
                    None => continue,
                },
            };
            ads_hits += 1;
            o.add(
                G_ADS,
                rank,
                &title,
                &full,
                filetime_to_epoch(c.modified).unwrap_or(0.0),
                reason,
                ev,
            );
        }
        remove_tree(&tmp_ads);
        o.stats.push(format!(
            "ADS (dosya içi gizli akış): {} adlandırılmış akış, {} aday, {} tanesi içerikle tarandı, {} bulgu",
            ads_total.get(),
            ads.len(),
            ads_read,
            ads_hits
        ));
        // --- gizlenmiş dosyalar (karşılaştırmalı) ---
        let users = py_lower(&path_dirname(&crate::forensic::user_home()));
        let pd = py_lower(&env("ProgramData"));
        let mut hidden = 0;
        let mut checked = 0;
        for (num, n) in &idx.nodes {
            if stop() || hidden > 50 {
                break;
            }
            if !n.in_use || n.is_dir || n.name.starts_with('$') || !interesting_name(&n.name) {
                continue;
            }
            let path = idx.path_of(*num);
            if path.starts_with('?') {
                continue;
            }
            let lp = py_lower(&path);
            if !(lp.starts_with(&users) || (!pd.is_empty() && lp.starts_with(&pd))) {
                continue;
            }
            checked += 1;
            let gone = |p: &str| matches!(std::fs::symlink_metadata(p), Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)));
            if !gone(&path) {
                continue;
            }
            let long = format!("\\\\?\\{}", path);
            let name_trick = !gone(&long);
            // yarış: kayıt yeniden okunur; hâlâ kullanımda, aynı ad ve AYNI dizinde mi
            // (bu arada taşınan / yeniden adlandırılan dosya gizli sayılmaz)
            let Some(rec) = vol.read_rec(*num) else { continue };
            if !rec.in_use || rec.name != n.name || rec.parent != n.parent || rec.parent_seq != n.parent_seq {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
            if !gone(&path) {
                continue;
            }
            hidden += 1;
            let mut ev = vec![
                format!("Dosya          : {}", path),
                format!("MFT kaydı      : #{} (KULLANIMDA)", num),
                format!(
                    "Windows API    : {}",
                    if name_trick {
                        "normal yolla 'bulunamadı', \\\\?\\ önekiyle var: Windows'un açamadığı bir adla saklanmış"
                    } else {
                        "dosya listesinde ve erişimde YOK: bir program tarafından gizleniyor"
                    }
                ),
                format!("Boyut          : {} bayt", rec.size),
            ];
            let mut rank = 1;
            if let Some(data) = vol.read_data(&rec.data, 96 << 20) {
                let tmp2 = make_temp_dir("jshid");
                if let Some((r, what, cev, sha)) = check_bytes(&tmp2, hidden, &rec.name, &data) {
                    rank = rank.max(r);
                    ev.push(format!("SHA1           : {}", sha));
                    push_content(&mut ev, &what, cev);
                }
                remove_tree(&tmp2);
            }
            o.add(
                G_HID,
                rank,
                &format!("Gizlenmiş dosya: {}", n.name),
                &path,
                filetime_to_epoch(rec.si.modified).unwrap_or(0.0),
                if name_trick {
                    "dosya Windows'un normal yoluyla açılamayan bir adla saklanmış (tarayıcılardan gizleme)"
                } else {
                    "dosya diskte var ama Windows'tan gizleniyor (rootkit / gizleme aracı)"
                },
                ev,
            );
        }
        o.stats.push(format!(
            "Ham NTFS: {} MFT kaydı, {} silinmiş aday ({} tanesinin başı okundu, {} program / arşiv kurtarılıp tarandı); {} dosya Windows API ile karşılaştırıldı, {} gizlenmiş",
            vol.rec_count(),
            idx.full.len(),
            sniffed,
            recovered,
            checked,
            hidden
        ));
    }

    /// 2 + ExLoader: AmCache.
    pub fn amcache(o: &mut Out, cx: &NtfsCtx, stop: &dyn Fn() -> bool) {
        let p = path_join_all(&[&crate::forensic::win_dir(), "AppCompat", "Programs", "Amcache.hve"]);
        let data = cx
            .vol
            .as_ref()
            .and_then(|v| v.read_path(&p, 512 << 20))
            .or_else(|| read_file(&p, -1, 0));
        let Some(data) = data else {
            o.errors
                .push("Amcache.hve okunamadı (yönetici olarak çalıştırın).".into());
            return;
        };
        let Some(h) = crate::regf::Hive::open(&data) else {
            o.errors.push("Amcache.hve çözülemedi.".into());
            return;
        };
        let ents = crate::regf::amcache_entries(&h);
        let progs = crate::regf::amcache_programs(&h);
        let now = now_epoch();
        let five = now - 5.0 * 86400.0;
        let win = py_lower(&crate::forensic::win_dir());
        let mut scanned = 0;
        let mut gone: Vec<(f64, String)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        // Mevcut program dosyaları önce paralel taranır (sonuçlar hafızaya alınır).
        let mut pre: BTreeSet<String> = BTreeSet::new();
        for e in &ents {
            let lp = py_lower(&e.path);
            if !e.path.is_empty() && !lp.starts_with(&win) && is_file(&e.path) {
                pre.insert(e.path.clone());
            }
        }
        if !stop() {
            crate::forensic::content_check_par(&pre.into_iter().collect::<Vec<_>>());
        }
        for e in &ents {
            if stop() {
                break;
            }
            let path = e.path.clone();
            let lp = py_lower(&path);
            if path.is_empty() || !seen.insert(lp.clone()) {
                continue;
            }
            let exists = is_file(&path);
            let known = crate::native::known_cheat(&e.sha1);
            let exl = amcache_is_exloader(&e.publisher, &e.product, &e.name, &e.original_name);
            let mut ev = vec![
                format!("AmCache kaydı  : {}", e.source),
                format!("Program yolu   : {}", path),
                format!("SHA1 (AmCache) : {}", if e.sha1.is_empty() { "-" } else { &e.sha1 }),
                format!("Yayıncı / ürün : {} / {} {}", e.publisher, e.product, e.version),
                format!("Kayıt zamanı   : {}", when_txt(e.key_time)),
                format!(
                    "Dosya şimdi    : {}",
                    if exists {
                        "DURUYOR"
                    } else {
                        "YOK (silinmiş / taşınmış)"
                    }
                ),
            ];
            if exl || known.is_some() {
                let del = cx.usn_del_path.get(&lp).copied();
                if let Some(d) = del {
                    ev.push(format!("Silinme        : {} (USN günlüğü)", fmt_dt(Some(d))));
                }
                let recent = del.is_some() || e.key_time >= five;
                let (rank, title, reason) = if exl {
                    if exists {
                        (
                            3,
                            "ExLoader bu bilgisayarda DURUYOR",
                            "hile yükleyici ExLoader bilgisayarda (AmCache sürüm bilgisi: SwiftSoft LLC / ExLoader)",
                        )
                    } else if recent {
                        (3, "ExLoader son 5 gün içinde bulunmuş ve SİLİNMİŞ", "hile yükleyici ExLoader son 5 günde bu bilgisayarda çalışmış / bulunmuş ve tarama öncesi silinmiş")
                    } else {
                        (
                            1,
                            "ExLoader daha önce bu bilgisayarda bulunmuş (silinmiş)",
                            "hile yükleyici ExLoader geçmişte bu bilgisayarda bulunmuş; dosyası artık yok",
                        )
                    }
                } else if exists {
                    (
                        3,
                        "Bilinen hile dosyası çalıştırılmış",
                        "AmCache'teki SHA1 doğrulanmış bir hile örneğiyle aynı ve dosya duruyor",
                    )
                } else {
                    (
                        3,
                        "Bilinen hile dosyası çalıştırılmış (silinmiş)",
                        "AmCache'teki SHA1 doğrulanmış bir hile örneğiyle aynı; dosya silinmiş",
                    )
                };
                if let Some(k) = known {
                    ev.push(format!("SHA1 eşleşmesi : {}", k));
                    if rank >= 3 {
                        ev.push(format!(
                            "{} Yerel (DLL / EXE) hile: Minecraft'ın mod listesinde ve loglarında görünmez",
                            crate::private::ISARET
                        ));
                    }
                }
                o.add(
                    if exl { G_EXL } else { G_AMC },
                    rank,
                    &format!("{}: {}", title, path_basename(&path)),
                    &path,
                    del.unwrap_or(e.key_time),
                    reason,
                    ev,
                );
                continue;
            }
            if lp.starts_with(&win) {
                continue;
            }
            if exists {
                scanned += 1;
                content_hit(
                    o,
                    G_AMC,
                    &format!("Çalıştırılmış: {}", path_basename(&path)),
                    &path,
                    e.key_time,
                    "AmCache'e göre çalıştırılmış programın İÇERİĞİ hile / şüpheli",
                    ev,
                );
            } else if e.key_time >= now - 30.0 * 86400.0 {
                gone.push((e.key_time, format!("{}  [{} {}]", path, e.publisher, e.product)));
            }
        }
        for (name, publisher, dir, t) in &progs {
            if amcache_is_exloader(publisher, name, name, "") {
                let exists = !dir.is_empty() && is_dir(dir);
                o.add(
                    G_EXL,
                    3,
                    &format!("ExLoader kurulum kaydı: {}", name),
                    dir,
                    *t,
                    if exists {
                        "AmCache'e göre ExLoader kurulu ve klasörü duruyor"
                    } else {
                        "AmCache'e göre ExLoader kurulmuş; klasörü artık yok (silinmiş)"
                    },
                    vec![
                        format!("Program        : {} ({})", name, publisher),
                        format!("Klasör         : {} ({})", dir, if exists { "duruyor" } else { "YOK" }),
                        format!("Kayıt zamanı   : {}", when_txt(*t)),
                    ],
                );
            }
        }
        if !gone.is_empty() {
            gone.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
            let ev: StrList = gone
                .iter()
                .take(200)
                .map(|(t, p)| format!("{}  {}", when_txt(*t), p))
                .collect();
            o.add(
                G_AMC,
                0,
                &format!(
                    "Son 30 günde çalıştırılmış ama artık OLMAYAN {} program (AmCache)",
                    gone.len()
                ),
                "",
                gone[0].0,
                "AmCache bu programların çalıştığını kaydetmiş ama dosyalar silinmiş / taşınmış (adlar karar değildir)",
                ev,
            );
        }
        o.stats.push(format!(
            "AmCache: {} program kaydı, {} kurulu program; {} mevcut dosyanın içeriği tarandı, {} silinmiş (30 gün)",
            ents.len(),
            progs.len(),
            scanned,
            gone.len()
        ));
    }

    /// ExLoader kaldırma kayıtları (kurulum programının yazdığı yayıncı + ad).
    pub fn uninstall_entries(o: &mut Out) {
        use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let s = |d: &[u8]| -> String {
            let w: Vec<u16> = d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&w).trim_end_matches('\0').to_string()
        };
        for (root, base) in [
            (
                HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
        ] {
            for k in crate::devices::reg_subkeys(root, base) {
                let path = format!("{}\\{}", base, k);
                let v = crate::devices::reg_values(root, &path);
                let g = |n: &str| v.get(n).map(|x| s(&x.data)).unwrap_or_default();
                let (name, publisher, loc) = (g("DisplayName"), g("Publisher"), g("InstallLocation"));
                if !amcache_is_exloader(&publisher, &name, &name, "") {
                    continue;
                }
                let exists = !loc.is_empty() && is_dir(&loc);
                let t = crate::forensic::win::key_time(root, &path).unwrap_or(0.0);
                o.add(
                    G_EXL,
                    3,
                    &format!("ExLoader kurulu (Program Ekle/Kaldır kaydı): {}", name),
                    &loc,
                    t,
                    if exists {
                        "ExLoader kurulum kaydı var ve klasörü duruyor"
                    } else {
                        "ExLoader kurulum kaydı var ama dosyaları silinmiş (kaldırıcı kullanılmadan elle silinmiş)"
                    },
                    vec![
                        format!("Kayıt          : {}", path),
                        format!("Program        : {} / {}", name, publisher),
                        format!("Kurulum klasörü: {} ({})", loc, if exists { "duruyor" } else { "YOK" }),
                        format!("Kayıt zamanı   : {}", when_txt(t)),
                    ],
                );
            }
        }
    }

    /// 1: Gölge kopyalar.
    pub fn shadows(o: &mut Out, stop: &dyn Fn() -> bool) {
        let now = now_epoch();
        let home = crate::forensic::user_home();
        let users_rel = path_dirname(&home).get(2..).unwrap_or("\\Users").to_string();
        let mut n_shadow = 0;
        let mut checked = 0;
        let mut found = 0;
        let mut misses = 0;
        for i in 1..=256 {
            if stop() || misses > 24 {
                break;
            }
            let root = format!("\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy{}", i);
            let mut probe = Vec::new();
            if !list_dir(&format!("{}\\", root), &mut probe) {
                misses += 1;
                continue;
            }
            misses = 0;
            let users = format!("{}{}", root, users_rel);
            if !is_dir(&users) {
                continue;
            }
            n_shadow += 1;
            let snap = file_mtime(&format!("{}\\Windows\\System32\\winevt\\Logs\\System.evtx", root))
                .or_else(|| file_mtime(&format!("{}\\Windows\\System32\\config\\SOFTWARE", root)))
                .unwrap_or(0.0);
            if snap > 0.0 && now - snap > 30.0 * 86400.0 {
                continue;
            }
            let mut profs = Vec::new();
            list_dir(&users, &mut profs);
            for pf in profs.iter().filter(|e| e.is_dir && !e.reparse) {
                for (sub, depth) in [
                    ("Desktop", 4),
                    ("Downloads", 4),
                    ("Documents", 3),
                    ("AppData\\Roaming\\.minecraft", 4),
                    ("AppData\\Roaming", 3),
                    ("AppData\\Local\\Temp", 3),
                ] {
                    if stop() {
                        return;
                    }
                    let sroot = path_join(&pf.path, sub);
                    let mut budget = 30000;
                    let mut files = Vec::new();
                    crate::forensic::walk_files(
                        &sroot,
                        depth,
                        &mut budget,
                        &|n| {
                            matches!(
                                n,
                                "assets"
                                    | "saves"
                                    | "libraries"
                                    | "node_modules"
                                    | ".git"
                                    | "cache"
                                    | "code cache"
                                    | "gpucache"
                            )
                        },
                        &mut files,
                    );
                    for f in files {
                        if !(64..=(96 << 20)).contains(&f.size) {
                            continue;
                        }
                        let rel = &f.path[root.len()..];
                        let live = format!("{}{}", &home[..2], rel);
                        let changed = match (file_size(&live), file_mtime(&live)) {
                            (Some(s), Some(m)) => s != f.size || (m - f.mtime).abs() > 2.0,
                            _ => true,
                        };
                        if !changed {
                            continue;
                        }
                        let Some(head) = read_file(&f.path, 512, 0) else {
                            continue;
                        };
                        if !worth_content(&head) {
                            continue;
                        }
                        checked += 1;
                        let ev = vec![
                            format!("Gölge kopya    : {} (alınma {})", root, when_txt(snap)),
                            format!("Eski konum     : {}", live),
                            format!(
                                "Şimdiki durum  : {}",
                                if is_file(&live) {
                                    "DEĞİŞMİŞ"
                                } else {
                                    "SİLİNMİŞ"
                                }
                            ),
                            format!("Eski sürüm     : {} bayt, {}", f.size, when_txt(f.mtime)),
                        ];
                        if content_hit(
                            o,
                            G_VSS,
                            &format!("Gölge kopyada bulunan dosya: {}", f.name),
                            &live,
                            f.mtime,
                            "dosyanın gölge kopyadaki eski hali hile / şüpheli (bilgisayardan silinmiş ya da değiştirilmiş)",
                            ev,
                        ) {
                            found += 1;
                        }
                    }
                }
            }
        }
        o.stats.push(format!(
            "Gölge kopyalar: {} sistem gölge kopyası, {} silinmiş / değişmiş dosyanın eski hali tarandı, {} bulgu",
            n_shadow, checked, found
        ));
    }

    /// 5: Minecraft'ı başlatan süreç.
    pub fn parents(o: &mut Out) {
        let procs = crate::procs::list_processes();
        let by: HashMap<u32, &crate::client::ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        let mut n = 0;
        for p in &procs {
            if !crate::client::is_minecraft_cmdline(&p.argv) {
                continue;
            }
            n += 1;
            let Some(par) = by.get(&p.ppid) else { continue };
            if par.path.is_empty() || crate::forensic::is_sys_path(&par.path) {
                continue;
            }
            content_hit(
                o,
                G_PAR,
                &format!("Minecraft'ı başlatan program: {}", par.name),
                &par.path,
                par.created.unwrap_or(0.0),
                "Minecraft'ı (javaw) başlatan programın İÇERİĞİ hile / hile yükleyici",
                vec![
                    format!("Minecraft      : {} (PID {})", p.name, p.pid),
                    format!("Başlatan       : {} (PID {})", par.path, par.pid),
                    format!("Komut satırı   : {}", uslice(&par.cmdline, 300)),
                ],
            );
        }
        o.stats.push(format!(
            "Minecraft süreçleri: {} süreç, başlatan programların içeriği tarandı",
            n
        ));
    }

    /// 8: Açılışta çalışanlar.
    pub fn autostart(o: &mut Out, cx: &NtfsCtx, stop: &dyn Fn() -> bool) {
        use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let mut targets: Vec<(String, String)> = Vec::new();
        let s = |d: &[u8]| -> String {
            let w: Vec<u16> = d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&w).trim_end_matches('\0').to_string()
        };
        for (root, rn, base) in [
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            ),
        ] {
            for (k, v) in crate::devices::reg_values(root, base) {
                let cmd = s(&v.data);
                targets.push((
                    norm_target(&cmd),
                    format!("{}\\{} : {} = {}", rn, base, k, uslice(&cmd, 200)),
                ));
            }
        }
        for sd in [
            path_join(&env("APPDATA"), "Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            path_join(&env("ProgramData"), "Microsoft\\Windows\\Start Menu\\Programs\\StartUp"),
        ] {
            let mut ents = Vec::new();
            if list_dir(&sd, &mut ents) {
                for e in ents.iter().filter(|e| e.is_file) {
                    let t = if ends(&py_lower(&e.name), ".lnk") {
                        read_file(&e.path, 1 << 20, 0)
                            .map(|d| crate::journal::lnk_target_path(&d))
                            .unwrap_or_default()
                    } else {
                        e.path.clone()
                    };
                    if !t.is_empty() {
                        targets.push((t, format!("Başlangıç klasörü: {}", e.path)));
                    }
                }
            }
        }
        let tasks = path_join_all(&[&crate::forensic::win_dir(), "System32", "Tasks"]);
        let mut budget = 20000;
        let mut tf = Vec::new();
        crate::forensic::walk_files(&tasks, 6, &mut budget, &|_| false, &mut tf);
        for f in tf {
            let Some(b) = read_file(&f.path, 1 << 20, 0) else {
                continue;
            };
            for c in task_commands(&crate::forensic::utf16_or_utf8(&b)) {
                targets.push((
                    norm_target(&c),
                    format!("Zamanlanmış görev: {}  ->  {}", &f.path[tasks.len()..], uslice(&c, 200)),
                ));
            }
        }
        for svc in crate::devices::reg_subkeys(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services") {
            let path = format!("SYSTEM\\CurrentControlSet\\Services\\{}", svc);
            let v = crate::devices::reg_values(HKEY_LOCAL_MACHINE, &path);
            let ty = v
                .get("Type")
                .filter(|x| x.data.len() >= 4)
                .map(|x| rd32(&x.data))
                .unwrap_or(0);
            if ty & 0x30 == 0 {
                continue; // yalnızca Win32 hizmetleri (sürücüler ayrı bölümde)
            }
            if let Some(ip) = v.get("ImagePath") {
                let cmd = s(&ip.data);
                targets.push((norm_target(&cmd), format!("Hizmet: {} = {}", svc, uslice(&cmd, 200))));
            }
        }
        // WMI kalıcılığı (kilitli depo ham okunur)
        let wmi = path_join_all(&[
            &crate::forensic::win_dir(),
            "System32",
            "wbem",
            "Repository",
            "OBJECTS.DATA",
        ]);
        let mut wmi_consumers = 0;
        if let Some(d) = cx.vol.as_ref().and_then(|v| v.read_path(&wmi, 512 << 20)) {
            let mut from = 0;
            while let Some(k) = memchr::memmem::find(&d[from..], b"CommandLineEventConsumer") {
                let st = from + k;
                wmi_consumers += 1;
                let win = String::from_utf8_lossy(&d[st..(st + 4096).min(d.len())]).into_owned();
                for p in paths_in(&win) {
                    targets.push((norm_target(&p), "WMI CommandLineEventConsumer".to_string()));
                }
                from = st + 24;
                if wmi_consumers > 200 {
                    break;
                }
            }
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut scanned = 0;
        let pre: Vec<String> = targets
            .iter()
            .map(|(t, _)| t.clone())
            .filter(|t| !t.is_empty() && !crate::forensic::is_sys_path(t) && is_file(t))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !stop() {
            crate::forensic::content_check_par(&pre);
        }
        for (t, src) in targets {
            if stop() {
                break;
            }
            if t.is_empty() || crate::forensic::is_sys_path(&t) || !seen.insert(py_lower(&t)) || !is_file(&t) {
                continue;
            }
            scanned += 1;
            content_hit(
                o,
                G_AUTO,
                &format!("Açılışta çalışan: {}", path_basename(&t)),
                &t,
                file_mtime(&t).unwrap_or(0.0),
                "bilgisayar her açıldığında çalışan programın İÇERİĞİ hile / hile yükleyici",
                vec![format!("Kaynak         : {}", src)],
            );
        }
        o.stats.push(format!(
            "Açılışta çalışanlar: {} hedefin içeriği tarandı (Run, Başlangıç, zamanlanmış görev, hizmet, {} WMI tüketicisi)",
            scanned, wmi_consumers
        ));
    }

    /// 9: PowerShell geçmişi + 4104 olayları.
    pub fn powershell(o: &mut Out, homes: &[String]) {
        let mut lines: Vec<PsLine> = Vec::new();
        for h in homes {
            let p = path_join_all(&[
                h,
                "AppData",
                "Roaming",
                "Microsoft",
                "Windows",
                "PowerShell",
                "PSReadLine",
                "ConsoleHost_history.txt",
            ]);
            if let Some(b) = read_file(&p, 16 << 20, 0) {
                let t = file_mtime(&p).unwrap_or(0.0);
                for l in crate::forensic::utf16_or_utf8(&b).lines() {
                    lines.push((l.to_string(), p.clone(), t));
                }
            }
        }
        let mut evs = Vec::new();
        let mut err = String::new();
        if crate::events::query_event_xml(
            "Microsoft-Windows-PowerShell/Operational",
            &[4104],
            30,
            2000,
            &mut evs,
            &mut err,
            None,
        ) {
            for ev in &evs {
                let Some(root) = ev.root.as_deref() else { continue };
                let t = crate::forensic::win::event_time(root);
                let mut all = Vec::new();
                crate::forensic::win::walk_xml(root, &mut all);
                for n in all {
                    if n.attr("Name") == "ScriptBlockText" {
                        for l in n.text.lines().take(400) {
                            lines.push((l.to_string(), "PowerShell olay günlüğü 4104".into(), t));
                        }
                    }
                }
            }
        }
        let mut by: BTreeMap<(i32, &'static str), Vec<PsLine>> = BTreeMap::new();
        let mut targets: BTreeSet<String> = BTreeSet::new();
        for (l, src, t) in &lines {
            if let Some((rank, what)) = ps_line_kind(l) {
                by.entry((rank, what))
                    .or_default()
                    .push((uslice(l.trim(), 300), src.clone(), *t));
                if rank == 0 && what.contains("indirme") {
                    for p in paths_in(l) {
                        targets.insert(p);
                    }
                }
            }
        }
        for ((rank, what), v) in by {
            let mut ev: StrList = Vec::new();
            let mut uniq: BTreeSet<String> = BTreeSet::new();
            for (l, src, _) in &v {
                if uniq.insert(l.clone()) {
                    ev.push(format!("{}  [{}]", l, src));
                }
            }
            o.add(
                G_PS,
                rank,
                &format!("PowerShell: {} ({})", what, uniq.len()),
                "",
                v.iter().map(|x| x.2).fold(0.0, f64::max),
                if rank >= 1 {
                    "elle yazılmış iz silme komutu: tarama öncesi kayıtlar bilerek silinmiş"
                } else {
                    "komut geçmişinde dikkat çeken satırlar (tek başına kanıt değildir)"
                },
                ev,
            );
        }
        for t in targets {
            if is_file(&t) {
                content_hit(
                    o,
                    G_PS,
                    &format!("PowerShell ile indirilen: {}", path_basename(&t)),
                    &t,
                    file_mtime(&t).unwrap_or(0.0),
                    "komut satırından indirilen dosyanın İÇERİĞİ hile",
                    vec![],
                );
            }
        }
        o.stats
            .push(format!("PowerShell: {} komut satırı incelendi", lines.len()));
    }

    /// 10: USB / harici disk geçmişi.
    pub fn usb(o: &mut Out) {
        use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
        let base = "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR";
        let mut rows: Vec<(f64, String)> = Vec::new();
        for dev in crate::devices::reg_subkeys(HKEY_LOCAL_MACHINE, base) {
            for ser in crate::devices::reg_subkeys(HKEY_LOCAL_MACHINE, &format!("{}\\{}", base, dev)) {
                let path = format!("{}\\{}\\{}", base, dev, ser);
                let v = crate::devices::reg_values(HKEY_LOCAL_MACHINE, &path);
                let fname = v
                    .get("FriendlyName")
                    .map(|x| {
                        let w: Vec<u16> = x
                            .data
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .collect();
                        String::from_utf16_lossy(&w).trim_end_matches('\0').to_string()
                    })
                    .unwrap_or_else(|| dev.clone());
                let t = crate::forensic::win::key_time(HKEY_LOCAL_MACHINE, &path).unwrap_or(0.0);
                rows.push((t, format!("{}  {}  (seri {})", when_txt(t), fname, ser)));
            }
        }
        let mut evs = Vec::new();
        let mut err = String::new();
        if crate::events::query_event_xml(
            "Microsoft-Windows-Partition/Diagnostic",
            &[1006],
            30,
            300,
            &mut evs,
            &mut err,
            None,
        ) {
            for ev in &evs {
                let Some(root) = ev.root.as_deref() else { continue };
                let t = crate::forensic::win::event_time(root);
                let mut d: BTreeMap<String, String> = BTreeMap::new();
                let mut all = Vec::new();
                crate::forensic::win::walk_xml(root, &mut all);
                for n in all {
                    let k = n.attr("Name");
                    if matches!(k.as_str(), "Manufacturer" | "Model" | "SerialNumber" | "Capacity") {
                        d.insert(k, n.text.trim().to_string());
                    }
                }
                if d.get("Capacity").is_some_and(|c| c != "0") {
                    rows.push((
                        t,
                        format!(
                            "{}  {} {} (seri {}) bağlandı  [Partition/Diagnostic 1006]",
                            when_txt(t),
                            d.get("Manufacturer").cloned().unwrap_or_default(),
                            d.get("Model").cloned().unwrap_or_default(),
                            d.get("SerialNumber").cloned().unwrap_or_default()
                        ),
                    ));
                }
            }
        }
        if !rows.is_empty() {
            rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
            let recent = rows.iter().filter(|r| r.0 >= now_epoch() - 5.0 * 86400.0).count();
            o.add(
                G_USB,
                0,
                &format!("USB / harici disk geçmişi ({} kayıt, son 5 günde {})", rows.len(), recent),
                "",
                rows[0].0,
                "bilgisayara takılmış USB / harici diskler: hile tarama öncesi çıkarılan bir diskte tutulmuş olabilir (diski göstermesini isteyin)",
                rows.iter().take(80).map(|r| r.1.clone()).collect(),
            );
        }
        o.stats.push(format!("USB geçmişi: {} kayıt", rows.len()));
    }

    /// Takılı çıkarılabilir diskler (genel taramanın kullanıcı modunda kapsanmaz).
    pub fn removable_roots() -> StrList {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        let mut out = Vec::new();
        // SAFETY: parametresiz Win32 çağrısı.
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let r = format!("{}:\\", (b'A' + i as u8) as char);
            let w: Vec<u16> = r.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: w NUL sonlu geçerli dizgi.
            if unsafe { GetDriveTypeW(PCWSTR(w.as_ptr())) } == 2 {
                out.push(r);
            }
        }
        out
    }
}

/// Hileli bulunan dosyalara zaman damgası oynanma kanıtı ekler (karar değiştirmez).
#[cfg(windows)]
pub fn annotate_timestomp(results: &mut [crate::disk::ResultP]) {
    let mut vols: HashMap<char, Option<crate::ntfs::Vol>> = HashMap::new();
    for r in results.iter_mut() {
        if r.rank < 1 || r.file.contains(" !/ ") || r.file.as_bytes().get(1) != Some(&b':') {
            continue;
        }
        let letter = r.file.chars().next().unwrap_or('C').to_ascii_uppercase();
        let v = vols
            .entry(letter)
            .or_insert_with(|| crate::ntfs::Vol::open(letter).ok());
        let Some(v) = v else { continue };
        let Some(rec) = v.rec_of_path(&r.file) else { continue };
        if let Some(ev) = crate::ntfs::timestomp_evidence(&rec) {
            let m = std::sync::Arc::make_mut(r);
            m.notes.push("ZAMAN DAMGASI OYNANMIŞ (timestomp):".to_string());
            m.notes.extend(ev.into_iter().map(|x| format!("  {}", x)));
        }
    }
}

#[cfg(not(windows))]
pub fn annotate_timestomp(_results: &mut [crate::disk::ResultP]) {}

/// Genel Tarama derin analiz bölümü.
pub fn scan_deep(o: &mut Out, full: bool, stop: &dyn Fn() -> bool, say: &dyn Fn(&str)) {
    #[cfg(windows)]
    {
        let guard = |o: &mut Out, name: &str, f: &mut dyn FnMut(&mut Out)| {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(o))).is_err() {
                o.errors.push(format!("{} bölümü tamamlanamadı", name));
            }
        };
        say("Derin analiz: ham NTFS ve USN silme kayıtları okunuyor...");
        let cx = win::ntfs_ctx(o);
        if !stop() {
            say("Derin analiz: AmCache (silinmiş programların SHA1 / sürüm bilgisi) ve ExLoader...");
            guard(o, G_AMC, &mut |o| win::amcache(o, &cx, stop));
            guard(o, G_EXL, &mut win::uninstall_entries);
        }
        if !stop() {
            say("Derin analiz: silinmiş dosyalar diskten kurtarılıyor, gizlenmiş dosyalar aranıyor...");
            guard(o, G_DEL, &mut |o| win::mft_checks(o, &cx, stop));
        }
        if !stop() {
            say("Derin analiz: gölge kopyalardaki silinmiş dosyalar taranıyor...");
            guard(o, G_VSS, &mut |o| win::shadows(o, stop));
        }
        if !stop() {
            say("Derin analiz: Minecraft'ı başlatan program, açılışta çalışanlar...");
            guard(o, G_PAR, &mut win::parents);
            guard(o, G_AUTO, &mut |o| win::autostart(o, &cx, stop));
        }
        if !stop() {
            say("Derin analiz: PowerShell geçmişi ve USB geçmişi...");
            let mut homes = vec![crate::forensic::user_home()];
            let users = path_dirname(&homes[0]);
            let mut ents = Vec::new();
            if list_dir(&users, &mut ents) {
                for e in ents.iter().filter(|e| e.is_dir && !e.reparse) {
                    if !homes.iter().any(|h| path_norm(h) == path_norm(&e.path)) {
                        homes.push(e.path.clone());
                    }
                }
            }
            guard(o, G_PS, &mut |o| win::powershell(o, &homes));
            guard(o, G_USB, &mut win::usb);
        }
        if !full && !stop() {
            let rem = win::removable_roots();
            if !rem.is_empty() {
                say("Derin analiz: takılı USB / harici diskler taranıyor...");
                let mut ds = crate::disk::DiskScanner::new(rem.clone(), None, None, 0, Vec::new());
                let d = ds.run();
                for r in d.results.iter().filter(|r| r.rank >= 1) {
                    let mut ev = vec![format!("Disk           : {}", rem.join(", "))];
                    ev.extend(crate::report::mod_lines(r, "  "));
                    o.add(
                        G_USB,
                        r.rank,
                        &format!("Takılı USB / harici diskte: {}", path_basename(&r.file)),
                        &r.file,
                        file_mtime(&r.file).unwrap_or(0.0),
                        "takılı çıkarılabilir diskteki dosyanın İÇERİĞİ hile / şüpheli",
                        ev,
                    );
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (o, full, stop, say);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mini_zip(name: &str, body: &[u8]) -> Vec<u8> {
        let crc = crc32fast::hash(body);
        let n = name.as_bytes();
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(n.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(n);
        z.extend_from_slice(body);
        let cd = z.len();
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(n.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0u8; 12]);
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(n);
        let cl = z.len() - cd;
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        z.extend_from_slice(&(cl as u32).to_le_bytes());
        z.extend_from_slice(&(cd as u32).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn ads_yapi_ve_aday() {
        // aday seçimi: meta dosyalar / $ akışlar / boyut / WOF
        assert!(ads_candidate(100, "notlar.txt", "gizli", 5000, 0));
        assert!(!ads_candidate(11, "x", "gizli", 5000, 0));
        assert!(!ads_candidate(100, "$UsnJrnl", "$J", 5000, 0));
        assert!(!ads_candidate(100, "a.txt", "$DATA", 5000, 0));
        assert!(!ads_candidate(100, "a.txt", "gizli", 10, 0));
        assert!(!ads_candidate(
            100,
            "a.exe",
            "WofCompressedData",
            5000,
            crate::ntfs::REPARSE_WOF
        ));
        assert!(ads_candidate(100, "a.exe", "WofCompressedData", 5000, 0)); // etiket yoksa ad işe yaramaz
                                                                            // yapı: PE
        let mut pe = vec![0u8; 0x80];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x40;
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(ads_code_kind(&pe), Some("Windows programı / DLL"));
        pe[0x41] = b'X';
        assert_eq!(ads_code_kind(&pe), None); // yalnız "MZ" yetmez
                                              // Java sınıfı
        let mut cls = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52];
        cls.extend_from_slice(&[0u8; 8]);
        assert_eq!(ads_code_kind(&cls), Some("Java sınıf dosyası"));
        // jar: içinde .class olan zip; .class olmayan zip (ör. belge) sayılmaz
        assert_eq!(ads_code_kind(&mini_zip("a/B.class", &cls)), Some("Java arşivi (jar)"));
        assert_eq!(ads_code_kind(&mini_zip("word/document.xml", b"<x/>")), None);
        assert_eq!(ads_code_kind(b"[ZoneTransfer]\r\nZoneId=3\r\n"), None);
    }

    #[test]
    fn exloader_and_ps() {
        assert!(amcache_is_exloader("SwiftSoft LLC", "ExLoader", "", ""));
        assert!(amcache_is_exloader("swiftsoft llc", "", "exloader.exe", ""));
        assert!(!amcache_is_exloader("Other Corp", "ExLoader", "", ""));
        assert!(!amcache_is_exloader("SwiftSoft LLC", "IndexLoader", "", ""));
        assert_eq!(ps_line_kind("fsutil usn deletejournal /d c:").unwrap().0, 1);
        assert_eq!(ps_line_kind("wevtutil cl System").unwrap().0, 1);
        assert_eq!(
            ps_line_kind("Remove-Item C:\\Windows\\Prefetch\\* -Force").unwrap().0,
            1
        );
        assert_eq!(ps_line_kind("iwr https://x/y.jar -OutFile C:\\a\\y.jar").unwrap().0, 0);
        assert!(ps_line_kind("Get-ChildItem").is_none());
        assert!(ps_line_kind("iwr https://x/page.html").is_none());
    }

    #[test]
    fn paths_and_tasks() {
        assert_eq!(
            paths_in("iwr https://x -OutFile C:\\Users\\a\\x.jar; start \"D:\\b c\\y.exe\" -q"),
            vec!["C:\\Users\\a\\x.jar".to_string(), "D:\\b c\\y.exe".to_string()]
        );
        let x =
            "<Task><Actions><Exec><Command>\"C:\\p\\a.exe\"</Command><Arguments>-x</Arguments></Exec></Actions></Task>";
        assert_eq!(task_commands(x), vec!["C:\\p\\a.exe -x".to_string()]);
        assert_eq!(norm_target("\"C:\\p q\\a.exe\" --silent"), "C:\\p q\\a.exe");
        assert!(interesting_name("A.JAR") && !interesting_name("a.txt"));
        assert!(worth_content(b"MZ\x90\0") && worth_content(b"PK\x03\x04") && !worth_content(b"hello"));
    }
}
