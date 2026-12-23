//! Tarayıcı sekmesi ekleri: önbellekteki hile dosyaları ve indirme kaynağı.
//!
//!  6. Önbellek: İndirilenler'den silinen dosyanın kopyası önbellekte kalabilir:
//!     - WinINet (INetCache): hile yükleyicileri yükü URLDownloadToFile ile çeker, kopyası burada kalır,
//!     - Chromium tabanlılar ve Discord (Cache_Data: blok dosyaları ve "simple cache" girdileri),
//!     - Firefox (cache2/entries).
//!
//!     Önbellek girdisinin içinden yük (PE / jar / arşiv) ayıklanıp İÇERİĞİ taranır.
//!  7. İndirme kaynağı: Windows indirilen dosyaya Zone.Identifier ekler (HostUrl / ReferrerUrl).
//!     İçeriği hile çıkan indirilmiş dosyanın nereden geldiği kanıta yazılır (Discord / Telegram
//!     indirmeleri dahil).
//!
//! Yalnızca İÇERİĞİ hile / şüpheli çıkan girdiler yazılır; diğer önbellek ve indirme
//! kayıtları rapora girmez.

use crate::browser::BrowserHit;
use crate::forensic::{content_check, walk_files, when_txt};
use crate::util::*;
use std::collections::BTreeSet;

const SIMPLE_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;

/// Önbellek girdisinden (adres, yükün başladığı ofset, yükün bittiği ofset).
pub fn cache_payload(d: &[u8]) -> (String, usize, usize) {
    // Chromium "simple cache": sihirli sayı + anahtar (adres) + veri akışı
    if d.len() > 24 && rd64(d) == SIMPLE_MAGIC {
        let klen = rd32(&d[12..]) as usize;
        for koff in [20usize, 24] {
            if koff + klen <= d.len() && klen > 4 {
                let key = String::from_utf8_lossy(&d[koff..koff + klen]).into_owned();
                if key.contains("http") {
                    let url = key.rsplit(' ').next().unwrap_or(&key).to_string();
                    return (url, koff + klen, d.len());
                }
            }
        }
        return (String::new(), 24.min(d.len()), d.len());
    }
    // Firefox cache2: veri başta, üst veri sonda (son 4 bayt = üst verinin ofseti, büyük endian)
    if d.len() > 8 {
        let n = d.len();
        let meta = u32::from_be_bytes([d[n - 4], d[n - 3], d[n - 2], d[n - 1]]) as usize;
        if meta > 0 && meta < n - 4 {
            if let Some(k) = memchr::memmem::find(&d[meta..], b":http") {
                let st = meta + k + 1;
                let en = d[st..]
                    .iter()
                    .position(|&c| c == 0 || c < 0x20)
                    .map(|e| st + e)
                    .unwrap_or(n);
                let url = String::from_utf8_lossy(&d[st..en]).into_owned();
                return (url, 0, meta);
            }
        }
    }
    (String::new(), 0, d.len())
}

/// Yükün gerçekte başladığı yer (bazı girdilerde başta küçük başlık olur).
pub fn payload_start(d: &[u8], from: usize) -> Option<usize> {
    let end = (from + 4096).min(d.len());
    if from >= end {
        return None;
    }
    let w = &d[from..end];
    for (sig, ok) in [
        (&b"PK\x03\x04"[..], true),
        (&b"MZ"[..], d.len() > from + 0x40),
        (&b"\xCA\xFE\xBA\xBE"[..], true),
        (&b"7z\xBC\xAF\x27\x1C"[..], true),
        (&b"Rar!\x1A\x07"[..], true),
    ] {
        if ok {
            if let Some(k) = memchr::memmem::find(w, sig) {
                if sig == b"MZ" {
                    let p = from + k;
                    let lf = d.get(p + 0x3c..p + 0x40).map(rd32).unwrap_or(0) as usize;
                    if d.get(p + lf..p + lf + 4) != Some(b"PE\0\0") {
                        continue;
                    }
                }
                return Some(from + k);
            }
        }
    }
    None
}

/// Zone.Identifier içeriği: (HostUrl, ReferrerUrl).
pub fn parse_zone(text: &str) -> (String, String) {
    let mut h = String::new();
    let mut r = String::new();
    for l in text.lines() {
        if let Some(v) = l.trim().strip_prefix("HostUrl=") {
            h = v.trim().to_string();
        } else if let Some(v) = l.trim().strip_prefix("ReferrerUrl=") {
            r = v.trim().to_string();
        }
    }
    (h, r)
}

pub fn zone_of(path: &str) -> Option<(String, String)> {
    let b = read_file(&format!("{}:Zone.Identifier", path), 64 << 10, 0)?;
    let (h, r) = parse_zone(&crate::forensic::utf16_or_utf8(&b));
    if h.is_empty() && r.is_empty() {
        None
    } else {
        Some((h, r))
    }
}

fn host_of(url: &str) -> String {
    let u = url.split("://").nth(1).unwrap_or(url);
    u.split(['/', '?', '#']).next().unwrap_or("").to_string()
}

fn hit(
    kind: &str,
    title: String,
    url: &str,
    file: &str,
    t: f64,
    rank: i32,
    reason: &str,
    detail: StrList,
) -> BrowserHit {
    let (verdict, tag) = crate::forensic::tag_of(rank);
    BrowserHit {
        kind: kind.to_string(),
        browser: "Önbellek / indirme kaynağı".to_string(),
        title,
        url: url.to_string(),
        host: host_of(url),
        file_path: file.to_string(),
        file_exists: is_file(file),
        when: if t > 0.0 { fmt_dt(Some(t)) } else { String::new() },
        verdict,
        tag,
        reason: reason.to_string(),
        detail,
        ..Default::default()
    }
}

fn cache_dirs() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let la = env("LOCALAPPDATA");
    let ad = env("APPDATA");
    for sub in [
        "Microsoft\\Windows\\INetCache\\IE",
        "Microsoft\\Windows\\INetCache\\Low\\IE",
    ] {
        let p = path_join(&la, sub);
        if is_dir(&p) {
            out.push((p, "WinINet önbelleği (programların indirdikleri)".into()));
        }
    }
    for base in [&la, &ad] {
        if base.is_empty() {
            continue;
        }
        let mut budget = 60000;
        let mut found: Vec<String> = Vec::new();
        find_dirs(base, 7, &mut budget, &mut found);
        for d in found {
            let low = py_lower(&d);
            let label = if low.contains("\\discord") {
                "Discord önbelleği"
            } else if low.contains("mozilla") {
                "Firefox önbelleği"
            } else {
                "Tarayıcı / uygulama önbelleği"
            };
            out.push((d, label.to_string()));
        }
    }
    out
}

fn find_dirs(root: &str, depth: i32, budget: &mut i32, out: &mut StrList) {
    if depth < 0 || *budget <= 0 {
        return;
    }
    let mut ents = Vec::new();
    if !list_dir(root, &mut ents) {
        return;
    }
    for e in ents.iter().filter(|e| e.is_dir && !e.reparse && !e.is_link) {
        *budget -= 1;
        let l = py_lower(&e.name);
        if l == "cache_data" || (l == "entries" && py_lower(root).ends_with("cache2")) {
            out.push(e.path.clone());
            continue;
        }
        if matches!(
            l.as_str(),
            "node_modules" | ".git" | "packages" | "temp" | "crashpad" | "gpucache" | "code cache"
        ) {
            continue;
        }
        find_dirs(&e.path, depth - 1, budget, out);
    }
}

/// Başında yük (PE / jar / arşiv) olan girdilerin sırası ve adresi; yük girdinin başında ya da anahtarın hemen
/// ardındadır. On binlerce küçük dosyanın her açılışında virüsten koruma beklendiği için birkaç iş parçacığıyla okunur.
fn with_payload(files: &[crate::util::DirEntry], stopped: &(dyn Fn() -> bool + Sync)) -> Vec<(usize, String)> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|sc| {
        for _ in 0..4.min(files.len()) {
            sc.spawn(|| {
                crate::load::background();
                while !stopped() {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(f) = files.get(i) else { break };
                    let Some(head) = read_file(&f.path, 8192, 0) else {
                        continue;
                    };
                    let (url, st, _) = cache_payload(&head);
                    if payload_start(&head, st.min(head.len())).is_some() {
                        out.lock().unwrap_or_else(|e| e.into_inner()).push((i, url));
                    }
                }
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_unstable_by_key(|x| x.0);
    v
}

/// Önbellek ve indirme kaynağı bulguları (yalnızca içeriği hile / şüpheli olanlar).
pub fn web_traces(days: i32, stop: Option<&StopFlag>, say: &dyn Fn(&str)) -> (Vec<BrowserHit>, StrList) {
    let stopped = || stop.is_some_and(|f| f.is_set());
    let mut hits: Vec<BrowserHit> = Vec::new();
    let mut notes: StrList = Vec::new();
    let cutoff = now_epoch() - (days.max(30) as f64) * 86400.0;
    let tmp = make_temp_dir("jscache");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let (mut entries, mut payloads) = (0usize, 0usize);
    // 6) önbellekler
    for (dir, label) in cache_dirs() {
        if stopped() {
            break;
        }
        say(&format!("Önbellek taranıyor: {}", dir));
        let mut budget = 200_000;
        let mut files = Vec::new();
        walk_files(&dir, 3, &mut budget, &|_| false, &mut files);
        files.retain(|f| f.size >= 1024 && f.size <= (96 << 20) && f.mtime >= cutoff);
        entries += files.len();
        for (i, url0) in with_payload(&files, &stopped) {
            if stopped() {
                break;
            }
            let f = &files[i];
            let Some(d) = read_file(&f.path, -1, 0) else { continue };
            let (url, st, en) = cache_payload(&d);
            let url = if url.is_empty() { url0 } else { url };
            let Some(ps) = payload_start(&d[..en.min(d.len())], st) else {
                continue;
            };
            let body = &d[ps..en.min(d.len())];
            let sha = sha1_hex(body);
            if !seen.insert(sha.clone()) {
                continue;
            }
            payloads += 1;
            let p = path_join(&tmp, &format!("c{}.bin", payloads));
            if !write_file(&p, body) {
                continue;
            }
            let cc = content_check(&p);
            let _ = std::fs::remove_file(&p);
            let Some((rank, what, cev)) = cc else { continue };
            let mut detail = vec![
                format!(
                    "[{}]  Önbellekte hile dosyası: {}",
                    goster_buyuk(&crate::forensic::tag_of(rank).0),
                    label
                ),
                format!("  Önbellek dosyası : {}", f.path),
                format!(
                    "  Kaynak adres     : {}",
                    if url.is_empty() {
                        "(önbellek dizininde kayıtlı değil)"
                    } else {
                        &url
                    }
                ),
                format!("  Önbelleğe giriş  : {}", when_txt(f.mtime)),
                format!("  Yük              : {} bayt, SHA1 {}", body.len(), sha),
                format!("  İçerik           : {}", what),
            ];
            detail.extend(cev.into_iter().map(|x| format!("    - {}", x)));
            detail
                .push("  Not              : dosya diskten silinse bile önbellekteki kopyası içerikten tarandı".into());
            hits.push(hit(
                "önbellek",
                format!("Önbellekte hile dosyası ({})", label),
                &url,
                &f.path,
                f.mtime,
                rank,
                "indirilen / açılan dosyanın önbellekteki kopyasının İÇERİĞİ hile / şüpheli",
                detail,
            ));
        }
    }
    remove_tree(&tmp);
    // 7) indirilen dosyalar ve kaynakları
    let home = crate::forensic::user_home();
    let mut dl_checked = 0;
    for sub in [
        "Downloads",
        "Desktop",
        "Documents",
        "Masaüstü",
        "Downloads\\Telegram Desktop",
        "Documents\\Telegram Desktop",
    ] {
        if stopped() {
            break;
        }
        let mut budget = 40000;
        let mut files = Vec::new();
        walk_files(
            &path_join(&home, sub),
            4,
            &mut budget,
            &|n| matches!(n, "node_modules" | ".git"),
            &mut files,
        );
        for f in files {
            if stopped() {
                break;
            }
            if !(64..=(96 << 20)).contains(&f.size) || !seen.insert(py_lower(&f.path)) {
                continue;
            }
            let Some(zone) = zone_of(&f.path) else { continue };
            let Some(head) = read_file(&f.path, 512, 0) else {
                continue;
            };
            if !crate::deep::worth_content(&head) {
                continue;
            }
            dl_checked += 1;
            let Some((rank, what, cev)) = content_check(&f.path) else {
                continue;
            };
            let mut detail = vec![
                format!(
                    "[{}]  İndirilen dosya hile: {}",
                    goster_buyuk(&crate::forensic::tag_of(rank).0),
                    f.name
                ),
                format!("  Dosya            : {}", f.path),
                format!("  İndirme kaynağı  : {}", if zone.0.is_empty() { "-" } else { &zone.0 }),
                format!("  Yönlendiren sayfa: {}", if zone.1.is_empty() { "-" } else { &zone.1 }),
                format!("  Dosya zamanı     : {}", when_txt(f.mtime)),
                format!("  İçerik           : {}", what),
            ];
            detail.extend(cev.into_iter().map(|x| format!("    - {}", x)));
            detail.push(
                "  Not              : kaynak, Windows'un indirilen dosyaya eklediği Zone.Identifier kaydından okundu"
                    .into(),
            );
            hits.push(hit(
                "indirme kaynağı",
                format!("İndirilen hile dosyası: {}", f.name),
                &zone.0,
                &f.path,
                f.mtime,
                rank,
                "indirilen dosyanın İÇERİĞİ hile / şüpheli (kaynağı Zone.Identifier'da)",
                detail,
            ));
        }
    }
    notes.push(format!(
        "Önbellek: {} girdi incelendi, {} yük (PE / jar / arşiv) içerikten tarandı; indirme kaynağı kaydı olan {} dosya tarandı",
        entries, payloads, dl_checked
    ));
    (hits, notes)
}

/// Mevcut indirme satırlarına Zone.Identifier kaynağını ekler.
pub fn annotate_download_sources(hits: &mut [BrowserHit]) {
    for h in hits.iter_mut() {
        if h.file_path.is_empty() || !h.file_exists {
            continue;
        }
        if let Some((host, refr)) = zone_of(&h.file_path) {
            h.detail.push(format!(
                "  Zone.Identifier : kaynak {} / yönlendiren {}",
                if host.is_empty() { "-" } else { &host },
                if refr.is_empty() { "-" } else { &refr }
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_cache_and_firefox() {
        let mut d = SIMPLE_MAGIC.to_le_bytes().to_vec();
        let key = b"1/0/_dk_https://a.com https://a.com https://cdn.x.com/h.jar";
        d.extend_from_slice(&5u32.to_le_bytes());
        d.extend_from_slice(&(key.len() as u32).to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(key);
        d.extend_from_slice(b"PK\x03\x04rest");
        let (url, st, en) = cache_payload(&d);
        assert_eq!(url, "https://cdn.x.com/h.jar");
        assert_eq!(payload_start(&d, st), Some(st));
        assert_eq!(en, d.len());
        // Firefox: veri + üst veri + ofset
        let mut f = b"MZ".to_vec();
        f.resize(0x40, 0);
        f[0x3c] = 0x40;
        f.extend_from_slice(b"PE\0\0");
        let meta = f.len() as u32;
        f.extend_from_slice(b"xxxxa,:https://e.com/x.exe\0");
        f.extend_from_slice(&meta.to_be_bytes());
        let (u2, s2, e2) = cache_payload(&f);
        assert_eq!(u2, "https://e.com/x.exe");
        assert_eq!((s2, e2), (0, meta as usize));
        assert_eq!(payload_start(&f, 0), Some(0));
        assert_eq!(payload_start(b"just text here", 0), None);
    }

    #[test]
    fn zone_parse() {
        let z = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://discord.com/channels/1\r\nHostUrl=https://cdn.discordapp.com/attachments/1/2/x.jar\r\n";
        let (h, r) = parse_zone(z);
        assert!(h.starts_with("https://cdn.discordapp.com"));
        assert!(r.starts_with("https://discord.com"));
        assert_eq!(host_of(&h), "cdn.discordapp.com");
    }
}
