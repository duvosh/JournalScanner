//! İz silme belirtileri (Journal Geçmişi, `forensic::scan_traces` içinden çağrılır).
//!
//! `forensic::check_wipes` toplu silmelere bakar (USN, olay günlüğü, Prefetch, loglar). Buradakiler daha ince izler:
//!   - çalıştırma kaydı tutan Windows hizmetleri kapatılmış mı,
//!   - BAM / UserAssist çalıştırma geçmişi boşaltılmış mı,
//!   - bir programın kendisi ile Prefetch kaydı birlikte silinmiş mi (kendini silen program),
//!   - sistem saati elle geri alınmış mı,
//!   - Geri Dönüşüm Kutusu tarama öncesinde boşaltılmış mı, temizlik aracı çalıştırılmış mı,
//!   - taramadan hemen önce birden çok iz birlikte silinmiş mi.
//!
//! "FPS artırma" ve gizlilik araçları da bu ayarların bir kısmını değiştirir. Böyle açıklanabilen her şey yalnızca
//! BİLGİ'dir; ŞÜPHELİ için normal kullanımda oluşmayan bir durum gerekir. KESİN hiç verilmez.

use crate::forensic::{FHit, G_WIPE};
use crate::util::*;
use std::collections::BTreeMap;

const HOUR: f64 = 3600.0;
const DAY: f64 = 86400.0;

/// Prefetch dosya adındaki program adı: "HILE.EXE-1A2B3C4D.pf" -> "hile.exe" (Windows adı 29 harfte keser).
pub fn pf_program(name: &str) -> Option<String> {
    let l = py_lower(name);
    let (prog, hash) = l.strip_suffix(".pf")?.rsplit_once('-')?;
    (hash.len() == 8 && hash.bytes().all(|c| c.is_ascii_hexdigit()) && !prog.is_empty()).then(|| prog.to_string())
}

/// Prefetch adı bu programın mı (29 harfte kesilme dahil).
pub fn pf_matches(prog: &str, exe: &str) -> bool {
    let cut: String = exe.chars().take(29).collect();
    prog == exe || (exe.chars().count() > 29 && prog == cut)
}

/// Kendini silen program: dosyası ile Prefetch kaydı bir saat içinde birlikte silinmiş.
/// Dönüş: (program yolu, dosyanın silinmesi, Prefetch kaydının silinmesi).
pub fn self_wiped(exe_del: &[(f64, String)], pf_del: &[(f64, String)]) -> Vec<(String, f64, f64)> {
    let mut best: BTreeMap<String, (String, f64, f64)> = BTreeMap::new();
    for (tp, pf) in pf_del {
        let Some(prog) = pf_program(path_basename(pf).as_ref()) else {
            continue;
        };
        for (te, exe) in exe_del {
            let l = py_lower(exe);
            if (te - tp).abs() <= HOUR && pf_matches(&prog, path_basename(&l).as_ref()) {
                best.insert(l, (exe.clone(), *te, *tp));
            }
        }
    }
    best.into_values().collect()
}

/// Sistem saati değişikliği elle geri alma mı: en az 12 saat geri ve değiştiren Windows'un saat hizmeti değil.
pub fn clock_set_back(old: f64, new: f64, process: &str) -> bool {
    old > 0.0 && new > 0.0 && old - new >= 12.0 * HOUR && !py_lower(process).ends_with("svchost.exe")
}

/// Son 24 saatteki ayrı ayrı şüpheli izler.
pub fn recent_wipes(hits: &[FHit], now: f64) -> Vec<(f64, String)> {
    let mut v: Vec<(f64, String)> = hits
        .iter()
        .filter(|h| h.group == G_WIPE && h.rank >= 1 && h.t > 0.0 && now - h.t <= DAY && h.t <= now + HOUR)
        .map(|h| (h.t, h.title.clone()))
        .collect();
    v.sort_by(|a, b| a.1.cmp(&b.1));
    v.dedup_by(|a, b| a.1 == b.1);
    v
}

/// İz temizleyen bilinen araçlar (ad yalnızca BİLGİ üretir).
pub fn cleaner_name(exe: &str) -> Option<&'static str> {
    let l = py_lower(exe);
    [
        ("ccleaner", "CCleaner"),
        ("bleachbit", "BleachBit"),
        ("privazer", "PrivaZer"),
        ("usboblivion", "USB Oblivion"),
        ("shellbag_analyzer", "Shellbag Analyzer & Cleaner"),
        ("wisecare365", "Wise Care 365"),
        ("wisediskcleaner", "Wise Disk Cleaner"),
        ("sdelete", "SDelete"),
    ]
    .iter()
    .find(|(k, _)| l.starts_with(k))
    .map(|x| x.1)
}

#[cfg(windows)]
pub use win::check;

#[cfg(windows)]
mod win {
    use super::*;
    use crate::devices::{reg_subkeys, reg_values};
    use crate::forensic::{win as fw, Out};
    use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    const SVC: &str = "SYSTEM\\CurrentControlSet\\Services\\";

    fn dword(root: HKEY, key: &str, name: &str) -> Option<u32> {
        reg_values(root, key)
            .get(name)
            .filter(|x| x.data.len() >= 4)
            .map(|x| rd32(&x.data))
    }

    /// `deleted`: silinen program dosyaları, `pf_del`: silinen Prefetch kayıtları, `recycled`: boşaltılan kutu öğeleri.
    pub fn check(o: &mut Out, deleted: &[(f64, String)], pf_del: &[(f64, String)], recycled: &[(f64, String)]) {
        let now = now_epoch();
        let install = fw::os_install_time().unwrap_or(0.0);
        let old_system = install > 0.0 && now - install > 14.0 * DAY;
        services(o, now);
        histories(o, now, old_system);
        clock(o);

        let mut gone = self_wiped(deleted, pf_del);
        gone.sort_by(|a, b| b.1.total_cmp(&a.1));
        if let Some(newest) = gone.first().map(|g| g.1) {
            let ev = gone
                .iter()
                .take(60)
                .map(|(p, te, tp)| format!("{}  {}  (Prefetch kaydı: {})", fmt_dt(Some(*te)), p, fmt_dt(Some(*tp))))
                .collect();
            o.add(
                G_WIPE,
                1,
                &format!("Program, çalıştırma kaydıyla birlikte silinmiş ({})", gone.len()),
                "",
                newest,
                "çalıştırılmış program ile Prefetch kaydı bir saat içinde birlikte silinmiş; kaldırma programları Prefetch kaydına dokunmaz, kendini silen programlar dokunur",
                ev,
            );
        }

        let day: Vec<&(f64, String)> = recycled.iter().filter(|x| now - x.0 <= DAY).collect();
        if let Some(last) = day.iter().map(|x| x.0).reduce(f64::max) {
            o.add(
                G_WIPE,
                0,
                &format!("Geri Dönüşüm Kutusu'ndan {} öğe çıkmış (son 24 saat)", day.len()),
                "",
                last,
                "kutu boşaltılmış ya da öğeler geri alınmış; tek başına kanıt değildir",
                vec![format!("Son işlem: {}", fmt_dt(Some(last)))],
            );
        }

        let both = recent_wipes(&o.hits, now);
        if both.len() >= 2 {
            let newest = both.iter().map(|x| x.0).fold(0.0, f64::max);
            o.add(
                G_WIPE,
                1,
                "Tarama öncesinde temizlik yapılmış olabilir",
                "",
                newest,
                &format!("son 24 saatte {} ayrı iz silme belirtisi bir arada", both.len()),
                both.iter()
                    .map(|(t, s)| format!("{}  {}", fmt_dt(Some(*t)), s))
                    .collect(),
            );
        }
    }

    fn services(o: &mut Out, now: f64) {
        // SysMain'e forensic::check_wipes ayrıca bakar; burada yalnızca birlikte kapatılma sayılır.
        let list = [
            ("bam", "BAM (son çalışan programlar)"),
            ("PcaSvc", "Program Uyumluluk Yardımcısı (çalıştırılan programlar)"),
            ("SysMain", "SysMain (Prefetch)"),
            ("EventLog", "Windows Olay Günlüğü"),
            ("DiagTrack", "Bağlı kullanıcı deneyimleri (telemetri)"),
        ];
        let mut recent = Vec::new();
        for (svc, what) in list {
            let key = format!("{}{}", SVC, svc);
            if dword(HKEY_LOCAL_MACHINE, &key, "Start") != Some(4) {
                continue;
            }
            let t = fw::key_time(HKEY_LOCAL_MACHINE, &key).unwrap_or(0.0);
            if t > 0.0 && now - t <= 7.0 * DAY && svc != "DiagTrack" {
                recent.push((t, what));
            }
            if svc == "SysMain" {
                continue;
            }
            let hard = svc == "EventLog";
            o.add(
                G_WIPE,
                hard as i32,
                &format!("Windows hizmeti kapatılmış: {}", svc),
                "",
                t,
                if hard {
                    "olay günlüğü hizmeti kapatılmış; Windows'un temel hizmetidir, hız ayarı araçları bunu kapatmaz"
                } else {
                    "çalıştırma izi tutan hizmet kapatılmış; hız ve gizlilik araçları da kapatır, tek başına kanıt değildir"
                },
                vec![
                    format!("Hizmet             : {}", what),
                    format!("HKLM\\{}  Start = 4", key),
                    format!("Anahtar son değişim: {}", if t > 0.0 { fmt_dt(Some(t)) } else { "?".into() }),
                ],
            );
        }
        if recent.len() >= 2 {
            let t = recent.iter().map(|x| x.0).fold(0.0, f64::max);
            o.add(
                G_WIPE,
                1,
                &format!("Çalıştırma kaydı tutan {} hizmet son 7 günde kapatılmış", recent.len()),
                "",
                t,
                "program çalıştırma izi tutan hizmetler yakın zamanda birlikte kapatılmış",
                recent
                    .iter()
                    .map(|(t, w)| format!("{}  {}", fmt_dt(Some(*t)), w))
                    .collect(),
            );
        }
    }

    fn histories(o: &mut Out, now: f64, old_system: bool) {
        let adv = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";
        let progs_off = dword(HKEY_CURRENT_USER, adv, "Start_TrackProgs") == Some(0);
        if progs_off {
            o.add(
                G_WIPE,
                0,
                "Açılan programların kaydı kapatılmış",
                "",
                fw::key_time(HKEY_CURRENT_USER, adv).unwrap_or(0.0),
                "Windows ayarlarından 'uygulama açılışlarını izle' kapatılmış; gizlilik ayarıdır, tek başına kanıt değildir",
                vec![format!("HKCU\\{}  Start_TrackProgs = 0", adv)],
            );
        }
        let map = fw::dos_devices();
        let hist = fw::exec_history(&map);
        let count = |src: &str| hist.iter().filter(|x| x.1 == src).count();

        // BAM: Windows açıkken Gezgin ve kabuk programları burada hep görünür; boşsa elle silinmiştir.
        let bam = format!("{}bam\\State\\UserSettings", SVC);
        let user_key = reg_subkeys(HKEY_LOCAL_MACHINE, &bam)
            .into_iter()
            .map(|s| format!("{}\\{}", bam, s))
            .filter(|k| k.contains("S-1-5-21-"))
            .find(|k| !reg_values(HKEY_LOCAL_MACHINE, k).is_empty());
        let running = dword(HKEY_LOCAL_MACHINE, &format!("{}bam", SVC), "Start").is_some_and(|s| s != 4);
        if let Some(k) = user_key.filter(|_| running && old_system && now - fw::boot_time() > HOUR) {
            if count("BAM") == 0 {
                o.add(
                    G_WIPE,
                    1,
                    "BAM çalıştırma geçmişi BOŞ",
                    "",
                    fw::key_time(HKEY_LOCAL_MACHINE, &k).unwrap_or(0.0),
                    "Windows'un son çalışan programlar kaydı açık ama hiç program yok: kayıtlar elle silinmiş",
                    vec![format!("HKLM\\{}", k)],
                );
            }
        }
        let ua = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
        if old_system && !progs_off && count("UserAssist") == 0 && !reg_subkeys(HKEY_CURRENT_USER, ua).is_empty() {
            o.add(
                G_WIPE,
                1,
                "UserAssist çalıştırma geçmişi BOŞ",
                "",
                fw::key_time(HKEY_CURRENT_USER, ua).unwrap_or(0.0),
                "Gezgin'den açılan programların kaydı açık ama hiç kayıt yok: elle silinmiş",
                vec![format!("HKCU\\{}", ua)],
            );
        }

        let mut tools: BTreeMap<&str, (f64, String)> = BTreeMap::new();
        for (p, src, t, _) in &hist {
            if now - t > 7.0 * DAY {
                continue;
            }
            if let Some(n) = cleaner_name(path_basename(p).as_ref()) {
                let e = tools.entry(n).or_insert((*t, String::new()));
                if *t >= e.0 {
                    *e = (*t, format!("{}  [{}]", p, src));
                }
            }
        }
        for (n, (t, p)) in tools {
            o.add(
                G_WIPE,
                0,
                &format!("Temizlik aracı çalıştırılmış: {}", n),
                "",
                t,
                "son 7 günde iz temizleyebilen bir araç çalıştırılmış; yaygın kullanılır, tek başına kanıt değildir",
                vec![p],
            );
        }
        o.stats.push(format!(
            "Çalıştırma geçmişi doluluğu: BAM {} kayıt, UserAssist {} kayıt",
            count("BAM"),
            count("UserAssist")
        ));
    }

    fn clock(o: &mut Out) {
        let mut evs = Vec::new();
        let mut err = String::new();
        if !crate::events::query_event_xml("System", &[1], 30, 600, &mut evs, &mut err, None) {
            return;
        }
        for ev in &evs {
            let Some(root) = ev.root.as_deref() else { continue };
            let from_kernel = root
                .child("System")
                .and_then(|s| s.child("Provider"))
                .is_some_and(|p| p.attr("Name") == "Microsoft-Windows-Kernel-General");
            if !from_kernel {
                continue;
            }
            let mut all = Vec::new();
            fw::walk_xml(root, &mut all);
            let val = |k: &str| {
                all.iter()
                    .find(|n| n.attr("Name") == k)
                    .map(|n| n.text.trim().to_string())
                    .unwrap_or_default()
            };
            let (old, new) = (
                crate::forensic::iso_epoch(&val("OldTime")).unwrap_or(0.0),
                crate::forensic::iso_epoch(&val("NewTime")).unwrap_or(0.0),
            );
            let proc_ = val("ProcessName");
            if clock_set_back(old, new, &proc_) {
                o.add(
                    G_WIPE,
                    1,
                    "Sistem saati elle GERİ ALINMIŞ",
                    "",
                    fw::event_time(root),
                    "saat en az 12 saat geri alınmış: bu sırada oluşan dosya ve kayıtların tarihi yanıltıcı olabilir",
                    vec![
                        format!("Eski saat  : {}", fmt_dt(Some(old))),
                        format!("Yeni saat  : {}", fmt_dt(Some(new))),
                        format!("Değiştiren : {}", if proc_.is_empty() { "?" } else { &proc_ }),
                    ],
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_adi() {
        assert_eq!(pf_program("HILE.EXE-1A2B3C4D.pf").as_deref(), Some("hile.exe"));
        assert_eq!(pf_program("A-B.EXE-1A2B3C4D.pf").as_deref(), Some("a-b.exe"));
        assert_eq!(pf_program("Layout.ini"), None);
        assert_eq!(pf_program("X.EXE-ZZZZZZZZ.pf"), None);
        let long = "cokuzunbirprogramadiolsunboyle.exe";
        assert!(pf_matches(&long[..29], long) && !pf_matches("baska.exe", long));
    }
    #[test]
    fn kendini_silen_program() {
        let exe = vec![
            (1000.0, "C:\\Users\\a\\Downloads\\x.exe".to_string()),
            (1000.0, "C:\\Users\\a\\Downloads\\y.exe".to_string()),
        ];
        let pf = vec![
            (1200.0, "C:\\Windows\\Prefetch\\X.EXE-1A2B3C4D.pf".to_string()),
            (90_000.0, "C:\\Windows\\Prefetch\\Y.EXE-1A2B3C4D.pf".to_string()), // çok sonra: Windows temizliği
        ];
        let r = self_wiped(&exe, &pf);
        assert_eq!(r.len(), 1);
        assert!(r[0].0.ends_with("x.exe"));
    }
    #[test]
    fn saat_geri_alma() {
        let t = 1_700_000_000.0;
        assert!(clock_set_back(
            t,
            t - DAY,
            "C:\\Windows\\System32\\SystemSettingsAdminFlows.exe"
        ));
        assert!(!clock_set_back(t, t - DAY, "C:\\Windows\\System32\\svchost.exe")); // saat eşitleme
        assert!(!clock_set_back(t, t - 3.0 * HOUR, "x.exe")); // çift sistemde saat dilimi farkı
        assert!(!clock_set_back(t, t + DAY, "x.exe") && !clock_set_back(0.0, t, "x.exe"));
    }
    #[test]
    fn son_gun_ozeti() {
        let now = 1_700_000_000.0;
        let h = |title: &str, rank: i32, t: f64| FHit {
            id: String::new(),
            group: G_WIPE.into(),
            title: title.into(),
            path: String::new(),
            when: String::new(),
            t,
            verdict: String::new(),
            tag: 's',
            rank,
            reason: String::new(),
            detail: Vec::new(),
        };
        let v = [
            h("a", 1, now - 60.0),
            h("a", 1, now - 90.0),
            h("b", 0, now - 60.0),
            h("c", 1, now - 2.0 * DAY),
            h("d", 1, now - HOUR),
        ];
        assert_eq!(recent_wipes(&v, now).len(), 2);
    }
    #[test]
    fn arac_adi() {
        assert_eq!(cleaner_name("CCleaner64.exe"), Some("CCleaner"));
        assert_eq!(cleaner_name("chrome.exe"), None);
    }
}
