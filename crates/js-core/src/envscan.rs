//! Diğer Hesaplar / Sanal Ortam taraması.
//!
//! Hile bu Windows hesabında değil de başka bir yerde tutulup oradan çalıştırılabilir:
//!   - başka bir Windows kullanıcı hesabı (kendi .minecraft'ı, indirdikleri, logları),
//!   - WSL (Linux alt sistemi) dağıtımları,
//!   - VirtualBox / VMware / Hyper-V sanal makineleri ve paylaşılan klasörleri,
//!   - Windows Sandbox (.wsb) eşlenen klasörleri,
//!   - Sandboxie kutuları (kutu içinde indirilen / çalıştırılan dosyalar orada durur).
//!
//! Bu ortamların VARLIĞI yalnızca BİLGİ'dir (meşru kullanımı çoktur). Karar, bu ortamlardaki
//! dosyaların İÇERİĞİNDEN (Genel Tarama motoru, tüm arşiv türleriyle) ve diğer hesapların
//! Minecraft loglarından (Log Taraması motoru) gelir. Dosya adı karar vermez.

use crate::disk::{DiskScanner, ResultP};
use crate::forensic::{when_txt, FHit, Out};
use crate::jar::verdict_by_rank;
use crate::util::*;
use std::collections::BTreeSet;
use std::sync::Arc;

pub const G_ACC: &str = "Başka Windows hesabı";
pub const G_WSL: &str = "WSL (Linux alt sistemi)";
pub const G_VM: &str = "Sanal makine";
pub const G_SBX: &str = "Sandbox";

#[derive(Debug, Clone, Default)]
pub struct EnvScan {
    pub ran: bool,
    pub stopped: bool,
    pub error: String,
    pub kesin: i32,
    pub yasakli: i32,
    pub supheli: i32,
    pub info: i32,
    pub verdict: String,
    /// Ortam kayıtları ve log bulguları.
    pub envs: Vec<FHit>,
    /// İçerik taraması bulguları (Genel Tarama motoru).
    pub results: Vec<ResultP>,
    /// `results` ile aynı sırada: bulgunun ait olduğu ortam.
    pub result_labels: StrList,
    /// Taranan kökler: (yol, ortam etiketi).
    pub roots: Vec<(String, String)>,
    pub files: i64,
    pub archives: i64,
    pub denied: i64,
    pub duration: f64,
    pub stats: StrList,
    pub notes: StrList,
    pub errors: StrList,
}

// ---------------------------------------------------------------------------------------
// Saf ayrıştırıcılar
// ---------------------------------------------------------------------------------------

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// `<tag a="x" b="y">` etiketlerinin öznitelikleri.
pub fn xml_tags(text: &str, tag: &str) -> Vec<Vec<(String, String)>> {
    let mut out = Vec::new();
    let open = format!("<{}", tag);
    let mut from = 0;
    while let Some(k) = text[from..].find(&open) {
        let st = from + k + open.len();
        let next = text[st..].chars().next().unwrap_or('>');
        if !(next.is_whitespace() || next == '>' || next == '/') {
            from = st;
            continue;
        }
        let en = text[st..].find('>').map(|e| st + e).unwrap_or(text.len());
        let body = &text[st..en];
        let mut attrs = Vec::new();
        let mut rest = body;
        while let Some(eq) = rest.find('=') {
            let name = rest[..eq]
                .trim()
                .rsplit(char::is_whitespace)
                .next()
                .unwrap_or("")
                .to_string();
            let after = rest[eq + 1..].trim_start();
            let q = after.chars().next().unwrap_or(' ');
            if q != '"' && q != '\'' {
                break;
            }
            let Some(close) = after[1..].find(q) else { break };
            attrs.push((name, xml_unescape(&after[1..1 + close])));
            rest = &after[1 + close + 1..];
        }
        out.push(attrs);
        from = en.min(text.len());
        if from >= text.len() {
            break;
        }
    }
    out
}

pub fn attr<'a>(a: &'a [(String, String)], k: &str) -> &'a str {
    a.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(k))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

/// `<tag>metin</tag>` içerikleri.
pub fn xml_texts(text: &str, tag: &str) -> StrList {
    let mut out = Vec::new();
    let (o, c) = (format!("<{}>", tag), format!("</{}>", tag));
    let mut from = 0;
    while let Some(k) = text[from..].find(&o) {
        let st = from + k + o.len();
        let Some(e) = text[st..].find(&c) else { break };
        out.push(xml_unescape(text[st..st + e].trim()));
        from = st + e + c.len();
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct VmInfo {
    pub kind: String,
    pub name: String,
    pub config: String,
    pub last_change: String,
    pub shared: Vec<(String, String)>,
    pub disks: StrList,
}

/// VirtualBox makine dosyası (.vbox).
pub fn parse_vbox(text: &str, config: &str) -> Option<VmInfo> {
    let m = xml_tags(text, "Machine").into_iter().next()?;
    let mut vi = VmInfo {
        kind: "VirtualBox".into(),
        name: attr(&m, "name").to_string(),
        config: config.to_string(),
        last_change: attr(&m, "lastStateChange").to_string(),
        ..Default::default()
    };
    for s in xml_tags(text, "SharedFolder") {
        let hp = attr(&s, "hostPath");
        if !hp.is_empty() {
            vi.shared.push((attr(&s, "name").to_string(), hp.to_string()));
        }
    }
    for d in xml_tags(text, "HardDisk") {
        let l = attr(&d, "location");
        if !l.is_empty() {
            vi.disks.push(l.to_string());
        }
    }
    Some(vi)
}

/// VirtualBox.xml içindeki kayıtlı makineler.
pub fn parse_vbox_registry(text: &str) -> StrList {
    xml_tags(text, "MachineEntry")
        .iter()
        .map(|a| attr(a, "src").to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn vmx_kv(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            let v = v.trim().trim_matches('"').replace("|22", "\"").replace("|7C", "|");
            Some((k.trim().to_ascii_lowercase(), v))
        })
        .collect()
}

/// VMware makine dosyası (.vmx).
pub fn parse_vmx(text: &str, config: &str) -> VmInfo {
    let kv = vmx_kv(text);
    let get = |k: &str| {
        kv.iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let mut vi = VmInfo {
        kind: "VMware".into(),
        name: get("displayname"),
        config: config.to_string(),
        ..Default::default()
    };
    for (k, v) in &kv {
        if let Some(rest) = k.strip_prefix("sharedfolder") {
            if rest.ends_with(".hostpath") && !v.is_empty() {
                let idx = rest.trim_end_matches(".hostpath");
                let enabled = get(&format!("sharedfolder{}.enabled", idx));
                if !enabled.eq_ignore_ascii_case("false") {
                    vi.shared
                        .push((get(&format!("sharedfolder{}.guestname", idx)), v.clone()));
                }
            }
        }
        if (k.ends_with(".filename")
            && (k.starts_with("scsi") || k.starts_with("sata") || k.starts_with("nvme") || k.starts_with("ide")))
            && v.to_ascii_lowercase().ends_with(".vmdk")
        {
            vi.disks.push(v.clone());
        }
    }
    vi
}

/// VMware envanteri (inventory.vmls) ve tercihleri (preferences.ini) içindeki .vmx yolları.
pub fn parse_vmware_lists(text: &str) -> StrList {
    vmx_kv(text)
        .into_iter()
        .filter(|(k, v)| {
            (k.ends_with(".config") || k.ends_with(".filename")) && v.to_ascii_lowercase().ends_with(".vmx")
        })
        .map(|(_, v)| v)
        .collect()
}

/// Windows Sandbox yapılandırması (.wsb): eşlenen ana makine klasörleri.
pub fn parse_wsb(text: &str) -> Option<StrList> {
    if !text.contains("<Configuration>") && !text.contains("<Configuration ") {
        return None;
    }
    Some(xml_texts(text, "HostFolder"))
}

/// %VAR% değişkenlerini ortamdan açar (bilinmeyenler olduğu gibi kalır).
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) => {
                let v = env(&after[..b]);
                if v.is_empty() {
                    out.push('%');
                    out.push_str(&after[..b]);
                    out.push('%');
                } else {
                    out.push_str(&v);
                }
                rest = &after[b + 1..];
            }
            None => {
                out.push_str(&rest[a..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Sandboxie yapılandırmasındaki kutu kök yolları (değişkenler açılmadan).
pub fn parse_sandboxie_roots(text: &str) -> StrList {
    let mut out = Vec::new();
    for l in text.lines() {
        if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("FileRootPath") {
                let v = v.trim().trim_start_matches("\\??\\").to_string();
                if !v.is_empty() && !out.contains(&v) {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// "%USER%" / "%SANDBOX%" öncesindeki sabit kök.
pub fn sandbox_base(root: &str) -> String {
    let up = root.to_ascii_uppercase();
    let cut = ["%USER%", "%SANDBOX%", "%SID%", "%SESSION%"]
        .iter()
        .filter_map(|m| up.find(m))
        .min()
        .unwrap_or(root.len());
    root[..cut].trim_end_matches(['\\', '/']).to_string()
}

/// Bir sistem / hizmet profili mi (başka kullanıcı sayılmaz)?
pub fn is_service_profile(sid: &str, path: &str) -> bool {
    let low = py_lower(path);
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || low.contains("\\windows\\")
        || low.contains("\\system32\\")
        || matches!(
            py_lower(&path_basename(path)).as_str(),
            "public"
                | "default"
                | "default user"
                | "all users"
                | "defaultuser0"
                | "wdagutilityaccount"
                | "defaultapppool"
        )
}

// ---------------------------------------------------------------------------------------
// Toplama
// ---------------------------------------------------------------------------------------

struct Ctx {
    o: Out,
    roots: Vec<(String, String)>,
}

impl Ctx {
    fn root(&mut self, p: &str, label: &str) {
        if p.is_empty() || !is_dir(p) {
            return;
        }
        let n = path_norm(p);
        if self.roots.iter().any(|(r, _)| path_norm(r) == n) {
            return;
        }
        self.roots.push((p.to_string(), label.to_string()));
    }
}

#[derive(Debug, Clone)]
struct Profile {
    sid: String,
    path: String,
    last: f64,
}

fn current_home() -> String {
    crate::forensic::user_home()
}

#[cfg(windows)]
fn profiles() -> Vec<Profile> {
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    let base = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    let mut out: Vec<Profile> = Vec::new();
    for sid in crate::devices::reg_subkeys(HKEY_LOCAL_MACHINE, base) {
        let v = crate::devices::reg_values(HKEY_LOCAL_MACHINE, &format!("{}\\{}", base, sid));
        let Some(pp) = v.get("ProfileImagePath") else { continue };
        let w: Vec<u16> = pp
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let path = expand_env(String::from_utf16_lossy(&w).trim_end_matches('\0'));
        let dw = |k: &str| v.get(k).filter(|x| x.data.len() >= 4).map(|x| rd32(&x.data) as u64);
        let last = match (dw("LocalProfileLoadTimeHigh"), dw("LocalProfileLoadTimeLow")) {
            (Some(h), Some(l)) => filetime_to_epoch((h << 32) | l).unwrap_or(0.0),
            _ => 0.0,
        };
        out.push(Profile { sid, path, last });
    }
    out
}

#[cfg(not(windows))]
fn profiles() -> Vec<Profile> {
    Vec::new()
}

fn other_profiles() -> Vec<Profile> {
    let me = path_norm(&current_home());
    let mut list: Vec<Profile> = profiles()
        .into_iter()
        .filter(|p| !is_service_profile(&p.sid, &p.path) && path_norm(&p.path) != me)
        .collect();
    // Kayıt defterinde olmayan (silinmiş hesaptan kalan) profil klasörleri
    let users = path_dirname(&current_home());
    let mut ents = Vec::new();
    if list_dir(&users, &mut ents) {
        for e in ents {
            if !e.is_dir || e.reparse || e.is_link {
                continue;
            }
            if path_norm(&e.path) == me || is_service_profile("", &e.path) {
                continue;
            }
            if list.iter().any(|p| path_norm(&p.path) == path_norm(&e.path)) {
                continue;
            }
            if is_file(&path_join(&e.path, "NTUSER.DAT")) || is_dir(&path_join(&e.path, "AppData")) {
                list.push(Profile {
                    sid: String::new(),
                    path: e.path.clone(),
                    last: 0.0,
                });
            }
        }
    }
    for p in &mut list {
        if p.last <= 0.0 {
            p.last = file_mtime(&path_join(&p.path, "NTUSER.DAT")).unwrap_or(0.0);
        }
    }
    list
}

fn scan_profiles(c: &mut Ctx, stop: &dyn Fn() -> bool) -> Vec<Profile> {
    let list = other_profiles();
    let mut denied = 0;
    for p in &list {
        if stop() {
            break;
        }
        let name = path_basename(&p.path);
        let mut probe = Vec::new();
        let accessible = list_dir(&p.path, &mut probe);
        if !accessible {
            denied += 1;
        }
        let mut ev = vec![
            format!("Profil klasörü: {}", p.path),
            format!(
                "Hesap kimliği : {}",
                if p.sid.is_empty() {
                    "(kayıt defterinde yok - silinmiş hesap kalıntısı)"
                } else {
                    &p.sid
                }
            ),
            format!("Son oturum    : {}", when_txt(p.last)),
            format!(
                "Erişim        : {}",
                if accessible {
                    "okunabildi (içerik taranıyor)"
                } else {
                    "ERİŞİLEMEDİ (yönetici olarak çalıştırın)"
                }
            ),
        ];
        let mut rank = 0;
        let mut mc_names: BTreeSet<String> = BTreeSet::new();
        let mut reason =
            "bu bilgisayarda başka bir Windows hesabı var; klasörleri ve Minecraft logları tarandı".to_string();
        if accessible {
            let lroots = crate::logs::launcher_roots_for(&p.path);
            for r in &lroots {
                ev.push(format!("Minecraft     : {}", r));
            }
            let ldirs = crate::logs::launcher_log_dirs_in(&lroots);
            if !ldirs.is_empty() {
                let lr = crate::logs::scan_logs(30, "", Some(ldirs.as_slice()), None, 0.0);
                let lrank = crate::logs::log_rank(&lr);
                let mut users: BTreeSet<String> = BTreeSet::new();
                let mut servers: BTreeSet<String> = BTreeSet::new();
                for f in &lr.files {
                    if let Some(u) = &f.user {
                        users.insert(u.clone());
                    }
                    for s in &f.servers {
                        servers.insert(s.clone());
                    }
                }
                ev.push(format!(
                    "Log taraması  : son 30 gün, {} log dosyası, karar {}",
                    lr.files.len(),
                    goster_buyuk(&verdict_by_rank(lrank))
                ));
                if !users.is_empty() {
                    ev.push(format!(
                        "Oyuncu adları : {}",
                        users.iter().cloned().collect::<Vec<_>>().join(", ")
                    ));
                }
                mc_names = users;
                if !servers.is_empty() {
                    ev.push(format!(
                        "Girilen sunucular: {}",
                        servers.iter().take(20).cloned().collect::<Vec<_>>().join(", ")
                    ));
                }
                if lrank >= 1 {
                    rank = lrank;
                    reason = "başka Windows hesabındaki Minecraft loglarında hile / yasaklı mod kullanımı bulundu"
                        .to_string();
                    ev.push(String::new());
                    ev.extend(crate::report::log_lines(&lr).into_iter().map(|x| format!("  {}", x)));
                }
            }
            c.root(&p.path, &format!("{}: {}", G_ACC, name));
        }
        let title = if mc_names.is_empty() {
            format!("{}: {}", G_ACC, name)
        } else {
            format!(
                "{}: {} (Minecraft: {})",
                G_ACC,
                name,
                mc_names.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
            )
        };
        c.o.add(G_ACC, rank, &title, &p.path, p.last, &reason, ev);
    }
    // Tüm hesapların ortak klasörü (C:\Users\Public): hile buraya da konabilir.
    let public = {
        let e = env("PUBLIC");
        if e.is_empty() {
            path_join(&path_dirname(&current_home()), "Public")
        } else {
            e
        }
    };
    c.root(&public, "Ortak kullanıcı klasörü (Public)");
    if denied > 0 {
        c.o.errors.push(format!(
            "{} başka hesabın klasörüne erişilemedi - JournalScanner'ı yönetici olarak çalıştırın.",
            denied
        ));
    }
    list
}

fn file_in_use(p: &str) -> bool {
    match std::fs::File::open(p) {
        Ok(_) => false,
        Err(e) => e.raw_os_error() == Some(32),
    }
}

fn scan_wsl(c: &mut Ctx, homes: &[String]) {
    // (ad, temel klasör, kaynak)
    let mut distros: Vec<(String, String, String)> = Vec::new();
    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::HKEY_CURRENT_USER;
        let base = "Software\\Microsoft\\Windows\\CurrentVersion\\Lxss";
        for g in crate::devices::reg_subkeys(HKEY_CURRENT_USER, base) {
            let v = crate::devices::reg_values(HKEY_CURRENT_USER, &format!("{}\\{}", base, g));
            let s = |k: &str| {
                v.get(k)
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
                    .unwrap_or_default()
            };
            let bp = s("BasePath").trim_start_matches("\\\\?\\").to_string();
            if !bp.is_empty() {
                distros.push((s("DistributionName"), bp, "kayıt defteri (Lxss)".into()));
            }
        }
    }
    for h in homes {
        let pk = path_join_all(&[h, "AppData", "Local", "Packages"]);
        let mut ents = Vec::new();
        if !list_dir(&pk, &mut ents) {
            continue;
        }
        for e in ents.iter().filter(|e| e.is_dir) {
            let ls = path_join(&e.path, "LocalState");
            if (is_file(&path_join(&ls, "ext4.vhdx")) || is_dir(&path_join(&ls, "rootfs")))
                && !distros.iter().any(|(_, b, _)| path_norm(b) == path_norm(&ls))
            {
                distros.push((e.name.clone(), ls, format!("profil: {}", path_basename(h))));
            }
        }
    }
    for (name, bp, src) in distros {
        let vhdx = path_join(&bp, "ext4.vhdx");
        let rootfs = path_join(&bp, "rootfs");
        let mut ev = vec![
            format!("Dağıtım       : {}", if name.is_empty() { "?" } else { &name }),
            format!("Klasör        : {}", bp),
            format!("Kaynak        : {}", src),
        ];
        let mut t = 0.0;
        if is_dir(&rootfs) {
            ev.push("Tür           : WSL1 (dosyalar doğrudan diskte; içerik taranıyor)".into());
            for sub in ["home", "root", "tmp", "opt", "srv"] {
                c.root(&path_join(&rootfs, sub), &format!("WSL: {}", name));
            }
            t = file_mtime(&rootfs).unwrap_or(0.0);
        }
        if is_file(&vhdx) {
            t = t.max(file_mtime(&vhdx).unwrap_or(0.0));
            ev.push(format!(
                "Disk          : {} ({} MB, son değişiklik {})",
                vhdx,
                file_size(&vhdx).unwrap_or(0) >> 20,
                when_txt(file_mtime(&vhdx).unwrap_or(0.0))
            ));
            if file_in_use(&vhdx) && !name.is_empty() {
                let unc = format!("\\\\wsl.localhost\\{}", name);
                let mut probe = Vec::new();
                if list_dir(&unc, &mut probe) {
                    ev.push(format!(
                        "Durum         : ŞU AN ÇALIŞIYOR - içerik {} üzerinden taranıyor",
                        unc
                    ));
                    for sub in ["home", "root", "tmp", "opt"] {
                        c.root(&format!("{}\\{}", unc, sub), &format!("WSL: {}", name));
                    }
                } else {
                    ev.push("Durum         : şu an çalışıyor ama dosyalarına erişilemedi".into());
                }
            } else {
                ev.push("Durum         : kapalı (WSL2 diski ext4; kapalıyken içi okunamaz - oyuncuya açtırıp yeniden tarayın)".into());
            }
        }
        c.o.add(
            G_WSL,
            0,
            &format!(
                "{}: {}",
                G_WSL,
                if name.is_empty() {
                    path_basename(&bp)
                } else {
                    name.clone()
                }
            ),
            &bp,
            t,
            "Linux alt sistemi kurulu: dosyalar Windows klasörleri dışında tutulabilir (içerik taraması aşağıda)",
            ev,
        );
    }
}

fn vm_hit(c: &mut Ctx, vm: &VmInfo, last_run: f64) {
    let mut ev = vec![
        format!("Tür           : {}", vm.kind),
        format!("Makine        : {}", if vm.name.is_empty() { "?" } else { &vm.name }),
        format!("Yapılandırma  : {}", vm.config),
        format!("Son çalışma   : {}", when_txt(last_run)),
    ];
    if !vm.last_change.is_empty() {
        ev.push(format!("Son durum değişikliği: {}", vm.last_change));
    }
    for d in vm.disks.iter().take(6) {
        ev.push(format!("Disk          : {}", d));
    }
    for (n, hp) in &vm.shared {
        ev.push(format!("Paylaşılan klasör: {} -> {} (içerik taranıyor)", n, hp));
        c.root(hp, &format!("{} paylaşılan klasörü ({})", vm.kind, vm.name));
    }
    c.o.add(
        G_VM,
        0,
        &format!("{} sanal makinesi: {}", vm.kind, vm.name),
        &vm.config,
        last_run,
        if vm.shared.is_empty() {
            "sanal makine var: oyun / hile sanal makinenin içinde çalıştırılabilir (sanal disk içi okunamaz)"
        } else {
            "sanal makine var ve ana makineden klasör paylaşıyor: paylaşılan klasörlerin içeriği tarandı"
        },
        ev,
    );
}

fn newest_log(dir: &str, prefix: &str) -> f64 {
    let mut ents = Vec::new();
    let mut t: f64 = 0.0;
    if list_dir(dir, &mut ents) {
        for e in ents {
            if e.is_file && starts(&py_lower(&e.name), prefix) {
                t = t.max(e.mtime);
            }
        }
    }
    t
}

fn scan_vms(c: &mut Ctx, homes: &[String]) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut vbox: StrList = Vec::new();
    let mut vmx: StrList = Vec::new();
    for h in homes {
        for f in [
            path_join_all(&[h, ".VirtualBox", "VirtualBox.xml"]),
            path_join_all(&[h, ".config", "VirtualBox", "VirtualBox.xml"]),
        ] {
            if let Some(b) = read_file(&f, 8 << 20, 0) {
                for s in parse_vbox_registry(&String::from_utf8_lossy(&b)) {
                    let p = if s.as_bytes().get(1) == Some(&b':') || s.starts_with("\\\\") {
                        s
                    } else {
                        path_join(&path_dirname(&f), &s)
                    };
                    vbox.push(p);
                }
            }
        }
        for f in [
            path_join_all(&[h, "AppData", "Roaming", "VMware", "inventory.vmls"]),
            path_join_all(&[h, "AppData", "Roaming", "VMware", "preferences.ini"]),
        ] {
            if let Some(b) = read_file(&f, 8 << 20, 0) {
                vmx.extend(parse_vmware_lists(&crate::forensic::utf16_or_utf8(&b)));
            }
        }
        // Kayıtsız makineler: varsayılan klasörler (2 seviye)
        for (d, ext) in [
            (path_join(h, "VirtualBox VMs"), ".vbox"),
            (path_join_all(&[h, "Documents", "Virtual Machines"]), ".vmx"),
        ] {
            let mut budget = 4000;
            let mut files = Vec::new();
            crate::forensic::walk_files(&d, 2, &mut budget, &|_| false, &mut files);
            for f in files {
                if ends(&py_lower(&f.name), ext) {
                    if ext == ".vbox" {
                        vbox.push(f.path);
                    } else {
                        vmx.push(f.path);
                    }
                }
            }
        }
    }
    for p in vbox {
        if !seen.insert(path_norm(&p)) {
            continue;
        }
        let Some(b) = read_file(&p, 16 << 20, 0) else { continue };
        if let Some(vm) = parse_vbox(&String::from_utf8_lossy(&b), &p) {
            let last = newest_log(&path_join(&path_dirname(&p), "Logs"), "vbox.log");
            vm_hit(c, &vm, last.max(file_mtime(&p).unwrap_or(0.0)));
        }
    }
    for p in vmx {
        if !seen.insert(path_norm(&p)) {
            continue;
        }
        let Some(b) = read_file(&p, 4 << 20, 0) else { continue };
        let vm = parse_vmx(&crate::forensic::utf16_or_utf8(&b), &p);
        let last = newest_log(&path_dirname(&p), "vmware");
        vm_hit(c, &vm, last.max(file_mtime(&p).unwrap_or(0.0)));
    }
    // Hyper-V
    let pd = env("ProgramData");
    if !pd.is_empty() {
        let d = path_join_all(&[&pd, "Microsoft", "Windows", "Hyper-V", "Virtual Machines"]);
        let mut ents = Vec::new();
        if list_dir(&d, &mut ents) {
            let cfgs: Vec<&DirEntry> = ents
                .iter()
                .filter(|e| e.is_file && ends(&py_lower(&e.name), ".vmcx"))
                .collect();
            if !cfgs.is_empty() {
                let t = cfgs.iter().map(|e| e.mtime).fold(0.0, f64::max);
                let ev: StrList = cfgs
                    .iter()
                    .map(|e| format!("{}  ({})", e.path, when_txt(e.mtime)))
                    .collect();
                c.o.add(
                    G_VM,
                    0,
                    &format!("Hyper-V sanal makineleri ({})", cfgs.len()),
                    &d,
                    t,
                    "Hyper-V sanal makinesi var: oyun / hile sanal makinenin içinde çalıştırılabilir (sanal disk içi okunamaz)",
                    ev,
                );
            }
        }
    }
}

fn scan_sandboxes(c: &mut Ctx, homes: &[String]) {
    // Sandboxie
    let win = crate::forensic::win_dir();
    let pd = env("ProgramData");
    let sysd = {
        let s = env("SystemDrive");
        if s.is_empty() {
            "C:".to_string()
        } else {
            s
        }
    };
    let mut bases: StrList = vec![format!("{}\\Sandbox", sysd)];
    for ini in [
        path_join(&win, "Sandboxie.ini"),
        path_join_all(&[&pd, "Sandboxie-Plus", "Sandboxie.ini"]),
        path_join_all(&[&pd, "Sandboxie", "Sandboxie.ini"]),
    ] {
        if let Some(b) = read_file(&ini, 4 << 20, 0) {
            for r in parse_sandboxie_roots(&crate::forensic::utf16_or_utf8(&b)) {
                let base = expand_env(&sandbox_base(&r));
                if !base.is_empty() && !bases.iter().any(|x| path_norm(x) == path_norm(&base)) {
                    bases.push(base);
                }
            }
        }
    }
    for base in bases {
        // <kök>\<kullanıcı>\<kutu>  ya da doğrudan <kök>\<kutu>
        let mut cand: Vec<DirEntry> = Vec::new();
        let mut l1 = Vec::new();
        if !list_dir(&base, &mut l1) {
            continue;
        }
        for e in l1.into_iter().filter(|e| e.is_dir && !e.reparse) {
            if is_dir(&path_join(&e.path, "drive")) || is_dir(&path_join(&e.path, "user")) {
                cand.push(e);
                continue;
            }
            let mut l2 = Vec::new();
            if list_dir(&e.path, &mut l2) {
                cand.extend(l2.into_iter().filter(|x| {
                    x.is_dir && (is_dir(&path_join(&x.path, "drive")) || is_dir(&path_join(&x.path, "user")))
                }));
            }
        }
        for b in cand {
            c.root(&b.path, &format!("Sandboxie kutusu: {}", b.name));
            c.o.add(
                G_SBX,
                0,
                &format!("Sandboxie kutusu: {}", b.name),
                &b.path,
                b.mtime,
                "Sandboxie kutusu var: kutu içinde indirilen / çalıştırılan dosyalar burada saklanır (içerik tarandı)",
                vec![
                    format!("Kutu klasörü  : {}", b.path),
                    format!("Son değişiklik: {}", when_txt(b.mtime)),
                ],
            );
        }
    }
    // Windows Sandbox (.wsb)
    for h in homes {
        for d in ["Desktop", "Downloads", "Documents", "Masaüstü", "OneDrive"] {
            let mut budget = 20000;
            let mut files = Vec::new();
            crate::forensic::walk_files(
                &path_join(h, d),
                4,
                &mut budget,
                &|n| matches!(n, "node_modules" | ".git"),
                &mut files,
            );
            for f in files {
                if !ends(&py_lower(&f.name), ".wsb") || f.size > (1 << 20) {
                    continue;
                }
                let Some(b) = read_file(&f.path, -1, 0) else { continue };
                let Some(maps) = parse_wsb(&crate::forensic::utf16_or_utf8(&b)) else {
                    continue;
                };
                let mut ev = vec![format!("Yapılandırma  : {}", f.path)];
                for m in &maps {
                    ev.push(format!("Eşlenen klasör: {} (içerik taranıyor)", m));
                    c.root(&expand_env(m), &format!("Windows Sandbox eşlemesi ({})", f.name));
                }
                c.o.add(
                    G_SBX,
                    0,
                    &format!("Windows Sandbox yapılandırması: {}", f.name),
                    &f.path,
                    f.mtime,
                    "Windows Sandbox yapılandırması var: eşlenen klasörler sandbox içinden çalıştırılabilir (içerik tarandı)",
                    ev,
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Giriş noktası
// ---------------------------------------------------------------------------------------

pub fn scan_envs(progress: Option<StrProgress>, stop: Option<Arc<StopFlag>>) -> EnvScan {
    crate::load::background();
    let t0 = now_epoch();
    let say = |m: &str| {
        if let Some(p) = progress {
            p(m);
        }
    };
    let stop = stop.unwrap_or_else(|| Arc::new(StopFlag::new()));
    let stopped = || stop.is_set();
    let mut c = Ctx {
        o: Out::default(),
        roots: Vec::new(),
    };
    say("Başka Windows hesapları ve Minecraft logları inceleniyor...");
    let profs = scan_profiles(&mut c, &stopped);
    let mut homes: StrList = vec![current_home()];
    homes.extend(profs.iter().filter(|p| is_dir(&p.path)).map(|p| p.path.clone()));
    if !stopped() {
        say("WSL dağıtımları aranıyor...");
        scan_wsl(&mut c, &homes);
    }
    if !stopped() {
        say("Sanal makineler (VirtualBox, VMware, Hyper-V) aranıyor...");
        scan_vms(&mut c, &homes);
    }
    if !stopped() {
        say("Sandboxie kutuları ve Windows Sandbox yapılandırmaları aranıyor...");
        scan_sandboxes(&mut c, &homes);
    }
    let mut s = EnvScan {
        ran: true,
        roots: c.roots.clone(),
        ..Default::default()
    };
    if !stopped() && !c.roots.is_empty() {
        say(&format!(
            "{} ortam klasörünün içeriği Genel Tarama motoruyla taranıyor...",
            c.roots.len()
        ));
        let roots: StrList = c.roots.iter().map(|(r, _)| r.clone()).collect();
        let mut ds = DiskScanner::new(roots, None, Some(stop.clone()), 0, Vec::new());
        let d = ds.run();
        s.files = d.stats.files;
        s.archives = d.stats.archives;
        s.denied = d.stats.denied;
        for r in d.results {
            let lp = path_norm(&r.file);
            let label = c
                .roots
                .iter()
                .filter(|(root, _)| lp.starts_with(&path_norm(root)))
                .max_by_key(|(root, _)| root.len())
                .map(|(_, l)| l.clone())
                .unwrap_or_default();
            s.result_labels.push(label);
            s.results.push(r);
        }
        if !d.error.is_empty() {
            c.o.errors.push(d.error);
        }
    }
    let n_env = c.o.hits.len();
    c.o.stats.push(format!(
        "{} ortam kaydı (başka hesap / WSL / sanal makine / sandbox); {} klasör içerik taramasına alındı: {} dosya, {} arşiv",
        n_env,
        s.roots.len(),
        s.files,
        s.archives
    ));
    c.o.notes.push(
        "Sanal makine ve WSL2 disklerinin (vdi / vmdk / vhdx) içi okunmaz; paylaşılan / eşlenen klasörler ve çalışan WSL taranır."
            .into(),
    );
    let fs = c.o.finish("E");
    s.envs = fs.hits;
    s.stats = fs.stats;
    s.notes = fs.notes;
    s.errors = fs.errors;
    s.stopped = stopped();
    let mut ranks: Vec<i32> = s.results.iter().map(|r| r.rank).collect();
    ranks.extend(s.envs.iter().map(|h| h.rank));
    for r in &ranks {
        match r {
            3.. => s.kesin += 1,
            2 => s.yasakli += 1,
            1 => s.supheli += 1,
            _ => s.info += 1,
        }
    }
    s.verdict = verdict_by_rank(ranks.iter().copied().max().unwrap_or(0));
    s.duration = now_epoch() - t0;
    s
}

pub fn env_overview_lines(s: &EnvScan) -> StrList {
    let mut l = vec![
        "DİĞER HESAPLAR / SANAL ORTAM".to_string(),
        "Başka Windows hesapları, WSL, VirtualBox / VMware / Hyper-V, Windows Sandbox, Sandboxie".to_string(),
        "=".repeat(70),
        String::new(),
    ];
    if !s.ran && !s.error.is_empty() {
        l.push(format!("[HATA] {}", s.error));
        return l;
    }
    l.push(format!(
        "Sonuç: {}  ·  {} kesin · {} yasaklı · {} şüpheli · {} bilgi  ·  {:.0} sn",
        goster_buyuk(&s.verdict),
        s.kesin,
        s.yasakli,
        s.supheli,
        s.info,
        s.duration
    ));
    l.push("Ortamların VARLIĞI yalnızca BİLGİ'dir; karar bu ortamlardaki dosyaların İÇERİĞİNDEN ve".to_string());
    l.push("diğer hesapların Minecraft loglarından gelir. Dosya adı karara katılmaz.".to_string());
    for x in &s.stats {
        l.push(format!("  - {}", x));
    }
    if !s.roots.is_empty() {
        l.push(String::new());
        l.push("İçeriği taranan klasörler:".to_string());
        for (r, lab) in &s.roots {
            l.push(format!("  - {}  [{}]", r, lab));
        }
    }
    for x in &s.notes {
        l.push(format!("  Not: {}", x));
    }
    for e in &s.errors {
        l.push(format!("  [!] {}", e));
    }
    if s.stopped {
        l.push("  (Tarama durduruldu - sonuçlar KISMİ)".to_string());
    }
    l
}

pub fn env_report_lines(s: &EnvScan) -> StrList {
    let mut l = env_overview_lines(s);
    for (r, lab) in s.results.iter().zip(s.result_labels.iter()) {
        l.push(String::new());
        l.push("-".repeat(70));
        l.push(format!("Ortam: {}", lab));
        l.extend(crate::report::mod_lines(r, ""));
    }
    for h in &s.envs {
        l.push(String::new());
        l.extend(h.detail.iter().cloned());
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vbox_parse() {
        let reg = r#"<VirtualBox><Global><MachineRegistry><MachineEntry uuid="{1}" src="C:\Users\a\VirtualBox VMs\W\W.vbox"/><MachineEntry uuid="{2}" src="rel\X.vbox"/></MachineRegistry></Global></VirtualBox>"#;
        assert_eq!(
            parse_vbox_registry(reg),
            vec![
                "C:\\Users\\a\\VirtualBox VMs\\W\\W.vbox".to_string(),
                "rel\\X.vbox".to_string()
            ]
        );
        let m = r#"<VirtualBox><Machine uuid="{1}" name="Win &amp; Test" lastStateChange="2026-12-10T12:00:00Z">
<MediaRegistry><HardDisks><HardDisk uuid="{9}" location="W.vdi" format="VDI"/></HardDisks></MediaRegistry>
<SharedFolders><SharedFolder name="h" hostPath="C:\hile" writable="true" autoMount="true"/></SharedFolders></Machine></VirtualBox>"#;
        let vi = parse_vbox(m, "c.vbox").unwrap();
        assert_eq!(vi.name, "Win & Test");
        assert_eq!(vi.shared, vec![("h".to_string(), "C:\\hile".to_string())]);
        assert_eq!(vi.disks, vec!["W.vdi".to_string()]);
        assert!(parse_vbox("<nothing/>", "x").is_none());
        // <MachineEntry> öneki <Machine> sayılmaz
        assert!(xml_tags("<MachineEntry src='a'/>", "Machine").is_empty());
    }

    #[test]
    fn vmx_parse() {
        let t = "displayName = \"Win10\"\nsharedFolder0.present = \"TRUE\"\nsharedFolder0.enabled = \"TRUE\"\nsharedFolder0.hostPath = \"D:\\x\"\nsharedFolder0.guestName = \"x\"\nsharedFolder1.enabled = \"FALSE\"\nsharedFolder1.hostPath = \"D:\\y\"\nnvme0:0.fileName = \"Win10.vmdk\"\n";
        let vi = parse_vmx(t, "a.vmx");
        assert_eq!(vi.name, "Win10");
        assert_eq!(vi.shared, vec![("x".to_string(), "D:\\x".to_string())]);
        assert_eq!(vi.disks, vec!["Win10.vmdk".to_string()]);
        let inv = "vmlist1.config = \"C:\\VMs\\a.vmx\"\nvmlist1.DisplayName = \"a\"\npref.mruVM0.filename = \"C:\\VMs\\b.vmx\"\n";
        assert_eq!(
            parse_vmware_lists(inv),
            vec!["C:\\VMs\\a.vmx".to_string(), "C:\\VMs\\b.vmx".to_string()]
        );
    }

    #[test]
    fn wsb_sandboxie_env() {
        let w = "<Configuration><MappedFolders><MappedFolder><HostFolder>C:\\h</HostFolder><ReadOnly>true</ReadOnly></MappedFolder></MappedFolders></Configuration>";
        assert_eq!(parse_wsb(w), Some(vec!["C:\\h".to_string()]));
        assert_eq!(parse_wsb("<other/>"), None);
        let ini =
            "[GlobalSettings]\nFileRootPath=\\??\\%SystemDrive%\\Sandbox\\%USER%\\%SANDBOX%\n[DefaultBox]\nEnabled=y\n";
        let r = parse_sandboxie_roots(ini);
        assert_eq!(r, vec!["%SystemDrive%\\Sandbox\\%USER%\\%SANDBOX%".to_string()]);
        assert_eq!(sandbox_base(&r[0]), "%SystemDrive%\\Sandbox");
        assert_eq!(
            expand_env("%JS_YOK_BOYLE_BIR_DEGISKEN%\\a"),
            "%JS_YOK_BOYLE_BIR_DEGISKEN%\\a"
        );
        assert_eq!(expand_env("a%b"), "a%b");
        assert!(is_service_profile(
            "S-1-5-18",
            "C:\\Windows\\system32\\config\\systemprofile"
        ));
        assert!(is_service_profile("", "C:\\Users\\Public"));
        assert!(!is_service_profile("S-1-5-21-1", "C:\\Users\\Ahmet"));
    }
}
