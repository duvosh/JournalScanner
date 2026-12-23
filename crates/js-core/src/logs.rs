use crate::data::{VerifiedId, VERIFIED_IDS};
use crate::disk::ResultP;
use crate::jar::{category_rank, scan_jar, verdict_by_rank, ScanResult};
use crate::json::{jget, read_json_bytes};
use crate::rx::Rx;
use crate::util::*;
use crate::zipr::{gunzip, ZipReader};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

#[derive(Debug, Clone, Default)]
pub struct LogMod {
    pub id: String,
    pub version: String,
    pub raw: String,
    pub source: String,
    pub path: String,
    pub file: String,
    pub sha1: String,
    pub line: i32,
    pub nested: bool,
    pub fresh: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct ForgeLoaded {
    pub fp: String,
    pub line: i32,
    pub raw: String,
}

#[derive(Debug, Clone, Default)]
pub struct LogInfo {
    pub mods: BTreeMap<String, LogMod>,
    pub loader: Option<String>,
    pub mc: Option<String>,
    pub user: Option<String>,
    pub servers: StrList,
    pub singleplayer: bool,
    pub forge_files: StrList,
    pub forge_loaded: Vec<ForgeLoaded>,
    pub lines: usize,
}

pub type ResultSP = Arc<ScanResult>;

#[derive(Debug, Clone, Default)]
pub struct LogHit {
    pub r#mod: LogMod,
    pub jar: String,
    pub code: Option<ResultSP>,
    pub known: Option<&'static VerifiedId>,
    pub basis: String,
    pub same: bool,
    pub category: String,
    /// Logdaki mod kimliğinin cihazdaki diğer kopyaları: (yol, karar, aynı sürüm mü).
    pub copies: Vec<(String, String, bool)>,
    /// Jar'ın bulunduğu yer (oyunun mods klasörü / cihazın başka bir yeri).
    pub origin: String,
}

#[derive(Debug, Clone, Default)]
pub struct LogResult {
    pub file: String,
    pub name: String,
    pub dir: String,
    pub mtime: f64,
    pub size: u64,
    pub rank: i32,
    pub verdict: String,
    pub info: LogInfo,
    pub hits: Vec<LogHit>,
    pub same_session: StrList,
    pub mods_total: usize,
}

#[derive(Debug, Clone, Default)]
pub struct LogFileInfo {
    pub file: String,
    pub mtime: f64,
    pub size: u64,
    pub mods: usize,
    pub loader: Option<String>,
    pub user: Option<String>,
    pub servers: StrList,
}

#[derive(Debug, Clone)]
pub struct LogScan {
    pub dirs: StrList,
    pub files: Vec<LogFileInfo>,
    pub results: Vec<LogResult>,
    pub errors: StrList,
    pub days: i32,
    pub duration: f64,
    pub cutoff: f64,
    pub jars_checked: usize,
    /// Cihaz genelinde aynı kimlikli jar araması özeti (yapıldıysa).
    pub device_index: String,
}
impl Default for LogScan {
    fn default() -> Self {
        LogScan {
            dirs: Vec::new(),
            files: Vec::new(),
            results: Vec::new(),
            errors: Vec::new(),
            days: 5,
            duration: 0.0,
            cutoff: 0.0,
            jars_checked: 0,
            device_index: String::new(),
        }
    }
}

const MAX_LOG_BYTES: u64 = 96 * 1024 * 1024;

macro_rules! rx_static {
    ($name:ident, $pat:expr) => {
        rx_static!($name, $pat, 0);
    };
    ($name:ident, $pat:expr, $flags:expr) => {
        fn $name() -> &'static Rx {
            static R: LazyLock<Rx> = LazyLock::new(|| Rx::new($pat, $flags));
            &R
        }
    };
}

rx_static!(
    r_ts,
    r"^\[(\d{2}:\d{2}:\d{2})\]|^\[(\d{2}[A-Za-z]{3}\d{4} \d{2}:\d{2}:\d{2}\.\d+)\]|^\[\d"
);
rx_static!(
    r_fabric_hdr,
    r"^\[[^\]]+\] \[main/(?:INFO|DEBUG)\](?: \([^)]*\))?:? (?:\[FabricLoader\] |\[QuiltLoader\] )?Loading (\d+) mods?:\s*(.*)$"
);
rx_static!(
    r_fabric_item,
    r"^[\t ]*(?:\|[\t ]+)*(?:-|\|--|\\--)[\t ]+([A-Za-z0-9_.\-]+)[\t ]+(\S+)"
);
rx_static!(r_fabric_old, r"([A-Za-z0-9_.\-]+)@(\S+?)(?:,|$)");
rx_static!(
    r_forge_valid,
    r"Found valid mod file (.+?) with \{([^}]*)\} mods - versions \{([^}]*)\}"
);
rx_static!(r_forge_cand, r"Considering mod file candidate (.+\.jar)\s*$", Rx::I);
rx_static!(
    r_forge_found,
    r"Found mod file (.+?) of type (\w+) with provider \{?mods folder locator at (.+?)\}?\s*$"
);
rx_static!(
    r_forge_modlist,
    r"^\s+(\S.*?\.jar)\s*\|([^|]*)\|\s*([A-Za-z0-9_.\-]+)\s*\|\s*([^|]+?)\s*\|"
);
rx_static!(r_modlist_hdr, r"^\s*(?:-- )?Mod List(?: --)?:?\s*$|^\s*Mod List:\s*$");
rx_static!(
    r_loader,
    r"Loading Minecraft (\S+) with (Fabric Loader|Quilt Loader) (\S+)"
);
rx_static!(
    r_forge_ver,
    r"(?:Forge|NeoForge) (?:mod loader )?version (\S+)|--fml\.(?:forge|neoForge)Version, (\S+?)[,\]]"
);
rx_static!(
    r_mc_ver,
    r"--fml\.mcVersion, (\S+?)[,\]]|Minecraft Version: (\S+)|Loading Minecraft (\S+)"
);
rx_static!(r_user, r"Setting user: (\S+)|--username, (\S+?)[,\]]");
rx_static!(r_connect, r"Connecting to ([^,\s]+), ?(\d+)");
rx_static!(
    r_sp,
    r"Starting integrated minecraft server version|Preparing start region for dimension"
);
rx_static!(r_date_name, r"(\d{4})-(\d{2})-(\d{2})");
rx_static!(r_mf_impl, r"^Implementation-Version:\s*(\S+)", Rx::M);
rx_static!(r_toml_modid, r##"modId\s*=\s*"([^"]+)""##);
rx_static!(r_toml_ver, r##"version\s*=\s*"([^"]+)""##);

pub fn verified_id(id: &str) -> Option<&'static VerifiedId> {
    static M: LazyLock<HashMap<&'static str, &'static VerifiedId>> =
        LazyLock::new(|| VERIFIED_IDS.iter().map(|v| (v.id, v)).collect());
    M.get(id).copied()
}

pub fn launcher_roots() -> StrList {
    let mut appdata = env("APPDATA");
    if appdata.is_empty() {
        appdata = path_join_all(&[&home_dir(), "AppData", "Roaming"]);
    }
    let mut home = env("USERPROFILE");
    if home.is_empty() {
        home = home_dir();
    }
    launcher_roots_in(&home, &appdata, true)
}

/// Başka bir Windows hesabının (profil klasörü verilen) başlatıcı klasörleri.
pub fn launcher_roots_for(home: &str) -> StrList {
    launcher_roots_in(home, &path_join_all(&[home, "AppData", "Roaming"]), false)
}

/// Verilen başlatıcı köklerindeki log klasörleri.
pub fn launcher_log_dirs_in(roots: &[String]) -> StrList {
    let mut found = Vec::new();
    let mut budget = 20000;
    for r in roots {
        find_named_dirs(r, "logs", 6, &mut found, &mut budget);
    }
    let mut out: StrList = Vec::new();
    for d in found {
        if dir_has_ext(&d, ".log") || dir_has_ext(&d, ".log.gz") {
            out.push(d.clone());
        }
        let mut ents = Vec::new();
        if !list_dir(&d, &mut ents) {
            continue;
        }
        for e in &ents {
            if e.is_dir && !e.reparse && (dir_has_ext(&e.path, ".log") || dir_has_ext(&e.path, ".log.gz")) {
                out.push(e.path.clone());
            }
        }
    }
    out
}

fn launcher_roots_in(home: &str, appdata: &str, with_env: bool) -> StrList {
    let (home, appdata) = (home.to_string(), appdata.to_string());
    let mut c: StrList = Vec::new();
    for n in [
        ".minecraft",
        ".tlauncher",
        ".feather",
        "PrismLauncher",
        "MultiMC",
        "PolyMC",
        "ModrinthApp",
        "com.modrinth.theseus",
        "ATLauncher",
        "gdlauncher_next",
        "gdlauncher_carbon",
        ".technic",
        "Badlion Client",
    ] {
        c.push(path_join(&appdata, n));
    }
    for n in [".minecraft", ".lunarclient"] {
        c.push(path_join(&home, n));
    }
    c.push(path_join_all(&[&home, "curseforge", "minecraft", "Instances"]));
    if with_env {
        for x in split(&env("JS_LAUNCHER_ROOTS"), ";", -1) {
            if !strip(&x, WS_CHARS).is_empty() {
                c.push(strip(&x, WS_CHARS));
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for r in c {
        if is_dir(&r) && seen.insert(path_norm(&r)) {
            out.push(r);
        }
    }
    out
}

fn skip_walk_dir(low: &str) -> bool {
    matches!(
        low,
        "assets"
            | "libraries"
            | "saves"
            | "resourcepacks"
            | "shaderpacks"
            | "screenshots"
            | "natives"
            | "jre"
            | "runtime"
            | "cache"
            | ".git"
            | "node_modules"
            | "crash-reports"
            | "backups"
            | "replay_recordings"
            | ".cache"
            | "texturepacks"
    )
}

fn find_named_dirs(root: &str, name: &str, depth: i32, out: &mut StrList, budget: &mut i32) {
    if depth < 0 || *budget <= 0 {
        return;
    }
    let mut ents = Vec::new();
    if !list_dir(root, &mut ents) {
        return;
    }
    for e in &ents {
        if !e.is_dir || e.reparse || e.is_link {
            continue;
        }
        *budget -= 1;
        if *budget <= 0 {
            return;
        }
        let low = py_lower(&e.name);
        if low == name {
            out.push(e.path.clone());
            continue;
        }
        if skip_walk_dir(&low) {
            continue;
        }
        find_named_dirs(&e.path, name, depth - 1, out, budget);
    }
}

fn dir_has_ext(d: &str, ext: &str) -> bool {
    let mut ents = Vec::new();
    if !list_dir(d, &mut ents) {
        return false;
    }
    ents.iter().any(|e| e.is_file && ends(&py_lower(&e.name), ext))
}

fn is_game_instance_dir(d: &str) -> bool {
    is_file(&path_join(d, "options.txt")) || is_dir(&path_join(d, "config")) || is_dir(&path_join(d, "saves"))
}

pub fn auto_mod_dirs(primary: &str) -> StrList {
    let mut found = Vec::new();
    let mut budget = 20000;
    for r in launcher_roots() {
        find_named_dirs(&r, "mods", 6, &mut found, &mut budget);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if !primary.is_empty() {
        seen.insert(path_norm(primary));
    }
    for d in found {
        if !dir_has_ext(&d, ".jar") {
            continue;
        }
        if !is_game_instance_dir(&path_dirname(&d)) {
            continue;
        }
        if seen.insert(path_norm(&d)) {
            out.push(d);
        }
    }
    out
}

pub fn launcher_log_dirs() -> StrList {
    // örnek: .lunarclient\logs\game
    launcher_log_dirs_in(&launcher_roots())
}

pub fn log_dirs(extra_mods_dir: &str) -> StrList {
    let mut out = Vec::new();
    let mut appdata = env("APPDATA");
    if appdata.is_empty() {
        appdata = path_join_all(&[&home_dir(), "AppData", "Roaming"]);
    }
    let mut home = env("USERPROFILE");
    if home.is_empty() {
        home = home_dir();
    }
    let mut cands: StrList = vec![
        path_join_all(&[&appdata, ".minecraft", "logs"]),
        path_join_all(&[&appdata, ".tlauncher", "legacy", "Minecraft", "game", "logs"]),
        path_join_all(&[&home, ".minecraft", "logs"]),
    ];
    if !extra_mods_dir.is_empty() {
        cands.push(path_join(&path_dirname(&path_normpath(extra_mods_dir)), "logs"));
    }
    let inst: StrList = vec![
        path_join_all(&[&home, "curseforge", "minecraft", "Instances"]),
        path_join_all(&[&appdata, "PrismLauncher", "instances"]),
        path_join_all(&[&appdata, "MultiMC", "instances"]),
        path_join_all(&[&appdata, "ModrinthApp", "profiles"]),
        path_join_all(&[&appdata, "com.modrinth.theseus", "profiles"]),
        path_join_all(&[&appdata, "ATLauncher", "instances"]),
        path_join_all(&[&appdata, "gdlauncher_next", "instances"]),
        path_join_all(&[&appdata, ".tlauncher", "legacy", "Minecraft", "game", "versions"]),
    ];
    for root in &inst {
        let mut ents = Vec::new();
        if !list_dir(root, &mut ents) {
            continue;
        }
        for e in &ents {
            let base = &e.path;
            for sub in [
                "logs".to_string(),
                path_join(".minecraft", "logs"),
                path_join("minecraft", "logs"),
            ] {
                cands.push(path_join(base, &sub));
            }
        }
    }
    for d in launcher_log_dirs() {
        cands.push(d);
    }
    let mut seen = BTreeSet::new();
    for c in cands {
        if !is_dir(&c) {
            continue;
        }
        let k = path_norm(&c);
        if seen.insert(k) {
            out.push(c);
        }
    }
    out
}

struct RecentLog {
    p: String,
    when: f64,
    size: u64,
}

fn recent_logs(d: &str, cutoff: f64) -> Vec<RecentLog> {
    let mut out = Vec::new();
    let mut ents = Vec::new();
    if !list_dir(d, &mut ents) {
        return out;
    }
    for e in &ents {
        let low = py_lower(&e.name);
        if !(ends(&low, ".log") || ends(&low, ".log.gz")) {
            continue;
        }
        if !e.is_file {
            continue;
        }
        let mut when = e.mtime;
        if let Some(m) = r_date_name().search(e.name.as_bytes(), 0) {
            let y: i32 = m.group(1).parse().unwrap_or(0);
            let mo: i32 = m.group(2).parse().unwrap_or(0);
            let dd: i32 = m.group(3).parse().unwrap_or(0);
            if (1..=12).contains(&mo) && (1..=31).contains(&dd) && y >= 1 {
                when = when.min(local_mktime(y, mo, dd, 23, 59, 59));
            }
        }
        if when >= cutoff {
            out.push(RecentLog {
                p: e.path.clone(),
                when,
                size: e.size,
            });
        }
    }
    out
}

fn read_log(p: &str) -> Result<String, &'static str> {
    let is_gz = ends(&py_lower(p), ".gz");
    let raw = match read_file(p, if is_gz { -1 } else { MAX_LOG_BYTES as i64 }, 0) {
        Some(r) => r,
        None => return Err("dosya okunamadı"),
    };
    let data: Bytes = if is_gz {
        let mut data = Vec::new();
        let mut complete = false;
        let ok = gunzip(&raw, &mut data, MAX_LOG_BYTES, Some(&mut complete));
        if !ok && data.is_empty() {
            return Err("gzip açılamadı");
        }
        data
    } else {
        raw
    };
    if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        return Ok(utf16_auto(&data, 0));
    }
    if utf8_valid(&data, false) {
        Ok(String::from_utf8(data).unwrap_or_else(|e| utf8_decode(e.as_bytes(), 0)))
    } else {
        Ok(cp1254_to_utf8(&data))
    }
}

fn strip_l(s: &str) -> String {
    pystrip(s)
}

fn add_mod(info: &mut LogInfo, mid: &str, ver: &str, ln: i32, raw: &str, src: &str, path: &str, nested: bool) {
    let mid = py_lower(&strip_l(mid));
    if mid.is_empty()
        || matches!(
            mid.as_str(),
            "java" | "minecraft" | "fabricloader" | "quilt_loader" | "forge" | "neoforge" | "fml"
        )
    {
        return;
    }
    match info.mods.get_mut(&mid) {
        None => {
            let mut shown = strip_l(raw);
            if has(&shown, "]: ") && starts(&shown, "[") {
                shown = rpartition_tail(&shown, "]: ");
            }
            let m = LogMod {
                id: mid.clone(),
                version: strip_l(ver),
                line: ln,
                raw: uslice(&shown, 200),
                source: src.to_string(),
                path: path.to_string(),
                nested,
                ..Default::default()
            };
            info.mods.insert(mid, m);
        }
        Some(m) => {
            if !path.is_empty() && m.path.is_empty() {
                m.path = path.to_string();
            }
        }
    }
}

pub fn parse_log(text: &str) -> LogInfo {
    let mut info = LogInfo::default();
    let lines = splitlines(text);
    info.lines = lines.len();
    let n = lines.len();
    let mut i = 0usize;
    let mut in_modlist = false;
    while i < n {
        let ln: &str = &lines[i];
        let lnb = ln.as_bytes();
        if has(ln, "[CHAT]") || has(ln, "[Not Secure]") {
            i += 1;
            in_modlist = false;
            continue;
        }
        if let Some(m) = r_fabric_hdr().match_(lnb, 0) {
            let rest = strip_l(&m.group(2));
            if !rest.is_empty() && has(&rest, "@") {
                r_fabric_old().finditer(rest.as_bytes(), &mut |mm| {
                    add_mod(
                        &mut info,
                        &mm.group(1),
                        &mm.group(2),
                        i as i32 + 1,
                        ln,
                        "Fabric yükleyici mod listesi",
                        "",
                        false,
                    );
                    true
                });
                i += 1;
                continue;
            }
            let mut j = i + 1;
            let mut have_cols = false;
            let mut cols: BTreeMap<String, usize> = BTreeMap::new();
            while j < n && r_ts().match_(lines[j].as_bytes(), 0).is_none() {
                let row: &str = &lines[j];
                if starts(&lstrip(row, WS_CHARS), "|") {
                    let inner = strip(&strip_l(row), "|");
                    let cells: Vec<String> = split(&inner, "|", -1).iter().map(|c| strip_l(c)).collect();
                    let has_id = cells.iter().any(|c| py_lower(c) == "id");
                    let mut first_sep = true;
                    if let Some(c0) = cells.first() {
                        if c0.chars().any(|ch| ch != '-' && ch != ':') {
                            first_sep = false;
                        }
                    }
                    if !have_cols && has_id {
                        have_cols = true;
                        for (k, c) in cells.iter().enumerate() {
                            cols.insert(py_lower(c), k);
                        }
                    } else if have_cols && !cols.is_empty() && !cells.is_empty() && !first_sep {
                        let g = |k: &str| -> i64 { cols.get(k).map_or(-1, |&v| v as i64) };
                        let ci = g("id");
                        let cv = g("version");
                        let mut cf = g("file(s)");
                        let ch = g("file hash (sha-1)");
                        if cf <= 0 {
                            cf = g("file");
                        }
                        let cell = |x: i64| -> Option<&String> {
                            if x >= 0 {
                                cells.get(x as usize)
                            } else {
                                None
                            }
                        };
                        if let Some(idc) = cell(ci) {
                            add_mod(
                                &mut info,
                                idc,
                                cell(cv).map_or("?", |s| s.as_str()),
                                j as i32 + 1,
                                row,
                                "Quilt yükleyici mod tablosu",
                                cell(cf).map_or("", |s| s.as_str()),
                                false,
                            );
                            if let Some(e) = info.mods.get_mut(&py_lower(&strip_l(idc))) {
                                if let Some(h) = cell(ch) {
                                    if is_hex40(h) {
                                        e.sha1 = lower_ascii(h);
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(mm) = r_fabric_item().match_(row.as_bytes(), 0) {
                    add_mod(
                        &mut info,
                        &mm.group(1),
                        &mm.group(2),
                        j as i32 + 1,
                        row,
                        "Fabric yükleyici mod listesi",
                        "",
                        has(row, "|--") || has(row, "\\--"),
                    );
                }
                j += 1;
            }
            i = j;
            continue;
        }
        let forge_logger = has(ln, "moddiscovery") || has(ln, "ModFileParser") || has(ln, "ModDiscoverer");
        if forge_logger {
            if let Some(mv) = r_forge_valid().search(lnb, 0) {
                let ids: Vec<String> = split(&mv.group(2), ",", -1)
                    .iter()
                    .filter(|x| !strip_l(x).is_empty())
                    .map(|x| strip_l(x))
                    .collect();
                let vers: Vec<String> = split(&mv.group(3), ",", -1).iter().map(|x| strip_l(x)).collect();
                for (k, idk) in ids.iter().enumerate() {
                    add_mod(
                        &mut info,
                        idk,
                        vers.get(k).map_or("?", |s| s.as_str()),
                        i as i32 + 1,
                        ln,
                        "Forge/NeoForge mod doğrulama kaydı",
                        "",
                        false,
                    );
                    if let Some(e) = info.mods.get_mut(&py_lower(idk)) {
                        e.file = strip_l(&mv.group(1));
                    }
                }
            }
            if let Some(mc) = r_forge_cand().search(lnb, 0) {
                info.forge_files.push(strip_l(&mc.group(1)));
            }
            if let Some(mf) = r_forge_found().search(lnb, 0) {
                if upper_ascii(&mf.group(2)) == "MOD" {
                    let fp = path_join(&strip_l(&mf.group(3)), &strip_l(&mf.group(1)));
                    info.forge_files.push(fp.clone());
                    info.forge_loaded.push(ForgeLoaded {
                        fp,
                        line: i as i32 + 1,
                        raw: uslice(&rpartition_tail(ln, "]: "), 200),
                    });
                }
            }
        }
        if r_modlist_hdr().match_(lnb, 0).is_some() {
            in_modlist = true;
            i += 1;
            continue;
        }
        if in_modlist {
            if r_ts().match_(lnb, 0).is_some() || strip_l(ln).is_empty() {
                in_modlist = false;
            } else if let Some(ml) = r_forge_modlist().match_(lnb, 0) {
                add_mod(
                    &mut info,
                    &ml.group(3),
                    &ml.group(4),
                    i as i32 + 1,
                    ln,
                    "Forge mod listesi (hata raporu bölümü)",
                    "",
                    false,
                );
                if let Some(e) = info.mods.get_mut(&py_lower(&ml.group(3))) {
                    e.file = strip_l(&ml.group(1));
                }
            }
        }
        if info.loader.is_none() {
            if let Some(ml2) = r_loader().search(lnb, 0) {
                info.mc = Some(ml2.group(1));
                info.loader = Some(format!("{} {}", ml2.group(2), ml2.group(3)));
            } else if let Some(mfv) = r_forge_ver().search(lnb, 0) {
                let pre = if has(&py_lower(ln), "neo") {
                    "NeoForge "
                } else {
                    "Forge "
                };
                let v = if mfv.ok(1) { mfv.group(1) } else { mfv.group(2) };
                info.loader = Some(format!("{}{}", pre, v));
            }
        }
        if info.mc.is_none() {
            if let Some(mm) = r_mc_ver().search(lnb, 0) {
                info.mc = Some(if mm.ok(1) {
                    mm.group(1)
                } else if mm.ok(2) {
                    mm.group(2)
                } else {
                    mm.group(3)
                });
            }
        }
        let ts = r_ts().match_(lnb, 0).is_some();
        if info.user.is_none() && ts {
            if let Some(mu) = r_user().search(lnb, 0) {
                info.user = Some(if mu.ok(1) { mu.group(1) } else { mu.group(2) });
            }
        }
        if ts {
            if let Some(mcn) = r_connect().search(lnb, 0) {
                if has(ln, "Server Connector") || has(ln, "Render thread") {
                    let s = format!("{}:{}", mcn.group(1), mcn.group(2));
                    if !info.servers.contains(&s) {
                        info.servers.push(s);
                    }
                }
            }
        }
        if !info.singleplayer && r_sp().search(lnb, 0).is_some() {
            info.singleplayer = true;
        }
        i += 1;
    }
    info
}

pub fn jar_meta(path: &str) -> Vec<(String, String)> {
    match read_file(path, -1, 0) {
        Some(d) => jar_meta_bytes(&d),
        None => Vec::new(),
    }
}

/// Bellekteki bir jar'ın mod kimlikleri (fabric / quilt / forge / neoforge tanıtım dosyası).
pub fn jar_meta_bytes(data: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut z = ZipReader::new();
    if !z.open(data) {
        return out;
    }
    let getf = |n: &str| -> Option<Bytes> {
        let e = z.entries().iter().rev().find(|x| x.name == n)?;
        let mut b = Vec::new();
        if z.read(e, &mut b, None, None, 1u64 << 34) {
            Some(b)
        } else {
            None
        }
    };
    for n in ["fabric.mod.json", "quilt.mod.json"] {
        let b = match getf(n) {
            Some(b) => b,
            None => continue,
        };
        let j = match read_json_bytes(&b) {
            Some(j) => j,
            None => continue,
        };
        if !j.is_obj() {
            return Vec::new(); // Python: AttributeError -> []
        }
        if n == "quilt.mod.json" {
            let q = j.get("quilt_loader");
            if let Some(q) = q {
                if !q.is_obj() {
                    return Vec::new();
                }
            }
            let id = jget(q, "id");
            let ver = jget(q, "version");
            out.push((
                py_lower(&id.map_or(String::new(), |v| v.py_str())),
                ver.map_or(String::new(), |v| v.py_str()),
            ));
        } else {
            let id = j.get("id");
            let ver = j.get("version");
            out.push((
                py_lower(&id.map_or(String::new(), |v| v.py_str())),
                ver.map_or(String::new(), |v| v.py_str()),
            ));
        }
    }
    let mut impl_ver = String::new();
    if let Some(mf) = getf("META-INF/MANIFEST.MF") {
        if let Some(m) = r_mf_impl().search(utf8_decode(&mf, 1).as_bytes(), 0) {
            impl_ver = m.group(1);
        }
    }
    for n in ["META-INF/mods.toml", "META-INF/neoforge.mods.toml"] {
        let b = match getf(n) {
            Some(b) => b,
            None => continue,
        };
        let t = utf8_decode(&b, 1);
        let blocks = split(&t, "[[mods]]", -1);
        for blk in blocks.iter().skip(1) {
            if let Some(mi) = r_toml_modid().search(blk.as_bytes(), 0) {
                let mut v = r_toml_ver()
                    .search(blk.as_bytes(), 0)
                    .map(|mv| mv.group(1))
                    .unwrap_or_default();
                if v == "${file.jarVersion}" {
                    v = impl_ver.clone();
                }
                out.push((py_lower(&mi.group(1)), v));
            }
        }
    }
    out
}

type JarVers = BTreeMap<String, Vec<(String, String)>>;

#[derive(Default)]
struct JarIndex {
    by_folder: BTreeMap<String, JarVers>,
    sha1_by_folder: BTreeMap<String, BTreeMap<String, String>>,
}

impl JarIndex {
    fn folder(&mut self, d: &str) -> &JarVers {
        let k = path_norm(d);
        self.by_folder.entry(k).or_insert_with(|| {
            let mut idx: JarVers = BTreeMap::new();
            let mut ents = Vec::new();
            if list_dir(d, &mut ents) {
                ents.sort_by(|a, b| a.name.cmp(&b.name));
                for e in &ents {
                    if !e.is_file {
                        continue;
                    }
                    match read_file(&e.path, 4, 0) {
                        Some(h) if h == b"PK\x03\x04" => {}
                        _ => continue,
                    }
                    let Some(data) = read_file(&e.path, -1, 0) else {
                        continue;
                    };
                    for (id, ver) in jar_meta_bytes(&data) {
                        if !id.is_empty() {
                            idx.entry(id).or_default().push((ver, e.path.clone()));
                        }
                    }
                    // İç jar'lar (jar-in-jar): logda "nested" görünen modlar buradan çözülür.
                    let mut nested: Vec<(String, String, String)> = Vec::new();
                    nested_meta(&e.path, &data, &mut nested);
                    for (id, ver, p) in nested {
                        let v = idx.entry(id).or_default();
                        if !v.iter().any(|x| x.0 == ver && !x.1.contains("!/")) {
                            v.push((ver, p));
                        }
                    }
                }
            }
            idx
        })
    }
    fn sha1(&mut self, d: &str) -> &BTreeMap<String, String> {
        let k = path_norm(d);
        if !self.sha1_by_folder.contains_key(&k) {
            let mut out = BTreeMap::new();
            for vl in self.folder(d).values() {
                for vp in vl {
                    if let Some(b) = read_file(&vp.1, -1, 0) {
                        out.insert(sha1_hex(&b), vp.1.clone());
                    }
                }
            }
            self.sha1_by_folder.insert(k.clone(), out);
        }
        self.sha1_by_folder.entry(k).or_default()
    }
}

/// Cihaz genelindeki mod jar dizini: TÜM sabit sürücüler taranır, jar'ın kendi tanıtım
/// dosyasındaki (fabric.mod.json / quilt / mods.toml) KİMLİĞE bakılır (dosya adına değil,
/// uzantısı değiştirilmiş jar'lar da içerikten tanınır). Jar / zip / modpack içindeki iç
/// jar'lar da dizine girer. Dizin süreç boyunca hatırlanır (15 dk), sonraki taramalar
/// yeniden kurmaz.
#[derive(Default, Clone)]
pub struct DevIndex {
    /// kimlik -> (sürüm, yol). İç jar yolu "dış.jar!/iç/yol.jar" biçimindedir.
    pub by_id: BTreeMap<String, Vec<(String, String)>>,
    pub dirs: usize,
    pub files: usize,
    pub archives: usize,
    pub secs: f64,
    pub complete: bool,
    pub built_at: f64,
}

static DEV_INDEX: LazyLock<Mutex<Option<Arc<DevIndex>>>> = LazyLock::new(|| Mutex::new(None));

fn heavy_dir(low: &str) -> bool {
    matches!(
        low,
        "node_modules"
            | ".git"
            | ".svn"
            | ".hg"
            | ".gradle"
            | ".m2"
            | "__pycache__"
            | "site-packages"
            | "$windows.~bt"
            | "$windows.~ws"
            | "windows.old"
            | "system volume information"
            | "$sysreset"
            | "msocache"
            | "winsxs"
    )
}

fn dev_roots() -> StrList {
    let home = {
        let h = env("USERPROFILE");
        if h.is_empty() {
            home_dir()
        } else {
            h
        }
    };
    let mut r: StrList = Vec::new();
    // Önce en olası yerler (süre sınırı dolsa bile bunlar kesin taranır)
    r.extend(launcher_roots());
    for n in [
        "Desktop",
        "Downloads",
        "Documents",
        "OneDrive",
        "Masaüstü",
        "İndirilenler",
        "Belgeler",
        "Videos",
        "Music",
        "Pictures",
    ] {
        r.push(path_join(&home, n));
    }
    for e in ["TEMP", "APPDATA", "LOCALAPPDATA"] {
        let v = env(e);
        if !v.is_empty() {
            r.push(v);
        }
    }
    r.push(home);
    for x in split(&env("JS_LOG_COPY_ROOTS"), ";", -1) {
        let x = strip(&x, WS_CHARS);
        if !x.is_empty() {
            r.push(x);
        }
    }
    // Sonra tüm sürücüler (Geri Dönüşüm Kutusu dahil)
    r.extend(crate::disk::default_roots("full"));
    let mut seen = BTreeSet::new();
    r.into_iter()
        .filter(|d| is_dir(d) && seen.insert(path_norm(d)))
        .collect()
}

/// Zip içindeki iç jar'ların kimlikleri (1 seviye): "dış!/iç".
fn nested_meta(path: &str, data: &[u8], out: &mut Vec<(String, String, String)>) {
    let mut z = ZipReader::new();
    if !z.open(data) {
        return;
    }
    let mut n = 0;
    for e in z.entries() {
        if n >= 96 {
            break;
        }
        let low = py_lower(&e.name);
        if e.name.ends_with('/') || e.usize > (48 << 20) {
            continue;
        }
        // içerikten: .jar ya da adı ne olursa olsun PK ile başlayan iç arşiv
        let mut b = Vec::new();
        if !low.ends_with(".jar") && !low.ends_with(".zip") {
            // Adı ne olursa olsun içerikten bakılır (yeniden adlandırılmış jar); yalnızca Java
            // sınıf dosyaları (jar'ların asıl gövdesi) atlanır.
            if e.usize < 256 || e.usize > (16 << 20) || low.ends_with(".class") {
                continue;
            }
        }
        if !z.read(e, &mut b, None, None, 64 << 20) || !b.starts_with(b"PK\x03\x04") {
            continue;
        }
        n += 1;
        for (id, ver) in jar_meta_bytes(&b) {
            if !id.is_empty() {
                out.push((id, ver, format!("{}!/{}", path, e.name)));
            }
        }
    }
}

fn build_dev_index(max_secs: f64) -> DevIndex {
    let t0 = now_epoch();
    let mut ix = DevIndex::default();
    // 1) dizinleri gez, aday dosyaları topla
    let mut cands: Vec<String> = Vec::new();
    let mut seen_dirs: std::collections::HashSet<String> = Default::default();
    let mut complete = true;
    'roots: for root in dev_roots() {
        let mut stack: Vec<(String, i32)> = vec![(root, 0)];
        while let Some((d, depth)) = stack.pop() {
            if now_epoch() - t0 > max_secs * 0.55 || cands.len() > 4_000_000 {
                complete = false;
                break 'roots;
            }
            if !seen_dirs.insert(path_norm(&d)) {
                continue;
            }
            if depth > 0 && crate::disk::disk_skip_dir(&d) {
                continue;
            }
            let mut ents = Vec::new();
            if !list_dir(&d, &mut ents) {
                continue;
            }
            ix.dirs += 1;
            for e in ents {
                if e.is_dir {
                    if e.reparse || e.is_link || depth >= 24 {
                        continue;
                    }
                    if heavy_dir(&py_lower(&e.name)) {
                        continue;
                    }
                    stack.push((e.path, depth + 1));
                } else if e.is_file && (256..=(96u64 << 20)).contains(&e.size) {
                    cands.push(e.path);
                }
            }
        }
    }
    ix.files = cands.len();
    // 2) içerikten jar tanı (paralel): ilk 4 bayt PK, sonra tanıtım dosyası + iç jar'lar
    let next = AtomicUsize::new(0);
    let found: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());
    let archives = AtomicUsize::new(0);
    let left = (max_secs - (now_epoch() - t0)).max(5.0);
    let t1 = now_epoch();
    let timed_out = std::sync::atomic::AtomicBool::new(false);
    let nt = (cpu_count() as usize).clamp(2, 12);
    std::thread::scope(|s| {
        for _ in 0..nt {
            s.spawn(|| {
                crate::load::background();
                let mut local: Vec<(String, String, String)> = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= cands.len() {
                        break;
                    }
                    if i.is_multiple_of(256) && now_epoch() - t1 > left {
                        timed_out.store(true, Ordering::Relaxed);
                        break;
                    }
                    let p = &cands[i];
                    match read_file(p, 4, 0) {
                        Some(h) if h == b"PK\x03\x04" => {}
                        _ => continue,
                    }
                    // Küçük jar'lar beklemez (dizinin süresi sınırlı); belleği şişiren büyükler sıraya girer.
                    let _permit = file_size(p)
                        .filter(|s| *s > 8 << 20)
                        .map(|s| crate::load::permit(s * 3));
                    let Some(data) = read_file(p, -1, 0) else { continue };
                    archives.fetch_add(1, Ordering::Relaxed);
                    for (id, ver) in jar_meta_bytes(&data) {
                        if !id.is_empty() {
                            local.push((id, ver, p.clone()));
                        }
                    }
                    nested_meta(p, &data, &mut local);
                }
                if let Ok(mut g) = found.lock() {
                    g.extend(local);
                }
            });
        }
    });
    if timed_out.load(Ordering::Relaxed) {
        complete = false;
    }
    for (id, ver, p) in found.into_inner().unwrap_or_default() {
        ix.by_id.entry(id).or_default().push((ver, p));
    }
    for v in ix.by_id.values_mut() {
        v.sort();
        v.dedup();
    }
    ix.archives = archives.load(Ordering::Relaxed);
    ix.complete = complete;
    ix.secs = now_epoch() - t0;
    ix.built_at = now_epoch();
    ix
}

/// Süreç boyunca hatırlanan cihaz dizini (15 dakikadan eskiyse yeniden kurulur).
pub fn device_jar_index(max_secs: f64) -> Arc<DevIndex> {
    if let Ok(g) = DEV_INDEX.lock() {
        if let Some(ix) = g.as_ref() {
            if now_epoch() - ix.built_at < 900.0 {
                return ix.clone();
            }
        }
    }
    let ix = Arc::new(build_dev_index(max_secs));
    if let Ok(mut g) = DEV_INDEX.lock() {
        *g = Some(ix.clone());
    }
    ix
}

/// Tarama hafızası: aynı dosya (yol + boyut + değişme zamanı) bir kez tam taranır, sonraki
/// log / istemci taramaları sonucu buradan alır.
type MemoMap = HashMap<String, (u64, f64, ResultSP)>;
static SCAN_MEMO: LazyLock<Mutex<MemoMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Tam güç tarama: "dış.jar!/iç.jar" biçimindeki iç jar yollarını da açar.
pub fn scan_path_full(label: &str) -> ResultSP {
    let outer = match label.find("!/") {
        Some(k) => &label[..k],
        None => label,
    };
    let key = path_norm(label);
    let sz = file_size(outer).unwrap_or(0);
    let mt = file_mtime(outer).unwrap_or(0.0);
    if let Ok(g) = SCAN_MEMO.lock() {
        if let Some((s0, m0, r)) = g.get(&key) {
            if *s0 == sz && *m0 == mt {
                return r.clone();
            }
        }
    }
    let r = Arc::new(match label.find("!/") {
        None => scan_jar(label),
        Some(k) => {
            let inner = &label[k + 2..];
            let mut res: Option<ScanResult> = None;
            let _permit = crate::load::permit(sz + (256 << 20));
            if let Some(data) = read_file(outer, -1, 0) {
                let mut z = ZipReader::new();
                if z.open(&data) {
                    if let Some(e) = z.entries().iter().find(|e| e.name == inner) {
                        let mut b = Vec::new();
                        if z.read(e, &mut b, None, None, 64 << 20) {
                            res = Some(crate::jar::scan_jar_bytes(
                                &path_basename(inner),
                                &b,
                                0,
                                label,
                                false,
                                None,
                            ));
                        }
                    }
                }
            }
            res.unwrap_or_else(|| {
                let mut r = crate::jar::new_result(&path_basename(inner), &[], label);
                r.verdict = "OKUNAMADI".to_string();
                r
            })
        }
    });
    if let Ok(mut g) = SCAN_MEMO.lock() {
        if g.len() > 6000 {
            g.clear();
        }
        g.insert(key, (sz, mt, r.clone()));
    }
    r
}

fn resolve_jar(m: &LogMod, info: &LogInfo, folders: &[String], jidx: &mut JarIndex) -> (String, bool) {
    if let Some(f) = m.fresh {
        if !m.path.is_empty() && is_file(&m.path) {
            return (m.path.clone(), f);
        }
    }
    let mut cand: StrList = Vec::new();
    if !m.path.is_empty() {
        cand.push(m.path.clone());
    }
    if !m.file.is_empty() {
        for fp in &info.forge_files {
            if path_basename(fp) == m.file {
                cand.push(fp.clone());
            }
        }
    }
    for cp in &cand {
        if cp.is_empty() || !is_file(cp) {
            continue;
        }
        for iv in jar_meta(cp) {
            if iv.0 == m.id {
                return (cp.clone(), iv.1 == m.version);
            }
        }
    }
    if !m.sha1.is_empty() {
        for fo in folders {
            if let Some(p) = jidx.sha1(fo).get(&m.sha1) {
                return (p.clone(), true);
            }
        }
    }
    let mut other = String::new();
    for fo in folders {
        if let Some(vl) = jidx.folder(fo).get(&m.id) {
            for vp in vl {
                if vp.0 == m.version {
                    return (vp.1.clone(), true);
                }
                if other.is_empty() {
                    other = vp.1.clone();
                }
            }
        }
    }
    (other, false)
}

/// Her kurulumda bulunan çekirdek kimlikler: cihaz genelinde kopya aramaya değmez.
fn is_trivial_id(id: &str) -> bool {
    matches!(
        id,
        "minecraft" | "java" | "fabricloader" | "fabric-loader" | "forge" | "neoforge" | "quilt_loader" | "mixinextras"
    ) || (id.starts_with("fabric-")
        && (id.ends_with("-api-v1") || id.ends_with("-api-v2") || id.ends_with("-v1") || id.ends_with("-v2")))
}

fn cat_of_rank(r: i32) -> &'static str {
    if r >= 3 {
        "KESIN_HILE"
    } else if r == 2 {
        "YASAKLI_ISLEV"
    } else {
        "SUPHELI"
    }
}

struct Parsed {
    d: String,
    p: String,
    mt: f64,
    sz: u64,
    info: LogInfo,
}
struct PlanRow {
    m: LogMod,
    jar: String,
    same: bool,
    origin: String,
    /// (yol, aynı sürüm mü)
    copies: Vec<(String, bool)>,
}

pub fn scan_logs(
    days: i32,
    extra_mods_dir: &str,
    dirs: Option<&[String]>,
    progress: Option<ProgressFn>,
    now: f64,
) -> LogScan {
    crate::load::background();
    let t0 = now_epoch();
    let now = if now <= 0.0 { now_epoch() } else { now };
    let mut out = LogScan {
        days,
        cutoff: now - days as f64 * 86400.0,
        ..Default::default()
    };
    out.dirs = match dirs {
        Some(d) => d.to_vec(),
        None => log_dirs(extra_mods_dir),
    };
    let mut jidx = JarIndex::default();
    struct FileRec {
        d: String,
        p: String,
        mt: f64,
        sz: u64,
    }
    let mut files: Vec<FileRec> = Vec::new();
    for d in &out.dirs {
        for r in recent_logs(d, out.cutoff) {
            files.push(FileRec {
                d: d.clone(),
                p: r.p,
                mt: r.when,
                sz: r.size,
            });
        }
    }
    files.sort_by(|a, b| {
        a.d.cmp(&b.d)
            .then_with(|| b.mt.partial_cmp(&a.mt).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut parsed: Vec<Parsed> = Vec::new();
    let total = files.len();
    for (k, f) in files.into_iter().enumerate() {
        if let Some(pg) = progress {
            pg(k as i32 + 1, total as i32, &path_basename(&f.p));
        }
        let text = match read_log(&f.p) {
            Ok(t) => t,
            Err(err) => {
                out.errors.push(format!("{}: okunamadı ({})", f.p, err));
                continue;
            }
        };
        let info = parse_log(&text);
        out.files.push(LogFileInfo {
            file: f.p.clone(),
            mtime: f.mt,
            size: f.sz,
            mods: info.mods.len(),
            loader: info.loader.clone(),
            user: info.user.clone(),
            servers: info.servers.clone(),
        });
        if !info.mods.is_empty() || !info.forge_loaded.is_empty() {
            parsed.push(Parsed {
                d: f.d,
                p: f.p,
                mt: f.mt,
                sz: f.sz,
                info,
            });
        }
    }
    for pr in parsed.iter_mut() {
        let fls = pr.info.forge_loaded.clone();
        for fl in &fls {
            if !is_file(&fl.fp) {
                continue;
            }
            let mt = match file_mtime(&fl.fp) {
                Some(m) => m,
                None => continue,
            };
            let fresh = mt <= pr.mt + 60.0;
            for (jid, jver) in jar_meta(&fl.fp) {
                if !jid.is_empty()
                    && !pr.info.mods.contains_key(&jid)
                    && jid != "forge"
                    && jid != "neoforge"
                    && jid != "minecraft"
                {
                    let m = LogMod {
                        id: jid.clone(),
                        version: if jver.is_empty() { "?".to_string() } else { jver },
                        line: fl.line,
                        raw: fl.raw.clone(),
                        source: "Forge yüklenen mod dosyası kaydı".to_string(),
                        path: fl.fp.clone(),
                        fresh: Some(fresh),
                        ..Default::default()
                    };
                    pr.info.mods.insert(jid, m);
                }
            }
        }
    }
    parsed.retain(|p| !p.info.mods.is_empty());
    let mut plan: Vec<(usize, Vec<PlanRow>)> = Vec::new();
    let mut need: BTreeMap<String, String> = BTreeMap::new(); // norm -> gerçek yol
    let mut devix: Option<Arc<DevIndex>> = None;
    for (k, pr) in parsed.iter().enumerate() {
        let mut folders: StrList = Vec::new();
        let md = path_join(&path_dirname(&path_normpath(&pr.d)), "mods");
        if is_dir(&md) {
            folders.push(md);
        }
        let mut rows = Vec::new();
        for (key, lm) in &pr.info.mods {
            let (mut jar, mut same) = resolve_jar(lm, &pr.info, &folders, &mut jidx);
            if jar.contains("!/") && !lm.nested {
                // Logda ayrı mod olarak yüklenmiş ama klasörde yalnızca başka bir modun içinde var:
                // kendi dosyası yok sayılır, cihazda aranır.
                jar.clear();
                same = false;
            }
            // Oyunun klasöründeki başka bir modun İÇİNDE (iç jar): o mod kendi satırında zaten
            // tam taranıyor; burada ayrıca taranmaz ve cihaz araması gerekmez.
            if jar.contains("!/") {
                rows.push(PlanRow {
                    m: lm.clone(),
                    jar: String::new(),
                    same: false,
                    origin: format!(
                        "oyunun klasöründeki {} içinde (iç jar)",
                        path_basename(&jar[..jar.find("!/").unwrap_or(jar.len())])
                    ),
                    copies: Vec::new(),
                });
                continue;
            }
            let mut origin = if jar.is_empty() {
                String::new()
            } else {
                "oyunun mods klasörü / logdaki yol".to_string()
            };
            // Klasördeki jar log tarihinden SONRA değişmişse (oynandıktan sonra değiştirilmiş)
            // o dosya logdaki dosya olmayabilir.
            let replaced =
                !jar.is_empty() && !jar.contains("!/") && file_mtime(&jar).is_some_and(|m| m > pr.mt + 120.0);
            if replaced {
                origin = "oyunun klasöründeki dosya log tarihinden SONRA değişmiş (oynandıktan sonra değiştirilmiş olabilir)".to_string();
            }
            // Oyunun klasöründe yoksa (silinmiş / taşınmış), sürüm farklıysa ya da dosya
            // sonradan değişmişse: cihazın TAMAMINDA birebir aynı kimliği taşıyan jar'ları
            // (iç jar'lar dahil) bul ve hepsini tam güçle tara.
            let mut copies: Vec<(String, bool)> = Vec::new();
            if (jar.is_empty() || !same || replaced) && !is_trivial_id(key) {
                let ix = devix
                    .get_or_insert_with(|| {
                        if let Some(pg) = progress {
                            pg(
                                total as i32,
                                total as i32,
                                "Logdaki mod jar'ı klasöründe yok: tüm sürücülerde aynı kimlikli jar'lar aranıyor...",
                            );
                        }
                        device_jar_index(45.0)
                    })
                    .clone();
                for (ver, p) in ix.by_id.get(key.as_str()).cloned().unwrap_or_default() {
                    if !jar.is_empty() && path_norm(&p) == path_norm(&jar) {
                        continue;
                    }
                    let sv = ver == lm.version;
                    if copies.iter().any(|(q, _)| path_norm(q) == path_norm(&p)) {
                        continue;
                    }
                    copies.push((p, sv));
                }
                // aynı sürümdekiler önce
                copies.sort_by_key(|(_, sv)| !*sv);
                copies.truncate(12);
                if jar.is_empty() && copies.iter().any(|(_, sv)| *sv) {
                    origin = "oyunun klasöründe YOK; birebir aynı kimlik + sürüm cihazın başka bir yerinde bulundu (taşınmış / saklanmış)".to_string();
                    same = true;
                }
                for (p, _) in &copies {
                    need.insert(path_norm(p), p.clone());
                }
            }
            if !jar.is_empty() {
                need.insert(path_norm(&jar), jar.clone());
            }
            rows.push(PlanRow {
                m: lm.clone(),
                jar,
                same,
                origin,
                copies,
            });
        }
        plan.push((k, rows));
    }
    let paths: Vec<String> = need.values().cloned().collect();
    let codes: Mutex<Vec<Option<ResultSP>>> = Mutex::new(vec![None; paths.len()]);
    {
        let next = AtomicUsize::new(0);
        let nt = (cpu_count() as usize).clamp(1, 8);
        std::thread::scope(|s| {
            for _ in 0..nt.min(paths.len()) {
                let _ = std::thread::Builder::new()
                    .stack_size(16 << 20)
                    .spawn_scoped(s, || loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        if i >= paths.len() {
                            break;
                        }
                        crate::load::background();
                        let r = scan_path_full(&paths[i]);
                        if let Ok(mut g) = codes.lock() {
                            g[i] = Some(r);
                        }
                    });
            }
        });
    }
    let codes = codes.into_inner().unwrap_or_default();
    let mut code_of: BTreeMap<String, ResultSP> = BTreeMap::new();
    for (i, p) in paths.iter().enumerate() {
        if let Some(Some(c)) = codes.get(i) {
            code_of.insert(path_norm(p), c.clone());
        }
    }
    out.jars_checked = paths.len();
    if let Some(ix) = &devix {
        out.device_index =
            format!(
            "Cihaz dizini: {} klasör, {} dosya içerikten kontrol edildi, {} arşiv, {} farklı mod kimliği ({:.0} sn{})",
            ix.dirs,
            ix.files,
            ix.archives,
            ix.by_id.len(),
            ix.secs,
            if ix.complete { "" } else { "; süre sınırı doldu, en olası klasörler önce tarandı" }
        );
    }
    let mut sessions: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, rows) in plan {
        let pr = &parsed[idx];
        let mut hits: Vec<LogHit> = Vec::new();
        for row in rows {
            let mut code: Option<ResultSP> = None;
            if !row.jar.is_empty() {
                code = code_of.get(&path_norm(&row.jar)).cloned();
            }
            let known = verified_id(&row.m.id);
            let copies: Vec<(String, String, bool)> = row
                .copies
                .iter()
                .map(|(p, sv)| {
                    let v = code_of
                        .get(&path_norm(p))
                        .map(|c| c.verdict.clone())
                        .unwrap_or_else(|| "OKUNAMADI".to_string());
                    (p.clone(), v, *sv)
                })
                .collect();
            // Kopyaların en kötüsü (aynı sürüm tam derece, farklı sürüm en fazla ŞÜPHELİ)
            let mut best: Option<(i32, ResultSP, String, bool)> = None;
            for (p, sv) in &row.copies {
                if let Some(c) = code_of.get(&path_norm(p)) {
                    if c.rank >= 1 && c.verdict != "OKUNAMADI" {
                        let r = if *sv { c.rank } else { c.rank.min(1) };
                        if best.as_ref().is_none_or(|b| r > b.0) {
                            best = Some((r, c.clone(), p.clone(), *sv));
                        }
                    }
                }
            }
            let primary = code.as_ref().filter(|c| row.same && c.verdict != "OKUNAMADI").cloned();
            if let Some(c) = &primary {
                if c.rank >= 1 && best.as_ref().is_none_or(|b| c.rank >= b.0) {
                    let mut cat = String::new();
                    let mut bestf = -1;
                    for f in &c.findings {
                        let r = category_rank(&f.category);
                        if r > bestf {
                            bestf = r;
                            cat = f.category.clone();
                        }
                    }
                    if cat.is_empty() || category_rank(&cat) < c.rank {
                        cat = cat_of_rank(c.rank).to_string();
                    }
                    hits.push(LogHit {
                        r#mod: row.m,
                        jar: row.jar,
                        code: primary.clone(),
                        known,
                        basis: "kod".to_string(),
                        same: true,
                        category: cat,
                        copies,
                        origin: row.origin,
                    });
                    continue;
                }
            }
            if let Some((rank, c, p, sv)) = best {
                let why = if primary.is_some() {
                    format!(
                        "oyunun klasöründeki jar temiz AMA cihazdaki birebir aynı kimlikli {} kopyanın içeriği {}{}",
                        if sv { "(aynı sürüm)" } else { "(farklı sürüm)" },
                        goster_buyuk(&c.verdict),
                        if row.origin.contains("SONRA") {
                            "; klasördeki dosya log tarihinden sonra değişmiş"
                        } else {
                            ""
                        }
                    )
                } else if sv {
                    "oyunun klasöründe YOK; birebir aynı kimlik + sürümdeki kopya cihazda bulundu ve içeriği tarandı"
                        .to_string()
                } else {
                    "oyunun klasöründe YOK; birebir aynı kimlikli (farklı sürüm) kopya cihazda bulundu ve içeriği tarandı".to_string()
                };
                hits.push(LogHit {
                    r#mod: row.m,
                    jar: p,
                    code: Some(c),
                    known,
                    basis: "kopya".to_string(),
                    same: sv,
                    category: cat_of_rank(rank.max(1)).to_string(),
                    copies,
                    origin: why,
                });
                continue;
            }
            if primary.is_some() {
                continue;
            }
            if let Some(k) = known {
                hits.push(LogHit {
                    r#mod: row.m,
                    jar: row.jar,
                    code,
                    known,
                    basis: "kimlik".to_string(),
                    same: row.same,
                    category: k.category.to_string(),
                    copies,
                    origin: row.origin,
                });
            }
        }
        if hits.is_empty() {
            continue;
        }
        let mut mv: StrList = pr
            .info
            .mods
            .values()
            .map(|m| format!("{}\x1f{}", m.id, m.version))
            .collect();
        mv.sort();
        let skey = format!(
            "{}\x1e{}\x1e{}\x1e{}",
            path_normcase(&pr.d),
            join(&mv, "\x1d"),
            pr.info.user.as_deref().unwrap_or("\x01"),
            join(&pr.info.servers, "\x1d")
        );
        if let Some(&si) = sessions.get(&skey) {
            if let Some(r) = out.results.get_mut(si) {
                r.same_session.push(pr.p.clone());
            }
            continue;
        }
        let rank = hits.iter().map(|h| category_rank(&h.category)).fold(0, i32::max);
        let res = LogResult {
            file: pr.p.clone(),
            name: path_basename(&pr.p),
            dir: pr.d.clone(),
            mtime: pr.mt,
            size: pr.sz,
            rank,
            verdict: verdict_by_rank(rank),
            info: pr.info.clone(),
            hits,
            same_session: Vec::new(),
            mods_total: pr.info.mods.len(),
        };
        sessions.insert(skey, out.results.len());
        out.results.push(res);
    }
    out.results.sort_by(|a, b| {
        b.rank
            .cmp(&a.rank)
            .then_with(|| b.mtime.partial_cmp(&a.mtime).unwrap_or(std::cmp::Ordering::Equal))
    });
    out.duration = now_epoch() - t0;
    out
}

pub fn log_rank(lr: &LogScan) -> i32 {
    lr.results.iter().map(|x| x.rank).fold(0, i32::max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_id_arama() {
        assert!(verified_id("meteor-client").is_some());
        assert!(verified_id("yok-böyle-bir-şey").is_none());
    }

    #[test]
    fn cat_rank() {
        assert_eq!(cat_of_rank(3), "KESIN_HILE");
        assert_eq!(cat_of_rank(2), "YASAKLI_ISLEV");
        assert_eq!(cat_of_rank(0), "SUPHELI");
    }

    #[test]
    fn skip_dirs() {
        assert!(skip_walk_dir("saves"));
        assert!(!skip_walk_dir("mods"));
    }

    #[test]
    fn add_mod_filtreler() {
        let mut info = LogInfo::default();
        add_mod(&mut info, " Minecraft ", "1", 1, "x", "k", "", false);
        assert!(info.mods.is_empty());
        add_mod(&mut info, " Sodium ", " 0.5 ", 3, "[a]: raw satır", "k", "", false);
        let m = &info.mods["sodium"];
        assert_eq!(m.version, "0.5");
        assert_eq!(m.raw, "raw satır");
        add_mod(&mut info, "sodium", "9", 4, "y", "k", "p.jar", false);
        assert_eq!(info.mods["sodium"].path, "p.jar");
        assert_eq!(info.mods["sodium"].version, "0.5");
    }

    /// Sıkıştırmasız (stored) küçük bir zip üretir.
    fn mk_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in files {
            let crc = crc32fast::hash(data);
            let off = out.len() as u32;
            let mut h = Vec::new();
            h.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            h.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cdo = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cdo.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn nested_jar_ids_found_by_content() {
        let pad = [b'x'; 400];
        let inner = mk_zip(&[
            ("fabric.mod.json", br#"{"id":"appleskin","version":"1.0"}"#),
            ("pad.txt", &pad),
        ]);
        assert_eq!(
            jar_meta_bytes(&inner),
            vec![("appleskin".to_string(), "1.0".to_string())]
        );
        // iç jar'ın adı .png bile olsa içerikten tanınır
        let outer = mk_zip(&[
            ("mods/notes.png", &inner),
            ("readme.txt", b"hello world, plain text file here"),
        ]);
        let mut out = Vec::new();
        nested_meta("C:\\x\\pack.zip", &outer, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "appleskin");
        assert!(out[0].2.ends_with("pack.zip!/mods/notes.png"));
    }

    #[test]
    fn parse_log_fabric_eski() {
        let t = "[12:00:00] [main/INFO]: Loading 2 mods: sodium@0.5.0, lithium@0.11,\n[12:00:01] [Render thread/INFO]: Setting user: Foo\n";
        let i = parse_log(t);
        assert_eq!(i.mods.len(), 2);
        assert_eq!(i.user.as_deref(), Some("Foo"));
    }
}
