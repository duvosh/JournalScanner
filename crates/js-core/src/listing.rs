//! Genel Tarama'nın hangi dosyayı açacağı: arama modları, eleme kuralları ve dosya listesinin MFT'den toplu alınması.
//! Buradaki hiçbir şey dosya içeriğine bakmaz ve hile kararı vermez; yalnızca "açılsın mı, hangi sırayla" der.

use crate::util::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Genel Tarama'nın kapsamı.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskMode {
    /// Minecraft / başlatıcı klasörleri, İndirilenler, Masaüstü, Temp ve verilen köklerde son 30 günde
    /// eklenen / adı değişen dosyalar. Eleme kuralları burada da geçerlidir.
    Quick,
    /// Verilen köklerin tamamı, eleme kurallarıyla.
    Deep,
    /// Eleme yok: her dosya açılır.
    #[default]
    Everything,
}

impl DiskMode {
    pub const ALL: [DiskMode; 3] = [DiskMode::Quick, DiskMode::Deep, DiskMode::Everything];

    pub fn name(self) -> &'static str {
        match self {
            DiskMode::Quick => "Hızlı",
            DiskMode::Deep => "Derin",
            DiskMode::Everything => "Her şeye bak",
        }
    }
}

/// "Son zamanlarda" sayılan süre (saniye).
pub(crate) const RECENT_SECS: f64 = 30.0 * 86400.0;
/// Bundan küçük dosya (hep açılan türler hariç) hiç açılmaz; bundan küçük ek veri akışı da sebep sayılmaz.
const TINY: u64 = 1024;
/// Bundan küçük dosya yalnızca şüpheli bir sebep varsa açılır.
const SMALL: u64 = 10 * 1024;

/// Hiçbir zaman atlanmayan türler.
const ALWAYS_EXT: &[&str] = &[
    "jar", "zip", "rar", "7z", "exe", "dll", "class", "bat", "cmd", "ps1", "vbs",
];
const MEDIA_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "icns", "tif", "tiff", "psd", "svg", "heic", "avif", "dds",
    "tga", "mp3", "wav", "ogg", "oga", "flac", "m4a", "aac", "wma", "opus", "mid", "mp4", "mkv", "avi", "mov", "webm",
    "wmv", "m4v", "mpg", "mpeg", "flv", "3gp",
];
/// Hızlı modda yalnızca adı değişmişse ya da ek akışı varsa açılan türler: kaynak kodu, belge, derleme çıktısı, yazı tipi.
const PLAIN_EXT: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "map", "css", "scss", "html", "htm", "vue", "md", "rst", "py", "pyi",
    "pyc", "java", "kt", "rs", "c", "h", "cc", "cpp", "hpp", "cs", "go", "php", "rb", "lua", "sql", "po", "o", "obj",
    "d", "bc", "rmeta", "rlib", "lib", "a", "pdb", "ttf", "otf", "woff", "woff2", "srt", "ass",
];
/// Minecraft'ın kendi dünya, veri paketi, harita önbelleği, sıkıştırılmış kayıt ve tekrar (replay) dosyaları.
const MC_PLAIN_EXT: &[&str] = &["mca", "mcfunction", "nbt", "xwmc", "outdated", "gz", "mcpr"];
/// Ayar ve kayıt dosyaları: Minecraft klasöründe de ancak yeniyse açılır (Hızlı mod).
const TEXT_EXT: &[&str] = &[
    "json",
    "json5",
    "txt",
    "log",
    "toml",
    "properties",
    "cfg",
    "yml",
    "yaml",
    "xml",
    "lang",
];
/// Oyunun kütüphaneleri, Java'sı ve Fabric'in ürettiği kopyalar: eskileri Hızlı'da açılmaz (çalışan oyunun yüklediği
/// dosyalar Aktif Client'ta taranır).
const MC_LIB_DIRS: &[&str] = &[
    "\\libraries\\",
    "\\.fabric\\",
    "\\xaero\\",
    "\\jre\\",
    "\\java\\",
    "\\java_versions\\",
    "\\runtime\\",
];
/// Programların kendi önbellekleri.
const CACHE_DIRS: &[&str] = &[
    "\\cache\\",
    "\\cache2\\",
    "\\cache_data\\",
    "\\code cache\\",
    "\\shared dictionary\\",
    "shadercache\\",
    "\\storage\\default\\",
];
/// Geliştirme klasörleri (küçük harf, iki yanı ayraçlı).
const DEV_DIRS: &[&str] = &[
    "\\node_modules\\",
    "\\site-packages\\",
    "\\.git\\",
    "\\__pycache__\\",
    "\\cmakefiles\\",
    "\\.cargo\\registry\\",
    "\\.gradle\\caches\\",
];
/// Derleme çıktısı: (üst klasör, altında geçmesi gereken klasörler).
const BUILD_DIRS: &[(&str, &[&str])] = &[
    ("\\target\\", &["\\debug\\", "\\release\\"]),
    ("\\obj\\", &["\\debug\\", "\\release\\"]),
    ("\\build\\", &["\\intermediates\\", "\\tmp\\", "\\classes\\"]),
];

/// Bir klasörün bütün dosyaları için ortak bilgiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DirKind {
    /// Minecraft / başlatıcı / mods klasörü.
    pub mc: bool,
    /// Geliştirme klasörü ya da derleme çıktısı.
    pub dev: bool,
    /// İndirilenler, Masaüstü, Temp.
    pub key: bool,
    /// Adı içeriğinin özeti olan depo (`assets\\objects\\ab\\ab12..`): Minecraft'ın ses, doku ve skin dosyaları.
    pub store: bool,
    pub cache: bool,
    /// Minecraft klasöründe `MC_LIB_DIRS`, başka yerde (sunucular) `libraries`.
    pub lib: bool,
    /// Kurulu programlar (Program Files, ProgramData).
    pub installed: bool,
}

impl DirKind {
    /// `low`: küçük harfli, '\' ayraçlı klasör yolu. `keys`: öncelikli klasörler (aynı biçimde).
    pub fn of(low: &str, keys: &KeyDirs) -> DirKind {
        let s = format!("{}\\", low.trim_end_matches('\\'));
        let under = |l: &[String]| l.iter().any(|k| s.starts_with(k.as_str()));
        let mc = crate::disk::is_mc_path(&s) || s.contains("\\mods\\") || under(&keys.launchers);
        DirKind {
            mc,
            dev: DEV_DIRS.iter().any(|d| s.contains(d))
                || BUILD_DIRS.iter().any(|(top, subs)| {
                    s.find(top)
                        .is_some_and(|i| subs.iter().any(|x| s[i + top.len() - 1..].contains(x)))
                }),
            key: under(&keys.users),
            store: is_store(&s),
            lib: (s.contains("\\libraries\\") || (mc && MC_LIB_DIRS.iter().any(|d| s.contains(d))))
                && !s.contains("\\mods\\"),
            cache: CACHE_DIRS.iter().any(|d| s.contains(d)),
            installed: s.contains(":\\program files") || s.contains(":\\programdata\\"),
        }
    }
}

fn is_store(low: &str) -> bool {
    let last = low.trim_end_matches('\\').rsplit('\\').next().unwrap_or("");
    last.len() == 2 && last.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Önce taranan klasörler; hepsi küçük harfli ve '\' ile biter.
#[derive(Debug, Clone, Default)]
pub(crate) struct KeyDirs {
    pub launchers: Vec<String>,
    pub users: Vec<String>,
    /// Aynı klasörlerin gerçek yazımı (yürümeye başlamak için).
    pub paths: StrList,
}

impl KeyDirs {
    pub fn find() -> KeyDirs {
        let mut home = env("USERPROFILE");
        if home.is_empty() {
            home = home_dir();
        }
        let mut users: StrList = Vec::new();
        for base in [home.clone(), path_join(&home, "OneDrive"), env("PUBLIC")] {
            if !base.is_empty() {
                for n in ["Downloads", "Desktop", "Masaüstü", "İndirilenler"] {
                    users.push(path_join(&base, n));
                }
            }
        }
        users.extend(moved_user_dirs());
        users.push(env("TEMP"));
        users.push(path_join_all(&[&home, "AppData", "Local", "Temp"]));
        users.push(path_join(&env("SystemRoot"), "Temp"));
        KeyDirs::from(&crate::logs::launcher_roots(), &users)
    }

    pub fn from(launchers: &[String], users: &[String]) -> KeyDirs {
        let mut k = KeyDirs::default();
        for (src, is_launcher) in [(launchers, true), (users, false)] {
            for d in src {
                if d.len() < 4 || !is_dir(d) {
                    continue;
                }
                // Kısa ad (ADMIN~1) ve yönlendirilmiş klasör gerçek yoluna çevrilir.
                let p = real_path(d);
                let low = format!("{}\\", lower(&p).trim_end_matches('\\'));
                let dst = if is_launcher { &mut k.launchers } else { &mut k.users };
                if p.len() >= 4 && !dst.contains(&low) {
                    dst.push(low);
                    k.paths.push(p);
                }
            }
        }
        k
    }
}

pub(crate) fn lower(p: &str) -> String {
    path_normcase(p)
}

fn real_path(p: &str) -> String {
    match std::fs::canonicalize(p) {
        Ok(c) => {
            let s = c.to_string_lossy().into_owned();
            match s.strip_prefix(r"\\?\UNC\") {
                Some(r) => format!(r"\\{r}"),
                None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_string(),
            }
        }
        Err(_) => p.to_string(),
    }
}

/// Kullanıcının başka yere taşıdığı İndirilenler / Masaüstü (kayıt defterinden).
fn moved_user_dirs() -> StrList {
    #[cfg(windows)]
    {
        use windows::core::{w, PCWSTR};
        use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
        let key = w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
        let mut out = Vec::new();
        for name in [w!("Desktop"), w!("{374DE290-123F-4565-9164-39C4925E467B}")] {
            let mut buf = [0u16; 1024];
            let mut n = (buf.len() * 2) as u32;
            // REG_EXPAND_SZ, RRF_RT_REG_SZ ile istenince değişkenleri açılmış döner.
            // SAFETY: tampon geçerli, boyutu bayt olarak doğru verilir.
            let r = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    key,
                    PCWSTR(name.as_ptr()),
                    RRF_RT_REG_SZ,
                    None,
                    Some(buf.as_mut_ptr().cast()),
                    Some(&mut n),
                )
            };
            if r.is_ok() {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(0);
                out.push(narrow(&buf[..len]));
            }
        }
        out
    }
    #[cfg(not(windows))]
    Vec::new()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pick {
    Open,
    /// Yalnızca şüpheli bir sebep varsa açılır.
    Ask,
    /// Yalnızca adı değişmişse ya da ek veri akışı varsa açılır; yeni olması yetmez (Hızlı mod).
    Changed,
    /// Yalnızca ek veri akışı ya da uzantı değişikliği kaydı varsa açılır (Hızlı mod).
    Proof,
    /// Yalnızca son 30 günde eklenmiş ya da değişmişse açılır (Hızlı mod).
    New,
    Skip,
}

/// Dosyanın adı, boyutu ve klasörüne göre ilk karar. Sebep (ctime, ek akış, ad değişikliği) burada bilinmez.
pub(crate) fn pick(mode: DiskMode, name: &str, size: u64, dir: DirKind) -> Pick {
    if mode == DiskMode::Everything {
        return Pick::Open;
    }
    let ext = name.rsplit_once('.').map_or("", |x| x.1);
    let is = |l: &[&str]| l.iter().any(|e| ext.eq_ignore_ascii_case(e));
    if mode == DiskMode::Quick {
        return pick_quick(ext, name, size, dir);
    }
    if is(ALWAYS_EXT) {
        Pick::Open
    } else if size < TINY {
        Pick::Skip
    } else if !dir.mc && (size < SMALL || dir.dev || is(MEDIA_EXT)) {
        Pick::Ask
    } else {
        Pick::Open
    }
}

/// Hızlı mod: Minecraft dışında bundan büyük zip / rar / 7z ancak uzantısı değiştirilmişse ya da ek akışı varsa açılır.
const BIG_ARCHIVE: u64 = 64 << 20;

/// Hızlı mod: arşivler her yerde (`BIG_ARCHIVE` hariç), Minecraft klasöründe programlar ve türü belirsiz büyük dosyalar açılır; başka her
/// şey ancak yeniyse. Kaynak kodu, önbellek, derleme çıktısı ve kurulu yazılım Derin'e kalır.
fn pick_quick(ext: &str, name: &str, size: u64, dir: DirKind) -> Pick {
    let is = |l: &[&str]| l.iter().any(|e| ext.eq_ignore_ascii_case(e));
    let class = is(&["class"]);
    let old_lib = dir.lib;
    if is(&["jar", "zip", "rar", "7z"]) {
        return match () {
            () if dir.dev => Pick::Proof,
            () if old_lib => Pick::New,
            // Film, oyun, program kurulumu: tek başına bütün belleği ve sırayı alır. Ad değişikliği sayılmaz: tarayıcı
            // indirdiği her dosyayı bitince yeniden adlandırır.
            () if !dir.mc && size > BIG_ARCHIVE && !is(&["jar"]) => Pick::Proof,
            () => Pick::Open,
        };
    }
    let always = is(ALWAYS_EXT);
    if size < TINY && !always {
        return Pick::Skip;
    }
    let store = dir.store && name.len() >= 32 && name.bytes().all(|c| c.is_ascii_hexdigit());
    if store || dir.dev || dir.cache || dir.installed || is(PLAIN_EXT) || (class && !dir.mc) {
        Pick::Proof
    } else if is(MEDIA_EXT) || (dir.mc && is(MC_PLAIN_EXT)) || (!dir.mc && size < SMALL && !always) {
        Pick::Changed
    } else if dir.mc && !old_lib && !class && (always || (size >= SMALL && !is(TEXT_EXT))) {
        Pick::Open
    } else {
        Pick::New
    }
}

/// Ek akış, içinde bir şey saklanabilecek kadar büyük mü. İndirilen dosyalardaki Zone.Identifier bunun altında kalır.
pub(crate) fn stream_matters(size: u64) -> bool {
    size >= TINY
}

/// 0 en önce: Minecraft, son 30 gün, İndirilenler / Masaüstü / Temp, kalanlar.
pub(crate) fn level(dir: DirKind, recent: bool) -> usize {
    match (dir.mc, recent, dir.key) {
        (true, ..) => 0,
        (_, true, _) => 1,
        (_, _, true) => 2,
        _ => 3,
    }
}

/// Dosya listesinin bir girdisi.
pub(crate) struct Entry<'a> {
    pub name: &'a str,
    pub size: u64,
    pub attrs: u32,
    pub when: When,
    /// Zamandan bağımsız sebep (ek veri akışı, USN'de uzantı değişikliği); None: bilinmiyor, dosyaya sorulmalı.
    pub proof: Option<bool>,
}

/// Dosyanın NTFS değişim zamanı (ctime) ne diyor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum When {
    /// 30 günden eski.
    Old,
    /// Son 30 günde; zamanı bilinmeyen dosya da böyle sayılır.
    Recent,
    /// Son 30 günde, ama yalnızca üst bilgisi değişmiş (ad, izin, öznitelik): oluşturma ve yazma zamanı daha eski.
    /// Tek bir ad değişikliği de, bütün diske dokunan bir işlem de böyle görünür; ayıran sayıdır (`Bulk`).
    MetaOnly(u32),
}

impl When {
    pub fn of(ctime: f64, btime: f64, mtime: f64, cutoff: f64) -> When {
        if ctime == 0.0 {
            When::Recent
        } else if ctime < cutoff {
            When::Old
        } else if btime > 0.0 && mtime > 0.0 && ctime - btime.max(mtime) > 86400.0 {
            When::MetaOnly((ctime / 600.0) as u32)
        } else {
            When::Recent
        }
    }
}

/// Toplu işlemleri bulur: on dakikada binlerce dosyanın yalnızca üst bilgisi değiştiyse bu, izin düzeltme / yedekten
/// dönme gibi bir işlemdir; o dosyalar tek tek adlandırılmamıştır.
#[derive(Debug, Default)]
pub(crate) struct Bulk(HashMap<u32, u32>);

impl Bulk {
    const MANY: u32 = 5000;
    pub fn add(&mut self, w: When) {
        if let When::MetaOnly(slot) = w {
            *self.0.entry(slot).or_default() += 1;
        }
    }
    pub fn merge(&mut self, o: Bulk) {
        for (k, v) in o.0 {
            *self.0.entry(k).or_default() += v;
        }
    }
    pub fn is(&self, slot: u32) -> bool {
        self.0.get(&slot).is_some_and(|&n| n >= Self::MANY)
    }
}

// ---------------------------------------------------------------------------------------
// MFT'den toplu liste (yönetici)
// ---------------------------------------------------------------------------------------

/// Belleği küçük tutmak için yalnızca gerekenler (milyonlarca dosya olur).
struct MftFile {
    parent: u32,
    parent_seq: u16,
    size: u32,
    attrs: u32,
    when: When,
    proof: bool,
    name: Box<str>,
}

struct MftDir {
    parent: u32,
    parent_seq: u16,
    seq: u16,
    reparse: bool,
    name: Box<str>,
}

/// Bir birimin MFT'sinden çıkan dosya ve klasör listesi.
#[derive(Default)]
pub(crate) struct MftList {
    letter: char,
    dirs: HashMap<u32, MftDir>,
    files: Vec<MftFile>,
}

/// Klasörün taramadaki durumu.
#[derive(Clone)]
enum Place {
    In(Arc<str>, DirKind),
    /// Taranmaz; altındaki istisna klasörler (Windows\Temp) için yolu tutulur.
    Pruned(Option<Arc<str>>),
}

/// Taban kayda sığmayan özniteliklerden gelenler (parçalı dosya, çok sayıda sabit bağlantı).
#[derive(Default)]
struct Extra {
    size: Option<u64>,
    names: Vec<(u64, u16, String)>,
    big_stream: bool,
}

const ROOT: u32 = crate::ntfs::ROOT_REC as u32;
const REPARSE_SYMLINK: u32 = 0xA000_000C;
const ATTR_RECALL: u32 = 0x0040_0000;
const ATTR_OFFLINE: u32 = 0x1000;
/// Windows'un verdiği özniteliklerde "içeriği bu bilgisayarda değil" bitleri.
pub(crate) const CLOUD_ONLY_ATTRS: u32 = ATTR_OFFLINE | 0x0004_0000 | ATTR_RECALL;

/// Microsoft bulut dosyası etiketi (IO_REPARSE_TAG_CLOUD, _1 ... _F).
fn cloud_tag(t: u32) -> bool {
    t & 0xFFFF_0FFF == 0x9000_001A
}

/// MFT kayıtlarını sırayla veren işlev.
pub(crate) type RecSource<'a> = &'a mut dyn FnMut(&mut dyn FnMut(crate::ntfs::Rec));

impl MftList {
    /// `cutoff`: "son zamanlarda" sınırı. `renamed`: USN'de uzantısı değişmiş görünen dosya kimlikleri.
    pub fn build(letter: char, records: RecSource, cutoff: f64, renamed: &HashSet<u64>) -> MftList {
        let mut l = MftList {
            letter,
            ..Default::default()
        };
        let mut extra: HashMap<u64, Extra> = HashMap::new();
        // Özniteliklerinin bir bölümü başka kayıtta olan dosyalar en sona bırakılır.
        let mut split: Vec<crate::ntfs::Rec> = Vec::new();
        records(&mut |mut r| {
            if !r.in_use {
                return;
            }
            r.streams.retain(|s| stream_matters(s.size));
            if r.base != 0 {
                let e = extra.entry(r.base).or_default();
                if !matches!(r.data, crate::ntfs::Data::None) {
                    e.size = Some(r.size);
                }
                e.big_stream |= !r.streams.is_empty();
                if !r.name.is_empty() && !r.short_name {
                    e.names.push((r.parent, r.parent_seq, r.name));
                }
                e.names.extend(r.links);
                return;
            }
            r.data = crate::ntfs::Data::None;
            if r.attr_list.is_empty() {
                l.push(r, cutoff, renamed);
            } else {
                split.push(r);
            }
        });
        for mut r in split {
            if let Some(e) = extra.remove(&r.num) {
                if let Some(s) = e.size {
                    r.size = s;
                }
                if e.big_stream {
                    r.streams.push(crate::ntfs::Stream {
                        size: TINY,
                        ..Default::default()
                    });
                }
                let mut names = e.names.into_iter();
                if r.name.is_empty() || r.short_name {
                    if let Some((p, s, n)) = names.next() {
                        (r.parent, r.parent_seq, r.name) = (p, s, n);
                    }
                }
                r.links.extend(names);
            }
            l.push(r, cutoff, renamed);
        }
        l
    }

    fn push(&mut self, r: crate::ntfs::Rec, cutoff: f64, renamed: &HashSet<u64>) {
        // 0-23: NTFS'in kendi dosyaları; Windows bunları göstermez.
        if r.name.is_empty() || (r.num < 24 && r.num as u32 != ROOT) {
            return;
        }
        if r.is_dir {
            self.dirs.insert(
                r.num as u32,
                MftDir {
                    parent: r.parent as u32,
                    parent_seq: r.parent_seq,
                    seq: r.seq,
                    reparse: r.reparse_tag != 0,
                    name: r.name.into(),
                },
            );
            return;
        }
        if r.reparse_tag == REPARSE_SYMLINK {
            return;
        }
        let t = |ft: u64| filetime_to_epoch(ft).unwrap_or(0.0);
        let when = When::of(t(r.si.mft_modified), t(r.si.created), t(r.si.modified), cutoff);
        let proof = !r.streams.is_empty() || renamed.contains(&(((r.seq as u64) << 48) | r.num));
        // Diskteki ham özniteliklerde bulut bitleri başka anlam taşır (sıradan yüz binlerce dosyada açıktır);
        // bulut dosyasını etiketi belli eder.
        let attrs = if cloud_tag(r.reparse_tag) {
            ATTR_RECALL
        } else {
            r.attrs & ATTR_OFFLINE
        };
        let names = std::iter::once((r.parent, r.parent_seq, r.name)).chain(r.links);
        for (parent, parent_seq, name) in names {
            self.files.push(MftFile {
                parent: parent as u32,
                parent_seq,
                size: r.size.min(u32::MAX as u64) as u32,
                attrs,
                when,
                proof,
                name: name.into(),
            });
        }
    }

    fn place(
        &self,
        num: u32,
        seq: u16,
        memo: &mut HashMap<u32, Place>,
        keep: &dyn Fn(&str, bool) -> bool,
        keys: &KeyDirs,
    ) -> Place {
        let mut chain: Vec<u32> = Vec::new();
        let (mut cur, mut want) = (num, seq);
        let mut at = loop {
            if cur == ROOT {
                let p = format!("{}:\\", self.letter);
                break if keep(&p, false) {
                    Place::In(p.as_str().into(), DirKind::default())
                } else {
                    Place::Pruned(None)
                };
            }
            match self.dirs.get(&cur) {
                Some(d) if d.seq == want && chain.len() < 512 => {
                    if let Some(p) = memo.get(&cur) {
                        break p.clone();
                    }
                    chain.push(cur);
                    (cur, want) = (d.parent, d.parent_seq);
                }
                // Üst klasör yok ya da kaydı yeniden kullanılmış.
                _ => break Place::Pruned(None),
            }
        };
        for n in chain.into_iter().rev() {
            let d = &self.dirs[&n];
            let (up, pruned) = match &at {
                Place::In(p, _) => (Some(p), false),
                Place::Pruned(p) => (p.as_ref(), true),
            };
            at = match up {
                Some(up) if !d.reparse => {
                    let path = path_join(up, &d.name);
                    if keep(&path, pruned) {
                        let kind = DirKind::of(&lower(&path), keys);
                        Place::In(path.into(), kind)
                    } else {
                        Place::Pruned(Some(path.into()))
                    }
                }
                _ => Place::Pruned(None),
            };
            memo.insert(n, at.clone());
        }
        at
    }

    /// Taranacak dosyaları klasörleriyle verir. `keep(klasör, üstü atlanmış mı)`: klasör taransın mı.
    /// Döner: (klasör sayısı, atlanan klasör sayısı).
    pub fn each(
        self,
        keep: &dyn Fn(&str, bool) -> bool,
        keys: &KeyDirs,
        f: &mut dyn FnMut(&Arc<str>, DirKind, Entry),
    ) -> (i64, i64) {
        let mut memo: HashMap<u32, Place> = HashMap::new();
        for x in &self.files {
            if let Place::In(dir, kind) = self.place(x.parent, x.parent_seq, &mut memo, keep, keys) {
                f(
                    &dir,
                    kind,
                    Entry {
                        name: &x.name,
                        size: x.size as u64,
                        attrs: x.attrs,
                        when: x.when,
                        proof: Some(x.proof),
                    },
                );
            }
        }
        let inside = memo.values().filter(|p| matches!(p, Place::In(..))).count();
        (inside as i64, (memo.len() - inside) as i64)
    }

    /// Listeyi Windows'un kendi klasör listesiyle örnek klasörlerde karşılaştırır. Ham okuma bir şeyi yanlış anladıysa
    /// false döner ve klasör gezmeye dönülür: hızlı ama eksik liste, yavaş listeden kötüdür.
    pub fn agrees(&self, keep: &dyn Fn(&str, bool) -> bool, keys: &KeyDirs) -> bool {
        let mut memo = HashMap::new();
        let step = (self.files.len() / 60).max(1);
        let mut sample: HashMap<u32, Arc<str>> = HashMap::new();
        for x in self.files.iter().step_by(step) {
            if let Place::In(dir, _) = self.place(x.parent, x.parent_seq, &mut memo, keep, keys) {
                sample.insert(x.parent, dir);
            }
        }
        // Ad ve "bulutta mı" bilgisi birlikte tutmalı: yanlış bulut bilgisi dosyayı sessizce atlatır.
        let mut have: HashSet<(u32, String, bool)> = HashSet::new();
        let cloud = |a: u32| a & CLOUD_ONLY_ATTRS != 0;
        for x in &self.files {
            if sample.contains_key(&x.parent) {
                have.insert((x.parent, x.name.to_lowercase(), cloud(x.attrs)));
            }
        }
        let old = now_epoch() - 600.0;
        let (mut seen, mut missing) = (0usize, 0usize);
        for (num, dir) in &sample {
            let mut ents = Vec::new();
            if !list_dir_full(dir, &mut ents) {
                continue;
            }
            // Az önce oluşan dosya listeden sonra gelmiş olabilir.
            for e in ents.iter().filter(|e| e.is_file && !e.is_link && e.ctime < old) {
                seen += 1;
                missing += usize::from(!have.contains(&(*num, e.name.to_lowercase(), cloud(e.attrs))));
            }
        }
        !sample.is_empty() && seen > 0 && missing * 200 <= seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs::{Data, Rec, Stream};

    const NOW: f64 = 1_800_000_000.0;

    fn kind(p: &str) -> DirKind {
        DirKind::of(&lower(p), &KeyDirs::default())
    }

    #[test]
    fn dir_kinds() {
        assert!(kind(r"C:\Users\a\AppData\Roaming\.minecraft\config").mc);
        assert!(kind(r"D:\Oyun\mods").mc);
        assert!(!kind(r"D:\Oyun\modsuz").mc);
        assert!(kind(r"C:\p\node_modules\x").dev);
        assert!(kind(r"C:\p\node_modules").dev);
        assert!(kind(r"C:\p\target\release\deps").dev);
        assert!(kind(r"C:\p\target\x\debug").dev);
        assert!(!kind(r"C:\p\target\foto").dev);
        assert!(!kind(r"C:\debug\p\target").dev);
    }

    #[test]
    fn picks() {
        use DiskMode::*;
        use Pick::*;
        let (plain, dev, mc) = (kind(r"C:\a"), kind(r"C:\a\node_modules"), kind(r"C:\a\mods"));
        // Hep açılan türler: nerede ve ne kadar küçük olursa olsun.
        for e in ALWAYS_EXT {
            assert_eq!(pick(Deep, &format!("x.{}", e.to_uppercase()), 40, dev), Open);
        }
        assert_eq!(pick(Deep, "x.dat", 1023, mc), Skip);
        assert_eq!(pick(Deep, "x.dat", 1024, plain), Ask);
        assert_eq!(pick(Deep, "x.dat", 1024, mc), Open);
        assert_eq!(pick(Deep, "x.dat", 10240, plain), Open);
        assert_eq!(pick(Deep, "uzantisiz", 10240, plain), Open);
        assert_eq!(pick(Deep, "x.dat", 10240, dev), Ask);
        assert_eq!(pick(Deep, "x.MP4", 5_000_000, plain), Ask);
        assert_eq!(pick(Deep, "x.mp4", 5_000_000, mc), Open);
        assert_eq!(pick(Everything, "x.mp4", 40, dev), Open);
        // Hızlı: jar her yerde, program ancak yeniyse; derleme çıktısı ve kurulu yazılım ancak adı değişmişse.
        let inst = kind(r"C:\Program Files\X");
        assert_eq!(pick(Quick, "x.jar", 40, plain), Open);
        assert_eq!(pick(Quick, "x.jar", 40, inst), Open);
        assert_eq!(pick(Quick, "x.exe", 5000, mc), Open);
        assert_eq!(pick(Quick, "x.exe", 5000, plain), New);
        assert_eq!(pick(Quick, "x.dll", 5000, inst), Proof);
        assert_eq!(pick(Quick, "x.jar", 5000, dev), Proof);
        assert_eq!(pick(Quick, "x.jar", 5000, kind(r"C:\.minecraft\libraries\a")), New);
        assert_eq!(pick(Quick, "x.jar", 5000, kind(r"C:\.minecraft\mods\.fabric\a")), Open);
        assert_eq!(pick(Quick, "x.png", 20_000, plain), Changed);
        assert_eq!(pick(Quick, "x.class", 5000, plain), Proof);
        assert_eq!(pick(Quick, "x.dat", 20_000, plain), New);
        assert_eq!(pick(Quick, "x.dat", 20_000, mc), Open);
        assert_eq!(pick(Quick, "x.gz", 20_000, mc), Changed);
        assert_eq!(pick(Quick, "x.zip", 100 << 20, plain), Proof);
        assert_eq!(pick(Quick, "x.zip", 60 << 20, plain), Open);
        assert_eq!(pick(Quick, "x.jar", 5000, kind(r"C:\sunucu\libraries\a")), New);
        assert_eq!(pick(Quick, "x.zip", 100 << 20, mc), Open);
        assert_eq!(pick(Quick, "x.jar", 100 << 20, plain), Open);
        assert_eq!(pick(Deep, "x.zip", 100 << 20, plain), Open);
        assert_eq!(pick(Quick, "x.json", 20_000, mc), New);
        assert_eq!(pick(Quick, "x", 20_000, kind(r"C:\a\cache2\entries")), Proof);
        let sha = "ab34567890123456789012345678901234567890";
        assert_eq!(pick(Quick, sha, 20_000, kind(r"C:\.minecraft\assets\skins\ab")), Proof);
        assert_eq!(
            pick(Quick, "x.bin", 20_000, kind(r"C:\.minecraft\assets\objects\ab")),
            Open
        );
        assert!(stream_matters(1024) && !stream_matters(300));
    }

    #[test]
    fn bulk_touch_is_told_from_a_rename() {
        let (cut, day) = (NOW - RECENT_SECS, 86400.0);
        let old = NOW - 200.0 * day;
        assert_eq!(When::of(old, old, old, cut), When::Old);
        assert_eq!(When::of(0.0, old, old, cut), When::Recent);
        assert_eq!(When::of(NOW - day, NOW - day, old, cut), When::Recent);
        let renamed = When::of(NOW - 10.0 * day, old, old, cut);
        let touched = When::of(NOW - 2.0 * day, old, old, cut);
        let mut b = Bulk::default();
        b.add(renamed);
        (0..Bulk::MANY).for_each(|_| b.add(touched));
        let slot = |w| match w {
            When::MetaOnly(s) => s,
            _ => panic!("{w:?}"),
        };
        assert!(b.is(slot(touched)) && !b.is(slot(renamed)));
    }

    #[test]
    fn order() {
        let key = DirKind {
            key: true,
            ..Default::default()
        };
        assert_eq!(level(kind(r"C:\a\mods"), false), 0);
        assert_eq!(level(key, true), 1);
        assert_eq!(level(key, false), 2);
        assert_eq!(level(kind(r"C:\a"), false), 3);
    }

    fn rec(num: u64, parent: u64, name: &str, dir: bool) -> Rec {
        Rec {
            num,
            seq: 1,
            in_use: true,
            is_dir: dir,
            parent,
            parent_seq: 1,
            name: name.into(),
            size: 5000,
            si: crate::ntfs::Times {
                mft_modified: ((NOW - 90.0 * 86400.0) * 1e7) as u64 + 116_444_736_000_000_000,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn list(recs: Vec<Rec>, renamed: &[u64]) -> Vec<(String, u64, bool)> {
        let mut recs = Some(recs);
        let l = MftList::build(
            'C',
            &mut |f| recs.take().into_iter().flatten().for_each(&mut *f),
            NOW - RECENT_SECS,
            &renamed.iter().copied().collect(),
        );
        let keep = |p: &str, pruned: bool| {
            let lp = lower(p);
            lp == r"c:\windows\temp" || (!pruned && lp != r"c:\windows")
        };
        let mut out = Vec::new();
        l.each(&keep, &KeyDirs::default(), &mut |d, _, e| {
            assert_eq!(e.attrs & CLOUD_ONLY_ATTRS, 0);
            out.push((
                path_join(d, e.name),
                e.size,
                e.when != When::Old || e.proof == Some(true),
            ))
        });
        out.sort();
        out
    }

    #[test]
    fn mft_paths_and_pruning() {
        let mut stale = rec(101, 40, "eski-ust.txt", false);
        stale.parent_seq = 9;
        let mut deleted = rec(102, 40, "silinmis.txt", false);
        deleted.in_use = false;
        let mut junction = rec(44, 40, "baglanti", true);
        junction.reparse_tag = 0xA000_0003;
        let got = list(
            vec![
                // Dosya, klasöründen önce gelebilir.
                rec(100, 41, "a.txt", false),
                rec(5, 5, ".", true),
                rec(40, 5, "Users", true),
                rec(41, 40, "ali", true),
                rec(42, 5, "Windows", true),
                rec(43, 42, "Temp", true),
                junction,
                rec(103, 44, "baglantida.txt", false),
                rec(104, 42, "sistem.txt", false),
                rec(105, 43, "gecici.txt", false),
                rec(106, 5, "kokte.txt", false),
                rec(8, 5, "$BadClus", false),
                stale,
                deleted,
            ],
            &[],
        );
        let names: Vec<&str> = got.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(
            names,
            [r"C:\Users\ali\a.txt", r"C:\Windows\Temp\gecici.txt", r"C:\kokte.txt"]
        );
        assert!(got.iter().all(|x| !x.2));
    }

    #[test]
    fn mft_reasons_links_and_split_records() {
        let mut fresh = rec(100, 5, "yeni.mp4", false);
        fresh.si.mft_modified += (80.0 * 86400.0 * 1e7) as u64;
        let mut stream = rec(101, 5, "akisli.png", false);
        stream.streams.push(Stream {
            name: "x".into(),
            data: Data::None,
            size: 4096,
        });
        let mut zone = rec(102, 5, "indirilmis.png", false);
        zone.streams.push(Stream {
            name: "Zone.Identifier".into(),
            data: Data::None,
            size: 200,
        });
        let mut linked = rec(103, 5, "bir.bin", false);
        linked.links.push((40, 1, "iki.bin".into()));
        let mut split = rec(104, 5, "", false);
        split.size = 0;
        split.attr_list.push((0x80, 900));
        let mut ext = rec(900, 5, "parcali.bin", false);
        ext.base = 104;
        ext.size = 77_777;
        ext.data = Data::Runs(vec![(1, 1)], 77_777);
        // Uzun adı uzantı kaydında kalan klasör; ham bulut bitleri açık sıradan dosya.
        let mut long = rec(41, 5, "UZUNAD~1", true);
        long.short_name = true;
        long.attr_list.push((0x30, 901));
        let mut long_ext = rec(901, 5, "uzun adli", true);
        long_ext.base = 41;
        let mut raw = rec(106, 41, "ham.txt", false);
        raw.attrs = 0x44_0020;
        let got = list(
            vec![
                long,
                long_ext,
                raw,
                ext,
                rec(5, 5, ".", true),
                rec(40, 5, "d", true),
                fresh,
                stream,
                zone,
                linked,
                split,
                rec(105, 5, "adi-degismis.mp4", false),
            ],
            &[(1 << 48) | 105],
        );
        let find = |n: &str| got.iter().find(|x| x.0.ends_with(n)).unwrap_or_else(|| panic!("{n}"));
        assert!(find("yeni.mp4").2 && find("akisli.png").2 && find("adi-degismis.mp4").2);
        assert!(!find("indirilmis.png").2 && !find("bir.bin").2);
        assert_eq!(find(r"C:\d\iki.bin").1, 5000);
        assert_eq!(find("parcali.bin").1, 77_777);
        assert_eq!(find("ham.txt").0, r"C:\uzun adli\ham.txt");
    }
}
