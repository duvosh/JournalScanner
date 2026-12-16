//! İsimden bağımsız (işlev / yapı) yerel kod analizi.
//!
//! Hileler modül adlarını, menü yazılarını ve dosya adlarını sürekli değiştirir. Bu modül
//! isimlere değil, dosyanın NE YAPTIĞINA bakar:
//!   1. Kütüphane taklidi (proxy): Minecraft'ın kendi yerel kütüphanesinin (GLFW, OpenAL,
//!      LWJGL) dışa aktarımlarını taklit edip gerçek kütüphaneyi içinde taşıyan / ona
//!      yönlendiren DLL. Gerçek kütüphane bunu asla yapmaz.
//!   2. Oyun içi hile iskeleti: JVM'e bağlanma + oyun üstü menü (ImGui) + sahte girdi.
//!   3. İşlev tarifli ayarlar: modül adı ne olursa olsun, ayar etiketlerinin anlattığı işlev
//!      (hedef seçimi, otomatik vuruş zamanlaması, nişan yumuşatma, silah filtresi ...).
//!   4. Uzaktan sınıf yükleyici: içinde sınıf yok, internetten alıp JVM'e tanımlıyor.
//!
//! Sonuç yalnızca kanıt birleşince karar olur; tek sinyal hiçbir zaman hile sayılmaz.

use crate::analysis::*;
use crate::pat_data::*;
use crate::patterns::extract_strings;
use crate::pe::{parse_pe, pe_rva_to_off, PeInfo, NO_OFF};
use crate::util::*;

struct LibSig {
    name: &'static str,
    file: &'static str,
    what: &'static str,
    /// Bu dışa aktarımların hepsi varsa dosya bu kütüphaneyi "taklit ediyor" demektir.
    need: &'static [&'static str],
    /// Gerçek kütüphanenin kendi işini yapmak için mutlaka içe aktardığı fonksiyonlar.
    impl_imports: &'static [&'static str],
    /// Önek ile tanınan kütüphaneler (LWJGL): bu önekle en az `min_prefix` dışa aktarım.
    prefix: &'static str,
    min_prefix: usize,
}

impl LibSig {
    fn matches(&self, set: &std::collections::HashSet<String>) -> bool {
        if !self.prefix.is_empty() {
            return set.iter().filter(|e| e.starts_with(self.prefix)).count() >= self.min_prefix;
        }
        has_all(set, self.need)
    }
    fn is_member(&self, name_low: &str) -> bool {
        if !self.prefix.is_empty() {
            return name_low.starts_with(self.prefix);
        }
        self.need.contains(&name_low) || name_low.starts_with(&self.need[0][..self.need[0].len().min(4)])
    }
}

const LIBS: &[LibSig] = &[
    LibSig {
        name: "GLFW",
        file: "glfw.dll",
        what: "Minecraft'ın pencere, klavye ve fare kütüphanesi",
        need: &["glfwinit", "glfwcreatewindow", "glfwswapbuffers", "glfwpollevents"],
        impl_imports: &["createwindowexw", "registerclassexw"],
        prefix: "",
        min_prefix: 0,
    },
    LibSig {
        name: "OpenAL",
        file: "OpenAL.dll",
        what: "Minecraft'ın ses kütüphanesi",
        need: &["alcopendevice", "algensources", "alsourceplay"],
        impl_imports: &[],
        prefix: "",
        min_prefix: 0,
    },
    LibSig {
        name: "LWJGL",
        file: "lwjgl.dll",
        what: "Minecraft'ın Java ile yerel kod arasındaki köprü kütüphanesi",
        need: &[],
        impl_imports: &[],
        prefix: "java_org_lwjgl_",
        min_prefix: 15,
    },
];

#[derive(Default)]
struct Emb {
    off: usize,
    pe: PeInfo,
    size: usize,
}

fn rd32(d: &[u8], o: usize) -> u32 {
    if o + 4 > d.len() {
        return 0;
    }
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn rd16(d: &[u8], o: usize) -> u16 {
    if o + 2 > d.len() {
        return 0;
    }
    u16::from_le_bytes([d[o], d[o + 1]])
}

/// Dosyanın içine gömülü (kaynak, ek veri ...) diğer Windows programlarını bulur.
fn embedded_pes(d: &[u8], max: usize) -> Vec<Emb> {
    let mut out = Vec::new();
    let n = d.len();
    let mut i = 0x200usize;
    while i + 0x200 < n && out.len() < max {
        let Some(k) = memchr::memmem::find(&d[i..], b"MZ") else {
            break;
        };
        i += k;
        let lf = rd32(d, i + 0x3C) as usize;
        if (0x40..=0x400).contains(&lf) && i + lf + 0x108 <= n && rd32(d, i + lf) == 0x0000_4550 {
            if let Some(p) = parse_pe(&d[i..], false) {
                let mut end = 0usize;
                for s in &p.secs {
                    end = end.max(s.raw_ptr as usize + s.raw_size as usize);
                }
                let size = end.min(n - i).max(p.size_of_headers as usize);
                out.push(Emb { off: i, pe: p, size });
                i += size.max(0x200);
                continue;
            }
        }
        i += 2;
    }
    out
}

/// Dışa aktarımlardan başka bir DLL'e yönlendirilenler ("forwarder").
fn forwarders(d: &[u8], pe: &PeInfo) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if pe.exp_dir_rva == 0 || pe.exp_dir_size == 0 {
        return out;
    }
    let n = d.len();
    let eo = pe_rva_to_off(pe, n, pe.exp_dir_rva);
    if eo == NO_OFF || eo + 40 > n {
        return out;
    }
    let nfun = rd32(d, eo + 20) as usize;
    let nnam = rd32(d, eo + 24) as usize;
    let fo = pe_rva_to_off(pe, n, rd32(d, eo + 28));
    let no = pe_rva_to_off(pe, n, rd32(d, eo + 32));
    let oo = pe_rva_to_off(pe, n, rd32(d, eo + 36));
    if fo == NO_OFF || no == NO_OFF || oo == NO_OFF {
        return out;
    }
    let lo = pe.exp_dir_rva;
    let hi = pe.exp_dir_rva.saturating_add(pe.exp_dir_size);
    for i in 0..nnam.min(20000) {
        let ord = rd16(d, oo + 2 * i) as usize;
        if ord >= nfun {
            continue;
        }
        let frva = rd32(d, fo + 4 * ord);
        if frva < lo || frva >= hi {
            continue;
        }
        let so = pe_rva_to_off(pe, n, frva);
        let no2 = pe_rva_to_off(pe, n, rd32(d, no + 4 * i));
        if so == NO_OFF || no2 == NO_OFF {
            continue;
        }
        let tgt = crate::pe::read_cstr(d, so, 200);
        let nm = crate::pe::read_cstr(d, no2, 200);
        if tgt.contains('.') {
            out.push((nm, tgt));
        }
        if out.len() >= 4000 {
            break;
        }
    }
    out
}

fn exports_lower(pe: &PeInfo) -> std::collections::HashSet<String> {
    pe.exps.iter().map(|e| lower_str(e)).collect()
}

fn has_all(set: &std::collections::HashSet<String>, need: &[&str]) -> bool {
    need.iter().all(|x| set.contains(*x))
}

// ---------------------------------------------------------------------------------------
// İşlev tarifli ayar etiketleri (yeniden adlandırılmış modüller)
// ---------------------------------------------------------------------------------------

/// Sınıflar: her biri bir hile İŞLEVİNİ anlatır. İfadeler küçük harfle, menü etiketi
/// biçimindeki kısa metinlerde aranır. Modül adı değil, ayarın ne yaptığı.
pub const SEM_AIM: usize = 0;
pub const SEM_TRIGGER: usize = 1;
pub const SEM_TARGET: usize = 2;
pub const SEM_WEAPON: usize = 3;
pub const SEM_REACH: usize = 4;
pub const SEM_VELO: usize = 5;
pub const SEM_MODUI: usize = 6;
pub const SEM_UNLOAD: usize = 7;
pub const SEM_N: usize = 8;

pub const SEM_NAME: [&str; SEM_N] = [
    "otomatik nişan (aim)",
    "otomatik vuruş zamanlaması",
    "hedef seçme / filtreleme",
    "silah / tuş koşulu",
    "menzil (reach)",
    "geri tepme (velocity)",
    "modül menüsü",
    "kendini kaldırma",
];

/// (ifade, sınıf, tam_kelime)
const SEM_PH: &[(&str, usize, bool)] = &[
    // nişan
    ("aim assist", SEM_AIM, false),
    ("aimassist", SEM_AIM, false),
    ("aim bot", SEM_AIM, false),
    ("aimbot", SEM_AIM, false),
    ("aim speed", SEM_AIM, false),
    ("aim smooth", SEM_AIM, false),
    ("aim fov", SEM_AIM, false),
    ("aim_kb", SEM_AIM, false),
    ("aim key", SEM_AIM, false),
    ("aim only", SEM_AIM, false),
    ("cursor stabiliz", SEM_AIM, false),
    ("rotation speed", SEM_AIM, false),
    ("rotation smooth", SEM_AIM, false),
    ("smooth rotation", SEM_AIM, false),
    ("center damping", SEM_AIM, false),
    ("require mouse movement", SEM_AIM, false),
    ("only while moving mouse", SEM_AIM, false),
    ("lock on target", SEM_AIM, false),
    ("target lock", SEM_AIM, false),
    ("silent rotation", SEM_AIM, false),
    ("yaw speed", SEM_AIM, false),
    ("pitch speed", SEM_AIM, false),
    ("horizontal speed", SEM_AIM, false),
    ("vertical speed", SEM_AIM, false),
    ("horiz rate", SEM_AIM, false),
    ("vert rate", SEM_AIM, false),
    ("aim at", SEM_AIM, false),
    // otomatik vuruş
    ("reaction (ms)", SEM_TRIGGER, false),
    ("reaction time", SEM_TRIGGER, false),
    ("reaction delay", SEM_TRIGGER, false),
    ("hit window", SEM_TRIGGER, false),
    ("attack charge", SEM_TRIGGER, false),
    ("attack cooldown", SEM_TRIGGER, false),
    ("attack delay", SEM_TRIGGER, false),
    ("attack speed", SEM_TRIGGER, false),
    ("hit delay", SEM_TRIGGER, false),
    ("hit chance", SEM_TRIGGER, false),
    ("1.9+ attack", SEM_TRIGGER, false),
    ("crit sync", SEM_TRIGGER, false),
    ("crit timing", SEM_TRIGGER, false),
    ("falling crit", SEM_TRIGGER, false),
    ("only crits", SEM_TRIGGER, false),
    ("crits only", SEM_TRIGGER, false),
    ("swing only", SEM_TRIGGER, false),
    ("ray-box", SEM_TRIGGER, false),
    ("swing & crit", SEM_TRIGGER, false),
    ("min cps", SEM_TRIGGER, false),
    ("max cps", SEM_TRIGGER, false),
    ("cps range", SEM_TRIGGER, false),
    ("randomize cps", SEM_TRIGGER, false),
    ("clicks per second", SEM_TRIGGER, false),
    ("auto attack", SEM_TRIGGER, false),
    ("autoattack", SEM_TRIGGER, false),
    ("auto click", SEM_TRIGGER, false),
    ("autoclick", SEM_TRIGGER, false),
    ("trigger bot", SEM_TRIGGER, false),
    ("triggerbot", SEM_TRIGGER, false),
    ("trig_kb", SEM_TRIGGER, false),
    ("jitter click", SEM_TRIGGER, false),
    ("butterfly click", SEM_TRIGGER, false),
    // hedef
    ("teammate", SEM_TARGET, false),
    ("team check", SEM_TARGET, false),
    ("ignore team", SEM_TARGET, false),
    ("ally skip", SEM_TARGET, false),
    ("skip allies", SEM_TARGET, false),
    ("spectators", SEM_TARGET, false),
    ("invisible target", SEM_TARGET, false),
    ("ignore invisible", SEM_TARGET, false),
    ("target invisible", SEM_TARGET, false),
    ("cloak skip", SEM_TARGET, false),
    ("ignore naked", SEM_TARGET, false),
    ("ignore friends", SEM_TARGET, false),
    ("target players", SEM_TARGET, false),
    ("target mobs", SEM_TARGET, false),
    ("target animals", SEM_TARGET, false),
    ("target priority", SEM_TARGET, false),
    ("target mode", SEM_TARGET, false),
    ("target hud", SEM_TARGET, false),
    ("targethud", SEM_TARGET, false),
    ("anti bot", SEM_TARGET, false),
    ("antibot", SEM_TARGET, false),
    ("opponent health", SEM_TARGET, false),
    ("live opponent", SEM_TARGET, false),
    // silah / tuş koşulu
    ("sword / axe", SEM_WEAPON, false),
    ("sword/axe", SEM_WEAPON, false),
    ("sword only", SEM_WEAPON, false),
    ("weapon only", SEM_WEAPON, false),
    ("weapons only", SEM_WEAPON, false),
    ("only weapon", SEM_WEAPON, false),
    ("blade only", SEM_WEAPON, false),
    ("tool filter", SEM_WEAPON, false),
    ("require left mouse", SEM_WEAPON, false),
    ("require mouse held", SEM_WEAPON, false),
    ("require click", SEM_WEAPON, false),
    ("left mouse held", SEM_WEAPON, false),
    ("only while clicking", SEM_WEAPON, false),
    ("only when clicking", SEM_WEAPON, false),
    ("press gate", SEM_WEAPON, false),
    ("click only", SEM_WEAPON, false),
    // menzil
    ("reach distance", SEM_REACH, false),
    ("min reach", SEM_REACH, false),
    ("max reach", SEM_REACH, false),
    ("extra reach", SEM_REACH, false),
    ("cutoff dist", SEM_REACH, false),
    ("attack range", SEM_REACH, false),
    ("expand hitbox", SEM_REACH, false),
    ("hitbox expand", SEM_REACH, false),
    ("hitbox size", SEM_REACH, false),
    // geri tepme
    ("knockback reduc", SEM_VELO, false),
    ("anti knockback", SEM_VELO, false),
    ("antiknockback", SEM_VELO, false),
    ("horizontal %", SEM_VELO, false),
    ("vertical %", SEM_VELO, false),
    ("horizontal velocity", SEM_VELO, false),
    ("vertical velocity", SEM_VELO, false),
    ("velocity horizontal", SEM_VELO, false),
    ("velocity vertical", SEM_VELO, false),
    // modül menüsü
    ("module active", SEM_MODUI, false),
    ("module standby", SEM_MODUI, false),
    ("module enabled", SEM_MODUI, false),
    ("module disabled", SEM_MODUI, false),
    ("search module", SEM_MODUI, false),
    ("modules", SEM_MODUI, true),
    ("toggle key", SEM_MODUI, false),
    ("keybinds", SEM_MODUI, true),
    ("click gui", SEM_MODUI, false),
    ("clickgui", SEM_MODUI, false),
    ("arraylist", SEM_MODUI, true),
    ("bind matrix", SEM_MODUI, false),
    ("no active binds", SEM_MODUI, false),
    // kendini kaldırma
    ("detach client", SEM_UNLOAD, false),
    ("self destruct", SEM_UNLOAD, false),
    ("self-destruct", SEM_UNLOAD, false),
    ("selfdestruct", SEM_UNLOAD, false),
    ("uninject", SEM_UNLOAD, false),
    ("unload client", SEM_UNLOAD, false),
    ("panic key", SEM_UNLOAD, false),
    ("destruct client", SEM_UNLOAD, false),
];

/// Savaş işlevi sınıfları (modül menüsü / kaldırma hariç).
pub const SEM_COMBAT: [usize; 6] = [SEM_AIM, SEM_TRIGGER, SEM_TARGET, SEM_WEAPON, SEM_REACH, SEM_VELO];

fn word_ok(s: &[u8], st: usize, en: usize) -> bool {
    let l = st == 0 || !s[st - 1].is_ascii_alphanumeric();
    let r = en >= s.len() || !s[en].is_ascii_alphanumeric();
    l && r
}

fn tri_set() -> &'static std::collections::HashSet<[u8; 3]> {
    static S: std::sync::OnceLock<std::collections::HashSet<[u8; 3]>> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        SEM_PH
            .iter()
            .filter(|(p, ..)| p.len() >= 3)
            .map(|(p, ..)| {
                let b = p.as_bytes();
                [b[0], b[1], b[2]]
            })
            .collect()
    })
}

/// Tek bir kısa metni sınıflandırır. Menü etiketi değilse (uzun cümle, yol, kod) bakmaz.
pub fn sem_classify(text: &str, out: &mut [Vec<String>; SEM_N]) {
    let t = text.trim();
    if t.len() < 3 || t.len() > 72 {
        return;
    }
    // Hızlı ön eleme: hiçbir ifadenin ilk üç harfi yoksa bakmaya gerek yok.
    {
        let tb = t.as_bytes();
        let tri = tri_set();
        let mut any = false;
        for w in tb.windows(3) {
            if tri.contains(&[
                w[0].to_ascii_lowercase(),
                w[1].to_ascii_lowercase(),
                w[2].to_ascii_lowercase(),
            ]) {
                any = true;
                break;
            }
        }
        if !any {
            return;
        }
    }
    let low = t.to_ascii_lowercase();
    // yol / adres / kaynak kodu değil
    if low.contains('\\') || low.contains("://") || low.contains(".cpp") || low.contains(".java") {
        return;
    }
    let lb = low.as_bytes();
    for &(ph, c, whole) in SEM_PH {
        let mut from = 0usize;
        while let Some(k) = memchr::memmem::find(&lb[from..], ph.as_bytes()) {
            let st = from + k;
            let en = st + ph.len();
            let ok = if whole {
                word_ok(lb, st, en)
            } else {
                st == 0 || !lb[st - 1].is_ascii_alphabetic()
            };
            if ok {
                if out[c].len() < 12 && !out[c].iter().any(|x| x == t) {
                    out[c].push(t.to_string());
                }
                break;
            }
            from = st + 1;
        }
    }
}

pub fn sem_combat_count(s: &[Vec<String>; SEM_N]) -> usize {
    SEM_COMBAT.iter().filter(|&&c| !s[c].is_empty()).count()
}

/// Bir bayt dizisindeki tüm (ASCII + UTF-16) metinleri sınıflandırır.
pub fn sem_scan(d: &[u8], extra: &[String]) -> [Vec<String>; SEM_N] {
    let mut out: [Vec<String>; SEM_N] = Default::default();
    let mut seen = 0usize;
    extract_strings(d, 0, d.len(), 4, |s, _off, _w| {
        if seen > 400_000 || s.len() > 72 {
            return;
        }
        seen += 1;
        sem_classify(&String::from_utf8_lossy(s), &mut out);
    });
    for e in extra {
        sem_classify(e, &mut out);
    }
    out
}

fn imp(a: &Analysis, f: &str) -> bool {
    a.pe.imp_funcs.contains(f)
}
fn hid(a: &Analysis, f: &str) -> bool {
    a.hidden.iter().any(|h| lower_str(&h.text).contains(f))
}
fn pat(a: &Analysis, f: &str) -> bool {
    crate::score::has_pat(a, f)
}

/// Ana giriş: `analyze_buffer` içinde, puanlamadan hemen önce çağrılır.
pub fn assess(d: &[u8], o: &AnalyzeOpts, a: &mut Analysis) {
    if !a.is_pe || !a.pe.valid {
        // PE başlığı silinmiş bellek bölgesi (manuel map): yalnızca menü/ayar işlevleri.
        if o.auto_layout || o.mem_image {
            let sem = sem_scan(d, &[]);
            let ncomb = sem_combat_count(&sem);
            if ncomb >= 3 && (!sem[SEM_MODUI].is_empty() || !sem[SEM_UNLOAD].is_empty()) {
                a.sem_classes = ncomb as i32;
                a.sem_notes = (0..SEM_N)
                    .filter(|&c| !sem[c].is_empty())
                    .map(|c| {
                        format!(
                            "{}: \"{}\"",
                            SEM_NAME[c],
                            sem[c].iter().take(3).cloned().collect::<Vec<_>>().join("\", \"")
                        )
                    })
                    .collect();
                add_ev(
                    a,
                    'S',
                    40,
                    &format!(
                        "Bellekteki menü / ayar yazıları {} farklı savaş hilesi işlevini tarif ediyor (modül adlarından bağımsız)",
                        ncomb
                    ),
                );
            }
        }
        return;
    }
    let mut notes: Vec<String> = Vec::new();
    let exps = exports_lower(&a.pe);
    let is_dll = a.pe.is_dll;

    // --- sinyaller -------------------------------------------------------------------
    let jvm = a.pe.imp_dlls.contains("jvm.dll")
        || pat(a, "getcreatedjavavms")
        || pat(a, "attachcurrentthread")
        || pat(a, "jvm.dll")
        || hid(a, "jvm.dll")
        || hid(a, "jni_getcreatedjavavms")
        || a.jvmti_const;
    let gui = !a.cat_labels[C_IMGUI as usize].is_empty();
    let input = imp(a, "sendinput")
        || imp(a, "mouse_event")
        || imp(a, "keybd_event")
        || hid(a, "sendinput")
        || hid(a, "mouse_event");
    let keys = imp(a, "getasynckeystate") || !a.keys.is_empty();
    let drop_load = (imp(a, "findresourcew") || imp(a, "findresourcea"))
        && imp(a, "loadresource")
        && (imp(a, "createfilew") || imp(a, "createfilea"))
        && imp(a, "writefile")
        && (imp(a, "loadlibraryw") || imp(a, "loadlibrarya") || imp(a, "loadlibraryexw"));
    let dyn_load =
        (imp(a, "loadlibraryw") || imp(a, "loadlibrarya") || imp(a, "loadlibraryexw") || imp(a, "loadlibraryexa"))
            && imp(a, "getprocaddress");
    let net = ["winhttp.dll", "wininet.dll", "urlmon.dll", "ws2_32.dll"]
        .iter()
        .any(|x| a.pe.imp_dlls.contains(*x))
        || [
            "winhttp.dll",
            "wininet.dll",
            "urlmon.dll",
            "ws2_32.dll",
            "internetopen",
            "winhttpopen",
            "urldownloadto",
        ]
        .iter()
        .any(|x| hid(a, x));
    // Şifrelenerek saklanmış Minecraft adları (emülasyonla çözüldü).
    let is_mc = |t: &str| {
        let l = t.trim_start_matches("()").trim_start_matches('L');
        l.starts_with("net/minecraft/")
            || l.starts_with("com/mojang/")
            || ((l.starts_with("method_") || l.starts_with("field_") || l.starts_with("class_"))
                && l.len() > 7
                && l.bytes().skip_while(|c| *c != b'_').skip(1).all(|c| c.is_ascii_digit()))
    };
    let mc_hidden: Vec<String> = a.decrypted.iter().filter(|t| is_mc(t)).cloned().collect();
    let jni_hidden = a
        .decrypted
        .iter()
        .any(|t| t.contains("JNI_") || t.contains("jvm.dll") || t.starts_with("(L") || t.starts_with("()"));
    let jvm = jvm
        || a.decrypted
            .iter()
            .any(|t| t.contains("JNI_GetCreatedJavaVMs") || t.contains("jvm.dll"));
    let class_def =
        pat(a, "defineclass") || hid(a, "defineclass") || a.jvmti_const || !a.cat_labels[C_JVMTI as usize].is_empty();

    // --- 1) kütüphane taklidi --------------------------------------------------------
    let embs = if o.mem_image { Vec::new() } else { embedded_pes(d, 12) };
    let fwd = forwarders(d, &a.pe);
    let mut proxy: Option<&LibSig> = None;
    let mut proxy_how: Vec<String> = Vec::new();
    for lib in LIBS {
        if !lib.matches(&exps) {
            continue;
        }
        let mut how: Vec<String> = Vec::new();
        for e in &embs {
            let ee = exports_lower(&e.pe);
            if lib.matches(&ee) {
                how.push(format!(
                    "içinde gerçek {} kütüphanesinin bir kopyası saklı (dosya içi konum 0x{:x}, {} KB, {} dışa aktarım) — sahte DLL çağrıları ona aktarıyor",
                    lib.name,
                    e.off,
                    e.size / 1024,
                    e.pe.exps.len()
                ));
                break;
            }
        }
        let nf = fwd.iter().filter(|(n, _)| lib.is_member(&lower_str(n))).count();
        if nf >= 2 {
            let ex = fwd
                .iter()
                .find(|(n, _)| lib.is_member(&lower_str(n)))
                .map(|(n, t)| format!("{} -> {}", n, t))
                .unwrap_or_default();
            how.push(format!(
                "{} fonksiyonlarını başka bir DLL'e yönlendiriyor ({})",
                lib.name, ex
            ));
        }
        // Aynı fonksiyonları hem dışa aktarıp hem başka bir DLL'den içe aktarıyor.
        let ni: Vec<&crate::pe::PeImp> =
            a.pe.imps
                .iter()
                .filter(|im| lib.is_member(&lower_str(&im.func)))
                .collect();
        if ni.len() >= 2 {
            how.push(format!(
                "{} fonksiyonlarını hem dışa aktarıyor hem de başka bir DLL'den ({}) içe aktarıyor: asıl kütüphaneyi arkada çağıran aracı",
                lib.name,
                ni[0].dll
            ));
        }
        if !lib.impl_imports.is_empty()
            && lib.impl_imports.iter().all(|f| !imp(a, f))
            && dyn_load
            && (gui || jvm || input || !how.is_empty())
        {
            how.push(format!(
                "{} fonksiyonlarını dışa aktarıyor ama gerçek {}'in pencere açmak için kullandığı Windows fonksiyonlarını ({}) hiç içe aktarmıyor: işi kendisi yapmıyor, asıl kütüphaneye aktarıyor",
                lib.name,
                lib.name,
                lib.impl_imports.join(", ")
            ));
        }
        if !how.is_empty() {
            proxy = Some(lib);
            proxy_how = how;
            break;
        }
    }
    // Genel sarmalayıcı: dışa aktarımlarının neredeyse hepsi gömülü bir kopyada da var.
    let mut generic_proxy: Option<String> = None;
    if proxy.is_none() && is_dll && exps.len() >= 10 {
        for e in &embs {
            let ee = exports_lower(&e.pe);
            let common = exps.iter().filter(|x| ee.contains(*x)).count();
            if common * 10 >= exps.len() * 8 {
                generic_proxy = Some(format!(
                    "dışa aktardığı {} fonksiyonun {}'i içine saklanmış ikinci bir DLL'de de var (konum 0x{:x}): başka bir kütüphanenin yerine geçip çağrıları ona aktaran sarmalayıcı (proxy) DLL",
                    exps.len(),
                    common,
                    e.off
                ));
                break;
            }
        }
    }

    if proxy.is_none() && generic_proxy.is_none() && is_dll && exps.len() >= 10 {
        let mut by: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (_, t) in &fwd {
            let m = lower_str(t.split('.').next().unwrap_or(""));
            *by.entry(m).or_insert(0) += 1;
        }
        if let Some((m, c)) = by.into_iter().max_by_key(|(_, c)| *c) {
            const SYS: &[&str] = &[
                "kernel32",
                "kernelbase",
                "ntdll",
                "user32",
                "gdi32",
                "advapi32",
                "msvcrt",
                "ucrtbase",
                "ole32",
                "shell32",
                "ws2_32",
                "rpcrt4",
                "combase",
                "shlwapi",
                "sechost",
                "bcrypt",
                "crypt32",
                "winmm",
                "version",
            ];
            let sys = m.starts_with("api-ms-") || m.starts_with("ext-ms-") || SYS.contains(&m.as_str());
            if !sys && c * 10 >= exps.len() * 8 {
                generic_proxy = Some(format!(
                    "dışa aktardığı {} fonksiyonun {}'ini doğrudan '{}' adlı başka bir DLL'e yönlendiriyor: başka bir kütüphanenin yerine geçen sarmalayıcı (proxy) DLL",
                    exps.len(),
                    c,
                    m
                ));
            }
        }
    }

    // --- 3) işlev tarifli ayarlar ----------------------------------------------------
    let mut extra: Vec<String> = a.hidden.iter().map(|h| h.text.clone()).collect();
    extra.extend(a.decrypted.iter().cloned());
    let sem = sem_scan(d, &extra);
    let ncomb = sem_combat_count(&sem);
    let modui = !sem[SEM_MODUI].is_empty();
    let menu = gui || modui;
    if ncomb >= 2 {
        let mut parts: Vec<String> = Vec::new();
        for c in 0..SEM_N {
            if sem[c].is_empty() {
                continue;
            }
            parts.push(format!(
                "{}: \"{}\"",
                SEM_NAME[c],
                sem[c].iter().take(3).cloned().collect::<Vec<_>>().join("\", \"")
            ));
        }
        a.sem_notes = parts;
    }
    a.sem_classes = ncomb as i32;
    if ncomb >= 3 && menu {
        let w = if ncomb >= 4 { 40 } else { 24 };
        add_ev(
            a,
            'S',
            w,
            &format!(
                "Menü ayarları hile İŞLEVİNİ tarif ediyor ({} farklı savaş işlevi; modül adları değiştirilse bile): {}",
                ncomb,
                SEM_COMBAT
                    .iter()
                    .filter(|&&c| !sem[c].is_empty())
                    .map(|&c| SEM_NAME[c])
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }

    // --- karar ---------------------------------------------------------------------
    let mut level = 0;
    let mut why = String::new();
    let sem_strong = ncomb >= 3 && menu;
    if let Some(lib) = proxy {
        notes.push(format!(
            "KÜTÜPHANE TAKLİDİ: Bu dosya {} ({}) gibi davranıyor; dosya adı ne olursa olsun Minecraft onu kendi {} kütüphanesi sanıp oyunun İÇİNE yükler.",
            lib.file, lib.what, lib.name
        ));
        for h in &proxy_how {
            notes.push(format!("  - {}", h));
        }
        let mut extra_w: Vec<&str> = Vec::new();
        if jvm {
            extra_w.push("Java'ya (Minecraft'ın kendisine) bağlanıyor");
        }
        if gui {
            extra_w.push("oyunun üstüne menü çiziyor (ImGui)");
        }
        if input {
            extra_w.push("sahte tıklama / tuş gönderiyor (SendInput)");
        }
        if keys {
            extra_w.push("tuşları dinliyor (menü / modül kısayolu)");
        }
        if drop_load {
            extra_w.push("içindeki DLL'i diske yazıp yüklüyor");
        }
        if sem_strong {
            extra_w.push("menü ayarları hile işlevi tarif ediyor");
        }
        if !extra_w.is_empty() {
            notes.push(format!(
                "  - Gerçek {} bunların hiçbirini yapmaz: {}.",
                lib.name,
                extra_w.join("; ")
            ));
        }
        if jvm || (input && (gui || keys)) || (sem_strong && (gui || keys)) {
            level = 3;
            why = format!(
                "sahte {} (kütüphane taklidi): Minecraft'ın kendi kütüphanesinin yerine geçip oyunun içine yükleniyor ve {}",
                lib.file,
                extra_w.join(", ")
            );
        } else {
            level = 2;
            why = format!(
                "değiştirilmiş / sahte {} (kütüphane taklidi): gerçeğinin yapmadığı şeyler içeriyor",
                lib.file
            );
        }
        add_ev(
            a,
            'H',
            if level == 3 { 60 } else { 35 },
            &format!("Minecraft kütüphanesi taklidi: sahte {}", lib.file),
        );
    } else if let Some(g) = &generic_proxy {
        notes.push(format!("SARMALAYICI (PROXY) DLL: {}", g));
        if jvm && (gui || input || sem_strong) {
            level = 3;
            why = "başka bir kütüphanenin yerine geçen sarmalayıcı DLL + Java bağlantısı + menü/girdi".to_string();
        } else if jvm || gui || input || sem_strong {
            level = 2;
            why = "başka bir kütüphanenin yerine geçen sarmalayıcı DLL + şüpheli yetenek".to_string();
        }
        if level > 0 {
            add_ev(
                a,
                'H',
                25,
                "Sarmalayıcı (proxy) DLL: başka kütüphanenin kopyasını taşıyor",
            );
        }
    }
    // --- 5) şifreyle gizlenmiş Minecraft adları ------------------------------------------
    if mc_hidden.len() >= 3 {
        notes.push(format!(
            "ŞİFRELİ MINECRAFT ERİŞİMİ: Dosya Minecraft'ın iç sınıf / metot / alan adlarını ({} adet) ŞİFRELEYEREK saklıyor; düz metin taramasında görünmüyorlar, kodu sanal yürütülerek çözüldü (ör. {}).",
            mc_hidden.len(),
            mc_hidden.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
        ));
        notes.push("  - Meşru bir program Minecraft'ın sınıf adlarını şifreleyip gizlemez; bu, yerel koddan oyunun içine (JNI ile) erişip bunu saklamaya çalışan hilelere özgüdür.".to_string());
        if jvm || jni_hidden {
            if level < 3 {
                level = 3;
                why = format!(
                    "Minecraft'ın iç sınıf/metot adlarını şifreleyerek saklayan ve Java'ya (JNI) bağlanan yerel kod ({} gizli Minecraft adı)",
                    mc_hidden.len()
                );
            }
        } else if level < 2 {
            level = 2;
            why = format!(
                "Minecraft sınıf adlarını şifreleyerek saklayan yerel kod ({} gizli ad)",
                mc_hidden.len()
            );
        }
        add_ev(
            a,
            'H',
            40,
            &format!("Şifreyle gizlenmiş Minecraft adları: {}", mc_hidden.len()),
        );
    }
    // --- 2) oyun içi hile iskeleti (proxy olmadan) -------------------------------------
    if level < 3 && is_dll && jvm {
        if sem_strong && (gui || input || keys) {
            level = 3;
            why = format!(
                "Java'ya bağlanan, oyun üstü menülü DLL; menü ayarları {} farklı savaş hilesi işlevi tarif ediyor",
                ncomb
            );
        } else if gui && input && level < 2 {
            level = 2;
            why = "Java'ya bağlanan + oyun üstü menü (ImGui) + sahte girdi (SendInput) gönderen DLL".to_string();
        }
        if level > 0 && (gui || input) {
            let mut w: Vec<&str> = vec!["Java'ya bağlanıyor"];
            if gui {
                w.push("oyun üstü menü (ImGui)");
            }
            if input {
                w.push("sahte tıklama / tuş (SendInput)");
            }
            if keys {
                w.push("tuş dinleme");
            }
            notes.push(format!("OYUN İÇİ KOD İSKELETİ: {}.", w.join(" + ")));
        }
    }
    // --- 4) uzaktan sınıf yükleyici --------------------------------------------------
    if jvm && net && class_def && a.classes.is_empty() && !a.benign_jvm {
        let mut w = vec!["Java'ya bağlanıyor", "internetten veri alıyor"];
        w.push("Java sınıfı tanımlıyor (defineClass / JVMTI)");
        notes.push(format!(
            "UZAKTAN SINIF YÜKLEYİCİ: içinde hiç Java sınıfı yok ama {}. Hile sınıfları diske hiç yazılmadan bir sunucudan / webhook'tan çekilip doğrudan oyunun belleğine yüklenebilir (dosya taramasında görünmez; javaw bellek taraması gerekir).",
            w.join(" + ")
        ));
        let raw = a
            .ips
            .iter()
            .next()
            .cloned()
            .or_else(|| a.urls.iter().find(|u| lower_str(u).contains("webhook")).cloned());
        if level < 2 {
            level = 2;
            why = "uzaktan sınıf yükleyici: Java'ya bağlanıp internetten aldığı sınıfları tanımlıyor".to_string();
        }
        if let Some(r) = raw {
            notes.push(format!("  - Bağlandığı adres: {}", trunc(&r, 120)));
        }
        add_ev(
            a,
            'H',
            20,
            "Uzaktan sınıf yükleyici (internet + JVM + sınıf tanımlama, içinde sınıf yok)",
        );
    }
    if drop_load && level > 0 {
        notes.push(
            "  - İçindeki bir DLL'i geçici klasöre yazıp yüklüyor (FindResource + WriteFile + LoadLibrary)."
                .to_string(),
        );
    }
    a.nb_level = level;
    a.nb_why = why;
    a.nb_notes = notes;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_labels() {
        let mut o: [Vec<String>; SEM_N] = Default::default();
        for t in [
            "Reaction (ms)",
            "Skip teammates & spectators",
            "Sword / Axe only",
            "Smooth kinetic cursor stabilization",
            "Module active",
            "Detach Client",
        ] {
            sem_classify(t, &mut o);
        }
        assert!(!o[SEM_TRIGGER].is_empty());
        assert!(!o[SEM_TARGET].is_empty());
        assert!(!o[SEM_WEAPON].is_empty());
        assert!(!o[SEM_AIM].is_empty());
        assert!(!o[SEM_MODUI].is_empty());
        assert!(!o[SEM_UNLOAD].is_empty());
        assert_eq!(sem_combat_count(&o), 4);
    }

    #[test]
    fn ignores_prose_and_paths() {
        let mut o: [Vec<String>; SEM_N] = Default::default();
        sem_classify("C:\\src\\aimassist.cpp", &mut o);
        sem_classify(
            "This is a very long sentence that mentions the attack cooldown of a sword in passing and is clearly prose",
            &mut o,
        );
        sem_classify("modulesystem", &mut o);
        assert_eq!(o.iter().map(|v| v.len()).sum::<usize>(), 0);
    }
}
