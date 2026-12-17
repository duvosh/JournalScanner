//! PRIVATE HİLE sınıflandırması.
//!
//! Yeni tespit üretmez: yalnızca İÇERİĞİYLE KESİN kanıtlanmış bir hilenin kimliğini, kodunu ya da
//! yerini gizleyip gizlemediğine bakar ve gizliyorsa "PRIVATE HİLE" etiketini gerekçesiyle ekler.
//! Kendi adıyla yüklenip loglarda görünen bilinen (açık) hile client'ları (Meteor, Wurst ...) kimliğini
//! gizlemiyorsa Private sayılmaz; kılık değiştirmiş / gizlenmiş kopyaları Private'tır.
//! Gerekçeler dosyanın İÇİNDEN gelir (mod kimliği, kod yapısı, gizleme yöntemi); dosya adı kullanılmaz.

use crate::jar::{Finding, ScanResult};

pub const ETIKET: &str = "PRIVATE HİLE";
/// Kanıt satırlarına eklenen işaret (Genel Tarama satırları bunu görüp etiketi başlığa taşır).
pub const ISARET: &str = "PRIVATE HİLE:";

/// Hilelerin en çok kılığına girdiği, gerçek sürümleri TEMİZ olan yaygın modların kimlikleri
/// (fabric.mod.json / mods.toml içindeki `id`). Yalnızca KESİN bir dosyanın "kılık" gerekçesi için
/// kullanılır; karar vermez.
const LEGIT_IDS: &[(&str, &str)] = &[
    ("appleskin", "AppleSkin"),
    ("sodium", "Sodium"),
    ("sodiumextra", "Sodium Extra"),
    ("reesessodiumoptions", "Reese's Sodium Options"),
    ("lithium", "Lithium"),
    ("phosphor", "Phosphor"),
    ("starlight", "Starlight"),
    ("iris", "Iris Shaders"),
    ("indium", "Indium"),
    ("optifine", "OptiFine"),
    ("optifabric", "OptiFabric"),
    ("modmenu", "Mod Menu"),
    ("fabricapi", "Fabric API"),
    ("fabric", "Fabric API"),
    ("fabriclanguagekotlin", "Fabric Language Kotlin"),
    ("clothconfig", "Cloth Config"),
    ("clothconfig2", "Cloth Config"),
    ("architectury", "Architectury"),
    ("yetanotherconfiglib", "YACL"),
    ("yetanotherconfiglibv3", "YACL"),
    ("jei", "Just Enough Items"),
    ("roughlyenoughitems", "Roughly Enough Items"),
    ("emi", "EMI"),
    ("journeymap", "JourneyMap"),
    ("voxelmap", "VoxelMap"),
    ("xaeroworldmap", "Xaero's World Map"),
    ("ferritecore", "FerriteCore"),
    ("entityculling", "Entity Culling"),
    ("immediatelyfast", "ImmediatelyFast"),
    ("moreculling", "More Culling"),
    ("krypton", "Krypton"),
    ("c2me", "C2ME"),
    ("lazydfu", "LazyDFU"),
    ("dynamicfps", "Dynamic FPS"),
    ("continuity", "Continuity"),
    ("lambdynlights", "LambDynamicLights"),
    ("notenoughanimations", "Not Enough Animations"),
    ("skinlayers3d", "3D Skin Layers"),
    ("waveycapes", "Wavey Capes"),
    ("zoomify", "Zoomify"),
    ("okzoomer", "Ok Zoomer"),
    ("betterf3", "BetterF3"),
    ("mousetweaks", "Mouse Tweaks"),
    ("controlling", "Controlling"),
    ("chatheads", "Chat Heads"),
    ("nochatreports", "No Chat Reports"),
    ("voicechat", "Simple Voice Chat"),
    ("replaymod", "Replay Mod"),
    ("essential", "Essential"),
    ("entitymodelfeatures", "Entity Model Features"),
    ("entitytexturefeatures", "Entity Texture Features"),
    ("bobby", "Bobby"),
    ("distanthorizons", "Distant Horizons"),
    ("modernfix", "ModernFix"),
    ("memoryleakfix", "Memory Leak Fix"),
    ("smoothboot", "Smooth Boot"),
    ("noisium", "Noisium"),
    ("puzzle", "Puzzle"),
    ("shulkerboxtooltip", "ShulkerBoxTooltip"),
    ("enhancedblockentities", "Enhanced Block Entities"),
    ("citresewn", "CIT Resewn"),
    ("betterpingdisplay", "Better Ping Display"),
    ("presencefootsteps", "Presence Footsteps"),
    ("soundphysicsremastered", "Sound Physics Remastered"),
    ("ambientsounds", "AmbientSounds"),
    ("fallingleaves", "Falling Leaves"),
    ("visuality", "Visuality"),
    ("particlerain", "Particle Rain"),
    ("cullleaves", "Cull Leaves"),
    ("fpsreducer", "FPS Reducer"),
    ("betterbiomeblend", "Better Biome Blend"),
    ("exordium", "Exordium"),
    ("clumps", "Clumps"),
    ("iceberg", "Iceberg"),
    ("collective", "Collective"),
    ("litematica", "Litematica"),
    ("malilib", "MaLiLib"),
    ("capes", "Capes"),
    ("cloth", "Cloth"),
    ("fastchest", "FastChest"),
    ("badoptimizations", "BadOptimizations"),
    ("enhancedvisuals", "Enhanced Visuals"),
    ("inventoryhud", "Inventory HUD"),
    ("torohealth", "ToroHealth"),
    ("blur", "Blur"),
    ("customskinloader", "CustomSkinLoader"),
    ("skinrestorer", "SkinRestorer"),
    ("resourcepackoverrides", "Resource Pack Overrides"),
    ("polytone", "Polytone"),
    ("debugify", "Debugify"),
];

fn norm_id(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '_' && c != '-' && c != ' ' && c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Kimliği yaygın, temiz bir modun kimliği mi (ad, `id` alanından).
pub fn legit_identity(mod_id: &str) -> Option<&'static str> {
    let n = norm_id(mod_id);
    if n.is_empty() {
        return None;
    }
    LEGIT_IDS.iter().find(|(k, _)| *k == n).map(|(_, v)| *v)
}

fn has_key(fs: &[Finding], keys: &[&str]) -> bool {
    fs.iter()
        .any(|f| f.category == "KESIN_HILE" && keys.iter().any(|k| f.key == *k))
}

/// Bilinen (açık) hile client'ı mı: kodunda bilinen client paketi / eklenti API'si var ya da
/// kendini doğrulanmış bir hile kimliğiyle tanıtıyor.
pub fn is_public_client(r: &ScanResult) -> bool {
    if r.findings
        .iter()
        .any(|f| f.key == "known_client" || f.key == "client_addon")
    {
        return true;
    }
    r.meta.id.truthy
        && crate::logs::verified_id(&r.meta.id.s.to_ascii_lowercase()).is_some_and(|v| v.category == "KESIN_HILE")
}

fn push(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// KESİN bir tarama sonucunun Private gerekçeleri (boş = Private değil).
pub fn reasons(r: &ScanResult) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if r.rank < 3 {
        return out;
    }
    let public = is_public_client(r);
    // --- kimlik gizleme (açık client'lar için de geçerli) ---
    if r.meta.id.truthy {
        if let Some(name) = legit_identity(&r.meta.id.s) {
            push(
                &mut out,
                format!(
                    "Kılık: kendini temiz '{}' modu olarak tanıtıyor (mod kimliği '{}') ama içinde hile kodu var",
                    name, r.meta.id.s
                ),
            );
        }
    }
    for h in &r.hide {
        push(&mut out, format!("Gizleme: {}", h));
    }
    let own_kesin = r.findings.iter().any(|f| f.category == "KESIN_HILE");
    if !own_kesin {
        if let Some(n) = r.nested.iter().find(|n| n.rank >= 3) {
            push(
                &mut out,
                format!(
                    "Başka bir dosyanın içine gizlenmiş: hile '{}' içinde saklanıyor",
                    n.name
                ),
            );
        }
    }
    // --- kod gizleme / log bırakmayan yükleme (açık client'ın kendi dağıtımı değilse) ---
    if !public {
        if has_key(&r.findings, &["memory_loader", "hidden_loader", "packed_loader"]) {
            push(
                &mut out,
                "Kod gizleme: gerçek kodunu şifreli / gizli tutup oyunda bellekten çalıştırıyor (ghost loader)".into(),
            );
        }
        if has_key(&r.findings, &["native_module_client"]) {
            push(
                &mut out,
                "Kod gizleme: hile modülleri yerel koda (JNIC) çevrilip saklanmış".into(),
            );
        }
        if has_key(&r.findings, &["native_injector", "injector"]) {
            push(
                &mut out,
                "Enjeksiyon: Minecraft'a dışarıdan kod enjekte ediyor (mod listesinde ve loglarda görünmez)".into(),
            );
        }
        if has_key(&r.findings, &["native_behavior"]) {
            push(
                &mut out,
                "Yerel (DLL / EXE) hile: Minecraft'ın mod listesinde ve loglarında görünmez".into(),
            );
        }
    }
    if has_key(&r.findings, &["handle_closer", "handle_closer_mod"]) {
        push(
            &mut out,
            "İz silme: ekran paylaşımı öncesi kendini silen araç (self-destruct) taşıyor".into(),
        );
    }
    for n in &r.nested {
        if n.rank >= 3 {
            for x in reasons(n) {
                push(&mut out, x);
            }
        }
    }
    out.truncate(6);
    out
}

/// KESİN sonuca Private bulgusunu ekler (en üste; yeniden çağrılırsa güncellenir). Karar değişmez (zaten KESİN).
pub fn mark(r: &mut ScanResult) {
    r.findings.retain(|f| f.key != "private_cheat");
    if r.rank < 3 {
        return;
    }
    let why = reasons(r);
    if why.is_empty() {
        return;
    }
    let mut u = crate::jar::Unit {
        unit: "dosya".to_string(),
        ..Default::default()
    };
    u.groups.push(
        why.iter()
            .map(|w| crate::jar::Row {
                kind: "hint".to_string(),
                cls: "-".to_string(),
                concept: "-".to_string(),
                detail: w.clone(),
            })
            .collect(),
    );
    let f = Finding {
        key: "private_cheat".to_string(),
        label: format!("{} — {}", ETIKET, short(&why[0])),
        category: "KESIN_HILE".to_string(),
        explain: format!(
            "Bu hile kimliğini / kodunu / yerini gizliyor (bilinen, kendi adıyla log bırakan bir client değil): {}. \
             Gerekçeler dosyanın içinden çıkarıldı; dosya adı kullanılmadı.",
            why.join("; ")
        ),
        units: vec![u],
        ..Default::default()
    };
    r.findings.insert(0, f);
}

/// Bulgu başlığı için kısa gerekçe ("AppleSkin kılığında", "Kod gizleme" ...).
fn short(s: &str) -> String {
    if s.starts_with("Kılık") {
        if let Some(n) = s.split('\'').nth(1) {
            return format!("{} kılığında", n);
        }
    }
    s.split(':').next().unwrap_or(s).trim().to_string()
}

/// Genel Tarama satırının (içerik kontrolü kanıtları + bölüm) Private gerekçesi.
/// `group`: bulgunun bölümü (ADS / gizlenmiş dosya / Minecraft'a bağlı program bağlamı).
pub fn hit_reasons(group: &str, kanit: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in kanit {
        if let Some(i) = l.find(ISARET) {
            for p in l[i + ISARET.len()..].split(';') {
                let p = p.trim();
                if !p.is_empty() {
                    push(&mut out, p.to_string());
                }
            }
        }
    }
    let ctx = match group {
        g if g == crate::deep::G_ADS => Some("Gizleme: bir dosyanın görünmez ek akışına (ADS) saklanmış"),
        g if g == crate::deep::G_HID => Some("Gizleme: dosya Windows'tan gizlenmiş"),
        g if g == crate::deep::G_EXL => {
            Some("Hile yükleyici: hileleri oyuna dışarıdan yükler (mod listesinde ve loglarda görünmez)")
        }
        g if g == crate::forensic::G_LINK => {
            Some("Harici program: Minecraft'a dışarıdan bağlanıyor (mod listesinde ve loglarda görünmez)")
        }
        _ => None,
    };
    if let Some(c) = ctx {
        push(&mut out, c.to_string());
    }
    out.truncate(6);
    out
}

/// DLL / bellek taraması bulgusunun Private gerekçesi (yalnızca KESİN; bellekte yalnızca bilinen
/// client adı / ailesi görülen bulgular açık client sayılır).
pub fn dll_reasons(f: &crate::dllscan::DllFinding) -> Vec<String> {
    if f.tag != 'k' {
        return Vec::new();
    }
    let all = crate::util::katla(&f.detail.join("\n"));
    if all.contains("ailesi") || all.contains("Hile istemci adi") || all.contains("Istemci:") {
        return Vec::new();
    }
    let w = crate::util::katla(&f.r#where).to_uppercase();
    let r = if w.contains("HARICI") {
        "Harici program: Minecraft'a dışarıdan bağlanıyor (mod listesinde ve loglarda görünmez)"
    } else if f.name.starts_with("Dosyasız") {
        "Dosyasız kod: diskte jar'ı yok, doğrudan Minecraft'ın belleğine yüklenmiş"
    } else if crate::dllscan::dll_finding_is_memory(f) {
        "Enjeksiyon: Minecraft'ın belleğine enjekte edilmiş kod (diskte / loglarda iz bırakmaz)"
    } else {
        "Yerel (DLL) hile: Minecraft'ın mod listesinde ve loglarında görünmez"
    };
    vec![r.to_string()]
}

/// DLL taraması sonuçlarını işaretler (başlık + gerekçe satırı).
pub fn mark_dll(r: &mut crate::dllscan::DllScanResult) {
    for f in r.findings.iter_mut() {
        if f.name.starts_with(ETIKET) {
            continue;
        }
        let why = dll_reasons(f);
        if why.is_empty() {
            continue;
        }
        f.name = format!("{} — {}", ETIKET, f.name);
        let at = 1.min(f.detail.len());
        f.detail.insert(at, format!("  Private  : {}", why.join("; ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kesin(key: &str) -> Finding {
        Finding {
            key: key.to_string(),
            label: key.to_string(),
            category: "KESIN_HILE".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn kilik_ve_acik_client() {
        let mut r = ScanResult {
            rank: 3,
            findings: vec![kesin("triggerbot")],
            ..Default::default()
        };
        r.meta.id.set_str("appleskin");
        let w = reasons(&r);
        assert!(w[0].contains("AppleSkin"), "{:?}", w);
        mark(&mut r);
        assert_eq!(r.findings[0].key, "private_cheat");
        assert_eq!(r.findings[0].label, format!("{} — AppleSkin kılığında", ETIKET));
        mark(&mut r); // ikinci kez eklenmez
        assert_eq!(r.findings.iter().filter(|f| f.key == "private_cheat").count(), 1);

        // kendi adıyla bilinen client: Private değil
        let mut p = ScanResult {
            rank: 3,
            findings: vec![kesin("known_client"), kesin("killaura")],
            ..Default::default()
        };
        p.meta.id.set_str("meteor-client");
        assert!(reasons(&p).is_empty());
        // ... ama temiz mod kılığına girmişse Private
        p.meta.id.set_str("sodium");
        assert!(!reasons(&p).is_empty());
        // kodunu yerel koda gizleyen bilinen client yine açık client (kimliği görünür)
        let q = ScanResult {
            rank: 3,
            findings: vec![kesin("known_client"), kesin("native_module_client")],
            ..Default::default()
        };
        assert!(reasons(&q).is_empty());
        // kimliği olmayan ghost loader: Private
        let g = ScanResult {
            rank: 3,
            findings: vec![kesin("memory_loader")],
            ..Default::default()
        };
        assert!(reasons(&g)[0].contains("ghost loader"));
        // KESİN olmayan hiçbir şey etiketlenmez
        let mut y = ScanResult {
            rank: 2,
            findings: vec![kesin("memory_loader")],
            ..Default::default()
        };
        y.meta.id.set_str("appleskin");
        assert!(reasons(&y).is_empty());
        // açık client'ın kendi adıyla (gizlemesiz) hiçbir gerekçesi olmayan hile: Private değil
        let z = ScanResult {
            rank: 3,
            findings: vec![kesin("triggerbot"), kesin("esp")],
            ..Default::default()
        };
        assert!(reasons(&z).is_empty());
    }

    #[test]
    fn genel_tarama_ve_dll() {
        let k = vec![
            "İçerik        : x".to_string(),
            format!("  - {} Kılık: a; Gizleme: b", ISARET),
        ];
        let w = hit_reasons("başka", &k);
        assert_eq!(w, vec!["Kılık: a".to_string(), "Gizleme: b".to_string()]);
        assert_eq!(hit_reasons(crate::deep::G_ADS, &[]).len(), 1);
        assert!(hit_reasons("başka", &[]).is_empty());
        let f = crate::dllscan::DllFinding {
            tag: 'k',
            name: "glfw.dll".into(),
            r#where: "javaw modülü".into(),
            ..Default::default()
        };
        assert!(!dll_reasons(&f).is_empty());
        let c = crate::dllscan::DllFinding {
            tag: 'k',
            detail: vec!["Hile istemci adi: Meteor".into()],
            ..Default::default()
        };
        assert!(dll_reasons(&c).is_empty());
        let s = crate::dllscan::DllFinding {
            tag: 's',
            ..Default::default()
        };
        assert!(dll_reasons(&s).is_empty());
    }
}
