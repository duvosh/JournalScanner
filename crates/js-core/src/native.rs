//! Yerel (DLL / EXE) dosyalar için isimden bağımsız tam analiz köprüsü.
//!
//! Disk taraması, mod taraması (jar içindeki DLL'ler) ve tek dosya incelemesi, JVM'e
//! bağlanan / Minecraft kütüphanesini taklit eden yerel dosyaları js-native'in tam
//! analizinden geçirir. Karar yalnızca işlev/yapı kanıtı birleşince verilir.

use crate::util::StrList;
use js_native::analysis::{Analysis, AnalyzeOpts, Verdict};

pub struct NativeHit {
    /// 3 = KESİN HİLE, 1 = ŞÜPHELİ
    pub rank: i32,
    /// Kimlik kanıtı: bilinen hile örneğiyle birebir aynı (SHA1), bilinen hile yükleyicisinin sürüm
    /// bilgisi ya da bilinen hile ailesinin kod imzası / derleme izi. İmza doğrulaması bunu düşürmez.
    pub proof: bool,
    pub label: String,
    pub explain: String,
    pub rows: StrList,
    pub report: StrList,
}

fn has(d: &[u8], n: &[u8]) -> bool {
    memchr::memmem::find(d, n).is_some()
}

/// Ucuz ön eleme: Minecraft'ın yerel kütüphanelerini taklit eden ya da Java / oyun /
/// oyun üstü menü izi taşıyan dosyalar tam analize girer.
pub fn prefilter(d: &[u8]) -> bool {
    if d.len() < 1024 || !d.starts_with(b"MZ") {
        return false;
    }
    const K: &[&[u8]] = &[
        b"glfwInit\0",
        b"glfwSwapBuffers\0",
        b"Java_org_lwjgl_",
        b"alcOpenDevice\0",
        b"jvm.dll",
        b"JVM.DLL",
        b"JNI_GetCreatedJavaVMs",
        b"JNI_OnLoad",
        b"AttachCurrentThread",
        b"net/minecraft",
        b"net.minecraft",
        b"javaw",
        b"Minecraft",
        b"minecraft",
        b"jvmti",
        b"JVMTI",
        b"defineClass",
        b"DefineClass",
        b"ImGui",
        b"imgui",
        // Stringleri şifreli dosyalar: içe aktarılan Windows fonksiyon adları düz kalır.
        b"SendInput\0",
        b"mouse_event\0",
        b"keybd_event\0",
        b"GetAsyncKeyState\0",
        b"WriteProcessMemory\0",
        b"ReadProcessMemory\0",
        b"VirtualAllocEx\0",
        b"CreateRemoteThread",
        b"NtCreateThreadEx",
        b"SetWindowsHookEx",
        b"wglSwapBuffers",
        b"SwapBuffers\0",
    ];
    K.iter().any(|k| has(d, k))
}

pub fn analyze(d: &[u8]) -> Analysis {
    let mut a = Analysis::default();
    let o = AnalyzeOpts {
        in_user_dir: true,
        ..Default::default()
    };
    js_native::analyze::analyze_buffer(d, &o, &mut a);
    a
}

/// Tam analiz; yalnızca güvenilir karar çıkarsa sonuç döner.
/// Doğrulanmış hile örneklerinin SHA1 özetleri (dosya adı değil İÇERİK özeti; AmCache de aynı
/// özeti tuttuğundan silinmiş dosyalar da eşleşir). Yalnızca gerçek, doğrulanmış örnekler.
pub const KNOWN_CHEATS: &[(&str, &str)] = &[
    (
        "7bd7975159abdf84d0d7823d07543890890c5602",
        "619 Client GLFW vekil DLL'i (oyunun içine yüklenen hile)",
    ),
    (
        "c936d6f7d6cc059d6982e673a9ad11f1a3f5bffa",
        "Prestige istemcisi yerel kodu",
    ),
    ("dcec98dc004d142a434cb7b82a47553d1fc6b52e", "Argon hile istemcisi"),
    (
        "d44918bcc9a5616a724edf121c2979231f148446",
        "Sahte AppleSkin (tetikleyici hile kodu gizlenmiş)",
    ),
];

pub fn known_cheat(sha1: &str) -> Option<&'static str> {
    let l = sha1.to_ascii_lowercase();
    KNOWN_CHEATS.iter().find(|(h, _)| *h == l).map(|(_, n)| *n)
}

/// Sürüm kaynağındaki bir alanın değeri: dosyanın İÇİNDEN okunur (diskteki addan bağımsız).
pub fn pe_version_value(d: &[u8], key: &str) -> Option<String> {
    let k: Vec<u8> = format!("{}\0", key)
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let mut from = 0;
    while let Some(off) = memchr::memmem::find(&d[from..], &k) {
        let st = from + off;
        // VS_VERSIONINFO String yapısı: anahtar 2 bayt hizalı ve önünde wType (0/1) bulunur.
        let mut i = st + k.len();
        while i + 1 < d.len() && d[i] == 0 && d[i + 1] == 0 && i < st + k.len() + 8 {
            i += 2;
        }
        let mut w = Vec::new();
        while i + 1 < d.len() && w.len() < 160 {
            let c = u16::from_le_bytes([d[i], d[i + 1]]);
            if c == 0 {
                break;
            }
            w.push(c);
            i += 2;
        }
        let v = String::from_utf16_lossy(&w).trim().to_string();
        if !v.is_empty() && !v.contains('\u{FFFD}') && v.chars().all(|c| !c.is_control()) {
            return Some(v);
        }
        from = st + 2;
    }
    None
}

/// Bilinen hile yükleyici programları: kimlik dosyanın İÇİNDEKİ sürüm bilgisinden (şirket +
/// ürün birlikte) çıkarılır; yalnızca ad tutması yetmez.
pub fn loader_identity(d: &[u8]) -> Option<(String, StrList)> {
    if !d.starts_with(b"MZ") {
        return None;
    }
    let company = pe_version_value(d, "CompanyName").unwrap_or_default();
    let fields: Vec<(&str, String)> = [
        "ProductName",
        "InternalName",
        "LegalTrademarks",
        "OriginalFilename",
        "FileDescription",
    ]
    .iter()
    .filter_map(|k| pe_version_value(d, k).map(|v| (*k, v)))
    .collect();
    let exl = |v: &str| {
        let l = v.to_ascii_lowercase();
        l == "exloader" || l == "exloader.exe" || l.starts_with("exloader ") || l.starts_with("exloader_")
    };
    if company.to_ascii_lowercase().contains("swiftsoft") && fields.iter().any(|(_, v)| exl(v)) {
        let mut ev = vec![format!("Sürüm bilgisi CompanyName : {}", company)];
        for (k, v) in &fields {
            ev.push(format!("Sürüm bilgisi {:<16}: {}", k, v));
        }
        if let Some(v) = pe_version_value(d, "ProductVersion") {
            ev.push(format!("Sürüm bilgisi ProductVersion    : {}", v));
        }
        ev.push(
            "ExLoader: oyunlara (Minecraft dahil) hile yükleyen program; 'Delete ExLoader' ile izlerini silebilir"
                .to_string(),
        );
        return Some(("Hile yükleyici: ExLoader (SwiftSoft LLC)".to_string(), ev));
    }
    None
}

/// İçerik kimliği: bilinen hile özeti ya da hile yükleyici sürüm bilgisi.
pub fn identity_hit(d: &[u8]) -> Option<NativeHit> {
    if !d.starts_with(b"MZ") && !d.starts_with(b"PK") {
        return None;
    }
    let sha = crate::util::sha1_hex(d);
    if let Some(n) = known_cheat(&sha) {
        let rows = vec![format!("SHA1 {} = doğrulanmış hile örneği: {}", sha, n)];
        return Some(NativeHit {
            rank: 3,
            proof: true,
            label: format!("Bilinen hile dosyası: {}", n),
            explain: "dosyanın SHA1 özeti doğrulanmış bir hile örneğiyle birebir aynı".to_string(),
            report: rows.clone(),
            rows,
        });
    }
    let (label, rows) = loader_identity(d)?;
    Some(NativeHit {
        rank: 3,
        proof: true,
        explain: "dosyanın içindeki sürüm bilgisi bilinen bir hile yükleyiciye ait".to_string(),
        label,
        report: rows.clone(),
        rows,
    })
}

/// Dosya güvenilir bir yayıncının GEÇERLİ imzasını taşıyor mu (Authenticode ya da Windows katalog
/// imzası; ör. Microsoft'un sistem DLL'leri katalogla imzalıdır). İmza dosya içeriğinin kriptografik
/// özetini kapsar: dosyanın o yayıncının DEĞİŞTİRİLMEMİŞ dosyası olduğunun kanıtıdır. Dönen: imzalayan.
/// Arşiv içi / bellek kaydı gibi gerçek bir dosya yolu olmayan etiketlerde `None`.
#[cfg(windows)]
pub fn trusted_signer(path: &str) -> Option<String> {
    if path.is_empty() || path.contains('!') || path.contains(" > ") || !std::path::Path::new(path).is_file() {
        return None;
    }
    let s = js_native::winutil::verify_signature(path);
    (s.valid && s.trusted).then(|| {
        if s.signer.is_empty() {
            "güvenilir yayıncı".to_string()
        } else {
            s.signer
        }
    })
}
#[cfg(not(windows))]
pub fn trusted_signer(_path: &str) -> Option<String> {
    None
}

/// İmzası doğrulanan dosya için açıklama satırı.
pub fn signed_note(signer: &str) -> String {
    format!(
        "Doğrulama: dosya '{}' tarafından imzalı ve imza GEÇERLİ (içerik değiştirilmemiş); bilinen hile kimliği \
         yok — yapı analizinin işaretleri hile kanıtı sayılmadı",
        signer
    )
}

pub fn native_assess(d: &[u8]) -> Option<NativeHit> {
    if let Some(h) = identity_hit(d) {
        return Some(h);
    }
    if !prefilter(d) {
        return None;
    }
    let a = analyze(d);
    hit_of(&a)
}

pub fn hit_of(a: &Analysis) -> Option<NativeHit> {
    let rank = if a.verdict == Verdict::Confirmed && (a.nb_level >= 3 || a.jvm_cap) {
        3
    } else if a.nb_level >= 2 && a.verdict >= Verdict::Suspect {
        1
    } else {
        return None;
    };
    let label = if a.nb_level >= 2 {
        if rank == 3 {
            "Oyunun içine yüklenen yerel hile (işlev / yapı analizi)".to_string()
        } else {
            "Şüpheli yerel kod (işlev / yapı analizi)".to_string()
        }
    } else {
        "Java'ya (Minecraft) bağlanan yerel hile kodu".to_string()
    };
    let mut rows: StrList = Vec::new();
    for n in &a.nb_notes {
        rows.push(n.trim().to_string());
    }
    for n in &a.sem_notes {
        rows.push(format!("Menü ayarı -> {}", n));
    }
    for e in &a.ev {
        if e.cls == 'S' || e.cls == 'H' {
            rows.push(e.text.clone());
        }
    }
    rows.truncate(14);
    let report = js_native::analyze::render_analysis(a);
    Some(NativeHit {
        rank,
        proof: a.fam_w >= 100 || a.pdb_family,
        label,
        explain: a.vreason.clone(),
        rows,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vs(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut d = b"MZ".to_vec();
        d.resize(256, 0);
        for (k, v) in pairs {
            d.extend_from_slice(&[0x30, 0, 0x10, 0, 1, 0]);
            d.extend(format!("{}\0", k).encode_utf16().flat_map(|c| c.to_le_bytes()));
            if d.len() % 4 != 0 {
                d.extend_from_slice(&[0, 0]);
            }
            d.extend(format!("{}\0", v).encode_utf16().flat_map(|c| c.to_le_bytes()));
            if d.len() % 4 != 0 {
                d.extend_from_slice(&[0, 0]);
            }
        }
        d
    }

    #[test]
    fn exloader_identity_from_version_info() {
        let d = vs(&[
            ("CompanyName", "SwiftSoft LLC"),
            ("FileDescription", "Unified library of game modifications"),
            ("InternalName", "ExLoader"),
            ("ProductName", "ExLoader"),
        ]);
        assert_eq!(pe_version_value(&d, "CompanyName").as_deref(), Some("SwiftSoft LLC"));
        let (label, ev) = loader_identity(&d).unwrap();
        assert!(label.contains("ExLoader"));
        assert!(ev.iter().any(|l| l.contains("SwiftSoft")));
        assert_eq!(identity_hit(&d).unwrap().rank, 3);
        // aynı ürün adı başka şirketle: eşleşmez; şirket tek başına: eşleşmez
        assert!(loader_identity(&vs(&[("CompanyName", "Other"), ("ProductName", "ExLoader")])).is_none());
        assert!(loader_identity(&vs(&[("CompanyName", "SwiftSoft LLC"), ("ProductName", "IndexLoader")])).is_none());
        assert!(loader_identity(b"PK\x03\x04").is_none());
    }

    #[test]
    fn known_hashes() {
        assert!(known_cheat("7BD7975159ABDF84D0D7823D07543890890C5602").is_some());
        assert!(known_cheat("0000000000000000000000000000000000000000").is_none());
    }
}
