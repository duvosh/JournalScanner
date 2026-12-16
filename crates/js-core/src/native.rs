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
pub fn native_assess(d: &[u8]) -> Option<NativeHit> {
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
        label,
        explain: a.vreason.clone(),
        rows,
        report,
    })
}
