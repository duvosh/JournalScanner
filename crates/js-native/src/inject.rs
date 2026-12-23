//! Oyuna sonradan sokulan kodun, dosya ve modül listesine yansımayan izleri.
//!
//! API kancası adımının (5/9) sonunda çalışır:
//!   1. JNI tablosu: jvm.dll içindeki Java <-> yerel kod çağrı tablosunun girdileri jvm.dll dışına çevrilmiş mi.
//!   2. KernelCallbackTable: Windows'un pencere iletileri için kullandığı tablo değiştirilmiş mi.
//!   3. Donanım kesme noktaları: kodu hiç değiştirmeden kurulan kancalar (DR0-DR3).
//!   4. Başlığı silinmiş modül: elle yüklenip PE başlığı temizlenmiş DLL, içe aktarma tablosundan tanınır.
//!   5. Module stomping: imzalı bir sistem DLL'inin kodunun üstüne başka kod yazılmış mı.
//!
//! Hiçbiri tek başına KESİN vermez: karar, hedefin içeriği de hile kanıtı taşıyorsa yükselir (score::decide).

use crate::analysis::*;
use crate::ctx::*;
use crate::hooks::*;
use crate::pe::PeInfo;
use crate::phases::*;
use crate::score::*;
use crate::util::*;
use crate::winutil::*;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::*;
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Threading::*;

/// JNI tablosunun başındaki ayrılmış (boş) yuva sayısı ve her Java sürümünde dolu olan son yuva (JDK 8: 232).
const JNI_RESERVED: usize = 4;
const JNI_LAST: usize = 232;
/// GetBooleanField .. GetDoubleField: JVM bunları kendisi, kod önbelleğindeki hızlı sürümlerle değiştirir.
const JNI_FAST: std::ops::RangeInclusive<usize> = 96..=103;
/// Bundan büyük dosyasız yürütülebilir alan JVM'in JIT kod önbelleğidir (phases.rs ile aynı sınır).
const JIT_SPAN: u64 = 24 << 20;

fn jni_name(i: usize) -> String {
    let n = match i {
        5 => "DefineClass",
        6 => "FindClass",
        31 => "GetObjectClass",
        33 => "GetMethodID",
        94 => "GetFieldID",
        95 => "GetObjectField",
        113 => "GetStaticMethodID",
        144 => "GetStaticFieldID",
        167 => "NewStringUTF",
        169 => "GetStringUTFChars",
        215 => "RegisterNatives",
        219 => "GetJavaVM",
        _ => return format!("#{}", i),
    };
    n.to_string()
}

/// jvm.dll'in yazılabilir verisinde JNI tablosunu bulur (dönüş: tablonun bayt konumu). Sürümden bağımsızdır:
/// boş yuvalar ve ardından büyük çoğunluğu jvm.dll'in koduna bakan 229 kesintisiz işaretçi. LWJGL (Minecraft'ın
/// grafik kütüphanesi) son ayrılmış yuvaya kendi verisini yazar; ilk dolu yuva koda bakmıyorsa odur, GetVersion değil.
pub fn find_jni_table(data: &[u8], in_code: &dyn Fn(u64) -> bool) -> Option<usize> {
    let n = data.len() / 8;
    let at = |i: usize| rd64(data, i * 8);
    let need = JNI_LAST + 1 - JNI_RESERVED;
    let mut i = 0;
    while i + JNI_LAST < n {
        let own_data = at(i + JNI_RESERVED - 1) != 0 && !in_code(at(i + JNI_RESERVED - 1));
        if (0..JNI_RESERVED - 1).any(|k| at(i + k) != 0)
            || !(own_data || at(i + JNI_RESERVED - 1) == 0)
            || !in_code(at(i + JNI_RESERVED))
        {
            i += 1;
            continue;
        }
        let slots = i + JNI_RESERVED..=i + JNI_LAST;
        if let Some(z) = slots.clone().find(|&k| at(k) == 0) {
            i = z.saturating_sub(JNI_RESERVED).max(i + 1);
            continue;
        }
        if slots.filter(|&k| in_code(at(k))).count() * 5 >= need * 4 {
            return Some(i * 8);
        }
        i += 1;
    }
    None
}

/// Bellekte art arda duran API adresleri (içe aktarma tablosu): (konum, API sayısı, modül sayısı).
/// Tablolar modül modül gruplanır ve aralarında tek bir boş yuva bulunur.
pub fn find_import_table(data: &[u8], exports: &HashMap<u64, u16>) -> Option<(usize, usize, usize)> {
    let n = data.len() / 8;
    let mut best: Option<(usize, usize, usize)> = None;
    let mut i = 0;
    while i < n {
        if !exports.contains_key(&rd64(data, i * 8)) {
            i += 1;
            continue;
        }
        let start = i;
        let (mut fns, mut mods) = (BTreeSet::new(), BTreeSet::new());
        let mut gap = 0;
        while i < n && gap < 2 {
            let v = rd64(data, i * 8);
            if let Some(m) = exports.get(&v) {
                fns.insert(v);
                mods.insert(*m);
                gap = 0;
            } else if v == 0 {
                gap += 1;
            } else {
                break;
            }
            i += 1;
        }
        if best.is_none_or(|b| fns.len() > b.1) {
            best = Some((start * 8, fns.len(), mods.len()));
        }
        i += 1;
    }
    best.filter(|b| b.1 >= 12 && b.2 >= 2)
}

/// Yer değiştirmeleri uygulanmış disk kodu ile bellekteki kod arasındaki YOĞUN farklar: 64 baytlık parçanın en az
/// 48'i farklıysa sayılır. Kancalar ve Windows'un kendi küçük düzeltmeleri (birkaç bayt) bu ölçüye girmez.
pub fn dense_diff(file: &[u8], mem: &[u8]) -> (usize, Option<usize>) {
    let (mut total, mut first) = (0, None);
    for (k, (a, b)) in file.chunks_exact(64).zip(mem.chunks_exact(64)).enumerate() {
        if a == b {
            continue;
        }
        let d = a.iter().zip(b).filter(|(x, y)| x != y).count();
        if d >= 48 {
            total += d;
            first.get_or_insert(k * 64);
        }
    }
    (total, first)
}

/// Bir modülün .text bölümünde üstüne yazılmış kod: (bayt sayısı, ilk RVA).
pub fn stomped(fb: &[u8], fpe: &PeInfo, mem: &[u8], rel: &[RelocEnt], delta: u64) -> Option<(usize, u32)> {
    let sc = fpe
        .secs
        .iter()
        .find(|s| s.chars & 0x2000_0000 != 0 && s.chars & 0x8000_0000 == 0)?;
    let len = sc.vsize.min(sc.raw_size) as usize;
    let (r0, f0) = (sc.rva as usize, sc.raw_ptr as usize);
    let mut fc = fb.get(f0..f0 + len)?.to_vec();
    let mp = mem.get(r0..r0 + len)?;
    if fc == mp {
        return None;
    }
    if delta != 0 {
        let from = rel.partition_point(|r| r.rva < sc.rva);
        for r in &rel[from..] {
            let o = (r.rva - sc.rva) as usize;
            if o >= len {
                break;
            }
            if r.typ == 10 && o + 8 <= len {
                let v = rd64(&fc, o).wrapping_add(delta);
                fc[o..o + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
    }
    let (total, first) = dense_diff(&fc, mp);
    (total >= 256).then(|| (total, sc.rva + first.unwrap_or(0) as u32))
}

/// Açık kesme noktaları: (yuva, adres). DR7'nin alt 8 biti hangi yuvanın etkin olduğunu söyler.
pub fn active_breakpoints(dr: [u64; 4], dr7: u64) -> Vec<(usize, u64)> {
    (0..4)
        .filter(|&i| dr7 >> (i * 2) & 3 != 0 && dr[i] != 0)
        .map(|i| (i, dr[i]))
        .collect()
}

#[cfg(target_arch = "x86_64")]
fn thread_debug_regs(tid: u32) -> Option<([u64; 4], u64)> {
    // İş parçacığı durdurulmaz: yalnızca okunur, oyun takılmaz.
    unsafe {
        let th = OpenThread(THREAD_GET_CONTEXT, false, tid).ok()?;
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        let ok = GetThreadContext(th, &mut ctx).is_ok();
        let _ = CloseHandle(th);
        ok.then_some(([ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr3], ctx.Dr7))
    }
}
#[cfg(not(target_arch = "x86_64"))]
fn thread_debug_regs(_tid: u32) -> Option<([u64; 4], u64)> {
    None
}

fn threads_of(pid: u32) -> Vec<u32> {
    let mut v = Vec::new();
    unsafe {
        let Ok(s) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) else {
            return v;
        };
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut more = Thread32First(s, &mut te).is_ok();
        while more {
            if te.th32OwnerProcessID == pid {
                v.push(te.th32ThreadID);
            }
            more = Thread32Next(s, &mut te).is_ok();
        }
        let _ = CloseHandle(s);
    }
    v
}

#[derive(Default)]
pub(crate) struct InjectOut {
    pub lines: Vec<String>,
    pub suspect: i32,
    /// Gerçekten yapılabilen kontroller (özet satırı için).
    pub done: Vec<&'static str>,
}

impl Ctx {
    pub(crate) fn inject_checks(&mut self, t: &Target, hs: &mut HookState, exports: &HashMap<u64, u16>) -> InjectOut {
        let mut o = InjectOut::default();
        self.check_jni_table(t, hs, &mut o);
        self.check_callback_table(t, hs, &mut o);
        self.check_breakpoints(t, hs, &mut o);
        self.check_headerless(t, hs, exports, &mut o);
        o
    }

    fn check_jni_table(&mut self, t: &Target, hs: &mut HookState, o: &mut InjectOut) {
        let Some(jvm) = t.mods.iter().find(|m| module_exports_jvm(t.h, m.base)).cloned() else {
            return;
        };
        let end = jvm.base + jvm.size;
        let in_code = |a: u64| a >= jvm.base && a < end && find_region(t, a).is_some_and(|r| is_exec_prot(r.protect));
        let mut table = None;
        for r in t.regs.iter().filter(|r| r.alloc_base == jvm.base) {
            if r.state != MEM_COMMIT_V || is_exec_prot(r.protect) || r.size > (64 << 20) {
                continue;
            }
            let mut d = Vec::new();
            if !read_mem(t.h, r.base, r.size as usize, &mut d) {
                continue;
            }
            if let Some(p) = find_jni_table(&d, &in_code) {
                table = Some((r.base + p as u64, d[p..].to_vec()));
                break;
            }
        }
        let Some((addr, d)) = table else { return };
        o.done.push("JNI tablosu");
        for i in JNI_RESERVED..=JNI_LAST {
            let v = rd64(&d, i * 8);
            if in_code(v) {
                continue;
            }
            let tg = self.classify_addr(t, v);
            if tg.kind == Hk::Sys || tg.kind == Hk::Trusted {
                continue;
            }
            if JNI_FAST.contains(&i) && tg.reg.is_some_and(|r| Self::group_span(t, r.alloc_base) >= JIT_SPAN) {
                continue; // JVM'in kendi hızlandırması
            }
            o.suspect += 1;
            let what = format!("JNI tablosu 0x{:X}, {}", addr, jni_name(i));
            o.lines.push(format!("{} -> {}", what, hk_name(tg.kind)));
            self.hook_report(
                t,
                hs,
                "API HOOK (JNI tablosu: Java'nın yerel çağrı tablosu değiştirilmiş)",
                &format!("{} başka koda çevrilmiş -> 0x{:X}", what, v),
                &tg,
                v,
                "",
            );
        }
    }

    fn check_callback_table(&mut self, t: &Target, hs: &mut HookState, o: &mut InjectOut) {
        let Some(u32m) = t
            .mods
            .iter()
            .find(|m| lower_w(&base_name(&m.path)) == "user32.dll")
            .cloned()
        else {
            return;
        };
        let inside = |a: u64| a >= u32m.base && a < u32m.base + u32m.size;
        let me = unsafe { GetCurrentProcess() };
        let (Some(theirs), Some(ours)) = (self.callback_table(t.h), self.callback_table(me)) else {
            return;
        };
        if theirs == 0 {
            return; // süreç henüz pencere açmamış
        }
        let mut bad: Vec<(String, u64)> = Vec::new();
        if !inside(theirs) {
            bad.push(("KernelCallbackTable adresi".into(), theirs));
        }
        // user32 her süreçte aynı adrestedir: kendi tablomuz karşılaştırma ölçüsüdür.
        if inside(ours) {
            let (mut a, mut b) = ([0u8; 1024], [0u8; 1024]);
            if rpm(me, ours, &mut a) && rpm(t.h, theirs, &mut b) {
                for i in 0..128 {
                    let (x, y) = (rd64(&a, i * 8), rd64(&b, i * 8));
                    if !inside(x) {
                        break; // tablo bitti
                    }
                    if x != y {
                        bad.push((format!("KernelCallbackTable[{}]", i), y));
                    }
                }
            }
        }
        o.done.push("Windows geri çağrı tablosu");
        for (what, v) in bad {
            let tg = self.classify_addr(t, v);
            if tg.kind == Hk::Sys || tg.kind == Hk::Trusted {
                continue;
            }
            o.suspect += 1;
            o.lines.push(format!("{} -> {}", what, hk_name(tg.kind)));
            self.hook_report(
                t,
                hs,
                "API HOOK (KernelCallbackTable: Windows geri çağrı tablosu değiştirilmiş)",
                &format!("{} user32.dll dışına çevrilmiş -> 0x{:X}", what, v),
                &tg,
                v,
                "",
            );
        }
    }

    fn callback_table(&self, h: HANDLE) -> Option<u64> {
        let qip = self.nt.qip?;
        let mut pbi = AvPbi::default();
        let mut rl = 0u32;
        let rc = unsafe {
            qip(
                h,
                0,
                &mut pbi as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<AvPbi>() as u32,
                &mut rl,
            )
        };
        if rc < 0 || pbi.peb_base_address == 0 {
            return None;
        }
        let mut b = [0u8; 8];
        rpm(h, pbi.peb_base_address as u64 + 0x58, &mut b).then(|| u64::from_le_bytes(b))
    }

    fn check_breakpoints(&mut self, t: &Target, hs: &mut HookState, o: &mut InjectOut) {
        let mut by_addr: HashMap<u64, Vec<u32>> = HashMap::new();
        let mut read = 0;
        for tid in threads_of(t.pid) {
            let Some((dr, dr7)) = thread_debug_regs(tid) else {
                continue;
            };
            read += 1;
            for (_, a) in active_breakpoints(dr, dr7) {
                by_addr.entry(a).or_default().push(tid);
            }
        }
        if read > 0 {
            o.done.push("donanım kesme noktası");
        }
        for (a, tids) in by_addr {
            let place = match t.mods.iter().find(|m| a >= m.base && a < m.base + m.size) {
                Some(m) => format!("{}+0x{:X}", base_name(&m.path), a - m.base),
                None => "modül dışı bellek".to_string(),
            };
            let path = format!("<donanım-kesme-noktası 0x{:X}>", a);
            let mut b = Analysis {
                path: path.clone(),
                sig_text: "işlemci hata ayıklama yazmacı".into(),
                ..Default::default()
            };
            add_ev(
                &mut b,
                'H',
                25,
                &format!(
                    "{} iş parçacığında donanım kesme noktası kurulu: {} (0x{:X}). Java bunu kendisi kurmaz; kodu değiştirmeden kanca atmanın yoludur. Hata ayıklayıcı bağlıysa o da kurar",
                    tids.len(),
                    place,
                    a
                ),
            );
            decide(&mut b);
            hs.worst = hs.worst.max(b.verdict);
            o.suspect += 1;
            o.lines.push(format!("donanım kesme noktası: {}", place));
            let ix = self.register(
                "API HOOK (donanım kesme noktası)",
                &path,
                Some(Arc::new(b)),
                &format!("{}; TID {}", place, join_ids(&tids)),
                "",
            );
            self.findings[ix].loaded = true;
        }
    }

    fn check_headerless(&mut self, t: &Target, hs: &mut HookState, exports: &HashMap<u64, u16>, o: &mut InjectOut) {
        if exports.len() < 1000 {
            return; // sistem DLL'leri okunamadı: karşılaştıracak adres yok
        }
        let mut seen = BTreeSet::new();
        for r in &t.regs {
            if r.state != MEM_COMMIT_V || r.typ == MEM_IMAGE_V || !is_exec_prot(r.protect) || !seen.insert(r.alloc_base)
            {
                continue;
            }
            let span = Self::group_span(t, r.alloc_base);
            if span >= JIT_SPAN {
                continue;
            }
            if r.typ == MEM_MAPPED_V {
                let mn = mapped_name(&self.dev_map, t.h, r.alloc_base);
                if !mn.is_empty() && file_exists(&mn) {
                    let si = self.sigs.verify_cached(&mn);
                    if si.valid && si.trusted {
                        continue;
                    }
                }
            }
            let mut d = Vec::new();
            if !read_mem(t.h, r.alloc_base, span as usize, &mut d) {
                continue;
            }
            let Some((pos, fns, mods)) = find_import_table(&d, exports) else {
                continue;
            };
            let path = format!("<bellek 0x{:X}>", r.alloc_base);
            let mut b = Analysis::default();
            let opt = AnalyzeOpts {
                auto_layout: true,
                ..Default::default()
            };
            crate::analyze::analyze_buffer(&d[..d.len().min(8 << 20)], &opt, &mut b);
            b.path = path.clone();
            b.sig_text = "bellek bölgesi (dosya yok)".into();
            let head = if b.is_pe {
                "PE başlığı duruyor"
            } else {
                "PE başlığı yok / silinmiş"
            };
            add_ev(
                &mut b,
                'H',
                35,
                &format!(
                    "Dosyasız yürütülebilir bellekte (0x{:X}, {}) çözülmüş içe aktarma tablosu var: {} Windows fonksiyonu, {} DLL'den; {}: elle yüklenmiş (manuel map) DLL. Bazı güvenlik yazılımları da böyle yükler",
                    r.alloc_base,
                    fmt_size(span),
                    fns,
                    mods,
                    head
                ),
            );
            decide(&mut b);
            hs.worst = hs.worst.max(b.verdict);
            o.suspect += 1;
            o.lines.push(format!(
                "elle yüklenmiş DLL 0x{:X} ({} API, {})",
                r.alloc_base, fns, head
            ));
            let ix = self.register(
                "GİZLİ MODÜL (elle yüklenmiş: içe aktarma tablosundan bulundu)",
                &path,
                Some(Arc::new(b)),
                &format!("tablo 0x{:X}; {}", r.alloc_base + pos as u64, reg_desc(r)),
                "",
            );
            self.findings[ix].loaded = true;
        }
        o.done.push("başlıksız modül");
    }
}

fn join_ids(v: &[u32]) -> String {
    let s: Vec<String> = v.iter().take(8).map(|x| x.to_string()).collect();
    format!("{}{}", s.join(", "), if v.len() > 8 { ", ..." } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(v: &[u64]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }
    fn code(a: u64) -> bool {
        (0x1000..0x9000).contains(&a)
    }
    fn jni() -> Vec<u64> {
        let mut v = vec![7, 0, 0, 0, 0, 0, 0];
        v.extend((0..229).map(|i| 0x1000 + i * 16));
        v.push(0);
        v
    }

    #[test]
    fn jni_tablosu_bulunur() {
        assert_eq!(find_jni_table(&bytes(&jni()), &code), Some(3 * 8));
        // Birkaç yuva kancalıysa tablo yine tanınır.
        let mut v = jni();
        v[7 + 2] = 0xFFFF_0000;
        v[6] = 0xEEEE_0000; // LWJGL'in kullandığı ayrılmış yuva
        assert_eq!(find_jni_table(&bytes(&v), &code), Some(3 * 8));
        // Kısa ya da başka yere bakan tablo JNI sayılmaz.
        assert_eq!(find_jni_table(&bytes(&jni()[..200]), &code), None);
        assert_eq!(find_jni_table(&bytes(&jni()), &|_| false), None);
        assert_eq!(find_jni_table(&[], &code), None);
    }
    #[test]
    fn ice_aktarma_tablosu() {
        let ex: HashMap<u64, u16> = (0..40).map(|i| (0x7000 + i * 8, (i / 20) as u16)).collect();
        let mut v = vec![1, 2, 3];
        v.extend((0..8).map(|i| 0x7000 + i * 8));
        v.push(0);
        v.extend((20..28).map(|i| 0x7000 + i * 8));
        v.extend([0, 0, 9]);
        assert_eq!(find_import_table(&bytes(&v), &ex), Some((24, 16, 2)));
        // Tek DLL'den ya da az sayıda adres yetmez; aynı adresin tekrarı sayılmaz.
        assert_eq!(find_import_table(&bytes(&v[..11]), &ex), None);
        assert_eq!(find_import_table(&bytes(&[0x7000; 64]), &ex), None);
    }
    #[test]
    fn yogun_fark() {
        let a = vec![0u8; 1024];
        let mut b = a.clone();
        b[100..114].fill(0xCC); // kanca boyunda değişiklik
        assert_eq!(dense_diff(&a, &b), (0, None));
        b[256..768].fill(0x90);
        assert_eq!(dense_diff(&a, &b), (512, Some(256)));
    }
    #[test]
    fn kesme_noktasi() {
        assert!(active_breakpoints([1, 2, 3, 4], 0x400).is_empty());
        assert_eq!(
            active_breakpoints([0x10, 0, 0x30, 0], 0b11_0001),
            vec![(0, 0x10), (2, 0x30)]
        );
    }
}
