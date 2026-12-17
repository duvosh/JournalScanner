//! Bellekte bulunan Java sınıflarının tam analizi.
//!
//! DLL / String Scanner javaw belleğindeki üçüncü taraf sınıf baytlarını döker. Burada:
//!   1. Diskteki tüm Minecraft jar'larının (mods, versions, libraries, çalışan javaw'ların
//!      sınıf yolu ve ajanları) sınıf adları dizinlenir (yalnızca zip dizini okunur).
//!   2. Bu dizinde OLMAYAN sınıflar "dosyasız" sayılır: VDS / webhook'tan çekilip doğrudan
//!      belleğe tanımlanan hile kodu tam olarak budur.
//!   3. Dosyasız sınıflar paket köküne göre gruplanır, her grup bellekte bir jar'a çevrilir ve
//!      Mod Taraması motoruyla (mini-JVM şifre çözme, kavramlar, veri tabloları) taranır.
//!
//! Yalnızca motorun KOD kanıtıyla verdiği YASAKLI / KESİN kararlar yazılır; diskte karşılığı
//! olan sınıflar (meşru modlar) burada hiç değerlendirilmez, onlara Mod Taraması bakar.

use crate::util::*;
use std::collections::{BTreeMap, HashSet};

fn add_class_name(name: &str, out: &mut HashSet<String>) {
    if let Some(c) = name.strip_suffix(".class") {
        // META-INF/versions/N/ önekli çok sürümlü sınıflar
        let c = match c.strip_prefix("META-INF/versions/") {
            Some(r) => r.split_once('/').map(|x| x.1).unwrap_or(r),
            None => c,
        };
        out.insert(c.to_string());
    }
}

/// Bellekteki bir jar'ın (iç içe jar'lar dahil) sınıf adları.
pub fn index_zip_bytes(data: &[u8], out: &mut HashSet<String>, depth: u32) {
    let mut z = crate::zipr::ZipReader::new();
    if !z.open(data) {
        return;
    }
    for e in z.entries() {
        add_class_name(&e.name, out);
        if depth < 3 && py_lower(&e.name).ends_with(".jar") {
            let mut b = Vec::new();
            if z.read(e, &mut b, None, None, 256 << 20) {
                index_zip_bytes(&b, out, depth + 1);
            }
        }
    }
}

/// Zip dosyasının yalnızca merkezi dizinini okuyup sınıf adlarını döndürür. İç içe jar varsa
/// (Fabric / Forge Jar-in-Jar) `nested` true olur.
pub fn zip_class_names(path: &str, out: &mut HashSet<String>, nested: &mut bool) -> bool {
    let Some(sz) = file_size(path) else { return false };
    if sz < 22 {
        return false;
    }
    let tail_len = sz.min(65_557);
    let Some(tail) = read_file(path, tail_len as i64, (sz - tail_len) as i64) else {
        return false;
    };
    let Some(e) = memchr::memmem::rfind(&tail, b"PK\x05\x06") else {
        return false;
    };
    if e + 22 > tail.len() {
        return false;
    }
    let cd_size = rd32(&tail[e + 12..]) as u64;
    let cd_off_rec = rd32(&tail[e + 16..]) as u64;
    let eocd_abs = sz - tail_len + e as u64;
    if cd_size == 0 || cd_size > eocd_abs || cd_size > (64 << 20) {
        return false;
    }
    // Önüne veri eklenmiş arşivlerde kayıtlı ofset kayar: dizini EOCD'nin hemen önünden al.
    let cd_off = if cd_off_rec + cd_size == eocd_abs {
        cd_off_rec
    } else {
        eocd_abs - cd_size
    };
    let Some(cd) = read_file(path, cd_size as i64, cd_off as i64) else {
        return false;
    };
    let mut i = 0usize;
    while i + 46 <= cd.len() && &cd[i..i + 4] == b"PK\x01\x02" {
        let nl = u16::from_le_bytes([cd[i + 28], cd[i + 29]]) as usize;
        let xl = u16::from_le_bytes([cd[i + 30], cd[i + 31]]) as usize;
        let cl = u16::from_le_bytes([cd[i + 32], cd[i + 33]]) as usize;
        if i + 46 + nl > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[i + 46..i + 46 + nl]);
        add_class_name(&name, out);
        if name.to_ascii_lowercase().ends_with(".jar") {
            *nested = true;
        }
        i += 46 + nl + xl + cl;
    }
    true
}

/// Sınıf adının dış sınıfı ("a/B$C$1" -> "a/B").
pub fn outer_class(name: &str) -> &str {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.find('$') {
        Some(k) if k > 0 => &name[..name.len() - base.len() + k],
        _ => name,
    }
}

/// Çalışma zamanında üretilen / platform sınıfları: dosyasız sayılmaz.
pub fn is_runtime_generated(name: &str) -> bool {
    let n = name;
    n.contains("$$Lambda")
        || n.contains("/$Proxy")
        || n.starts_with("$Proxy")
        || n.contains("GeneratedMethodAccessor")
        || n.contains("GeneratedConstructorAccessor")
        || n.contains("GeneratedSerializationConstructorAccessor")
        || n.starts_with("org/spongepowered/asm/synthetic/")
        || n.starts_with("jdk/")
        || n.starts_with("java/")
        || n.starts_with("javax/")
        || n.starts_with("sun/")
        || n.starts_with("com/sun/")
        || n.starts_with("net/minecraft/")
        || n.starts_with("com/mojang/")
}

/// Paket kökü (ilk iki bölüm): gruplama için.
pub fn package_root(name: &str) -> String {
    let parts: Vec<&str> = name.split('/').collect();
    match parts.len() {
        0 | 1 => "(kök paket)".to_string(),
        2 => parts[0].to_string(),
        _ => format!("{}/{}", parts[0], parts[1]),
    }
}

/// Diskteki Minecraft jar'larının sınıf adları.
pub fn disk_class_index(extra_jars: &[String]) -> (HashSet<String>, usize) {
    let mut idx: HashSet<String> = HashSet::new();
    let mut jars: Vec<String> = extra_jars.to_vec();
    for r in crate::logs::launcher_roots() {
        let mut budget = 120_000;
        let mut files = Vec::new();
        crate::forensic::walk_files(
            &r,
            10,
            &mut budget,
            &|n| {
                matches!(
                    n,
                    "assets" | "saves" | "screenshots" | "resourcepacks" | "shaderpacks" | "logs" | "crash-reports"
                )
            },
            &mut files,
        );
        for f in files {
            let l = py_lower(&f.name);
            if (ends(&l, ".jar") || ends(&l, ".zip")) && f.size > 22 {
                jars.push(f.path);
            }
        }
    }
    jars.sort();
    jars.dedup();
    let mut n = 0;
    for j in &jars {
        let mut nested = false;
        if zip_class_names(j, &mut idx, &mut nested) {
            n += 1;
            // Jar-in-Jar: modun içine gömülü kütüphaneler de diskte sayılır (yanlış "dosyasız"
            // bulgusu olmasın).
            if nested {
                if let Some(d) = read_file(j, 256 << 20, 0) {
                    index_zip_bytes(&d, &mut idx, 0);
                }
            }
        }
    }
    (idx, n)
}

/// Çalışan Java süreçlerinin sınıf yolu, ajan ve oyun klasörü jar'ları.
#[cfg(windows)]
pub fn running_java_jars() -> StrList {
    let mut out = Vec::new();
    for p in crate::procs::list_processes() {
        let low = py_lower(&path_basename(&p.path));
        if low != "javaw.exe" && low != "java.exe" && !p.argv.iter().any(|a| a == "-cp" || a == "-classpath") {
            continue;
        }
        let mut it = p.argv.iter().peekable();
        while let Some(a) = it.next() {
            if (a == "-cp" || a == "-classpath" || a == "--class-path") && it.peek().is_some() {
                for x in it.next().unwrap_or(&String::new()).split(';') {
                    if ends(&py_lower(x), ".jar") {
                        out.push(x.to_string());
                    }
                }
            } else if a == "--gameDir" {
                if let Some(g) = it.next() {
                    let mods = path_join(g, "mods");
                    let mut ents = Vec::new();
                    if list_dir(&mods, &mut ents) {
                        out.extend(ents.into_iter().filter(|e| e.is_file).map(|e| e.path));
                    }
                }
            }
        }
        for (_, j) in crate::forensic::agent_paths(&p.cmdline) {
            out.push(j);
        }
    }
    out
}

#[cfg(not(windows))]
pub fn running_java_jars() -> StrList {
    Vec::new()
}

/// Dökülen sınıfları analiz eder; KESİN / YASAKLI bulgular döner.
pub fn analyze_class_dump(dir: &str, stop: Option<&StopFlag>) -> (Vec<crate::dllscan::DllFinding>, StrList) {
    let mut found = Vec::new();
    let mut notes: StrList = Vec::new();
    let mut pids = Vec::new();
    if !list_dir(dir, &mut pids) {
        return (found, notes);
    }
    let mut index: Option<HashSet<String>> = None;
    for pd in pids.iter().filter(|e| e.is_dir) {
        if stop.is_some_and(|s| s.is_set()) {
            break;
        }
        let Some(nb) = read_file(&path_join(&pd.path, "names.txt"), -1, 0) else {
            continue;
        };
        let names = String::from_utf8_lossy(&nb).into_owned();
        let blob = read_file(&path_join(&pd.path, "classes.bin"), -1, 0).unwrap_or_default();
        let idx = index.get_or_insert_with(|| {
            let (i, n) = disk_class_index(&running_java_jars());
            notes.push(format!(
                "Bellek sınıfları: diskteki {} jar'ın {} sınıf adı dizinlendi",
                n,
                i.len()
            ));
            i
        });
        let mut groups: BTreeMap<String, Vec<(String, Bytes)>> = BTreeMap::new();
        let (mut total, mut fileless) = (0usize, 0usize);
        for l in names.lines() {
            let mut it = l.splitn(3, '\t');
            let (Some(off), Some(len), Some(cname)) = (it.next(), it.next(), it.next()) else {
                continue;
            };
            total += 1;
            if is_runtime_generated(cname) || idx.contains(cname) || idx.contains(outer_class(cname)) {
                continue;
            }
            let off = off.parse::<usize>().unwrap_or(usize::MAX);
            let len = len.parse::<usize>().unwrap_or(0);
            let Some(b) = blob.get(off..off.saturating_add(len)).map(|x| x.to_vec()) else {
                continue;
            };
            fileless += 1;
            groups
                .entry(package_root(cname))
                .or_default()
                .push((cname.to_string(), b));
        }
        notes.push(format!(
            "PID {}: bellekte {} üçüncü taraf sınıf, {} tanesi diskteki hiçbir jar'da yok (dosyasız), {} paket grubu tam tarandı",
            pd.name,
            total,
            fileless,
            groups.len()
        ));
        for (root, cls) in groups {
            if stop.is_some_and(|s| s.is_set()) {
                break;
            }
            let mut zw = crate::zipr::ZipWriter::new();
            let mut seen: HashSet<&str> = HashSet::new();
            for (n, b) in &cls {
                if seen.insert(n.as_str()) {
                    zw.add(&format!("{}.class", n), b);
                }
            }
            let data = zw.finish();
            let label = format!("javaw PID {} belleği: {} ({} sınıf)", pd.name, root, seen.len());
            let r = crate::jar::scan_jar_bytes(&label, &data, 0, &label, false, stop);
            if r.rank < 2 {
                continue;
            }
            let mut detail = vec![
                format!("[{}] Bellekten yüklenen (dosyasız) Java kodu: {}", goster_buyuk(&r.verdict), root),
                format!("  Süreç    : javaw PID {}", pd.name),
                format!(
                    "  Kanıt    : {} sınıf bellekte tanımlı ama diskteki HİÇBİR jar'da yok (VDS / webhook'tan çekilip doğrudan belleğe yüklenmiş)",
                    seen.len()
                ),
                "  Analiz   : sınıflar Mod Taraması motoruyla (şifre çözme dahil) tarandı:".to_string(),
            ];
            detail.extend(crate::report::mod_lines(&r, "    "));
            let tag = if r.rank >= 3 { 'k' } else { 'y' };
            found.push(crate::dllscan::DllFinding {
                name: format!("Dosyasız Java kodu: {}", root),
                verdict: r.verdict.clone(),
                tag,
                path: String::new(),
                r#where: format!("javaw PID {} (bellek)", pd.name),
                reason: "diskte karşılığı olmayan, belleğe yüklenmiş hile kodu".to_string(),
                detail,
                ..Default::default()
            });
        }
    }
    (found, notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_groups() {
        assert_eq!(outer_class("a/b/C$D$1"), "a/b/C");
        assert_eq!(outer_class("a/b/C"), "a/b/C");
        assert_eq!(outer_class("a/$x"), "a/$x");
        assert!(is_runtime_generated("me/x/Foo$$Lambda/0x123"));
        assert!(is_runtime_generated("org/spongepowered/asm/synthetic/args/Args$1"));
        assert!(!is_runtime_generated("me/cheat/KillAura"));
        assert_eq!(package_root("me/cheat/module/KillAura"), "me/cheat");
        assert_eq!(package_root("a/B"), "a");
        assert_eq!(package_root("Main"), "(kök paket)");
    }

    #[test]
    fn nested_jars_indexed() {
        let mut inner = crate::zipr::ZipWriter::new();
        inner.add("lib/pkg/Helper.class", b"\xCA\xFE\xBA\xBE");
        let inner = inner.finish();
        let mut outer = crate::zipr::ZipWriter::new();
        outer.add("mod/Main.class", b"\xCA\xFE\xBA\xBE");
        outer.add("META-INF/jars/lib.jar", &inner);
        outer.add("META-INF/versions/17/mod/V.class", b"x");
        let outer = outer.finish();
        let mut idx = HashSet::new();
        index_zip_bytes(&outer, &mut idx, 0);
        assert!(idx.contains("mod/Main") && idx.contains("lib/pkg/Helper") && idx.contains("mod/V"));
    }
}
