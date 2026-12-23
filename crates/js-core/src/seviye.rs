//! Karar seviyeleri: her dosya için tek seviye, tek cümlelik sebep, dosyanın durumu ve etiketler.
//!
//! Tarama motoru dosyanın İÇERİĞİNE göre karar verir (`ScanResult::rank`, bulgu kategorileri); burada o karar
//! yetkilinin göreceği seviyeye çevrilir. Arayüzün beklediği eski karar adları (`ScanResult::verdict`) değişmez.
//! Dosya yolu yalnızca DURUMU (açık / kapatılmış / silinmiş / başka yerde) belirler, hile olup olmadığını değil.

use crate::forensic::{FHit, G_WIPE};
use crate::jar::{Finding, ScanResult, WEAK_NOTE};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Seviye {
    Temiz,
    /// Tek zayıf işaret; hile sayısına girmez.
    Bilgi,
    /// Birbirinden bağımsız en az iki zayıf işaret.
    Supheli,
    /// Hile istemcisi değil ama bazı sunucular yasaklıyor (eski adıyla "Yasaklı").
    KuralaBagli,
    /// İçeriği hile olduğu kanıtlanan ama silinmiş ya da kapatılmış dosya.
    HileIzi,
    KesinHile,
}
impl Seviye {
    pub fn ad(self) -> &'static str {
        match self {
            Seviye::Temiz => "Temiz",
            Seviye::Bilgi => "Bilgi",
            Seviye::Supheli => "Şüpheli",
            Seviye::KuralaBagli => "Kurala bağlı",
            Seviye::HileIzi => "Hile izi",
            Seviye::KesinHile => "Kesin hile",
        }
    }
    /// Makinenin okuyacağı ad (CLI / JSON).
    pub fn kod(self) -> &'static str {
        match self {
            Seviye::Temiz => "TEMIZ",
            Seviye::Bilgi => "BILGI",
            Seviye::Supheli => "SUPHELI",
            Seviye::KuralaBagli => "KURALA_BAGLI",
            Seviye::HileIzi => "HILE_IZI",
            Seviye::KesinHile => "KESIN_HILE",
        }
    }
    /// Hile sayısına giren seviyeler.
    pub fn hile_mi(self) -> bool {
        matches!(self, Seviye::KesinHile | Seviye::HileIzi)
    }
}

/// Dosyanın bulunduğu yere göre durumu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durum {
    Acik,
    Kapali,
    Silinmis,
    BaskaYerde,
}
impl Durum {
    pub fn ad(self) -> &'static str {
        match self {
            Durum::Acik => "mods klasöründe açık",
            Durum::Kapali => "mods klasöründe ama kapatılmış",
            Durum::Silinmis => "silinmiş (Geri Dönüşüm Kutusu'nda)",
            Durum::BaskaYerde => "başka yerde (mods klasöründe değil)",
        }
    }
    pub fn kod(self) -> &'static str {
        match self {
            Durum::Acik => "ACIK",
            Durum::Kapali => "KAPALI",
            Durum::Silinmis => "SILINMIS",
            Durum::BaskaYerde => "BASKA_YERDE",
        }
    }
}

pub const INCELENEMEDI: &str = "İncelenemedi";
pub const IZ_SILINMIS: &str = "İz silinmiş";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Karar {
    pub seviye: Seviye,
    /// Tek cümle: "Kesin hile, çünkü kodunda otomatik vuruş var."
    pub sebep: String,
    pub durum: Durum,
    /// `INCELENEMEDI`, `IZ_SILINMIS`: seviye değil, seviyenin yanında duran etiket.
    pub etiketler: Vec<&'static str>,
}

/// Mod klasörlerinin adları (launcher'a göre değişir).
const MOD_KLASORU: &[&str] = &["mods", "feather-mods", "user-mods", "coremods"];
/// Mod yükleyicilerin yüklediği uzantılar.
const ETKIN: &[&str] = &[".jar", ".litemod"];

/// Yoldan dosyanın durumu. Arşiv içindeki dosyada ("x.jar !/ y.jar") dıştaki dosyaya bakılır.
pub fn durum(yol: &str) -> Durum {
    let dis = yol.split(" !/ ").next().unwrap_or(yol);
    let l = dis.replace('\\', "/").to_lowercase();
    let parca: Vec<&str> = l.split('/').filter(|x| !x.is_empty()).collect();
    if parca.iter().any(|p| *p == "$recycle.bin" || *p == "recycler") {
        return Durum::Silinmis;
    }
    let Some((ad, klasor)) = parca.split_last() else {
        return Durum::BaskaYerde;
    };
    if !klasor.iter().any(|k| MOD_KLASORU.contains(k)) {
        return Durum::BaskaYerde;
    }
    if ETKIN.iter().any(|u| ad.ends_with(u)) {
        Durum::Acik
    } else {
        Durum::Kapali
    }
}

/// Bulgunun yaptığı işin birkaç sözcüklük adı (cümle içinde kullanılır).
fn islev(f: &Finding) -> String {
    match f.key.as_str() {
        "triggerbot" => "nişan alınan rakibe otomatik vuruş (TriggerBot)",
        "killaura" => "çevredeki varlıklara otomatik saldırı (KillAura)",
        "autocrystal" => "otomatik end kristali koyup patlatma (AutoCrystal)",
        "aimassist" => "nişanı rakibe kodla çevirme (AimAssist)",
        "anchoraura" => "otomatik respawn anchor kullanma",
        "autopot" => "otomatik iksir atma",
        "reach" | "reach_player" | "crosshair_value_mod" => "vuruş / nişan menzilini değiştirme",
        "velocity" | "velocity_player" => "geri tepmeyi kaldırma",
        "velocity_explosion" => "patlama itmesini kaldırma",
        "esp" => "oyuncuları duvar arkasından gösterme",
        "xray" => "blokların arkasını gösterme",
        "fly" => "uçma durumunu kodla değiştirme",
        "nofall" | "nofall_packet" => "düşme hasarını engelleme",
        "criticals" => "her vuruşu kritik yapma",
        "noslow" => "eşya kullanırken yavaşlamama",
        "hitboxes" => "rakibin vuruş kutusunu büyütme",
        "fastbreak" => "blok kırma beklemesini kısaltma",
        "fastplace" => "sağ tık beklemesini değiştirme",
        "anti_push" => "başka varlıklarca itilmeyi engelleme",
        "autoclicker" => "otomatik tıklama",
        "auto_totem" => "totemi otomatik ele alma",
        "freecam" => "serbest kamera (Freecam)",
        "step" => "tek adımda blok çıkma (Step)",
        "java_agent" => "Minecraft'ın kodunu çalışırken değiştiren Java agent",
        "attach_tool" => "başka bir Java sürecine kod yükleme",
        _ => return f.label.clone(),
    }
    .to_string()
}

/// Kesin kararın sebebi: kodda bir işlev mi var, dosya bilinen bir hile mi, kodunu mu gizliyor.
fn kesin_sebep(f: &Finding) -> String {
    match f.key.as_str() {
        "known_client" | "client_addon" => {
            let ad = f.label.split(": ").nth(1).unwrap_or(&f.label);
            format!("içinde bilinen hilenin kodu var ({ad})")
        }
        "cheat_source" => "içinde bir hilenin kaynak kodu var".to_string(),
        "client_layout" => "kodunda hile istemcisine özgü modül yapısı var".to_string(),
        "cheat_terms" => "kodundaki sınıf ve metotlar hile modüllerinin adlarını taşıyor".to_string(),
        "memory_loader" | "hidden_loader" | "packed_loader" => {
            "asıl kodunu gizleyip oyun sırasında bellekte çalıştırıyor".to_string()
        }
        "injector" => "çalışan Minecraft'a dışarıdan kod yüklüyor".to_string(),
        "native_injector" => "içinde Minecraft'a kod yükleyen bir program var".to_string(),
        "native_behavior" => format!("yerel kodunda hile bulundu ({})", f.label),
        "native_module_client" => "hile modüllerini gizli yerel koddan çalıştırıyor".to_string(),
        "handle_closer" | "handle_closer_mod" => "hile dosyasını silip izini gizleyen araç taşıyor".to_string(),
        "java_agent" => "gizli bir Java agent ile oyunun kodunu değiştiriyor".to_string(),
        _ => format!("kodunda {} var", islev(f)),
    }
}

/// Kararı veren dosya: sonucun kendisi ya da en yüksek dereceli iç dosya.
fn karar_veren(r: &ScanResult) -> &ScanResult {
    let own = r
        .findings
        .iter()
        .map(|f| crate::jar::category_rank(&f.category))
        .max()
        .unwrap_or(0);
    if own >= r.rank {
        return r;
    }
    r.nested.iter().find(|n| n.rank == r.rank).map_or(r, karar_veren)
}

fn liste(v: &[String]) -> String {
    match v {
        [] => String::new(),
        [a] => a.clone(),
        [a @ .., b] => format!("{} ve {}", a.join(", "), b),
    }
}

fn bilgi_bulgulari<'a>(r: &'a ScanResult, out: &mut Vec<&'a Finding>) {
    out.extend(
        r.findings
            .iter()
            .filter(|f| f.category == "BILGI" && f.explain.contains(WEAK_NOTE)),
    );
    for n in &r.nested {
        bilgi_bulgulari(n, out);
    }
}

fn iz_silen(r: &ScanResult) -> bool {
    r.findings
        .iter()
        .any(|f| f.key == "handle_closer" || f.key == "handle_closer_mod")
        || r.nested.iter().any(iz_silen)
}

/// Dosyanın kararı.
pub fn karar(r: &ScanResult) -> Karar {
    let durum = durum(&r.file);
    let mut etiketler = Vec::new();
    // Açılamayan / çözümlenemeyen dosya temiz sayılmaz.
    let acilamadi = !r.error.is_empty();
    if acilamadi || r.notes.iter().any(|n| n.contains("sınıf ayrıştırılamadı")) {
        etiketler.push(INCELENEMEDI);
    }
    if iz_silen(r) {
        etiketler.push(IZ_SILINMIS);
    }
    let v = karar_veren(r);
    let ic = if std::ptr::eq(v, r) {
        String::new()
    } else {
        format!(" (içindeki {} dosyasında)", v.name)
    };
    let of = |cat: &str| -> Vec<&Finding> { v.findings.iter().filter(|f| f.category == cat).collect() };
    let adlar = |fs: &[&Finding]| -> Vec<String> {
        let mut o: Vec<String> = Vec::new();
        for f in fs {
            let a = islev(f);
            if !o.contains(&a) {
                o.push(a);
            }
        }
        o.truncate(3);
        o
    };
    let (seviye, neden) = match r.rank {
        3.. => {
            let fs = of("KESIN_HILE");
            let n = fs.first().map_or_else(
                || "içeriği bilinen bir hileyle eşleşiyor".to_string(),
                |f| kesin_sebep(f),
            );
            match durum {
                Durum::Silinmis => (Seviye::HileIzi, format!("silinmiş dosyanın içeriği hile: {n}{ic}")),
                Durum::Kapali => (Seviye::HileIzi, format!("kapatılmış dosyanın içeriği hile: {n}{ic}")),
                _ => (Seviye::KesinHile, format!("{n}{ic}")),
            }
        }
        2 => (
            Seviye::KuralaBagli,
            format!(
                "hile istemcisi değil ama bazı sunucuların yasakladığı bir işlev var: {}{ic}",
                liste(&adlar(&of("YASAKLI_ISLEV")))
            ),
        ),
        1 => {
            let a = adlar(&of("SUPHELI"));
            let n = if a.len() >= 2 {
                format!("birbirinden bağımsız zayıf işaretler var: {}{ic}", liste(&a))
            } else {
                format!("birden çok zayıf işaret aynı işi gösteriyor: {}{ic}", liste(&a))
            };
            (Seviye::Supheli, format!("{n}; elle bakılmalı"))
        }
        _ => {
            let mut b = Vec::new();
            bilgi_bulgulari(r, &mut b);
            if acilamadi {
                (Seviye::Bilgi, "dosya açılamadığı için içeriği incelenemedi".to_string())
            } else if b.is_empty() {
                (
                    Seviye::Temiz,
                    "içeriğinde hile ya da yasaklı bir işlev bulunmadı".to_string(),
                )
            } else {
                (
                    Seviye::Bilgi,
                    format!("yalnızca tek bir zayıf işaret var: {}", liste(&adlar(&b))),
                )
            }
        }
    };
    Karar {
        seviye,
        sebep: format!("{}, çünkü {}.", seviye.ad(), neden),
        durum,
        etiketler,
    }
}

/// Adli bulgu (Journal Geçmişi) iz silmeyi mi gösteriyor: bu bir hile seviyesi değil, "İz silinmiş" etiketidir.
pub fn fhit_etiketi(h: &FHit) -> Option<&'static str> {
    (h.group == G_WIPE && h.rank >= 1).then_some(IZ_SILINMIS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(rank: i32, key: &str, cat: &str, file: &str) -> ScanResult {
        ScanResult {
            file: file.into(),
            name: "x.jar".into(),
            rank,
            findings: vec![Finding {
                key: key.into(),
                label: "Etiket".into(),
                category: cat.into(),
                explain: if cat == "BILGI" {
                    WEAK_NOTE.into()
                } else {
                    String::new()
                },
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn durum_yoldan_okunur() {
        assert_eq!(durum(r"C:\Users\a\.minecraft\mods\x.jar"), Durum::Acik);
        assert_eq!(durum(r"C:\Users\a\.minecraft\mods\1.20.1\x.jar"), Durum::Acik);
        assert_eq!(durum(r"C:\Users\a\.minecraft\mods\x.jar.disabled"), Durum::Kapali);
        assert_eq!(durum(r"C:\$Recycle.Bin\S-1-5-21\$RABC.jar"), Durum::Silinmis);
        assert_eq!(durum(r"C:\Users\a\Downloads\x.jar"), Durum::BaskaYerde);
        assert_eq!(durum(r"C:\Users\mods.jar"), Durum::BaskaYerde);
        assert_eq!(durum(r"C:\a\mods\x.jar.disabled !/ ic.jar"), Durum::Kapali);
    }

    #[test]
    fn seviyeler_ve_sebep_cumlesi() {
        let k = karar(&r(3, "triggerbot", "KESIN_HILE", r"C:\.minecraft\mods\x.jar"));
        assert_eq!(k.seviye, Seviye::KesinHile);
        assert_eq!(
            k.sebep,
            "Kesin hile, çünkü kodunda nişan alınan rakibe otomatik vuruş (TriggerBot) var."
        );
        // Kapatılmış / silinmiş dosyada içerik kanıtı hile izidir.
        for p in [r"C:\.minecraft\mods\x.jar.disabled", r"D:\$Recycle.Bin\S-1\$R1.jar"] {
            let k = karar(&r(3, "known_client", "KESIN_HILE", p));
            assert_eq!(k.seviye, Seviye::HileIzi, "{p}");
            assert!(k.seviye.hile_mi() && k.sebep.starts_with("Hile izi, çünkü"));
        }
        let k = karar(&r(2, "freecam", "YASAKLI_ISLEV", "x.jar"));
        assert_eq!(k.seviye, Seviye::KuralaBagli);
        assert!(k.sebep.contains("Freecam"));
        let k = karar(&r(0, "anti_push", "BILGI", "x.jar"));
        assert_eq!(k.seviye, Seviye::Bilgi);
        assert!(!k.seviye.hile_mi());
        // Dosya adı / yolu tek başına hile kanıtı olamaz.
        let t = ScanResult {
            file: r"C:\$Recycle.Bin\wurst-client.jar".into(),
            ..Default::default()
        };
        assert_eq!(karar(&t).seviye, Seviye::Temiz);
    }

    #[test]
    fn incelenemeyen_dosya_temiz_sayilmaz() {
        let k = karar(&ScanResult {
            error: "Arşiv açılamadı".into(),
            ..Default::default()
        });
        assert_eq!(k.seviye, Seviye::Bilgi);
        assert_eq!(k.etiketler, vec![INCELENEMEDI]);
        let mut x = r(3, "handle_closer_mod", "KESIN_HILE", "x.jar");
        x.notes.push("3 sınıf ayrıştırılamadı".into());
        assert_eq!(karar(&x).etiketler, vec![INCELENEMEDI, IZ_SILINMIS]);
    }
}
