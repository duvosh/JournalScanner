//! Yanlış bulgu düzeltmelerinin testleri: aynı yere dokunan zararsız kod ile hile yan yana denenir. Her testte
//! zararsız olan bulgu vermemeli, hile olan bulgu vermeye DEVAM etmelidir.
use super::*;
use crate::verify::testkit::{op, Av, Cb};
use crate::zipr::ZipWriter;

const CI: &str = "org/spongepowered/asm/mixin/injection/callback/CallbackInfo";
const CIR: &str = "org/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable";
const CI_V: &str = "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V";
const CIR_V: &str = "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable;)V";
const MC: &str = "net/minecraft/class_310";
const PL: &str = "net/minecraft/class_746";
const IM: &str = "net/minecraft/class_636";

type Files = Vec<(String, Vec<u8>)>;

fn zip(mixins: &[&str], classes: Files) -> Vec<u8> {
    let mut z = ZipWriter::new();
    z.add(
        "fabric.mod.json",
        br#"{"schemaVersion":1,"id":"t","version":"1.0","name":"T","environment":"client","mixins":["t.mixins.json"],"entrypoints":{"client":["com.t.Main"]}}"#,
    );
    let ml: Vec<String> = mixins.iter().map(|m| format!("\"{m}\"")).collect();
    z.add(
        "t.mixins.json",
        format!(r#"{{"required":true,"package":"com.t","client":[{}]}}"#, ml.join(",")).as_bytes(),
    );
    // Oyuna içerik ekleyen mod: tek davranış "modun bütün işi" sayılmasın.
    z.add("data/t/recipes/a.json", b"{}");
    for (n, b) in classes {
        z.add(&format!("{n}.class"), &b);
    }
    z.finish()
}
fn scan(d: &[u8]) -> ScanResult {
    scan_jar_bytes("t.jar", d, 0, "t.jar", false, None)
}
fn cat(r: &ScanResult, k: &str) -> Option<String> {
    r.findings.iter().find(|f| f.key == k).map(|f| f.category.clone())
}
fn has(r: &ScanResult, k: &str) -> bool {
    cat(r, k).is_some()
}
fn mixin_ann(m: &mut Cb, target: &str) -> Vec<u8> {
    m.ann(
        "Lorg/spongepowered/asm/mixin/Mixin;",
        &[("value", Av::Arr(vec![Av::C(format!("L{target};"))]))],
    )
}
fn at(target: &str) -> Av {
    Av::Ann(
        "Lorg/spongepowered/asm/mixin/injection/At;".into(),
        vec![("value", Av::S("INVOKE".into())), ("target", Av::S(target.into()))],
    )
}
/// Tek işleyicili mixin'i olan mod.
fn one(
    target: &str,
    ann: &str,
    method: &str,
    at_target: Option<&str>,
    desc: &str,
    code: impl FnOnce(&mut Cb) -> Vec<u8>,
) -> Vec<u8> {
    let mut m = Cb::default();
    let mx = mixin_ann(&mut m, target);
    let mut p = vec![("method", Av::Arr(vec![Av::S(method.into())]))];
    if let Some(t) = at_target {
        p.push(("at", at(t)));
    }
    if ann == "Inject" {
        p.push(("cancellable", Av::Z(true)));
    }
    let a = m.ann(&format!("Lorg/spongepowered/asm/mixin/injection/{ann};"), &p);
    let c = code(&mut m);
    let b = m.build_ex("com/t/M", "java/lang/Object", &[mx], &[("h", desc, 2, 6, c, vec![a])]);
    zip(&["M"], vec![("com/t/M".into(), b)])
}

#[test]
fn nisangah_menzili_ancak_uzatiliyorsa_bulgu() {
    let gr = "net/minecraft/class_757";
    let k = "crosshair_value_mod";
    // Sabit 36 (6 blok karesi) döndürüyor: menzil uzuyor.
    let r = scan(&one(gr, "ModifyConstant", "method_3190", None, "(D)D", |m| {
        let d = m.double(36.0);
        [op(0x14, d), vec![0xaf]].concat()
    }));
    assert!(has(&r, k), "{:?}", r.notes);
    // Ayardan gelen çarpanla büyütüyor.
    let r = scan(&one(gr, "ModifyConstant", "method_3190", None, "(D)D", |m| {
        let f = m.mref(9, "com/t/Cfg", "mul", "D");
        [vec![0x27], op(0xb2, f), vec![0x6b, 0xaf]].concat()
    }));
    assert!(has(&r, k), "{:?}", r.notes);
    // Özgün değeri aynen döndürüyor.
    let r = scan(&one(gr, "ModifyConstant", "method_3190", None, "(D)D", |_| {
        vec![0x27, 0xaf]
    }));
    assert!(!has(&r, k), "{:?}", r.findings);
    assert!(r.notes.iter().any(|n| n.contains("menzili uzatmıyor")), "{:?}", r.notes);
    // Sunucunun gönderdiği varlık özniteliğini okuyor.
    let r = scan(&one(gr, "ModifyConstant", "method_3190", None, "(D)D", |m| {
        let a = m.mref(
            10,
            "net/minecraft/class_1309",
            "method_26825",
            "(Lnet/minecraft/class_1320;)D",
        );
        [vec![0x01, 0x01], op(0xb6, a), vec![0x27, 0x63, 0xaf]].concat()
    }));
    assert!(!has(&r, k), "{:?}", r.findings);
    // Sayı değil, hangi varlıkların seçilebileceğini süzen koşul (ejderha parçası filtresi).
    let r = scan(&one(
        gr,
        "ModifyArg",
        "method_3190",
        None,
        "(Ljava/util/function/Predicate;)Ljava/util/function/Predicate;",
        |_| vec![0x2b, 0xb0],
    ));
    assert!(!has(&r, k), "{:?}", r.findings);
}

#[test]
fn patlama_sesini_kisan_mod_geri_tepme_kaldirmiyor() {
    let nh = "net/minecraft/class_634";
    let snd = "Lnet/minecraft/class_638;method_8486(DDDLnet/minecraft/class_3414;Lnet/minecraft/class_3419;FFZ)V";
    let r = scan(&one(nh, "ModifyArg", "method_11124", Some(snd), "(F)F", |_| {
        vec![0x23, 0xae]
    }));
    assert!(!has(&r, "velocity_explosion"), "{:?}", r.findings);
    // Aynı metotta oyuncuya uygulanan itmeyi değiştiren kod bulgu vermeye devam eder.
    let vel = "Lnet/minecraft/class_746;method_18799(Lnet/minecraft/class_243;)V";
    let v3 = "(Lnet/minecraft/class_243;)Lnet/minecraft/class_243;";
    let r = scan(&one(nh, "ModifyArg", "method_11124", Some(vel), v3, |_| {
        vec![0x01, 0xb0]
    }));
    assert!(has(&r, "velocity_explosion"), "{:?}", r.notes);
}

#[test]
fn modify_variable_konumu_tirmanma_degisikligi_degil() {
    let le = "net/minecraft/class_1309";
    let climb = "Lnet/minecraft/class_1309;method_18801(Lnet/minecraft/class_243;)Lnet/minecraft/class_243;";
    let code = |m: &mut Cb| {
        let gi = m.mref(10, MC, "method_1551", "()Lnet/minecraft/class_310;");
        [op(0xb8, gi), vec![0x57, 0x23, 0xae]].concat()
    };
    let r = scan(&one(le, "ModifyVariable", "method_6091", Some(climb), "(F)F", code));
    assert!(!has(&r, "better_climbing"), "{:?}", r.findings);
    // Çağrının kendisini değiştiren @Redirect bulgudur.
    let code = |m: &mut Cb| {
        let gi = m.mref(10, MC, "method_1551", "()Lnet/minecraft/class_310;");
        [op(0xb8, gi), vec![0x57, 0x01, 0xb0]].concat()
    };
    let d = "(Lnet/minecraft/class_1309;Lnet/minecraft/class_243;)Lnet/minecraft/class_243;";
    let r = scan(&one(le, "Redirect", "method_6091", Some(climb), d, code));
    assert!(has(&r, "better_climbing"), "{:?}", r.notes);
}

/// Patlama paketini statik bir ayar açıkken iptal eden mod. `rule`: ayar bir Carpet kuralı.
fn rule_jar(rule: bool, always: bool) -> Vec<u8> {
    let mut m = Cb::default();
    let mx = mixin_ann(&mut m, "net/minecraft/class_634");
    let a = m.ann(
        "Lorg/spongepowered/asm/mixin/injection/Inject;",
        &[
            ("method", Av::Arr(vec![Av::S("method_11124".into())])),
            ("cancellable", Av::Z(true)),
        ],
    );
    let f = m.mref(9, "com/t/Settings", "tnt", "Z");
    let c = m.mref(10, CI, "cancel", "()V");
    let mut code = [op(0xb2, f), vec![0x99, 0x00, 0x07, 0x2b], op(0xb6, c), vec![0xb1]].concat();
    if always {
        // aynı metotta ayrıca koşulsuz iptal
        code.pop();
        code.extend([vec![0x2b], op(0xb6, c), vec![0xb1]].concat());
    }
    let mix = m.build_ex(
        "com/t/M",
        "java/lang/Object",
        &[mx],
        &[("h", CI_V, 2, 3, code, vec![a])],
    );
    let mut s = Cb::default();
    let anns = if rule {
        vec![s.ann("Lcarpet/api/settings/Rule;", &[])]
    } else {
        Vec::new()
    };
    s.fields.push(("tnt", "Z", anns));
    let st = s.build_ex("com/t/Settings", "java/lang/Object", &[], &[]);
    let mut e = Cb::default();
    let reg = e.mref(
        10,
        "carpet/api/settings/SettingsManager",
        "parseSettingsClass",
        "(Ljava/lang/Class;)V",
    );
    let main = e.build(
        "com/t/Main",
        "java/lang/Object",
        &[(
            "go",
            "()V",
            9,
            1,
            [vec![0x01, 0x01], op(0xb6, reg), vec![0xb1]].concat(),
        )],
    );
    zip(
        &["M"],
        vec![
            ("com/t/M".into(), mix),
            ("com/t/Settings".into(), st),
            ("com/t/Main".into(), main),
        ],
    )
}

#[test]
fn carpet_kurali_sunucu_ayaridir() {
    let k = "velocity_explosion";
    let r = scan(&rule_jar(true, false));
    assert!(!has(&r, k), "{:?}", r.findings);
    assert!(r.notes.iter().any(|n| n.contains("Carpet kuralı")), "{:?}", r.notes);
    // Oyuncunun kendi ayarı ya da kural dışında da iptal: bulgu.
    assert!(has(&scan(&rule_jar(false, false)), k));
    assert!(has(&scan(&rule_jar(true, true)), k));
}

#[test]
fn elytra_kalkisini_yalnizca_geciktiren_mod() {
    let pe = "net/minecraft/class_1657";
    let ret = |v: u8, extra: bool| {
        one(pe, "Inject", "method_23668", None, CIR_V, move |m| {
            let bv = m.mref(10, "java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;");
            let sr = m.mref(10, CIR, "setReturnValue", "(Ljava/lang/Object;)V");
            let col = m.mref(10, pe, "method_5654", "(DDD)Z");
            let mut c = Vec::new();
            if extra {
                c.extend([vec![0x2a, 0x0e, 0x0e, 0x0e], op(0xb6, col), vec![0x57]].concat());
            }
            c.extend([vec![0x2b, v], op(0xb8, bv), op(0xb6, sr), vec![0xb1]].concat());
            c
        })
    };
    let k = "elytra_takeoff";
    let r = scan(&ret(0x03, false));
    assert!(!has(&r, k), "{:?}", r.findings);
    assert!(
        has(&scan(&ret(0x04, false)), k),
        "kalkışı başlatan (true) bulgu vermeli"
    );
    assert!(
        has(&scan(&ret(0x03, true)), k),
        "çarpışmaya bakan koridor düzeltmesi bulgu vermeli"
    );
}

/// Oyuncu mixin'inde kodla elytra kalkışı. `own`: yalnızca modun kendi eşya türü takılıyken.
fn takeoff_jar(own: bool) -> Vec<u8> {
    one(PL, "Inject", "method_6007", None, CI_V, move |m| {
        let gi = m.mref(
            10,
            "net/minecraft/class_1799",
            "method_7909",
            "()Lnet/minecraft/class_1792;",
        );
        let ty = m.class("com/t/OwnElytra");
        let cf = m.mref(10, PL, "method_23668", "()Z");
        let gm = m.mref(10, MC, "method_1551", "()Lnet/minecraft/class_310;");
        let pl = m.mref(9, MC, "field_1724", "Lnet/minecraft/class_746;");
        let mut c = Vec::new();
        if own {
            // null.getItem() instanceof OwnElytra; ifeq -> return
            c.extend([vec![0x01], op(0xb6, gi), op(0xc1, ty), vec![0x99, 0x00, 0x0d]].concat());
        }
        c.extend([op(0xb8, gm), op(0xb4, pl), op(0xb6, cf), vec![0x57, 0xb1]].concat());
        c
    })
}

#[test]
fn modun_kendi_elytrasi_kalkis_hilesi_degil() {
    let k = "elytra_takeoff";
    let r = scan(&takeoff_jar(true));
    assert!(!has(&r, k), "{:?}", r.findings);
    assert!(has(&scan(&takeoff_jar(false)), k));
}

/// Saldırı kancasında paket üreten mod. `look`: paket yalnızca bakış yönü taşıyor.
fn crit_jar(look: bool) -> Vec<u8> {
    one(MC, "Inject", "method_1536", None, CI_V, move |m| {
        let t = if look {
            "net/minecraft/class_2828$class_2831"
        } else {
            "net/minecraft/class_2828$class_2829"
        };
        let c = m.class(t);
        let i = m.mref(10, t, "<init>", "()V");
        let g = m.mref(10, PL, "method_24828", "()Z");
        [
            op(0xbb, c),
            vec![0x59],
            op(0xb7, i),
            vec![0x57, 0x01],
            op(0xb6, g),
            vec![0x57, 0xb1],
        ]
        .concat()
    })
}

#[test]
fn bakis_paketi_criticals_degil() {
    let r = scan(&crit_jar(true));
    assert!(!has(&r, "criticals"), "{:?}", r.findings);
    assert!(has(&scan(&crit_jar(false)), "criticals"));
}

/// Tik olayında tıklama yapan mod. `linked`: rastgele bekleme tıklamayla aynı çağrı yolunda; değilse başka bir
/// kolda (ör. parçacık çizimi).
fn click_jar(linked: bool) -> Vec<u8> {
    let mut a = Cb::default();
    let click = a.mref(10, MC, "method_1583", "()V");
    let rnd = a.mref(10, "java/util/Random", "nextInt", "()I");
    let c1 = a.mref(10, "com/t/Main", "click", "()V");
    let c2 = a.mref(10, "com/t/Main", "sparks", "()V");
    let ev = a.mref(
        9,
        "net/fabricmc/fabric/api/client/event/lifecycle/v1/ClientTickEvents",
        "END",
        "Ljava/lang/Object;",
    );
    let r = [vec![0x01], op(0xb6, rnd), vec![0x57]].concat();
    let mut do_click = [vec![0x01], op(0xb6, click)].concat();
    let mut sparks = Vec::new();
    if linked {
        do_click.extend(&r);
    } else {
        sparks.extend(&r);
    }
    do_click.push(0xb1);
    sparks.push(0xb1);
    let main = a.build(
        "com/t/Main",
        "java/lang/Object",
        &[
            (
                "tick",
                "()V",
                9,
                1,
                [op(0xb2, ev), vec![0x57], op(0xb8, c1), op(0xb8, c2), vec![0xb1]].concat(),
            ),
            ("click", "()V", 9, 1, do_click),
            ("sparks", "()V", 9, 1, sparks),
        ],
    );
    zip(&[], vec![("com/t/Main".into(), main)])
}

#[test]
fn zamanlayici_tiklamayla_ayni_yolda_olmali() {
    let r = scan(&click_jar(false));
    assert!(!has(&r, "autoclicker"), "{:?}", r.findings);
    assert!(has(&scan(&click_jar(true)), "autoclicker"));
}

/// Nişandaki varlığa kodla vuran mod. `block`: aynı metot blok da kırıyor ve rastgele beklemeyle tıklıyor.
fn trigger_jar(block: bool) -> Vec<u8> {
    let mut a = Cb::default();
    let hit = a.mref(9, MC, "field_1765", "Lnet/minecraft/class_239;");
    let ehr = a.class("net/minecraft/class_3966");
    let atk = a.mref(
        10,
        IM,
        "method_2918",
        "(Lnet/minecraft/class_1657;Lnet/minecraft/class_1297;)V",
    );
    let cd = a.mref(10, PL, "method_7261", "(F)F");
    let ab = a.mref(
        10,
        IM,
        "method_2910",
        "(Lnet/minecraft/class_2338;Lnet/minecraft/class_2350;)Z",
    );
    let rnd = a.mref(10, "java/util/Random", "nextInt", "()I");
    let ev = a.mref(
        9,
        "net/fabricmc/fabric/api/client/event/lifecycle/v1/ClientTickEvents",
        "END",
        "Ljava/lang/Object;",
    );
    let mut c = [
        op(0xb2, ev),
        vec![0x57, 0x01],
        op(0xb4, hit),
        op(0xc0, ehr),
        vec![0x57, 0x01, 0x0b],
        op(0xb6, cd),
        vec![0x57, 0x01, 0x01, 0x01],
        op(0xb6, atk),
    ]
    .concat();
    if block {
        c.extend(
            [
                vec![0x01, 0x01, 0x01],
                op(0xb6, ab),
                vec![0x57, 0x01],
                op(0xb6, rnd),
                vec![0x57],
            ]
            .concat(),
        );
    }
    c.push(0xb1);
    let main = a.build("com/t/Main", "java/lang/Object", &[("tick", "()V", 9, 1, c)]);
    zip(&[], vec![("com/t/Main".into(), main)])
}

#[test]
fn triggerbot_tek_basina_kesin_genel_tiklayici_degil() {
    let r = scan(&trigger_jar(false));
    assert_eq!(cat(&r, "triggerbot").as_deref(), Some("KESIN_HILE"), "{:?}", r.notes);
    assert_eq!(r.verdict, "KESIN HILE");
    let k = crate::seviye::karar(&r);
    assert_eq!(
        k.sebep,
        "Kesin hile, çünkü kodunda nişan alınan rakibe otomatik vuruş (TriggerBot) var."
    );
    let r = scan(&trigger_jar(true));
    assert!(!has(&r, "triggerbot"), "{:?}", r.findings);
    assert_eq!(crate::seviye::karar(&r).seviye, crate::seviye::Seviye::KuralaBagli);
}

/// Uçma durumunu yazan mod. `allow`: 0 = izne bakmıyor, 1 = sunucunun iznini okuyor, 2 = izni kendisi veriyor.
fn fly_jar(allow: u8) -> Vec<u8> {
    zip(&[], vec![("com/t/Main".into(), fly_main(allow))])
}
fn fly_main(allow: u8) -> Vec<u8> {
    let mut a = Cb::default();
    let gi = a.mref(10, MC, "method_1551", "()Lnet/minecraft/class_310;");
    let pl = a.mref(9, MC, "field_1724", "Lnet/minecraft/class_746;");
    let ab = a.mref(10, PL, "method_31549", "()Lnet/minecraft/class_1656;");
    let fl = a.mref(9, "net/minecraft/class_1656", "field_7479", "Z");
    let al = a.mref(9, "net/minecraft/class_1656", "field_7478", "Z");
    let abil = [op(0xb8, gi), op(0xb4, pl), op(0xb6, ab)].concat();
    let mut c = Vec::new();
    match allow {
        1 => c.extend([abil.clone(), op(0xb4, al), vec![0x57]].concat()),
        2 => c.extend(
            [
                abil.clone(),
                vec![0x04],
                op(0xb5, al),
                abil.clone(),
                op(0xb4, al),
                vec![0x57],
            ]
            .concat(),
        ),
        _ => {}
    }
    c.extend([abil, vec![0x04], op(0xb5, fl), vec![0xb1]].concat());
    a.build("com/t/Main", "java/lang/Object", &[("go", "()V", 9, 1, c)])
}

#[test]
fn izinli_ucmayi_acip_kapatmak_fly_degil() {
    assert!(!has(&scan(&fly_jar(1)), "fly"));
    assert!(has(&scan(&fly_jar(0)), "fly"));
    assert!(has(&scan(&fly_jar(2)), "fly"));
    // İzni BAŞKA bir sınıfın okuması uçma kodunu aklamaz.
    let mut a = Cb::default();
    let al = a.mref(9, "net/minecraft/class_1656", "field_7478", "Z");
    let c = [vec![0x01], op(0xb4, al), vec![0x57, 0xb1]].concat();
    let baska = a.build("com/t/Hud", "java/lang/Object", &[("draw", "()V", 9, 1, c)]);
    let r = scan(&zip(
        &[],
        vec![("com/t/Main".into(), fly_main(0)), ("com/t/Hud".into(), baska)],
    ));
    assert!(has(&r, "fly"), "{:?}", r.notes);
}

/// Sahte istemci oyuncusu. `camera`: oyunun kamerası ona veriliyor.
fn cam_jar(camera: bool) -> Vec<u8> {
    let cam = Cb::default().build("com/t/Cam", PL, &[]);
    let mut a = Cb::default();
    let c = a.class("com/t/Cam");
    let i = a.mref(10, "com/t/Cam", "<init>", "()V");
    let s = a.mref(10, MC, "method_1504", "(Lnet/minecraft/class_1297;)V");
    let k = a.mref(10, "net/minecraft/class_304", "method_1436", "()Z");
    let mut code = [
        vec![0x01],
        op(0xb6, k),
        vec![0x57],
        op(0xbb, c),
        vec![0x59],
        op(0xb7, i),
        vec![0x57],
    ]
    .concat();
    if camera {
        code.extend([vec![0x01, 0x01], op(0xb6, s)].concat());
    }
    code.push(0xb1);
    let main = a.build("com/t/Main", "java/lang/Object", &[("toggle", "()V", 9, 1, code)]);
    zip(&[], vec![("com/t/Main".into(), main), ("com/t/Cam".into(), cam)])
}

#[test]
fn freecam_kurala_bagli() {
    let r = scan(&cam_jar(true));
    assert_eq!(cat(&r, "freecam").as_deref(), Some("YASAKLI_ISLEV"), "{:?}", r.notes);
    assert!(!has(&scan(&cam_jar(false)), "freecam"));
}

/// Baritone kodu; mixin'leri verilen sınıflara uygulanıyor.
fn baritone_jar(targets: &[&str]) -> Vec<u8> {
    let mut cl = vec![(
        "baritone/Baritone".to_string(),
        Cb::default().build("baritone/Baritone", "java/lang/Object", &[]),
    )];
    for (i, t) in targets.iter().enumerate() {
        let n = format!("baritone/launch/mixins/Mixin{i}");
        let mut m = Cb::default();
        let mx = mixin_ann(&mut m, t);
        cl.push((n.clone(), m.build_ex(&n, "java/lang/Object", &[mx], &[])));
    }
    zip(&[], cl)
}

#[test]
fn sunucu_tarafi_baritone_catali_istemci_botu_degil() {
    let sp = "net/minecraft/class_3222";
    let r = scan(&baritone_jar(&[sp, "net/minecraft/class_1309"]));
    assert!(!has(&r, "known_client"), "{:?}", r.findings);
    // İstemci oyuncusuna uygulanan, hedefi karartılmış olan (ne olduğu bilinemeyen), sunucuya hiç dokunmayan ya
    // da mixin'i olmayan Baritone için muafiyet yoktur.
    for t in [
        &[PL][..],
        &[sp, PL],
        &["bib", "blk"],
        &[sp, "bib"],
        &["net/minecraft/class_1309"],
        &[],
    ] {
        let r = scan(&baritone_jar(t));
        assert_eq!(cat(&r, "known_client").as_deref(), Some("KESIN_HILE"), "{t:?}");
    }
}

/// Başka bir Java sürecine agent yükleyen (mod olmayan) program. `word`: kodundaki hedef adı.
fn attach_tool(word: &str, net: bool) -> Vec<u8> {
    let mut a = Cb::default();
    let vm = "com/sun/tools/attach/VirtualMachine";
    let li = a.mref(10, vm, "list", "()Ljava/util/List;");
    let at = a.mref(
        10,
        vm,
        "attach",
        "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;",
    );
    let la = a.mref(10, vm, "loadAgent", "(Ljava/lang/String;)V");
    let w = a.string(word);
    let mut c = [
        op(0x13, w),
        vec![0x57],
        op(0xb8, li),
        vec![0x57, 0x01],
        op(0xb8, at),
        vec![0x01],
        op(0xb6, la),
    ]
    .concat();
    if net {
        let os = a.mref(10, "java/net/URL", "openStream", "()Ljava/io/InputStream;");
        c.extend([vec![0x01], op(0xb6, os), vec![0x57]].concat());
    }
    c.push(0xb1);
    let main = a.build("com/x/Tool", "java/lang/Object", &[("main", "()V", 9, 2, c)]);
    let mut z = ZipWriter::new();
    z.add("com/x/Tool.class", &main);
    z.finish()
}

#[test]
fn enjektor_icin_minecraft_hedefi_gerekir() {
    // "lwjgl" / "javaw" başka oyunlarda da geçer: Minecraft hedefi kanıtı değil.
    let r = scan(&attach_tool("org.lwjgl.opengl.Display", false));
    assert_eq!(cat(&r, "attach_tool").as_deref(), Some("BILGI"), "{:?}", r.findings);
    assert_eq!(r.rank, 0);
    // Ayrıca internetten kod indiriyorsa elle bakılmalı.
    let r = scan(&attach_tool("javaw", true));
    assert_eq!(r.verdict, "SUPHELI", "{:?}", r.findings);
    // Minecraft'ın kendisini hedefliyorsa kesin.
    let r = scan(&attach_tool("net.minecraft.client.main.Main", false));
    assert_eq!(cat(&r, "injector").as_deref(), Some("KESIN_HILE"));
}

#[test]
fn yalnizca_kendi_sinif_listesini_okuyan_kutuphane_enjektor_degil() {
    // spark'ın sunucu sürümü: mod tanımı yok, ByteBuddyAgent.install ile kendi sürecinin sınıf listesini okuyor.
    let mk = |transform: bool| {
        let mut a = Cb::default();
        let ins = a.mref(
            10,
            "net/bytebuddy/agent/ByteBuddyAgent",
            "install",
            "()Ljava/lang/instrument/Instrumentation;",
        );
        let all = a.mref(
            11,
            "java/lang/instrument/Instrumentation",
            "getAllLoadedClasses",
            "()[Ljava/lang/Class;",
        );
        let w = a.string("minecraft_version");
        let mut c = [
            op(0x13, w),
            vec![0x57],
            op(0xb8, ins),
            op(0xb9, all),
            vec![0x01, 0x00, 0x57],
        ]
        .concat();
        if transform {
            let red = a.mref(
                11,
                "java/lang/instrument/Instrumentation",
                "addTransformer",
                "(Ljava/lang/instrument/ClassFileTransformer;)V",
            );
            c.extend([op(0xb8, ins), vec![0x01], op(0xb9, red), vec![0x02, 0x00]].concat());
        }
        c.push(0xb1);
        let f = a.build("com/x/ClassFinder", "java/lang/Object", &[("load", "()V", 9, 2, c)]);
        let mut z = ZipWriter::new();
        z.add("com/x/ClassFinder.class", &f);
        z.finish()
    };
    let r = scan(&mk(false));
    assert!(!has(&r, "injector") && !has(&r, "attach_tool"), "{:?}", r.findings);
    // Aynı kod sınıfları değiştiriyorsa muafiyet yok.
    assert_eq!(cat(&scan(&mk(true)), "injector").as_deref(), Some("KESIN_HILE"));
}

/// Oturum anahtarını okuyan, ZIP'i bellekte açan ve sınıf tanımlayan mod. `linked`: ikisi aynı işin parçası.
fn loader_jar(linked: bool) -> Vec<u8> {
    let mut l = Cb::default();
    let dc = l.mref(
        10,
        "java/lang/ClassLoader",
        "defineClass",
        "(Ljava/lang/String;[BII)Ljava/lang/Class;",
    );
    let lib = l.build(
        "com/t/Loader",
        "java/lang/ClassLoader",
        &[(
            "def",
            "()V",
            1,
            1,
            [vec![0x2a, 0x01, 0x01, 0x03, 0x03], op(0xb6, dc), vec![0x57, 0xb1]].concat(),
        )],
    );
    let mut a = Cb::default();
    let z = "java/util/zip/ZipInputStream";
    let b = "java/io/ByteArrayInputStream";
    let (zc, bc) = (a.class(z), a.class(b));
    let zi = a.mref(10, z, "<init>", "(Ljava/io/InputStream;)V");
    let bi = a.mref(10, b, "<init>", "([B)V");
    let tk = a.mref(10, "net/minecraft/class_320", "method_1674", "()Ljava/lang/String;");
    let mut c = [
        op(0xbb, zc),
        vec![0x59],
        op(0xbb, bc),
        vec![0x59, 0x01],
        op(0xb7, bi),
        op(0xb7, zi),
        vec![0x57, 0x01],
        op(0xb6, tk),
        vec![0x57],
    ]
    .concat();
    if linked {
        let df = a.mref(10, "com/t/Loader", "def", "()V");
        c.extend([vec![0x01], op(0xb6, df)].concat());
    }
    c.push(0xb1);
    let main = a.build("com/t/Main", "java/lang/Object", &[("go", "()V", 9, 1, c)]);
    zip(&[], vec![("com/t/Main".into(), main), ("com/t/Loader".into(), lib)])
}

#[test]
fn bellek_yukleyicinin_parcalari_birbirine_bagli_olmali() {
    let r = scan(&loader_jar(false));
    assert!(!has(&r, "memory_loader"), "{:?}", r.findings);
    assert_eq!(
        cat(&scan(&loader_jar(true)), "memory_loader").as_deref(),
        Some("KESIN_HILE")
    );
}

fn gf(key: &str, cat: &str) -> Finding {
    Finding {
        key: key.into(),
        label: key.into(),
        category: cat.into(),
        ..Default::default()
    }
}
fn weighed(fs: Vec<Finding>, nested: Vec<ScanResult>, single: bool) -> ScanResult {
    let mut r = ScanResult {
        findings: fs,
        nested,
        ..Default::default()
    };
    weigh(&mut r, single);
    r
}

#[test]
fn supheli_icin_iki_bagimsiz_isaret_gerekir() {
    let c = |r: &ScanResult| r.findings.iter().map(|f| f.category.clone()).collect::<Vec<_>>();
    // Tek zayıf işaret: bilgi.
    let r = weighed(vec![gf("fastplace", "SUPHELI")], vec![], false);
    assert_eq!(c(&r), ["BILGI"]);
    // Aynı davranışın iki imzası tek işarettir.
    let r = weighed(
        vec![gf("reach", "SUPHELI"), gf("crosshair_value_mod", "SUPHELI")],
        vec![],
        false,
    );
    assert_eq!(c(&r), ["BILGI", "BILGI"]);
    // Bağımsız iki davranış: şüpheli.
    let r = weighed(
        vec![gf("fastplace", "SUPHELI"), gf("anti_push", "SUPHELI")],
        vec![],
        false,
    );
    assert_eq!(c(&r), ["SUPHELI", "SUPHELI"]);
    // Modun bütün işi bu davranışsa bu da ikinci işarettir.
    let r = weighed(vec![gf("fastplace", "SUPHELI")], vec![], true);
    assert_eq!(c(&r), ["SUPHELI"]);
    // Kurala bağlı ve kesin bulgulara dokunulmaz.
    let r = weighed(
        vec![gf("autoclicker", "YASAKLI_ISLEV"), gf("known_client", "KESIN_HILE")],
        vec![],
        false,
    );
    assert_eq!(c(&r), ["YASAKLI_ISLEV", "KESIN_HILE"]);
}

#[test]
fn ic_dosyalara_bolunmus_isaretler_birlikte_tartilir() {
    let n = |k: &str| weighed(vec![gf(k, "SUPHELI")], vec![], false);
    let r = weighed(vec![], vec![n("fastplace"), n("reach")], false);
    assert_eq!(
        r.findings.first().map(|f| (f.key.as_str(), f.category.as_str())),
        Some(("nested_weak", "SUPHELI"))
    );
    // Aynı kütüphanenin farklı oyun sürümleri için kopyaları tek işarettir.
    let r = weighed(vec![], vec![n("fly"), n("fly"), n("fly")], false);
    assert!(r.findings.is_empty());
}
