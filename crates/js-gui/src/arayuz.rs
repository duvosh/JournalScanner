//! Uygulamanın ekranları: açılış, tarama, karar; alt çubuk ve menü. Bulgu listesi ve bulgu dosyası `sonuc.rs` içinde.
//!
//! Arkada `halka.rs` çizilir; ekranlar halkanın üstüne kutu kullanmadan, doğrudan yazıyla yerleşir.

use crate::app::{fmt_dur, fmt_n, App};
use crate::halka::{Halka, Renk, Sahne};
use crate::model::{Page, PAGES};
use crate::sonuc::{Dosya, Liste, GRUPLAR};
use crate::theme::{self, mix};
use crate::yazi::{alan, baglanti, belir, boy, gir, olcekli, perde, sar_ortala, yaz, yumusak, Stil};
use egui::{pos2, vec2, Align2, Color32, FontId, Key, Pos2, Rect, Sense, Stroke, Ui};
use js_core::disk::DiskMode;

/// Arama modunun, üstüne gelince görünen açıklaması.
fn mod_aciklama(m: DiskMode) -> &'static str {
    match m {
        DiskMode::Quick => "Minecraft klasörleri, İndirilenler, Masaüstü ve son 30 günde değişenler taranır.",
        DiskMode::Deep => "Bütün diskler taranır. Küçük ve önemsiz dosyalar atlanır.",
        DiskMode::Everything => "Bütün disklerdeki her dosya açılır. En uzun süren tarama budur.",
    }
}

pub fn sonraki_mod(m: DiskMode) -> DiskMode {
    match m {
        DiskMode::Quick => DiskMode::Deep,
        DiskMode::Deep => DiskMode::Everything,
        DiskMode::Everything => DiskMode::Quick,
    }
}

pub const BAR: f32 = 46.0;
const CIKIS: f64 = 0.24;

/// Taranan 12 kategori (Özet dışındaki sayfalar).
pub fn kategoriler() -> impl Iterator<Item = Page> {
    PAGES.into_iter().filter(|&p| p != Page::Sum)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ekran {
    Acilis,
    Tarama,
    Karar,
    Dizin,
    Dosya,
    /// Düz metin (tam rapor, kategori özeti).
    Metin,
}

/// Bir yazının eski yerinden yeni yerine uçması.
#[derive(Clone)]
pub struct Ucus {
    pub kim: &'static str,
    pub pos: Pos2,
    pub boy: f32,
    pub renk: Color32,
    pub bas: f64,
}

pub enum St {
    Idle,
    Running,
    Clean,
    Found(i32, char),
    Note(String),
}

pub struct Metin {
    pub baslik: String,
    pub satirlar: Vec<String>,
    pub geri: Ekran,
}

pub struct Arayuz {
    pub halka: Halka,
    pub ekran: Ekran,
    /// Ekrana giriş anı.
    pub giris: f64,
    hedef: Option<(Ekran, f64)>,
    pub simdi: f64,
    /// Bu ana kadar her kare yenilenir (süren hareketler).
    pub canli: f64,
    parla: bool,
    tarama_bas: f64,
    kosuyor: [bool; 13],

    pub ara: String,
    pub ara_odak: bool,
    /// Önceki karede yazı alanı seçiliydi (egui, Esc'yi görünce seçimi bizden önce kaldırır).
    yaziliydi: bool,
    pub kategori: Option<Page>,
    pub tur: [bool; 6],
    pub liste: Liste,
    pub secili: Option<(Page, String)>,
    pub neden: crate::sonuc::Mercek,
    pub neden_bas: f64,
    pub liste_bas: f64,
    pub kaydir: bool,
    pub kayma: crate::kayma::Kayma,
    /// Kayan alanın son konumu ve en çok inebileceği yer.
    pub kayan: (f32, f32),
    /// Süzgeç yokken cümlenin durduğu yükseklik.
    pub cumle_y: Option<f32>,
    pub sec_yer: Option<(Pos2, f32)>,
    pub dosya: Option<Dosya>,
    pub gecis: Option<(Page, String, f32, f64)>,
    pub dizin_cikis: f64,
    pub ucus: Option<Ucus>,
    pub metin: Option<Metin>,

    pub menu_acik: bool,
    pub kat_acik: bool,
    /// Pencere kapanınca açılan tıklama aynı anda yeniden açmasın.
    acilis_ani: f64,
    durum: (String, f64),
    pub insp_bekle: Option<std::sync::mpsc::Receiver<crate::inspect_ui::InspectWin>>,
}

impl Arayuz {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let sakin = crate::halka::animasyon_kapali();
        let mut halka = Halka::new(cc.gl.as_ref(), sakin);
        halka.acik = efekt_oku();
        Arayuz {
            halka,
            ekran: Ekran::Acilis,
            giris: 0.0,
            hedef: None,
            simdi: 0.0,
            canli: 2.0,
            parla: false,
            tarama_bas: 0.0,
            kosuyor: [false; 13],
            ara: String::new(),
            ara_odak: false,
            yaziliydi: false,
            kategori: None,
            tur: [false; 6],
            liste: Liste::default(),
            secili: None,
            neden: Default::default(),
            neden_bas: 0.0,
            liste_bas: 0.0,
            kaydir: false,
            kayma: crate::kayma::Kayma::new(sakin),
            kayan: (0.0, 0.0),
            cumle_y: None,
            sec_yer: None,
            dosya: None,
            gecis: None,
            dizin_cikis: -9.0,
            ucus: None,
            metin: None,
            menu_acik: false,
            kat_acik: false,
            acilis_ani: 0.0,
            durum: (String::new(), 0.0),
            insp_bekle: None,
        }
    }

    /// Hareket süresi; Windows'ta animasyonlar kapalıysa her şey yerine oturmuş çizilir.
    pub fn gir(&self, bas: f64, gecikme: f32, sure: f32) -> f32 {
        if self.halka.sakin {
            1.0
        } else {
            gir(self.simdi, bas, gecikme, sure)
        }
    }

    pub fn gecen(&self, bas: f64) -> f32 {
        if self.halka.sakin {
            999.0
        } else {
            (self.simdi - bas) as f32
        }
    }

    /// Ekran geçişi ya da hareket sürüyor mu.
    pub fn mesgul(&self) -> bool {
        self.hedef.is_some() || self.gecis.is_some() || self.simdi < self.canli
    }

    pub fn canlan(&mut self, sure: f64) {
        self.canli = self.canli.max(self.simdi + sure);
    }

    /// Önceki ekran söner, sonra yenisi gelir.
    pub fn git(&mut self, e: Ekran) {
        if self.hedef.is_none() && e != self.ekran {
            let bas = if self.halka.sakin { self.simdi - 1.0 } else { self.simdi };
            self.hedef = Some((e, bas));
            (self.menu_acik, self.kat_acik, self.parla) = (false, false, false);
            self.canlan(2.0);
        }
    }

    /// Yazıyı çizer; o yazıya doğru bir uçuş sürüyorsa eski yerinden buraya gelirken gösterir.
    pub fn uc(&mut self, ui: &Ui, kim: &str, pos: Pos2, metin: &str, s: &Stil) -> bool {
        let Some(u) = self.ucus.clone().filter(|u| u.kim == kim) else {
            return false;
        };
        let t = self.gecen(u.bas) / 0.72;
        if t >= 1.0 {
            self.ucus = None;
            return false;
        }
        let e = 1.0 - (1.0 - t).powi(4);
        let hedef = s.font.size;
        // büyük boyda dizilip küçültülür, böylece yazı bulanıklaşmaz
        let buyuk = if u.boy > hedef {
            Stil {
                font: FontId::new(boy(u.boy, 8.0, 160.0), s.font.family.clone()),
                ..s.clone()
            }
        } else {
            s.clone()
        };
        let g = yaz(ui, metin, &buyuk);
        let o = egui::lerp(u.boy..=hedef, e) / buyuk.font.size;
        let p = u.pos + (pos - u.pos) * e;
        let ust = ui.ctx().layer_painter(ui.layer_id());
        olcekli(&ust, p, &g, o, mix(u.renk, s.renk, e));
        true
    }
}

fn ayar_yolu() -> std::path::PathBuf {
    std::path::Path::new(&crate::api::learn_path()).with_file_name("JournalScanner_ayar.txt")
}

fn efekt_oku() -> bool {
    std::fs::read_to_string(ayar_yolu()).map_or(true, |s| !s.contains("efekt=0"))
}

/// Sürüm bilgisi satırındaki ilk sayıyı okur ("× 3 kesin").
fn ilk_sayi(s: &str) -> i32 {
    let n: String = s
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    n.parse().unwrap_or(0)
}

fn cizgi(ui: &Ui, pts: &[(f32, f32)], o: Pos2, w: f32, c: Color32) {
    ui.painter().add(egui::Shape::line(
        pts.iter().map(|&(x, y)| pos2(o.x + x, o.y + y)).collect(),
        Stroke::new(w, c),
    ));
}

/// Tik işareti (12x12); `t` 0..1 arasında çizilerek belirir.
pub fn tik(ui: &Ui, o: Pos2, c: Color32, t: f32) {
    let (a, b, d) = ((2.0, 6.5), (4.8, 9.0), (10.0, 3.0));
    let ara = |p: (f32, f32), q: (f32, f32), t: f32| (p.0 + (q.0 - p.0) * t, p.1 + (q.1 - p.1) * t);
    if t < 0.35 {
        cizgi(ui, &[a, ara(a, b, t / 0.35)], o, 1.7, c);
    } else {
        cizgi(ui, &[a, b, ara(b, d, (t - 0.35) / 0.65)], o, 1.7, c);
    }
}

fn acilir_cerceve() -> egui::Frame {
    egui::Frame::new()
        .fill(Color32::from_rgb(0x16, 0x16, 0x17))
        .stroke(Stroke::new(1.0_f32, theme::BORDER_STRONG))
        .corner_radius(10.0)
        .inner_margin(6.0)
        .shadow(egui::epaint::Shadow {
            offset: [0, 12],
            blur: 32,
            spread: 0,
            color: Color32::from_black_alpha(150),
        })
}

/// Açılır listelerdeki satır: solda ad, sağda bilgi.
pub fn satir_dugme(ui: &mut Ui, ad: &str, sag: &str, sag_renk: Color32, girinti: f32, acik: bool) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::click());
    if resp.hovered() || resp.has_focus() || acik {
        ui.painter().rect_filled(
            r,
            6.0,
            theme::SELECT.gamma_multiply(if acik && !resp.hovered() { 0.6 } else { 1.0 }),
        );
    }
    let c = if !ui.is_enabled() {
        theme::FAINT.gamma_multiply(0.6)
    } else {
        theme::TEXT
    };
    let g = yaz(ui, sag, &Stil::duz(13.0, sag_renk));
    let w = g.size().x;
    crate::widgets::text_at(
        ui,
        r.left() + 10.0 + girinti,
        r.center().y,
        r.width() - 30.0 - girinti - w,
        ad,
        FontId::proportional(14.0),
        c,
    );
    ui.painter()
        .galley(pos2(r.right() - 10.0 - w, r.center().y - g.size().y / 2.0), g, sag_renk);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

impl App {
    pub fn status_of(&self, p: Page) -> St {
        if p != Page::Sum && self.is_running(p) {
            return St::Running;
        }
        let raw = self.nav_state[p.idx()].as_str();
        match self.nav_tag[p.idx()] {
            't' | 'n' if self.yarida(p) => St::Note("Durduruldu".into()),
            _ if raw == "hata" => St::Note("Hata".into()),
            t @ ('k' | 'y' | 's') => St::Found(ilk_sayi(raw), t),
            't' => St::Clean,
            'n' if raw != "taranmadı" && !raw.is_empty() => {
                let mut c = raw.chars();
                let ilk = match c.next() {
                    Some('i') => "İ".to_string(),
                    Some(x) => x.to_uppercase().collect(),
                    None => String::new(),
                };
                St::Note(ilk + c.as_str())
            }
            _ if self.has_data(p) => St::Clean,
            _ => St::Idle,
        }
    }

    /// Kategorinin kısa durumu ve rengi.
    pub fn durum_yazisi(&self, p: Page) -> (String, Color32) {
        match self.status_of(p) {
            St::Idle => ("Taranmadı".into(), theme::FAINT),
            St::Running => ("Taranıyor".into(), theme::TEXT),
            St::Clean => ("Temiz".into(), theme::MUTED),
            St::Found(n, t) => (
                match (n, p) {
                    (0, _) => "Bulgu var".into(),
                    (n, Page::Evt) => format!("{n} kayıt"),
                    (n, _) => format!("{n} bulgu"),
                },
                theme::tag_color(t),
            ),
            St::Note(s) => (s, theme::SUS),
        }
    }

    /// Okunamayan (erişim yok / hata) kategoriler.
    fn okunamayan(&self) -> Vec<&'static str> {
        kategoriler()
            .filter(|&p| {
                let s = self.nav_state[p.idx()].as_str();
                s.starts_with("erişim yok") || s == "hata"
            })
            .map(Page::name)
            .collect()
    }

    fn yarim_kalan(&self) -> Vec<&'static str> {
        kategoriler().filter(|&p| self.yarida(p)).map(Page::name).collect()
    }

    pub fn taramayi_baslat(&mut self) {
        self.start_all();
        let u = &mut self.ui;
        u.tarama_bas = u.simdi;
        (u.kategori, u.secili, u.dosya) = (None, None, None);
        u.tur = [false; 6];
        u.ara.clear();
        u.halka.renklendir(Renk::Beyaz, Pos2::ZERO);
        u.git(Ekran::Tarama);
    }

    pub fn tek_tara(&mut self, p: Page) {
        self.start_page(p);
        self.kategori_ac(p);
    }

    pub fn kategori_ac(&mut self, p: Page) {
        let u = &mut self.ui;
        u.kategori = Some(p);
        u.tur = [false; 6];
        u.ara.clear();
        u.secili = None;
        u.liste_bas = u.simdi;
        u.git(Ekran::Dizin);
        u.canlan(1.5);
    }

    pub fn hepsini_durdur(&mut self) {
        for p in kategoriler() {
            if self.is_running(p) && self.has_stop(p) {
                self.stop_page(p);
            }
        }
        self.set_foot("Durduruluyor. Çalışan taramalar bulunduğu yerde bitiyor.", 'x');
    }

    /// Bir karenin tamamı.
    pub fn arayuz(&mut self, ctx: &egui::Context) {
        let simdi = ctx.input(|i| i.time);
        self.ui.simdi = simdi;
        self.ui.liste.alan = ctx.screen_rect();
        if let Some((e, bas)) = self.ui.hedef {
            if simdi - bas >= CIKIS {
                self.ui.hedef = None;
                self.ekrana_gir(e);
            }
        }
        self.liste_yenile();
        self.tarama_izle(ctx);
        let engelli = self.insp.is_some() || self.show_about || self.confirm_clear;
        if !engelli {
            self.kisayollar(ctx);
        } else if !self.ui.yaziliydi && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape)) {
            (self.insp, self.show_about, self.confirm_clear) = (None, false, false);
        }
        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ctx, |ui| {
            let tum = ui.max_rect();
            let gorunur = !ctx.input(|i| i.viewport().minimized.unwrap_or(false));
            let odak = ctx.input(|i| i.viewport().focused.unwrap_or(true));
            if gorunur {
                let sahne = self.sahne();
                if let Some(d) = self.ui.halka.ciz(ui, tum, sahne, odak) {
                    ctx.request_repaint_after(d);
                }
            }
            perde(
                ui,
                tum.left(),
                tum.right(),
                &[(tum.top(), 0.5), (tum.top() + 40.0, 0.36), (tum.top() + 76.0, 0.0)],
                0.0,
            );
            crate::pencere::tut(ui, tum);
            let ana = Rect::from_min_max(tum.min, pos2(tum.right(), tum.bottom() - BAR));
            let mut c = ui.new_child(egui::UiBuilder::new().max_rect(ana));
            if engelli {
                c.disable();
            }
            c.set_clip_rect(ana);
            let mut kay = 0.0;
            if let Some((_, bas)) = self.ui.hedef {
                let t = ((simdi - bas) / CIKIS).clamp(0.0, 1.0) as f32;
                c.set_opacity(1.0 - t);
                kay = -14.0 * t * t;
            }
            // Bilgi ekranı çerçevesizdir; arkasında yalnızca halka kalır.
            if self.show_about {
                c.set_opacity(0.0);
            }
            c.with_visual_transform(
                egui::emath::TSTransform::from_translation(vec2(0.0, kay)),
                |ui| match self.ui.ekran {
                    Ekran::Acilis => self.acilis(ui, ana),
                    Ekran::Tarama => self.tarama(ui, ana, tum),
                    Ekran::Karar => self.karar(ui, ana),
                    Ekran::Dizin => self.dizin(ui, ana, tum, None),
                    Ekran::Dosya => self.dosya(ui, ana, tum),
                    Ekran::Metin => self.metin_ekrani(ui, ana),
                },
            );
            let alt = Rect::from_min_max(pos2(tum.left(), tum.bottom() - BAR), tum.max);
            let mut b = ui.new_child(egui::UiBuilder::new().max_rect(alt));
            if engelli {
                b.disable();
            }
            if self.show_about {
                b.set_opacity(0.0);
            }
            self.cubuk(&mut b, alt);
            crate::pencere::dugmeler(ui, tum);
        });
        crate::pencere::kenarlar(ctx);
        self.ui.yaziliydi = ctx.wants_keyboard_input();
        if self.ui.menu_acik && !self.show_about {
            self.menu(ctx);
        }
        if simdi < self.ui.canli || self.ui.hedef.is_some() || self.ui.ucus.is_some() {
            ctx.request_repaint();
        }
        if self.running_count() > 0 {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    fn sahne(&self) -> Sahne {
        let e = self.ui.hedef.map_or(self.ui.ekran, |h| h.0);
        match e {
            Ekran::Acilis => Sahne::Acilis { parla: self.ui.parla },
            Ekran::Tarama => Sahne::Tarama(self.ilerleme()),
            Ekran::Karar => Sahne::Karar,
            Ekran::Dizin => Sahne::Dizin,
            Ekran::Dosya | Ekran::Metin => Sahne::Dosya,
        }
    }

    fn ekrana_gir(&mut self, e: Ekran) {
        let ort = |c: Rect| pos2(c.width() / 2.0, c.height() * 0.46);
        let onceki = self.ui.ekran;
        let simdi = self.ui.simdi;
        self.ui.ekran = e;
        self.ui.giris = simdi;
        self.ui.halka.uyan(simdi);
        self.ui.canlan(2.2);
        let alan = self.ui.liste.alan;
        match e {
            Ekran::Acilis => self.ui.halka.renklendir(Renk::Beyaz, ort(alan)),
            Ekran::Karar => {
                let t = self.ui.liste.en_kotu();
                let yarim = t == 't' && !self.yarim_kalan().is_empty();
                let renk = if yarim { Renk::Beyaz } else { Renk::etiketten(t) };
                self.ui.halka.renklendir(renk, ort(alan));
                self.ui.halka.dalgalan(ort(alan), 1.0);
            }
            Ekran::Dizin => {
                self.ui.liste_bas = simdi;
                if onceki != Ekran::Karar {
                    self.ui.ucus = None;
                }
                self.secimi_duzelt(true);
            }
            _ => {}
        }
    }

    /// Biten taramaları izler: halka dalgalanır, kötü bulguda renk değişir; hepsi bitince karar ekranı açılır.
    fn tarama_izle(&mut self, ctx: &egui::Context) {
        let ekranda = self.ui.ekran == Ekran::Tarama && self.ui.hedef.is_none();
        for (i, p) in kategoriler().enumerate() {
            let k = self.is_running(p);
            let onceki = std::mem::replace(&mut self.ui.kosuyor[p.idx()], k);
            if onceki && !k && ekranda {
                let yer = self.satir_yeri(ctx.screen_rect(), i);
                let t = match self.status_of(p) {
                    St::Found(_, t) => t,
                    _ => 't',
                };
                self.ui.halka.dalgalan(yer, if t == 'k' { 1.0 } else { 0.35 });
                let kotu = self.ui.liste.en_kotu();
                if matches!(kotu, 'k' | 'y' | 's') {
                    self.ui.halka.renklendir(Renk::etiketten(kotu), yer);
                }
            }
        }
        if ekranda && self.running_count() == 0 && self.ui.simdi - self.ui.giris > 0.6 {
            self.ui.git(if self.any_scanned() {
                Ekran::Karar
            } else {
                Ekran::Acilis
            });
        }
    }

    fn bitenler(&self) -> usize {
        kategoriler()
            .filter(|&p| !self.is_running(p) && self.has_data(p))
            .count()
    }

    fn disk_orani(&self) -> Option<f32> {
        let d = &self.disk_ui;
        (self.disk_running && d.est_total > 0).then(|| (d.done as f32 / d.est_total as f32).min(0.99))
    }

    fn ilerleme(&self) -> f32 {
        (self.bitenler() as f32 + self.disk_orani().unwrap_or(0.0)) / 12.0
    }

    // ------------------------------------------------------------------ açılış

    fn acilis(&mut self, ui: &mut Ui, r: Rect) {
        let t0 = self.ui.giris;
        let cx = r.center().x;
        let bas = Stil::baslik(boy((r.width() * 0.07).min(r.height() * 0.066), 32.0, 64.0), theme::TEXT);
        // yazı halkanın karanlık ortasında kalır
        let en = (r.height() * 0.62).max(300.0);
        let g = yaz(ui, "Taramaya hazır", &bas);
        let y = r.center().y - (g.size().y + 184.0) / 2.0;
        let gecen = self.ui.gecen(t0);
        belir(
            ui.painter(),
            pos2(cx - g.size().x / 2.0, y),
            &g,
            theme::TEXT,
            gecen,
            0.022,
            false,
        );
        let y = y + g.size().y + 8.0;
        let e = self.ui.gir(t0, 0.28, 0.7);
        self.soluk(ui, e, |s, ui| {
            let (d, ustunde) = s.ana_dugme(ui, pos2(cx, y + 84.0), "Taramayı başlat");
            s.ui.parla = ustunde;
            s.mod_secimi(ui, pos2(cx, y + 26.0));
            if d {
                if let Some(p) = ui.input(|i| i.pointer.interact_pos()) {
                    s.ui.halka.dalgalan(p, 1.0);
                }
                s.taramayi_baslat();
            }
            // mods klasörü: elle yazılabilir ya da seçilebilir
            let f = FontId::proportional(13.0);
            let kisa = Color32::from_gray(0xd0);
            let yw = ui
                .painter()
                .layout_no_wrap(s.mods_dir.clone(), f.clone(), kisa)
                .size()
                .x
                .clamp(60.0, (r.height() * 0.42).max(200.0))
                + 6.0;
            let x = cx - (yw + 70.0) / 2.0;
            let k = Rect::from_min_size(pos2(x, y + 130.0), vec2(yw, 22.0));
            ui.put(
                k,
                egui::TextEdit::singleline(&mut s.mods_dir)
                    .frame(false)
                    .margin(egui::Margin::symmetric(2, 2))
                    .font(f)
                    .text_color(kisa),
            );
            if baglanti(
                ui,
                pos2(k.right() + 10.0, k.top() + 2.0),
                "Değiştir",
                &Stil::duz(13.0, theme::TEXT),
                Color32::WHITE,
                true,
                "mods",
            )
            .clicked()
            {
                s.browse();
            }
            if !s.is_admin {
                let g = sar_ortala(
                    ui,
                    "Yönetici izni yok. Bellek, olay günlüğü ve diğer hesaplar eksik taranır.",
                    &Stil::duz(13.0, theme::SUS),
                    en,
                    2,
                );
                ui.painter().galley(pos2(cx, y + 160.0), g, theme::SUS);
            }
        });
        let bos = ui.interact(r, ui.id().with("bos"), Sense::hover());
        if bos.hovered() && ui.input(|i| i.pointer.primary_pressed()) && !self.ui.parla {
            if let Some(p) = ui.input(|i| i.pointer.interact_pos()) {
                self.ui.halka.dalgalan(p, 0.8);
            }
        }
    }

    /// İçeriği `e` ilerlemesine göre alttan yükselterek ve belirerek çizer.
    pub fn soluk<R>(&mut self, ui: &mut Ui, e: f32, f: impl FnOnce(&mut Self, &mut Ui) -> R) -> R {
        ui.scope_builder(egui::UiBuilder::new().max_rect(ui.max_rect()), |ui| {
            ui.multiply_opacity(e);
            ui.with_visual_transform(
                egui::emath::TSTransform::from_translation(vec2(0.0, (1.0 - e) * 10.0)),
                |ui| f(self, ui),
            )
            .inner
        })
        .inner
    }

    /// Arama modu: yan yana üç yazı. Seçilinin altındaki çizgi yeni seçime kayar.
    fn mod_secimi(&mut self, ui: &mut Ui, orta: Pos2) {
        const ARA: f32 = 28.0;
        let st = Stil::baslik(15.0, theme::TEXT);
        let gs = DiskMode::ALL.map(|m| yaz(ui, m.name(), &st));
        let en: f32 = gs.iter().map(|g| g.size().x).sum::<f32>() + ARA * 2.0;
        let mut x = orta.x - en / 2.0;
        let mut cizgi = (x, 0.0);
        ui.add_enabled_ui(!self.disk_running, |ui| {
            for (m, g) in DiskMode::ALL.into_iter().zip(gs) {
                let w = g.size().x;
                let r = Rect::from_center_size(pos2(x + w / 2.0, orta.y), g.size());
                let resp = alan(ui, r.expand2(vec2(ARA / 2.0 - 4.0, 9.0)), ("arama", m.name()));
                if resp.clicked() {
                    self.disk_mod = m;
                }
                let resp = resp.on_hover_text(mod_aciklama(m));
                let secili = self.disk_mod == m;
                resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, secili, m.name()));
                let t = ui
                    .ctx()
                    .animate_bool_with_time(resp.id, secili || resp.hovered() || resp.has_focus(), 0.16);
                let c = mix(Color32::from_gray(0x9a), Color32::WHITE, t);
                ui.painter().galley_with_override_text_color(r.min, g, c);
                if secili {
                    cizgi = (x, w);
                }
                x += w + ARA;
            }
        });
        let ctx = ui.ctx();
        // Pencere boyu değişince çizgi yazının altında kalsın diye konum ortaya göre canlandırılır.
        let bas = ctx.animate_value_with_time(ui.id().with("arama_x"), cizgi.0 - orta.x, 0.18) + orta.x;
        let w = ctx.animate_value_with_time(ui.id().with("arama_w"), cizgi.1, 0.18);
        ui.painter().rect_filled(
            Rect::from_min_size(pos2(bas, orta.y + 14.0), vec2(w, 2.0)),
            1.0,
            Color32::WHITE,
        );
    }

    /// Beyaz ana düğme. (tıklandı, üstünde)
    fn ana_dugme(&mut self, ui: &Ui, orta: Pos2, metin: &str) -> (bool, bool) {
        let s = Stil::baslik(15.0, Color32::from_gray(0x11));
        let g = yaz(ui, metin, &s);
        let r = Rect::from_center_size(orta, g.size() + vec2(48.0, 22.0));
        let resp = alan(ui, r, metin);
        let ust = resp.hovered() || resp.has_focus();
        let t = ui.ctx().animate_bool_with_time(resp.id, ust, 0.16);
        let o = if resp.is_pointer_button_down_on() {
            0.97
        } else {
            1.0 + 0.03 * t
        };
        let k = Rect::from_center_size(orta, r.size() * o);
        ui.painter()
            .rect_filled(k, 8.0, mix(Color32::from_gray(0xed), Color32::WHITE, t));
        olcekli(ui.painter(), orta - g.size() * o / 2.0, &g, o, s.renk);
        (resp.clicked(), ust)
    }

    // ------------------------------------------------------------------ tarama

    fn satir_adimi(&self, r: Rect) -> f32 {
        ((r.height() - 172.0) / 12.0).clamp(20.0, 33.0)
    }

    fn satir_yeri(&self, tum: Rect, i: usize) -> Pos2 {
        let r = Rect::from_min_max(tum.min, pos2(tum.right(), tum.bottom() - BAR));
        let a = self.satir_adimi(r);
        let y = r.center().y - (130.0 + 12.0 * a) / 2.0 + 130.0;
        pos2(r.left() + r.width() * 0.08 + 400.0, y + (i as f32 + 0.5) * a)
    }

    fn tarama(&mut self, ui: &mut Ui, r: Rect, tum: Rect) {
        let t0 = self.ui.giris;
        let adim = self.satir_adimi(r);
        let x = r.left() + r.width() * 0.08;
        let y0 = r.center().y - (130.0 + 12.0 * adim) / 2.0;
        let g = yaz(ui, "Taranıyor", &Stil::baslik(44.0, theme::TEXT));
        belir(
            ui.painter(),
            pos2(x, y0),
            &g,
            theme::TEXT,
            self.ui.gecen(t0),
            0.022,
            false,
        );
        let bitti = self.bitenler();
        let alt = if bitti == 0 {
            "Kategoriler taranıyor".to_string()
        } else {
            format!("12 kategoriden {bitti} tanesi bitti")
        };
        let g = yaz(ui, &alt, &Stil::duz(14.0, theme::SUB));
        ui.painter().galley(pos2(x, y0 + 62.0), g, theme::SUB);
        let cubuk = Rect::from_min_size(pos2(x, y0 + 100.0), vec2(400.0, 3.0));
        ui.painter().rect_filled(cubuk, 2.0, theme::BORDER);
        let oran = ui
            .ctx()
            .animate_value_with_time(ui.id().with("ilerleme"), self.ilerleme(), 0.4);
        if oran > 0.0 {
            let mut d = cubuk;
            d.set_width(400.0 * oran);
            ui.painter().rect_filled(d, 2.0, theme::ACCENT);
        }
        let mut git: Option<Page> = None;
        let mut dur: Option<Page> = None;
        for (i, p) in kategoriler().enumerate() {
            let e = self.ui.gir(t0, 0.1 + i as f32 * 0.028, 0.5);
            let k = Rect::from_min_size(pos2(x, y0 + 130.0 + i as f32 * adim), vec2(400.0, adim));
            let resp = alan(ui, k, ("kat", i));
            let kosuyor = self.is_running(p);
            let (mut yz, mut renk) = self.durum_yazisi(p);
            if p == Page::Disk && kosuyor {
                if let Some(o) = self.disk_orani() {
                    yz = format!("%{:.0}", o * 100.0);
                    if self.disk_ui.eta_secs > 0.0 {
                        yz += &format!(", {} kaldı", fmt_dur(self.disk_ui.eta_secs));
                    }
                } else if self.disk_ui.files > 0 {
                    yz = format!("{} dosya", fmt_n(self.disk_ui.files));
                }
            }
            if kosuyor {
                renk = theme::MUTED;
            }
            let durdur = kosuyor && self.has_stop(p) && resp.hovered();
            if durdur {
                (yz, renk) = ("Durdur".into(), theme::TEXT);
            }
            let temiz = matches!(self.status_of(p), St::Clean);
            self.soluk(ui, e, |s, ui| {
                let ad = if kosuyor || s.has_data(p) {
                    theme::TEXT
                } else {
                    theme::MUTED
                };
                let c = if resp.hovered() { Color32::WHITE } else { ad };
                ui.painter().text(
                    k.left_center(),
                    Align2::LEFT_CENTER,
                    p.name(),
                    FontId::proportional(14.0),
                    c,
                );
                let g = yaz(ui, &yz, &Stil::duz(14.0, renk));
                let yx = k.right() - g.size().x;
                if temiz {
                    let id = ui.id().with(("tik", i));
                    let t = ui.ctx().animate_bool_with_time(id, true, 0.4);
                    tik(ui, pos2(yx - 18.0, k.center().y - 6.0), theme::MUTED, t);
                }
                ui.painter().galley(pos2(yx, k.center().y - g.size().y / 2.0), g, renk);
            });
            if resp.clicked() {
                let sag = ui
                    .input(|i| i.pointer.interact_pos())
                    .is_some_and(|q| q.x > k.right() - 70.0);
                if durdur && sag {
                    dur = Some(p);
                } else {
                    git = Some(p);
                }
            }
            if p == Page::Disk && kosuyor {
                resp.on_hover_text(self.disk_bilgisi());
            }
        }
        if let Some(p) = dur {
            self.stop_page(p);
        }
        if let Some(p) = git {
            self.kategori_ac(p);
        }
        // halkanın ortasındaki sayaç
        let orta = pos2(tum.left() + tum.width() * 0.7604, tum.center().y);
        if orta.x - tum.height() * 0.2 < x + 400.0 {
            return;
        }
        let e = self.ui.gir(t0, 0.3, 0.8);
        self.soluk(ui, e, |s, ui| {
            let b = boy(tum.height() * 0.11, 48.0, 104.0);
            let g = yaz(ui, &bitti.to_string(), &Stil::baslik(b, theme::TEXT));
            let k = yaz(ui, "/ 12", &Stil::baslik(boy(b * 0.3, 14.0, 32.0), theme::SUB));
            let w = g.size().x + b * 0.12 + k.size().x;
            let sol = orta.x - w / 2.0;
            let (gw, gh, kh) = (g.size().x, g.size().y, k.size().y);
            ui.painter().galley(pos2(sol, orta.y - gh / 2.0), g, theme::TEXT);
            ui.painter()
                .galley(pos2(sol + gw + b * 0.12, orta.y + gh * 0.27 - kh * 0.62), k, theme::SUB);
            let akis = s.akan_yazi();
            let g = sar_ortala(ui, &akis, &Stil::duz(12.5, theme::SUB), tum.height() * 0.36, 2);
            ui.painter().galley(pos2(orta.x, orta.y + gh * 0.5), g, theme::SUB);
        });
    }

    /// Şu an okunan dosya / adım.
    fn akan_yazi(&self) -> String {
        if self.running_count() == 1 && self.disk_running && self.disk_ui.files > 0 {
            return format!(
                "{} dosya açıldı, {} bulgu",
                fmt_n(self.disk_ui.done),
                self.disk_ui.flagged
            );
        }
        crate::api::uslice(&self.status_desc.0, 160)
    }

    pub fn disk_bilgisi(&self) -> String {
        let d = &self.disk_ui;
        let gecen = self.disk_t0.map_or(0.0, |t| t.elapsed().as_secs_f64());
        let hiz = if gecen > 1.0 { d.done as f64 / gecen } else { 0.0 };
        let mut s = fmt_n(if d.est_total > 0 { d.done } else { d.files });
        if d.est_total > 0 {
            s += &format!(" / {}", fmt_n(d.est_total));
        }
        s += &format!(
            " dosya\n{} dosya/sn\n{} arşiv açıldı\n{} bulgu\nGeçen süre {}",
            fmt_n(hiz as i64),
            fmt_n(d.archives),
            fmt_n(d.flagged),
            fmt_dur(gecen)
        );
        s
    }

    // ------------------------------------------------------------------ karar

    /// Karar cümlesi: (büyük yazı, altındaki açıklama).
    pub fn karar_yazisi(&self) -> (String, String) {
        let n = self.ui.liste.sayi;
        let ad = |i: usize| match i {
            2 => format!("{} şüpheli öğe", n[2]),
            i => format!("{} {}", n[i], GRUPLAR[i].1),
        };
        let mut parca: Vec<usize> = (0..3).filter(|&i| n[i] > 0).collect();
        let (bas, mut alt) = if parca.is_empty() {
            let k = self.bitenler();
            (
                if self.yarim_kalan().is_empty() {
                    "Temiz"
                } else {
                    "Bulgu yok"
                }
                .to_string(),
                format!("{k} kategoride hile izi bulunmadı."),
            )
        } else {
            let ilk = parca.remove(0);
            let kalan: Vec<String> = parca.into_iter().map(ad).collect();
            let alt = if kalan.is_empty() {
                format!("{} kategori tarandı.", self.bitenler())
            } else {
                format!("Ayrıca {} var.", kalan.join(" ve "))
            };
            (ad(ilk), alt)
        };
        if n[3] > 0 {
            alt += &format!(" Olay günlüğünde elle bakılacak {} kayıt var.", n[3]);
        }
        let ok = self.okunamayan();
        if !ok.is_empty() {
            alt += &format!(" Okunamadı: {}.", ok.join(", "));
        }
        let yarim = self.yarim_kalan();
        if !yarim.is_empty() {
            alt += &format!(" Yarıda durduruldu: {}.", yarim.join(", "));
        }
        (bas, alt)
    }

    fn karar(&mut self, ui: &mut Ui, r: Rect) {
        let t0 = self.ui.giris;
        let (bas, alt) = self.karar_yazisi();
        let cx = r.center().x;
        let mut b = boy((r.width() * 0.09).min(r.height() * 0.12), 48.0, 120.0);
        let mut g = yaz(ui, &bas, &Stil::egik(b, theme::TEXT));
        if g.size().x > r.width() * 0.92 {
            b = boy(b * r.width() * 0.92 / g.size().x, 28.0, 120.0);
            g = yaz(ui, &bas, &Stil::egik(b, theme::TEXT));
        }
        let a = sar_ortala(
            ui,
            &alt,
            &Stil::duz(19.0, Color32::from_gray(0xe4)).satir(1.4),
            (r.height() * 0.58).clamp(320.0, 520.0).min(r.width() * 0.8),
            5,
        );
        let y = r.center().y - (g.size().y + a.size().y + 88.0) / 2.0;
        let pos = pos2(cx - g.size().x / 2.0, y);
        if self.ui.ucus.is_some() {
            // listeye uçacak yazı, ekranın geri kalanı sönerken yerinde kalır
            ui.ctx()
                .layer_painter(ui.layer_id())
                .galley(pos, g.clone(), theme::TEXT);
        } else {
            belir(ui.painter(), pos, &g, theme::TEXT, self.ui.gecen(t0), 0.022, false);
        }
        let ya = y + g.size().y + 10.0;
        let ah = a.size().y;
        let e = self.ui.gir(t0, 0.28, 0.7);
        let temiz = self.ui.liste.en_kotu() == 't';
        self.soluk(ui, e, |_, ui| ui.painter().galley(pos2(cx, ya), a, theme::TEXT));
        let e = self.ui.gir(t0, 0.36, 0.7);
        let tik = self.soluk(ui, e, |s, ui| {
            s.ana_dugme(
                ui,
                pos2(cx, ya + ah + 50.0),
                if temiz { "Sonuçlara bak" } else { "Bulguları incele" },
            )
            .0
        });
        if tik || (ui.is_enabled() && ui.input(|i| i.key_pressed(Key::Enter)) && ui.memory(|m| m.focused().is_none())) {
            self.ui.kategori = None;
            self.ui.tur = [false; 6];
            self.ui.ara.clear();
            // büyük yazı listedeki cümleye uçar
            if !temiz {
                self.ui.ucus = Some(Ucus {
                    kim: "cumle",
                    pos: pos - vec2(0.0, 14.0),
                    boy: b,
                    renk: theme::TEXT,
                    bas: self.ui.simdi + CIKIS,
                });
            }
            self.ui.git(Ekran::Dizin);
        }
    }

    // ------------------------------------------------------------------ alt çubuk

    fn cubuk(&mut self, ui: &mut Ui, r: Rect) {
        // efekt pencerenin dibine kadar iner; çubuk yalnızca altına inen yumuşak bir karartmadır
        let (y, d) = (r.top(), r.bottom());
        perde(
            ui,
            r.left(),
            r.right(),
            &[(y - 60.0, 0.0), (y, 0.3), (y + 14.0, 0.52), (d, 0.66)],
            0.0,
        );
        // efektin üstünde okunabilsin diye normal soluk yazıdan açık
        let soluk = Color32::from_gray(0xcc);
        let e = self.ui.ekran;
        #[derive(Clone, Copy, PartialEq)]
        enum Is {
            Bulgular,
            Tarama,
            Durdur,
            KanitOzeti,
            Rapor,
            Incele,
            Onceki,
            Sonraki,
            Klasor,
            Kopya,
            Yeniden,
            Metin,
            Geri,
        }
        let kosan = self.running_count();
        let mut d: Vec<(&str, &str, Is)> = Vec::new();
        let secim = self.ui.secili.is_some();
        match e {
            Ekran::Acilis => {
                if kosan > 0 {
                    d.push(("Tarama ekranı", "", Is::Tarama));
                }
                if self.any_scanned() {
                    d.push(("Son bulgular", "", Is::Bulgular));
                }
            }
            Ekran::Tarama => {
                d.push(("Şimdiye kadarki bulgular", "", Is::Bulgular));
                d.push(("Durdur", "", Is::Durdur));
            }
            Ekran::Karar => {
                d.push(("Kanıt özetini kopyala", "", Is::KanitOzeti));
                d.push(("Raporu kaydet", "Ctrl S", Is::Rapor));
                d.push(("Yeniden tara", "F5", Is::Yeniden));
            }
            Ekran::Dizin => {
                if secim {
                    d.push(("İncele", "Enter", Is::Incele));
                    d.push(("Klasörü aç", "Ctrl O", Is::Klasor));
                    d.push(("Kanıtı kopyala", "Ctrl C", Is::Kopya));
                }
                d.push(("Raporu kaydet", "Ctrl S", Is::Rapor));
                d.push(if kosan > 0 {
                    ("Tarama ekranı", "", Is::Tarama)
                } else {
                    ("Yeniden tara", "F5", Is::Yeniden)
                });
            }
            Ekran::Dosya => {
                d.push(("Önceki", "←", Is::Onceki));
                d.push(("Sonraki", "→", Is::Sonraki));
                d.push(("Klasörü aç", "Ctrl O", Is::Klasor));
                d.push(("Kanıtı kopyala", "Ctrl C", Is::Kopya));
                d.push(("Raporu kaydet", "Ctrl S", Is::Rapor));
            }
            Ekran::Metin => {
                d.push(("Metni kopyala", "Ctrl C", Is::Metin));
                d.push(("Geri", "Esc", Is::Geri));
            }
        }
        let kisa = r.width() < 1080.0;
        let mut x = r.right() - 10.0;
        let mut secilen = None;
        for &(ad, kb, is) in d.iter().rev() {
            let g = yaz(ui, ad, &Stil::duz(13.0, soluk));
            let k = (!kb.is_empty() && !kisa).then(|| yaz(ui, kb, &Stil::duz(12.0, soluk)));
            let kw = k.as_ref().map_or(0.0, |k| k.size().x + 20.0);
            let w = g.size().x + kw + 20.0;
            let b = Rect::from_min_size(pos2(x - w, r.center().y - 14.0), vec2(w, 28.0));
            x = b.left() - 4.0;
            let resp = alan(ui, b, ("bar", ad));
            let t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.12);
            ui.painter().rect_filled(b, 6.0, theme::SELECT.gamma_multiply(t * 0.8));
            let c = mix(soluk, theme::TEXT, t);
            let gw = g.size().x;
            ui.painter()
                .galley_with_override_text_color(pos2(b.left() + 10.0, b.center().y - g.size().y / 2.0), g, c);
            if let Some(k) = k {
                let kr = Rect::from_min_size(
                    pos2(b.left() + 18.0 + gw, b.center().y - 9.0),
                    vec2(k.size().x + 12.0, 18.0),
                );
                ui.painter().rect_filled(kr, 4.0, Color32::from_rgb(0x26, 0x26, 0x28));
                ui.painter().galley(kr.center() - k.size() / 2.0, k, soluk);
            }
            if resp.clicked() {
                secilen = Some(is);
            }
        }
        // menü düğmesi
        let g = yaz(ui, "Menü", &Stil::duz(13.0, soluk));
        let mb = Rect::from_min_size(
            pos2(r.left() + 12.0, r.center().y - 14.0),
            vec2(g.size().x + 42.0, 28.0),
        );
        let resp = alan(ui, mb, "menu");
        let t = ui
            .ctx()
            .animate_bool_with_time(resp.id, resp.hovered() || self.ui.menu_acik, 0.12);
        ui.painter().rect_filled(mb, 6.0, theme::SELECT.gamma_multiply(t * 0.8));
        let c = mix(soluk, theme::TEXT, t);
        for y in [3.5, 7.0, 10.5] {
            cizgi(
                ui,
                &[(2.0, y), (12.0, y)],
                pos2(mb.left() + 10.0, mb.center().y - 7.0),
                1.5,
                c,
            );
        }
        ui.painter()
            .galley_with_override_text_color(pos2(mb.left() + 32.0, mb.center().y - g.size().y / 2.0), g, c);
        if resp.clicked() {
            self.ui.menu_acik = !self.ui.menu_acik;
            self.ui.acilis_ani = self.ui.simdi;
        }
        self.cubuk_durumu(ui, mb.right() + 10.0, x - 12.0, r.center().y);
        match secilen {
            None => {}
            Some(Is::Bulgular) => {
                self.ui.kategori = None;
                self.ui.git(Ekran::Dizin);
            }
            Some(Is::Tarama) => self.ui.git(Ekran::Tarama),
            Some(Is::Durdur) => self.hepsini_durdur(),
            Some(Is::KanitOzeti) => self.kanit_ozeti(&ui.ctx().clone()),
            Some(Is::Rapor) => self.save_report(),
            Some(Is::Incele) => self.dosya_ac(),
            Some(Is::Onceki) => self.gec(-1),
            Some(Is::Sonraki) => self.gec(1),
            Some(Is::Klasor) => self.secili_klasor(),
            Some(Is::Kopya) => self.kaniti_kopyala(&ui.ctx().clone()),
            Some(Is::Yeniden) => self.ui.git(Ekran::Acilis),
            Some(Is::Metin) => self.metni_kopyala(&ui.ctx().clone()),
            Some(Is::Geri) => self.geri(),
        }
    }

    /// Alt çubuğun solundaki durum yazısı: yeni bildirim varsa o, yoksa ekranın özeti.
    fn cubuk_durumu(&mut self, ui: &Ui, x: f32, x1: f32, cy: f32) {
        let simdi = self.ui.simdi;
        if self.ui.durum.0 != self.foot.0 {
            self.ui.durum = (self.foot.0.clone(), simdi);
        }
        let sure = if self.foot.1 == 'k' || self.foot.1 == 'y' {
            10.0
        } else {
            4.0
        };
        let kosan = self.running_names();
        if !self.foot.0.is_empty() && simdi - self.ui.durum.1 < sure {
            let t = self.ui.gir(self.ui.durum.1, 0.0, 0.3);
            let c = match self.foot.1 {
                'k' => theme::BAD,
                'y' => theme::WARN,
                _ => theme::TEXT,
            };
            tik(
                ui,
                pos2(x, cy - 6.0),
                c.gamma_multiply(if c == theme::TEXT { 1.0 } else { 0.0 }),
                t,
            );
            let x = if c == theme::TEXT { x + 18.0 } else { x };
            crate::widgets::text_at(
                ui,
                x,
                cy,
                x1 - x,
                &self.foot.0,
                FontId::proportional(13.0),
                c.gamma_multiply(t),
            );
            ui.ctx().request_repaint_after(std::time::Duration::from_secs_f64(
                (sure - (simdi - self.ui.durum.1)).max(0.01),
            ));
            return;
        }
        let y = match self.ui.ekran {
            Ekran::Tarama => format!("Geçen süre {}", fmt_dur(simdi - self.ui.tarama_bas)),
            _ if !kosan.is_empty() => match kosan.as_slice() {
                [t] => format!("{t} sürüyor"),
                k => format!("{} tarama sürüyor", k.len()),
            },
            Ekran::Acilis => concat!("JournalScanner ", env!("CARGO_PKG_VERSION")).to_string(),
            Ekran::Dosya => self.sira().map_or(String::new(), |(i, n)| format!("{} / {}", i + 1, n)),
            Ekran::Metin => String::new(),
            _ => {
                let n: usize = self.ui.liste.sayi[..3].iter().sum();
                format!("{} kategoride {} bulgu", self.bitenler(), n)
            }
        };
        crate::widgets::text_at(
            ui,
            x,
            cy,
            x1 - x,
            &y,
            FontId::proportional(13.0),
            Color32::from_gray(0xcc),
        );
    }

    pub fn kanit_ozeti(&mut self, ctx: &egui::Context) {
        let t = self.evidence_summary();
        ctx.copy_text(t);
        self.set_foot("Kanıt özeti kopyalandı", 'x');
    }

    // ------------------------------------------------------------------ menü

    fn menu(&mut self, ctx: &egui::Context) {
        let ekran = ctx.screen_rect();
        let t = self.ui.gir(self.ui.acilis_ani, 0.0, 0.18);
        let a = egui::Area::new(egui::Id::new("ana_menu"))
            .order(egui::Order::Foreground)
            .default_height(ekran.height())
            .pivot(Align2::LEFT_BOTTOM)
            .fixed_pos(pos2(ekran.left() + 10.0, ekran.bottom() - BAR - 8.0 + (1.0 - t) * 8.0))
            .show(ctx, |ui| {
                ui.multiply_opacity(t);
                acilir_cerceve().show(ui, |ui| {
                    ui.set_width(300.0);
                    ui.spacing_mut().item_spacing.y = 1.0;
                    egui::ScrollArea::vertical()
                        .max_height(ekran.height() - 110.0)
                        .show(ui, |ui| self.menu_icerik(ui))
                });
            });
        ctx.request_repaint_after(std::time::Duration::from_millis(if t < 1.0 { 8 } else { 1000 }));
        let disari = ctx.input(|i| i.pointer.any_pressed())
            && !a.response.contains_pointer()
            && self.ui.simdi > self.ui.acilis_ani
            && ctx
                .input(|i| i.pointer.interact_pos())
                .is_none_or(|p| p.y < ekran.bottom() - BAR || p.x > 100.0);
        if disari {
            self.ui.menu_acik = false;
        }
    }

    fn menu_icerik(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let ayrac = |ui: &mut Ui| {
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 13.0), Sense::hover());
            ui.painter().hline(
                r.shrink(4.0).x_range(),
                r.center().y,
                Stroke::new(1.0_f32, theme::BORDER),
            );
        };
        let mut kapat = false;
        let mut dugme = |ui: &mut Ui, ad: &str, sag: &str| {
            let c = satir_dugme(ui, ad, sag, theme::SUB, 0.0, false).clicked();
            kapat |= c;
            c
        };
        if dugme(ui, "Bütün taramaları başlat", "") {
            self.taramayi_baslat();
        }
        if dugme(ui, "Mods klasörünü seç", "") {
            self.browse();
        }
        let id = egui::Id::new("tek_acik");
        let mut acik = ctx.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
        if satir_dugme(
            ui,
            "Tek kategori tara",
            if acik { "Gizle" } else { "Göster" },
            theme::SUB,
            0.0,
            false,
        )
        .clicked()
        {
            acik = !acik;
            ctx.data_mut(|d| d.insert_temp(id, acik));
        }
        if acik {
            for p in kategoriler() {
                let (yz, c) = self.durum_yazisi(p);
                let kos = self.is_running(p);
                let t = ui.add_enabled_ui(!kos, |ui| satir_dugme(ui, p.name(), &yz, c, 12.0, false).clicked());
                if t.inner {
                    self.tek_tara(p);
                }
            }
        }
        ui.add_enabled_ui(!self.disk_running, |ui| {
            if satir_dugme(ui, "Arama modu", self.disk_mod.name(), theme::SUB, 0.0, false)
                .on_hover_text(mod_aciklama(self.disk_mod))
                .clicked()
            {
                self.disk_mod = sonraki_mod(self.disk_mod);
            }
        });
        ayrac(ui);
        if dugme(ui, "Kanıt özetini kopyala", "") {
            self.kanit_ozeti(&ctx);
        }
        if dugme(ui, "Raporu kaydet", "Ctrl S") {
            self.save_report();
        }
        if !self.sum_lines.is_empty() && dugme(ui, "Tam raporu göster", "") {
            let l = self.sum_lines.clone();
            self.metin_ac("Tam rapor".into(), l);
        }
        ayrac(ui);
        if dugme(ui, "Yeni hile listesini kaydet", &format!("{} kayıt", self.learn_n)) {
            self.save_learn_list();
        }
        if dugme(ui, "Hafızayı temizle", "") {
            if self.learn_n == 0 {
                self.set_foot("Hafıza zaten boş.", 'x');
            } else {
                self.confirm_clear = true;
            }
        }
        ayrac(ui);
        let ef = match (self.ui.halka.var(), self.ui.halka.acik) {
            (false, _) => "Desteklenmiyor",
            (_, true) => "Açık",
            _ => "Kapalı",
        };
        ui.add_enabled_ui(self.ui.halka.var(), |ui| {
            if satir_dugme(ui, "Arka plan efekti", ef, theme::SUB, 0.0, false).clicked() {
                self.ui.halka.acik = !self.ui.halka.acik;
                let s = if self.ui.halka.acik { "efekt=1\n" } else { "efekt=0\n" };
                if std::fs::write(ayar_yolu(), s).is_err() {
                    self.set_foot("Ayar kaydedilemedi, bu açılış için geçerli.", 'y');
                }
            }
        });
        if dugme(ui, "Bilgi", env!("CARGO_PKG_VERSION")) {
            self.show_about = true;
        }
        if dugme(ui, "Çıkış", "") {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if kapat {
            self.ui.menu_acik = false;
        }
    }

    // ------------------------------------------------------------------ klavye

    fn kisayollar(&mut self, ctx: &egui::Context) {
        let yazili = ctx.wants_keyboard_input();
        let odak = ctx.memory(|m| m.focused().is_some());
        let ctrl = egui::Modifiers::CTRL;
        let bas = |m: egui::Modifiers, k: Key| ctx.input_mut(|i| i.consume_key(m, k));
        let e = self.ui.ekran;
        if bas(egui::Modifiers::NONE, Key::Escape) {
            if self.ui.menu_acik || self.ui.kat_acik {
                (self.ui.menu_acik, self.ui.kat_acik) = (false, false);
            } else if yazili || self.ui.yaziliydi {
                ctx.memory_mut(|m| m.stop_text_input());
            } else {
                self.geri();
            }
        }
        if bas(ctrl, Key::S) && e != Ekran::Acilis {
            self.save_report();
        }
        if bas(egui::Modifiers::NONE, Key::F5) {
            self.ui.git(if self.running_count() > 0 {
                Ekran::Tarama
            } else {
                Ekran::Acilis
            });
        }
        if e == Ekran::Dizin && bas(ctrl, Key::F) {
            self.ui.ara_odak = true;
        }
        if matches!(e, Ekran::Dizin | Ekran::Dosya) {
            if bas(ctrl, Key::O) {
                self.secili_klasor();
            }
            let kopya = !yazili
                && ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)))
                && !egui::text_selection::LabelSelectionState::load(ctx).has_selection();
            if kopya {
                self.kaniti_kopyala(ctx);
            }
        }
        match e {
            Ekran::Dizin => {
                self.kaydirma_tuslari(ctx, yazili || odak, false);
                if bas(egui::Modifiers::NONE, Key::ArrowDown) {
                    self.sec_kaydir(1);
                }
                if bas(egui::Modifiers::NONE, Key::ArrowUp) {
                    self.sec_kaydir(-1);
                }
                if (yazili || !odak) && ctx.input(|i| i.key_pressed(Key::Enter)) {
                    self.dosya_ac();
                }
            }
            Ekran::Dosya => {
                self.kaydirma_tuslari(ctx, yazili || odak, true);
                if bas(egui::Modifiers::NONE, Key::ArrowRight) {
                    self.gec(1);
                }
                if bas(egui::Modifiers::NONE, Key::ArrowLeft) {
                    self.gec(-1);
                }
            }
            Ekran::Metin if ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy))) => {
                self.metni_kopyala(ctx);
            }
            _ => {}
        }
    }

    /// Sayfa tuşları, Home / End, boşluk ve (bulgu dosyasında) yukarı / aşağı oklar.
    fn kaydirma_tuslari(&mut self, ctx: &egui::Context, mesgul: bool, oklar: bool) {
        if self.insp.is_some() || self.show_about || self.ui.menu_acik || self.ui.kat_acik {
            return;
        }
        let sayfa = ctx.screen_rect().height() * 0.72;
        let bas = |k: Key| ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, k));
        let mut d = 0.0;
        for (k, y, serbest) in [
            (Key::PageDown, sayfa, true),
            (Key::PageUp, -sayfa, true),
            (Key::Space, sayfa, !mesgul),
            (Key::End, 1e5, !mesgul),
            (Key::Home, -1e5, !mesgul),
            (Key::ArrowDown, 110.0, oklar && !mesgul),
            (Key::ArrowUp, -110.0, oklar && !mesgul),
        ] {
            if serbest && bas(k) {
                d += y;
            }
        }
        if d != 0.0 {
            let (y, en_cok) = self.ui.kayan;
            self.ui.kayma.git(d.clamp(-y, (en_cok - y).max(0.0)));
        }
    }

    pub fn geri(&mut self) {
        match self.ui.ekran {
            Ekran::Dosya => self.dosya_kapa(),
            Ekran::Metin => {
                let g = self.ui.metin.as_ref().map_or(Ekran::Dizin, |m| m.geri);
                self.ui.git(g);
            }
            Ekran::Dizin if self.ui.kategori.is_some() => {
                self.ui.kategori = None;
                self.ui.liste_bas = self.ui.simdi;
            }
            _ => {}
        }
    }

    pub fn metin_ac(&mut self, baslik: String, satirlar: Vec<String>) {
        let geri = match self.ui.ekran {
            Ekran::Metin => Ekran::Dizin,
            e => e,
        };
        self.ui.metin = Some(Metin { baslik, satirlar, geri });
        self.ui.git(Ekran::Metin);
    }

    fn metni_kopyala(&mut self, ctx: &egui::Context) {
        if let Some(m) = &self.ui.metin {
            ctx.copy_text(m.satirlar.join("\n"));
            self.set_foot("Metin kopyalandı", 'x');
        }
    }

    fn metin_ekrani(&mut self, ui: &mut Ui, r: Rect) {
        let t0 = self.ui.giris;
        let Some(m) = self.ui.metin.take() else { return };
        let x = r.left() + r.width() * 0.08;
        let g = yaz(ui, &m.baslik, &Stil::baslik(44.0, theme::TEXT));
        belir(
            ui.painter(),
            pos2(x, r.top() + 40.0),
            &g,
            theme::TEXT,
            self.ui.gecen(t0),
            0.022,
            false,
        );
        let k = Rect::from_min_max(
            pos2(x, r.top() + 116.0),
            pos2(r.left() + r.width() * 0.76, r.bottom() - 16.0),
        );
        let e = yumusak((self.ui.gecen(t0) - 0.15) / 0.6);
        self.soluk(ui, e, |_, ui| {
            let mut c = ui.new_child(egui::UiBuilder::new().max_rect(k));
            crate::detail::text_view(&mut c, &m.satirlar, "metin");
        });
        self.ui.metin = Some(m);
    }
}
