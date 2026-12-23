//! Bulgu listesi (dizin) ve tek bulgunun dosyası.
//!
//! Dizinde bütün kategorilerin bulguları tek listededir; kategori seçilince o kategorinin bütün satırları (bilgi ve
//! alt satırlar dahil) gösterilir. Bulgu açılınca adı sayfanın başlığı olur, işaretli kod arka planda okunup eklenir.

use crate::api::{basename, uslice};
use crate::app::App;
use crate::arayuz::{kategoriler, satir_dugme, Ekran, St, Ucus};
use crate::detail::{ayir, verdict_col, Ayrinti, Bulgu};
use crate::halka::Renk;
use crate::model::{satir_uyar, Page, TRow};
use crate::theme::{self, mix, tag_color};
use crate::yazi::{alan, baglanti, belir, boy, perde, sar, sar_ortala, taban, yaz, yumusak, Stil};
use egui::{pos2, vec2, Color32, FontId, Label, Pos2, Rect, RichText, Sense, Stroke, Ui};
use js_core::disk::DiskMode;
use js_core::htmlrep::KodRapor;
use std::collections::HashSet;

/// Satır grupları: (etiket, sayıyla birlikte okunan ad, başlık).
pub const GRUPLAR: [(char, &str, &str); 6] = [
    ('k', "kesin hile", "Kesin hile"),
    ('y', "yasaklı işlev", "Yasaklı işlev"),
    ('s', "şüpheli", "Şüpheli"),
    ('e', "olay kaydı", "Elle bakılacak"),
    ('t', "temiz öğe", "Temiz"),
    ('i', "bilgi", "Bilgi"),
];

fn grup(tag: char) -> usize {
    GRUPLAR.iter().position(|g| g.0 == tag).unwrap_or(5)
}

fn grup_renk(g: usize) -> Color32 {
    match GRUPLAR[g].0 {
        'e' => theme::TEXT,
        'i' => theme::SUB,
        t => tag_color(t),
    }
}

#[derive(Clone, Copy)]
pub struct Oge {
    pub p: Page,
    pub ri: usize,
    derin: usize,
    grup: usize,
}

/// Halkanın ortasında duran özet.
#[derive(Default)]
pub struct Mercek {
    bas: String,
    /// `bas` bir ad değil, cümle.
    uzun: bool,
    diger: Vec<String>,
    fazla: usize,
    alt: String,
}

impl Mercek {
    fn new(a: &Ayrinti, karar: &str, alt: String) -> Self {
        // "Bilinen hile client'i: Meteor Client" -> "Meteor Client", "FastBreak (hızlı blok kırma)" -> "FastBreak"
        let kisa = |s: &str| {
            let s = s.split_once(": ").map_or(s, |x| x.1);
            s.split(" (").next().unwrap_or(s).trim().to_string()
        };
        let mut b: Vec<&Bulgu> = a.bulgular.iter().collect();
        b.sort_by_key(|b| match b.renk {
            theme::BAD => 0,
            theme::WARN => 1,
            theme::SUS => 2,
            _ => 3,
        });
        let mut adlar: Vec<String> = Vec::new();
        for ad in b.iter().map(|b| kisa(&b.ad)) {
            if !ad.is_empty() && !adlar.contains(&ad) {
                adlar.push(ad);
            }
        }
        if adlar.is_empty() {
            let n = a.neden();
            let bas = if n.is_empty() { karar.to_string() } else { n };
            return Mercek {
                uzun: bas.chars().count() > 24,
                bas,
                alt,
                ..Default::default()
            };
        }
        let ilk = adlar.remove(0);
        let bas = ilk.split(" / ").next().unwrap_or(&ilk).to_string();
        let goster = if adlar.len() == 4 { 4 } else { 3 };
        let fazla = adlar.len().saturating_sub(goster);
        adlar.truncate(goster);
        Mercek {
            uzun: bas.chars().count() > 34,
            bas,
            diger: adlar,
            fazla,
            alt,
        }
    }
}

enum Satir {
    Baslik(usize),
    Oge(usize),
}

pub struct Liste {
    pub ogeler: Vec<Oge>,
    satirlar: Vec<Satir>,
    /// Bütün kategorilerde grup başına öğe sayısı (süzgeçten bağımsız).
    pub sayi: [usize; 6],
    kat_sayi: [usize; 13],
    pub alan: Rect,
    imza: Option<(u64, String, Option<Page>, [bool; 6])>,
}

impl Default for Liste {
    fn default() -> Self {
        Liste {
            ogeler: Vec::new(),
            satirlar: Vec::new(),
            sayi: [0; 6],
            kat_sayi: [0; 13],
            alan: Rect::from_min_size(Pos2::ZERO, vec2(1440.0, 860.0)),
            imza: None,
        }
    }
}

impl Liste {
    pub fn en_kotu(&self) -> char {
        (0..3).find(|&i| self.sayi[i] > 0).map_or('t', |i| GRUPLAR[i].0)
    }
}

/// Bir bulguya ait kod parçası.
struct Alinti {
    /// (kod, açıklama, işaretli mi)
    satirlar: Vec<(String, String, bool)>,
}

pub struct Dosya {
    p: Page,
    ad: String,
    tag: char,
    yol: String,
    a: Ayrinti,
    neden: String,
    satirlar: Vec<String>,
    zamanlar: Vec<(String, String)>,
    incelenir: bool,
    bas: f64,
    harfli: bool,
    kod_bekle: Option<std::sync::mpsc::Receiver<KodRapor>>,
    alinti: Vec<Option<Alinti>>,
    alinti_bas: f64,
    /// Her bulgunun ekrana ilk girdiği an.
    gorundu: Vec<f64>,
    ham_acik: bool,
    basa_don: bool,
    kayma: f32,
}

/// Kod raporundan, adı `ad` olan bulgunun işaretli satırlarını çevresiyle çıkarır.
fn alinti_bul(k: &KodRapor, ad: &str) -> Option<Alinti> {
    use js_core::disasm::LKind;
    const EN_COK: usize = 16;
    let mut en_iyi: Option<(usize, Alinti)> = None;
    for o in &k.ogeler {
        let v = &o.view;
        let nd: HashSet<usize> = (0..v.reasons.len()).filter(|&i| v.reasons[i].label == ad).collect();
        if nd.is_empty() {
            continue;
        }
        let isaretli = |i: usize| v.lines[i].marks.iter().any(|m| nd.contains(m));
        let Some(ilk) = (0..v.lines.len()).find(|&i| isaretli(i)) else {
            continue;
        };
        let bas = (ilk.saturating_sub(6)..ilk)
            .rev()
            .find(|&i| matches!(v.lines[i].kind, LKind::Method))
            .unwrap_or(ilk.saturating_sub(1));
        // araya giren kapanış, önceki metodun bittiğini gösterir
        let bas = (bas..ilk)
            .rev()
            .find(|&i| v.lines[i].text.trim() == "}")
            .map_or(bas, |i| i + 1);
        let mut satirlar: Vec<(String, String, bool)> = Vec::new();
        let mut gorulen: HashSet<String> = HashSet::new();
        let (mut son_isaret, mut sayi) = (0, 0);
        for i in bas..(bas + 60).min(v.lines.len()) {
            if satirlar.len() >= EN_COK {
                break;
            }
            let l = &v.lines[i];
            if l.text.trim().is_empty() || (i > ilk && matches!(l.kind, LKind::Method) && !isaretli(i)) {
                continue;
            }
            let im = isaretli(i);
            let mut not = String::new();
            if im {
                not = l
                    .marks
                    .iter()
                    .filter(|m| nd.contains(m))
                    .map(|&m| v.reasons[m].concept_tr.clone())
                    .find(|s| !s.is_empty())
                    .unwrap_or_else(|| l.note.clone());
                if !gorulen.insert(not.clone()) {
                    not.clear();
                }
                son_isaret = satirlar.len();
                sayi += 1;
            }
            satirlar.push((uslice(&l.text.replace('\t', "    "), 180), not, im));
        }
        satirlar.truncate((son_isaret + 3).min(EN_COK));
        let girinti = satirlar
            .iter()
            .map(|s| s.0.len() - s.0.trim_start().len())
            .min()
            .unwrap_or(0);
        for s in &mut satirlar {
            let t = s.0.trim_end();
            s.0 = t[girinti.min(t.len())..].to_string();
        }
        if en_iyi.as_ref().is_none_or(|e| sayi > e.0) {
            en_iyi = Some((sayi, Alinti { satirlar }));
        }
    }
    en_iyi.map(|e| e.1)
}

impl App {
    fn satir(&self, o: &Oge) -> &TRow {
        &self.ld[o.p.idx()].rows[o.ri]
    }

    /// Kategori seçili değilken gösterilecek öğeler: her bulgu bir kez (kopya / süreç üst satırları hariç).
    fn genel_ogeler(&self) -> Vec<Oge> {
        let mod_yol: HashSet<String> = self.ld[Page::Mod.idx()]
            .rows
            .iter()
            .map(|r| r.v2.to_lowercase())
            .collect();
        let mut v = Vec::new();
        for p in kategoriler() {
            let l = &self.ld[p.idx()];
            let ustler: HashSet<&str> = l
                .rows
                .iter()
                .filter(|r| matches!(r.tag, 'k' | 'y' | 's'))
                .map(|r| r.parent.as_str())
                .collect();
            for (ri, r) in l.rows.iter().enumerate() {
                let alt_kopya = r.text.starts_with('└');
                let surec = p == Page::Client && ustler.contains(r.iid.as_str());
                let cift = p == Page::Disk && mod_yol.contains(&r.v2.to_lowercase());
                let bilgi = matches!(r.tag, 'i' | 'n' | 'g') && (matches!(p, Page::Client | Page::Dev) || r.tag != 'i');
                if alt_kopya || surec || cift || bilgi {
                    continue;
                }
                v.push(Oge {
                    p,
                    ri,
                    derin: 0,
                    grup: grup(r.tag),
                });
            }
        }
        v
    }

    /// Satırlar, arama ya da süzgeç değiştiyse listeyi yeniden kurar.
    pub fn liste_yenile(&mut self) {
        let s: u64 = self.ld.iter().map(|l| l.surum).sum();
        let u = &self.ui;
        let imza = Some((s, u.ara.clone(), u.kategori, u.tur));
        if u.liste.imza == imza {
            return;
        }
        let genel = self.genel_ogeler();
        let mut sayi = [0; 6];
        let mut kat_sayi = [0; 13];
        for o in &genel {
            sayi[o.grup] += 1;
            if o.grup < 4 {
                kat_sayi[o.p.idx()] += 1;
            }
        }
        let suzgec = u.tur.iter().any(|&t| t);
        let (ara, tur) = (u.ara.clone(), u.tur);
        let gecer = |o: &Oge| {
            let r = self.satir(o);
            satir_uyar(r, &ara) && if suzgec { tur[o.grup] } else { true }
        };
        let mut ogeler: Vec<Oge>;
        let mut agac = false;
        if let Some(p) = u.kategori {
            let l = &self.ld[p.idx()];
            agac = matches!(p, Page::Client | Page::Dev);
            ogeler = l
                .shown
                .iter()
                .map(|&(ri, derin)| Oge {
                    p,
                    ri,
                    derin,
                    grup: grup(l.rows[ri].tag),
                })
                .filter(gecer)
                .collect();
            if !agac {
                // alt satırlar üst satırın hemen altında kalsın diye grup üst satırınkidir (sıralama kararlı)
                ogeler.sort_by_key(|o| o.grup);
            }
        } else {
            ogeler = genel
                .into_iter()
                .filter(|o| suzgec || !ara.trim().is_empty() || o.grup < 4)
                .filter(gecer)
                .collect();
            ogeler.sort_by_key(|o| o.grup);
        }
        let mut satirlar = Vec::with_capacity(ogeler.len() + 6);
        let mut son = usize::MAX;
        for (i, o) in ogeler.iter().enumerate() {
            if !agac && o.grup != son {
                son = o.grup;
                satirlar.push(Satir::Baslik(son));
            }
            satirlar.push(Satir::Oge(i));
        }
        let l = &mut self.ui.liste;
        (l.ogeler, l.satirlar, l.sayi, l.kat_sayi, l.imza) = (ogeler, satirlar, sayi, kat_sayi, imza);
        self.secimi_duzelt(false);
    }

    /// Seçili öğe listede yoksa ilkini seçer.
    pub fn secimi_duzelt(&mut self, tazele: bool) {
        if matches!(self.ui.ekran, Ekran::Dosya) {
            return;
        }
        let i = self.sira().map(|x| x.0);
        match i.or(if self.ui.liste.ogeler.is_empty() { None } else { Some(0) }) {
            Some(k) if i.is_none() || tazele => self.sec(k),
            Some(_) => {}
            None => {
                self.ui.secili = None;
                if self.ui.ekran == Ekran::Dizin {
                    let temiz = self.ui.kategori.is_some_and(|p| matches!(self.status_of(p), St::Clean));
                    let r = if temiz { Renk::Yesil } else { Renk::Beyaz };
                    self.halka_mercek(r);
                }
            }
        }
    }

    fn halka_mercek(&mut self, r: Renk) {
        let a = self.ui.liste.alan;
        let s = self.ui.simdi;
        self.ui.halka.uyan(s);
        self.ui.halka.renklendir(r, pos2(a.width() * 0.76, a.height() / 2.0));
    }

    /// Seçilinin listedeki yeri ve liste uzunluğu.
    pub fn sira(&self) -> Option<(usize, usize)> {
        let (p, iid) = self.ui.secili.as_ref()?;
        let l = &self.ui.liste.ogeler;
        l.iter()
            .position(|o| o.p == *p && self.satir(o).iid == *iid)
            .map(|i| (i, l.len()))
    }

    fn sec(&mut self, k: usize) {
        let Some(o) = self.ui.liste.ogeler.get(k).copied() else {
            return;
        };
        let r = self.satir(&o).clone();
        let a = ayir(&self.detail_lines(o.p, &r.iid).unwrap_or_default());
        let alt = a
            .zamanlar()
            .last()
            .map(|z| z.0.clone())
            .unwrap_or_else(|| kisa_yol(&r.v2));
        self.ld[o.p.idx()].selected = r.iid.clone();
        self.ui.secili = Some((o.p, r.iid));
        self.ui.neden = Mercek::new(&a, &crate::api::goster(&r.v1), alt);
        self.ui.neden_bas = self.ui.simdi;
        self.ui.canlan(1.6);
        if self.ui.ekran == Ekran::Dizin {
            self.halka_mercek(Renk::etiketten(GRUPLAR[o.grup].0));
        }
    }

    pub fn sec_kaydir(&mut self, y: i32) {
        let n = self.ui.liste.ogeler.len();
        if n == 0 {
            return;
        }
        let k = self
            .sira()
            .map_or(0, |(i, _)| (i as i32 + y).clamp(0, n as i32 - 1) as usize);
        self.sec(k);
        self.ui.kaydir = true;
    }

    fn secili_satir(&self) -> Option<&TRow> {
        let (p, iid) = self.ui.secili.as_ref()?;
        self.ld[p.idx()].satir(iid)
    }

    pub fn secili_klasor(&mut self) {
        if let Some(y) = self.secili_satir().map(|r| r.v2.clone()) {
            self.open_folder(&y);
        }
    }

    pub fn kaniti_kopyala(&mut self, ctx: &egui::Context) {
        let Some((p, iid)) = self.ui.secili.clone() else { return };
        if let Some(l) = self.detail_lines(p, &iid) {
            ctx.copy_text(l.join("\n"));
            self.set_foot("Kanıtın tamamı kopyalandı", 'x');
        }
    }

    /// Kategorinin tarama özeti (kaç kayıt okundu, neler atlandı).
    fn kategori_metni(&self, p: Page) -> Vec<String> {
        use js_core::report as rep;
        if !self.has_data(p) {
            return Vec::new();
        }
        match p {
            Page::Dll => crate::pages::dll_overview_lines(&self.dll),
            Page::Str => crate::pages::str_overview_lines(&self.dll),
            Page::Brow => js_core::browser::browser_overview_lines(&self.browser),
            Page::Jrnl => js_core::journal::journal_overview_lines(&self.journal),
            Page::Env => js_core::envscan::env_report_lines(&self.env),
            Page::Pf => rep::prefetch_lines(&self.prefetch),
            Page::Log => rep::log_lines(&self.logs),
            Page::Disk => rep::disk_lines(&self.disk),
            Page::Client => js_core::client::active_lines(&self.client),
            Page::Evt => self.evt_lines.clone(),
            Page::Dev => ["g_bt", "g_bf", "g_usb"]
                .iter()
                .filter_map(|g| self.detail_lines(Page::Dev, g))
                .flatten()
                .collect(),
            Page::Mod => {
                let mut l = self.ld[p.idx()].detail.clone();
                if !self.ld[p.idx()].rows.is_empty() {
                    l.clear();
                }
                l.extend(self.mod_dirs.iter().map(|d| format!("Taranan klasör: {d}")));
                l.extend((!self.mod_err.is_empty()).then(|| self.mod_err.clone()));
                l
            }
            Page::Sum => self.sum_lines.clone(),
        }
    }

    fn kategori_notu(&self, p: Page) -> &str {
        match p {
            Page::Disk => &self.lbl_disk.0,
            Page::Dll => &self.lbl_dll.0,
            Page::Str => &self.lbl_str.0,
            Page::Brow => &self.lbl_brow.0,
            Page::Jrnl => &self.lbl_jrnl.0,
            Page::Env => &self.lbl_env.0,
            _ => "",
        }
    }

    // ------------------------------------------------------------------ dizin

    /// `cikis`: bulgu açılırken listenin çekilme ilerlemesi (saniye).
    pub fn dizin(&mut self, ui: &mut Ui, r: Rect, tum: Rect, cikis: Option<f32>) {
        let sol = r.left() + r.width() * 0.08;
        let gorun = cikis.map_or(1.0, |c| 1.0 - (c / 0.2).clamp(0.0, 1.0));
        if gorun <= 0.0 {
            return;
        }
        if cikis.is_some() {
            ui.disable();
        }
        ui.multiply_opacity(gorun);
        self.dizin_ust(ui, r, sol);
        let en = (r.width() * 0.5).min(900.0);
        let n = self.ui.liste.ogeler.len();
        let sik = n > 9;
        let b = if sik {
            19.0
        } else {
            boy((r.width() * 0.03).min(r.height() * 0.052), 24.0, 46.0)
        };
        let satir_h = if sik { 28.0 } else { (b * 1.3 + 2.0).round() };
        let baslik_h = 34.0;
        let icerik: f32 = self
            .ui
            .liste
            .satirlar
            .iter()
            .map(|s| if matches!(s, Satir::Oge(_)) { satir_h } else { baslik_h })
            .sum();
        let kat = self.ui.kategori;
        // üst kısmın yüksekliğini ölç: cümle + kategori satırı
        let cumle_h = self.cumle(ui, pos2(sol, 0.0), en, false);
        let kat_h = kat.map_or(0.0, |p| self.kategori_satiri(ui, pos2(sol, 0.0), en, p, false));
        let bas_h = cumle_h + (r.height() * 0.032).max(14.0) + kat_h;
        let ust = r.top() + 72.0;
        let bosluk = r.bottom() - ust;
        let govde = if n == 0 { 110.0 } else { icerik };
        let mut y0 = ust + ((bosluk - bas_h - govde) / 2.0).max(0.0);
        // süzerken / ararken cümle yerinde kalır, farenin altından kaymaz
        if self.ui.tur.iter().any(|&t| t) || !self.ui.ara.trim().is_empty() {
            y0 = self.ui.cumle_y.unwrap_or(y0).clamp(ust, ust + bosluk * 0.45);
        } else {
            self.ui.cumle_y = Some(y0);
        }
        self.cumle(ui, pos2(sol, y0), en, true);
        let mut y = y0 + bas_h;
        if let Some(p) = kat {
            self.kategori_satiri(ui, pos2(sol, y - kat_h), en, p, true);
        }
        if n == 0 {
            self.bos_liste(ui, pos2(sol, y), en, r);
        } else {
            y = y.round();
            let k = Rect::from_min_max(pos2(sol - 4.0, y), pos2(sol + en, r.bottom()));
            self.satirlar(ui, k, icerik, b, satir_h, baslik_h, cikis);
        }
        self.mercek(ui, tum, sol + en);
    }

    /// Üst satır: arama ve kategori seçimi.
    fn dizin_ust(&mut self, ui: &mut Ui, r: Rect, sol: f32) {
        let k = Rect::from_min_size(pos2(sol, r.top() + 16.0), vec2(220.0, 28.0));
        let resp = ui.put(
            k,
            egui::TextEdit::singleline(&mut self.ui.ara)
                .frame(false)
                .margin(egui::Margin::symmetric(0, 4))
                .hint_text(RichText::new("Ara").color(theme::SUB))
                .font(FontId::proportional(15.0))
                .text_color(theme::TEXT),
        );
        if std::mem::take(&mut self.ui.ara_odak) {
            resp.request_focus();
        }
        let c = if resp.has_focus() || resp.hovered() { 0x6a } else { 0x3a };
        ui.painter().hline(
            k.x_range(),
            k.bottom() + 2.0,
            Stroke::new(1.0_f32, Color32::from_gray(c)),
        );
        if resp.changed() {
            self.ui.liste_bas = -9.0;
        }
        resp.on_hover_text(
            "Ad, karar ve yolda arar.\nad: karar: yol: ile tek alanda arayabilirsiniz.\n&& ve, || ya da, !! hariç; koşullar ; ile ayrılır.",
        );
        let ad = self.ui.kategori.map_or("Tüm kategoriler", Page::name);
        let s = Stil::duz(15.0, theme::SUB);
        let g = yaz(ui, ad, &s);
        let x = r.right() - crate::pencere::DUGME_EN - 14.0;
        let k = Rect::from_min_max(pos2(x - g.size().x - 22.0, r.top() + 15.0), pos2(x, r.top() + 45.0));
        let resp = alan(ui, k, "kategori");
        let t = ui
            .ctx()
            .animate_bool_with_time(resp.id, resp.hovered() || self.ui.kat_acik, 0.15);
        let c = mix(theme::SUB, theme::TEXT, t);
        ui.painter()
            .galley_with_override_text_color(pos2(k.left(), k.center().y - g.size().y / 2.0), g, c);
        let a = ui
            .ctx()
            .animate_bool_with_time(resp.id.with("ok"), self.ui.kat_acik, 0.2);
        let (o, d) = (pos2(x - 6.0, k.center().y), 1.75 * (1.0 - 2.0 * a));
        ui.painter().add(egui::Shape::line(
            vec![pos2(o.x - 3.5, o.y - d), pos2(o.x, o.y + d), pos2(o.x + 3.5, o.y - d)],
            Stroke::new(1.6_f32, c),
        ));
        let once = self.ui.kat_acik;
        if resp.clicked() {
            self.ui.kat_acik = !self.ui.kat_acik;
        }
        if self.ui.kat_acik {
            self.kategori_listesi(ui, pos2(x, k.bottom() + 6.0), once && !resp.contains_pointer());
        }
    }

    fn kategori_listesi(&mut self, ui: &Ui, sag_ust: Pos2, kapanir: bool) {
        let ctx = ui.ctx().clone();
        let mut sec: Option<Option<Page>> = None;
        let a = egui::Area::new(egui::Id::new("kategori_listesi"))
            .order(egui::Order::Foreground)
            .default_height(ctx.screen_rect().height())
            .pivot(egui::Align2::RIGHT_TOP)
            .fixed_pos(sag_ust)
            .show(&ctx, |ui| {
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x16, 0x16, 0x17))
                    .stroke(Stroke::new(1.0_f32, theme::BORDER_STRONG))
                    .corner_radius(10.0)
                    .inner_margin(6.0)
                    .show(ui, |ui| {
                        ui.set_width(270.0);
                        ui.spacing_mut().item_spacing.y = 1.0;
                        egui::ScrollArea::vertical()
                            .max_height(ctx.screen_rect().height() - 140.0)
                            .show(ui, |ui| {
                                let n: usize = self.ui.liste.sayi[..4].iter().sum();
                                let k = self.ui.kategori;
                                if satir_dugme(ui, "Tüm kategoriler", &n.to_string(), theme::SUB, 0.0, k.is_none())
                                    .clicked()
                                {
                                    sec = Some(None);
                                }
                                for p in kategoriler() {
                                    let (mut yz, c) = self.durum_yazisi(p);
                                    let ks = self.ui.liste.kat_sayi[p.idx()];
                                    if ks > 0 && !self.is_running(p) {
                                        yz = ks.to_string();
                                    }
                                    if satir_dugme(ui, p.name(), &yz, c, 0.0, k == Some(p)).clicked() {
                                        sec = Some(Some(p));
                                    }
                                }
                            });
                    });
            });
        if let Some(k) = sec {
            self.ui.kategori = k;
            self.ui.tur = [false; 6];
            self.ui.secili = None;
            self.ui.liste_bas = self.ui.simdi;
            self.ui.canlan(1.5);
            self.ui.kat_acik = false;
        } else if kapanir && ctx.input(|i| i.pointer.any_pressed()) && !a.response.contains_pointer() {
            self.ui.kat_acik = false;
        }
    }

    /// "2 kesin hile, 1 yasaklı işlev ve 5 temiz öğe" cümlesi; parçaları süzgeçtir. Yüksekliğini döndürür.
    fn cumle(&mut self, ui: &mut Ui, o: Pos2, en: f32, ciz: bool) -> f32 {
        let sayi = match self.ui.kategori {
            None => self.ui.liste.sayi,
            Some(p) => {
                let mut s = [0; 6];
                for r in &self.ld[p.idx()].rows {
                    s[grup(r.tag)] += 1;
                }
                s
            }
        };
        let v: Vec<usize> = (0..6).filter(|&i| sayi[i] > 0).collect();
        if v.is_empty() {
            return 0.0;
        }
        let suzgec = self.ui.tur.iter().any(|&t| t);
        let (mut x, mut y) = (o.x, o.y);
        let h = 31.0;
        for (k, &i) in v.iter().enumerate() {
            let s = Stil::baslik(22.0, grup_renk(i));
            let m = format!("{} {}", sayi[i], GRUPLAR[i].1);
            let g = yaz(ui, &m, &s);
            let ek = match v.len() - k {
                1 => "",
                2 => " ve ",
                _ => ", ",
            };
            let e = yaz(ui, ek, &Stil::baslik(22.0, theme::MUTED));
            if x > o.x && x + g.size().x + e.size().x > o.x + en {
                (x, y) = (o.x, y + h);
            }
            let r = Rect::from_min_size(pos2(x, y), g.size());
            x = r.right();
            if ciz {
                let acik = self.ui.tur[i];
                let resp = alan(ui, r, ("tur", i));
                let t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered() || acik, 0.2);
                let sol = ui
                    .ctx()
                    .animate_bool_with_time(resp.id.with("s"), suzgec && !acik, 0.25);
                let c = s.renk.gamma_multiply(1.0 - 0.55 * sol);
                if !(k == 0 && self.ui.uc(ui, "cumle", r.min, &m, &s)) {
                    ui.painter().galley_with_override_text_color(r.min, g, c);
                }
                let mut a = r;
                a.set_width(r.width() * yumusak(t * 0.6));
                if t > 0.0 {
                    ui.painter()
                        .hline(a.x_range(), r.bottom() + 0.5, Stroke::new(1.5_f32, c));
                }
                if resp.clicked() {
                    self.ui.tur[i] = !acik;
                    self.ui.liste_bas = self.ui.simdi;
                    self.ui.canlan(1.2);
                }
                ui.painter().galley(pos2(x, y), e.clone(), theme::MUTED);
            }
            x += e.size().x;
        }
        y + h - o.y
    }

    /// Seçili kategorinin adı, notu ve işlemleri. Yüksekliğini döndürür.
    fn kategori_satiri(&mut self, ui: &mut Ui, o: Pos2, en: f32, p: Page, ciz: bool) -> f32 {
        let kos = self.is_running(p);
        let mut not = self.kategori_notu(p).replace("  |  ", ", ").replace(" · ", ", ");
        if p == Page::Disk && kos {
            not = self.disk_bilgisi().replace('\n', ", ");
        }
        let g = (!not.is_empty()).then(|| sar(ui, &not, &Stil::duz(13.0, theme::MUTED), en, 3));
        let h = 30.0 + g.as_ref().map_or(0.0, |g| g.size().y + 6.0);
        if !ciz {
            return h;
        }
        let mut is: Vec<(&str, u8)> = Vec::new();
        if kos && self.has_stop(p) {
            is.push(("Durdur", 0));
        } else if !kos {
            is.push((
                if self.has_data(p) {
                    "Yalnızca bunu tara"
                } else {
                    "Tara"
                },
                1,
            ));
        }
        if p == Page::Disk && !kos {
            is.push((
                match self.disk_mod {
                    DiskMode::Quick => "Mod: Hızlı",
                    DiskMode::Deep => "Mod: Derin",
                    DiskMode::Everything => "Mod: Her şeye bak",
                },
                2,
            ));
        }
        if self.has_data(p) && !(p == Page::Mod && self.mod_dirs.is_empty() && self.mod_err.is_empty()) {
            is.push(("Tarama özeti", 3));
        }
        let ad = yaz(ui, p.title(), &Stil::duz(14.0, theme::SUB));
        let mut x = o.x + ad.size().x + 18.0;
        ui.painter().galley(o, ad, theme::SUB);
        let mut secim = None;
        for (m, k) in is {
            let r = baglanti(
                ui,
                pos2(x, o.y),
                m,
                &Stil::duz(14.0, theme::TEXT),
                Color32::WHITE,
                true,
                ("kt", k),
            );
            x = r.rect.right() + 16.0;
            if r.clicked() {
                secim = Some(k);
            }
        }
        if let Some(g) = g {
            ui.painter().galley(pos2(o.x, o.y + 25.0), g, theme::MUTED);
        }
        match secim {
            Some(0) => self.stop_page(p),
            Some(1) => self.start_page(p),
            Some(2) => self.disk_mod = crate::arayuz::sonraki_mod(self.disk_mod),
            Some(3) => {
                let l = self.kategori_metni(p);
                self.metin_ac(p.title().to_string(), l);
            }
            _ => {}
        }
        h
    }

    fn bos_liste(&mut self, ui: &mut Ui, o: Pos2, en: f32, r: Rect) {
        let suzgec = self.ui.tur.iter().any(|&t| t) || !self.ui.ara.trim().is_empty();
        let m = match self.ui.kategori {
            _ if suzgec => "Eşleşen bulgu yok.".to_string(),
            Some(p) if self.is_running(p) => "Taranıyor. Bulgular geldikçe burada görünür.".into(),
            Some(p) => match self.status_of(p) {
                St::Idle => "Bu kategori henüz taranmadı.".into(),
                St::Clean => format!("{} kategorisinde hile izi yok.", p.name()),
                St::Note(n) if n.starts_with("Erişim") && !self.is_admin => {
                    "Erişim yok. Programı yönetici olarak açın.".into()
                }
                St::Note(n) => format!("{n}."),
                _ => String::new(),
            },
            None if self.running_count() > 0 => "Şu ana kadar bulgu yok.".into(),
            None if self.any_scanned() => "Hile izi bulunmadı.".into(),
            None => "Henüz tarama yapılmadı.".into(),
        };
        let b = boy(r.width() * 0.03, 24.0, 40.0);
        let g = sar(ui, &m, &Stil::baslik(b, theme::SUB), en, 4);
        let t = self.ui.gecen(self.ui.liste_bas);
        belir(ui.painter(), o, &g, theme::SUB, t, 0.03, true);
    }

    #[allow(clippy::too_many_arguments)]
    fn satirlar(&mut self, ui: &mut Ui, k: Rect, icerik: f32, b: f32, satir_h: f32, baslik_h: f32, cikis: Option<f32>) {
        let mut c = ui.new_child(egui::UiBuilder::new().max_rect(k));
        c.set_clip_rect(k.expand2(vec2(4.0, 0.0)).intersect(ui.clip_rect()));
        let secili = self.sira().map(|s| s.0);
        let fare = ui.input(|i| i.pointer.delta() != egui::Vec2::ZERO);
        let gecen = self.ui.gecen(self.ui.liste_bas);
        let mut yeni_sec = None;
        let mut ac = None;
        let mut sag_is = None;
        let kaydir = std::mem::take(&mut self.ui.kaydir);
        let fare_ustte = ui.rect_contains_pointer(k);
        let mut sa = egui::ScrollArea::vertical()
            .id_salt(("liste", self.ui.kategori))
            .auto_shrink([false, false]);
        if let Some(y) = self.ui.kayma.alan(self.ui.kayan.0, self.ui.kayan.1, fare_ustte) {
            sa = sa.vertical_scroll_offset(y);
        }
        let esneme = self.ui.kayma.esneme();
        let cikti = sa.show_viewport(&mut c, |ui, gor| {
            ui.set_height(icerik + 16.0);
            let ust = ui.max_rect().top();
            let mut y = 0.0;
            for si in 0..self.ui.liste.satirlar.len() {
                let h = match self.ui.liste.satirlar[si] {
                    Satir::Oge(_) => satir_h,
                    Satir::Baslik(_) => baslik_h,
                };
                let bas = y;
                y += h;
                let kaydirilacak = kaydir && matches!(self.ui.liste.satirlar[si], Satir::Oge(i) if Some(i) == secili);
                if !kaydirilacak && (y < gor.top() - 40.0 || bas > gor.bottom() + 40.0) {
                    continue;
                }
                let sr = Rect::from_min_size(pos2(k.left() + 4.0, ust + bas), vec2(k.width() - 12.0, h));
                if kaydirilacak {
                    ui.scroll_to_rect(sr.expand2(vec2(0.0, 8.0)), None);
                }
                // girişte satırlar sırayla yükselir
                let e = yumusak((gecen - 0.1 - (si as f32).min(16.0) * 0.045) / 0.7);
                let mut kay = vec2(0.0, (1.0 - e) * 34.0 + esneme);
                if let Some(c) = cikis {
                    kay.x = -36.0 * (c / 0.2).min(1.0).powi(2);
                }
                let i = match self.ui.liste.satirlar[si] {
                    Satir::Baslik(g) => {
                        let t = yaz(ui, GRUPLAR[g].2, &Stil::duz(14.0, grup_renk(g)));
                        let c = grup_renk(g).gamma_multiply(e);
                        ui.painter()
                            .galley_with_override_text_color(pos2(sr.left(), sr.bottom() - 21.0) + kay, t, c);
                        continue;
                    }
                    Satir::Oge(i) => i,
                };
                let o = self.ui.liste.ogeler[i];
                let r = &self.ld[o.p.idx()].rows[o.ri];
                let resp = ui.interact(sr, ui.id().with(("satir", o.p, &r.iid)), Sense::click());
                let on = secili == Some(i);
                if cikis.is_none() && !on && ((resp.hovered() && fare) || resp.gained_focus()) {
                    yeni_sec = Some(i);
                }
                let t = ui.ctx().animate_bool_with_time(resp.id, on, 0.28);
                let t = 1.0 - (1.0 - t).powi(3);
                let girinti = o.derin as f32 * 20.0;
                let grup_basligi = r.tag == 'g';
                let renk = mix(
                    if grup_basligi {
                        theme::SUB
                    } else {
                        Color32::from_rgb(0x7d, 0x7d, 0x82)
                    },
                    Color32::WHITE,
                    t,
                );
                let bilgi = if self.ui.kategori.is_none() {
                    o.p.name().to_string()
                } else if o.grup == 5 || self.ui.kategori == Some(Page::Dev) {
                    crate::api::goster(&r.v1)
                } else {
                    kisa_yol(&r.v2)
                };
                let bilgi = yaz(
                    ui,
                    &uslice(&bilgi, 46),
                    &Stil::duz(if satir_h < 30.0 { 13.0 } else { 14.0 }, theme::SUB),
                );
                let yer = 18.0;
                let bb = if o.derin > 0 { (b * 0.8).max(15.0).round() } else { b };
                let ad = r.text.trim_start_matches(['└', ' ']);
                let st = Stil::baslik(bb, renk);
                let g = sar(ui, ad, &st, (sr.width() - girinti - yer).max(60.0), 1);
                let pos = pos2(sr.left() + girinti + 18.0 * t, sr.center().y - g.size().y / 2.0) + kay;
                let gx = g.size().x;
                let gy = taban(&g);
                if on {
                    self.ui.sec_yer = Some((pos, bb));
                }
                let ucuyor = on && self.ui.uc(ui, "satir", pos, ad, &st);
                if !(ucuyor || cikis.is_some() && on) {
                    ui.painter()
                        .galley_with_override_text_color(pos, g, renk.gamma_multiply(e));
                }
                // uzun adda bilgi halkanın üstüne taşacaksa hiç yazılmaz
                let sigar = pos.x + gx + 18.0 + bilgi.size().x < ui.ctx().screen_rect().width() * 0.52;
                if t > 0.0 && cikis.is_none() && sigar {
                    let y = pos.y + gy - taban(&bilgi);
                    ui.painter().galley_with_override_text_color(
                        pos2(pos.x + gx + 18.0 - (1.0 - t) * 10.0, y),
                        bilgi,
                        theme::SUB.gamma_multiply(t * e),
                    );
                }
                if resp.clicked() {
                    ac = Some(i);
                }
                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                if resp.secondary_clicked() {
                    yeni_sec = Some(i);
                }
                let (yol, incelenir) = (r.v2.clone(), self.inspect_path(o.p, &r.iid).is_some());
                resp.context_menu(|ui| {
                    ui.set_min_width(200.0);
                    ui.spacing_mut().item_spacing.y = 1.0;
                    let mut d = |m: &str| satir_dugme(ui, m, "", theme::SUB, 0.0, false).clicked();
                    let secenekler = [
                        ("Yolu kopyala", true),
                        ("Kanıtı kopyala", true),
                        ("Klasörünü aç", yol.contains(":\\")),
                        ("Kodu incele", incelenir),
                    ];
                    let mut tik = false;
                    for (is, (m, var)) in secenekler.into_iter().enumerate() {
                        if var && d(m) {
                            sag_is = Some((is, i));
                            tik = true;
                        }
                    }
                    if tik {
                        ui.close_menu();
                    }
                });
            }
        });
        self.ui.kayan = kayan(cikti.state.offset.y, cikti.content_size.y, cikti.inner_rect);
        kenar_soldur(ui, k.expand2(vec2(4.0, 0.0)), self.ui.kayan);
        if let Some(i) = yeni_sec {
            self.sec(i);
        }
        if let Some((is, i)) = sag_is {
            self.sec(i);
            let ctx = ui.ctx().clone();
            match is {
                0 => {
                    if let Some(y) = self.secili_satir().map(|r| r.v2.clone()) {
                        self.copy_text(&ctx, &y);
                    }
                }
                1 => self.kaniti_kopyala(&ctx),
                2 => self.secili_klasor(),
                _ => self.kodu_incele(&ctx),
            }
        } else if let Some(i) = ac {
            if secili != Some(i) {
                self.sec(i);
            }
            self.dosya_ac();
        }
    }

    /// Halkanın ortasındaki yazı: seçili bulgunun sebebi.
    fn mercek(&mut self, ui: &Ui, tum: Rect, sol_sinir: f32) {
        let o = pos2(tum.left() + tum.width() * 0.7604, tum.center().y);
        let en = (tum.height() * 0.34).min(tum.width() * 0.24);
        if o.x - en / 2.0 < sol_sinir - 60.0 && tum.width() < 700.0 {
            return;
        }
        let t = self.ui.gecen(self.ui.neden_bas);
        if self.ui.secili.is_none() {
            let temiz = self
                .ui
                .kategori
                .is_some_and(|p| matches!(self.status_of(p), St::Clean) && self.ui.ara.is_empty());
            if temiz {
                let s = Stil::baslik(boy(tum.height() * 0.06, 34.0, 60.0), theme::TEXT);
                let g = yaz(ui, "Temiz", &s);
                let p = o - g.size() / 2.0;
                belir(
                    ui.painter(),
                    p,
                    &g,
                    theme::TEXT,
                    self.ui.gecen(self.ui.liste_bas),
                    0.022,
                    false,
                );
            }
            return;
        }
        let m = &self.ui.neden;
        let tam = en * 1.06;
        // üstte bulunan şeyin adı, altında diğer bulgular alt alta; açıklamanın tamamı dosyada
        let mut b = boy(tum.height() * if m.uzun { 0.026 } else { 0.05 }, 18.0, 52.0);
        let olc = yaz(ui, &m.bas, &Stil::egik(b, theme::TEXT)).size().x;
        if !m.uzun && olc > tam {
            b = ((b * tam / olc / 2.0).floor() * 2.0).max(20.0);
        }
        let bas = sar_ortala(
            ui,
            &m.bas,
            &Stil::egik(b, theme::TEXT).satir(1.16),
            tam,
            if m.uzun { 5 } else { 2 },
        );
        let sb = boy(tum.height() * 0.0175, 14.0, 18.0);
        let mut satirlar: Vec<(std::sync::Arc<egui::Galley>, Color32, f32)> = m
            .diger
            .iter()
            .map(|d| (sar_ortala(ui, d, &Stil::duz(sb, theme::TEXT), tam, 1), theme::TEXT, 7.0))
            .collect();
        if m.fazla > 0 {
            let f = format!("ve {} bulgu daha", m.fazla);
            satirlar.push((sar_ortala(ui, &f, &Stil::duz(sb, theme::SUB), tam, 1), theme::SUB, 7.0));
        }
        if !m.alt.is_empty() {
            let st = Stil {
                font: theme::it(13.0),
                ..Stil::duz(13.0, theme::SUB)
            };
            satirlar.push((sar_ortala(ui, &m.alt, &st, en, 1), theme::SUB, 18.0));
        }
        let yuk: f32 = bas.size().y + satirlar.iter().map(|s| s.0.size().y + s.2).sum::<f32>();
        let mut y = o.y - yuk / 2.0;
        belir(ui.painter(), pos2(o.x, y), &bas, theme::TEXT, t, 0.03, true);
        y += bas.size().y;
        for (i, (g, c, bosluk)) in satirlar.into_iter().enumerate() {
            y += bosluk + if i == 0 { 5.0 } else { 0.0 };
            let e = yumusak((t - 0.12 - i as f32 * 0.06) / 0.55);
            let h = g.size().y;
            ui.painter()
                .galley_with_override_text_color(pos2(o.x, y + (1.0 - e) * 10.0), g, c.gamma_multiply(e));
            y += h;
        }
    }

    // ------------------------------------------------------------------ dosya

    fn dosya_yukle(&mut self, ctx: &egui::Context, p: Page, iid: &str, harfli: bool, kayma: f32) {
        let Some(r) = self.ld[p.idx()].satir(iid).cloned() else {
            return;
        };
        let satirlar = self.detail_lines(p, iid).unwrap_or_default();
        let a = ayir(&satirlar);
        let hedef = self.inspect_target(p, iid);
        let kod_bekle = hedef.clone().filter(|_| !a.bulgular.is_empty()).map(|(yol, res)| {
            let (tx, rx) = std::sync::mpsc::channel();
            let ctx = ctx.clone();
            crate::scans::spawn16(move || {
                let mut butce = 8_000;
                let k = crate::scans::guard_ui(|| js_core::htmlrep::kod_raporu(&yol, res.as_ref(), &mut butce));
                let _ = tx.send(k.unwrap_or_default());
                ctx.request_repaint();
            });
            rx
        });
        let mut neden = a.neden();
        if neden.is_empty() {
            neden = crate::api::goster(&r.v1);
        }
        self.ui.dosya = Some(Dosya {
            neden,
            p,
            ad: r.text.trim_start_matches(['└', ' ']).to_string(),
            tag: r.tag,
            yol: r.v2,
            zamanlar: a.zamanlar(),
            alinti: a.bulgular.iter().map(|_| None).collect(),
            a,
            satirlar,
            incelenir: hedef.is_some(),
            bas: self.ui.simdi,
            harfli,
            kod_bekle,
            alinti_bas: 0.0,
            gorundu: Vec::new(),
            ham_acik: false,
            basa_don: true,
            kayma,
        });
        self.ui.canlan(2.5);
    }

    pub fn dosya_ac(&mut self) {
        let Some((p, iid)) = self.ui.secili.clone() else { return };
        if self.ui.ekran != Ekran::Dizin {
            return;
        }
        let ctx = self.tx.ctx();
        self.dosya_yukle(&ctx, p, &iid, false, 0.0);
        if let Some((pos, b)) = self.ui.sec_yer {
            self.ui.ucus = Some(Ucus {
                kim: "baslik",
                pos,
                boy: b,
                renk: Color32::WHITE,
                bas: self.ui.simdi,
            });
        }
        let s = self.ui.simdi;
        self.ui.dizin_cikis = s;
        self.ui.ekran = Ekran::Dosya;
        self.ui.giris = s;
        self.ui.kat_acik = false;
        self.ui.halka.hizlan(s);
        self.ui.canlan(2.5);
    }

    pub fn dosya_kapa(&mut self) {
        let s = self.ui.simdi;
        self.ui.ekran = Ekran::Dizin;
        self.ui.giris = s;
        self.ui.liste_bas = s - 0.05;
        self.ui.kaydir = true;
        self.ui.dosya = None;
        self.ui.gecis = None;
        self.ui.halka.hizlan(s);
        // uçuşun başlangıcı dosya ekranında çizilirken kaydedildi
        if let Some((pos, b)) = self.ui.sec_yer.take() {
            self.ui.ucus = Some(Ucus {
                kim: "satir",
                pos,
                boy: b,
                renk: theme::TEXT,
                bas: s,
            });
        }
        self.secimi_duzelt(true);
        self.ui.canlan(2.0);
    }

    /// Önceki / sonraki bulguya geçer.
    pub fn gec(&mut self, y: i32) {
        if self.ui.gecis.is_some() || self.ui.ekran != Ekran::Dosya {
            return;
        }
        let Some((i, n)) = self.sira() else { return };
        let h = i as i32 + y;
        if h < 0 || h >= n as i32 {
            return;
        }
        let o = self.ui.liste.ogeler[h as usize];
        let iid = self.satir(&o).iid.clone();
        self.ui.gecis = Some((o.p, iid, y as f32, self.ui.simdi));
        self.ui.canlan(1.5);
    }

    pub fn kodu_incele(&mut self, ctx: &egui::Context) {
        let Some((p, iid)) = self.ui.secili.clone() else { return };
        if self.ui.insp_bekle.is_some() {
            return;
        }
        let Some((yol, res)) = self.inspect_target(p, &iid) else {
            self.set_foot("Dosya artık yerinde değil.", 'y');
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = ctx.clone();
        crate::scans::spawn16(move || {
            if let Some(w) = crate::scans::guard_ui(|| crate::inspect_ui::InspectWin::new(&yol, res.as_ref())) {
                let _ = tx.send(w);
            }
            ctx.request_repaint();
        });
        self.ui.insp_bekle = Some(rx);
    }

    pub fn dosya(&mut self, ui: &mut Ui, r: Rect, tum: Rect) {
        let ctx = ui.ctx().clone();
        let simdi = self.ui.simdi;
        let cikis = (simdi - self.ui.dizin_cikis) as f32;
        if cikis < 0.2 && !self.ui.halka.sakin {
            ui.scope_builder(egui::UiBuilder::new().max_rect(r), |ui| {
                self.dizin(ui, r, tum, Some(cikis))
            });
        }
        // bulgular arası geçiş: eskisi çekilir, yenisi ters yönden gelir
        let mut cikma = (0.0, 1.0);
        if let Some((p, iid, y, bas)) = self.ui.gecis.clone() {
            let t = self.ui.gecen(bas) / 0.17;
            if t >= 1.0 {
                self.ui.gecis = None;
                if let Some(o) = self
                    .ui
                    .liste
                    .ogeler
                    .iter()
                    .find(|o| o.p == p && self.satir(o).iid == iid)
                {
                    let renk = Renk::etiketten(GRUPLAR[o.grup].0);
                    let yer = pos2(tum.right(), tum.height() * if y > 0.0 { 0.7 } else { 0.3 });
                    self.ui.halka.renklendir(renk, yer);
                }
                self.ld[p.idx()].selected = iid.clone();
                self.ui.secili = Some((p, iid.clone()));
                self.dosya_yukle(&ctx, p, &iid, true, y);
                self.ui.halka.hizlan(simdi);
            } else {
                cikma = (-46.0 * y * t * t, 1.0 - t);
            }
        }
        let Some(mut d) = self.ui.dosya.take() else {
            self.ui.ekran = Ekran::Dizin;
            return;
        };
        if let Some(k) = d.kod_bekle.as_ref().and_then(|k| k.try_recv().ok()) {
            d.kod_bekle = None;
            d.alinti = d.a.bulgular.iter().map(|b| alinti_bul(&k, &b.ad)).collect();
            d.alinti_bas = simdi;
            self.ui.canlan(2.0);
        }
        let sol = r.left() + r.width() * 0.08;
        let e = if d.kayma != 0.0 {
            self.ui.gir(d.bas, 0.0, 0.52)
        } else {
            1.0
        };
        let kay = cikma.0 + d.kayma * 46.0 * (1.0 - e) + self.ui.kayma.esneme();
        let k = Rect::from_min_max(pos2(sol, r.top() + 72.0), r.right_bottom());
        let mut c = ui.new_child(egui::UiBuilder::new().max_rect(k));
        c.set_clip_rect(k.expand2(vec2(24.0, 0.0)).intersect(ui.clip_rect()));
        c.multiply_opacity(cikma.1 * e);
        let ustunde = ui.rect_contains_pointer(k);
        let mut is = None;
        c.with_visual_transform(egui::emath::TSTransform::from_translation(vec2(0.0, kay)), |ui| {
            let mut sa = egui::ScrollArea::vertical()
                .id_salt("dosya")
                .auto_shrink([false, false]);
            if std::mem::take(&mut d.basa_don) {
                sa = sa.vertical_scroll_offset(0.0);
            } else if let Some(y) = self.ui.kayma.alan(self.ui.kayan.0, self.ui.kayan.1, ustunde) {
                sa = sa.vertical_scroll_offset(y);
            }
            let cikti = sa.show(ui, |ui| is = self.dosya_icerik(ui, &mut d, r));
            self.ui.kayan = kayan(cikti.state.offset.y, cikti.content_size.y, cikti.inner_rect);
        });
        kenar_soldur(
            ui,
            Rect::from_min_max(
                pos2(k.left() - 20.0, k.top()),
                pos2(k.left() + k.width() * 0.74, k.bottom()),
            ),
            self.ui.kayan,
        );
        // geri düğmesi
        let e = self.ui.gir(self.ui.giris, 0.05, 0.4);
        let gk = Rect::from_min_size(pos2(sol, r.top() + 15.0), vec2(150.0, 30.0));
        let resp = alan(ui, gk, "geri");
        let t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.2);
        let renk = mix(theme::SUB, theme::TEXT, t).gamma_multiply(e);
        let ox = pos2(sol + 2.0 - 4.0 * t + (1.0 - e) * 12.0, gk.center().y);
        for v in [
            vec![ox, ox + vec2(11.0, 0.0)],
            vec![ox + vec2(4.5, -4.5), ox, ox + vec2(4.5, 4.5)],
        ] {
            ui.painter().add(egui::Shape::line(v, Stroke::new(1.7_f32, renk)));
        }
        let ad = self.ui.kategori.map_or("Bütün bulgular", Page::name);
        let g = yaz(ui, ad, &Stil::duz(15.0, theme::SUB));
        ui.painter().galley_with_override_text_color(
            pos2(sol + 26.0 + (1.0 - e) * 12.0, gk.center().y - g.size().y / 2.0),
            g,
            renk,
        );
        self.ui.dosya = Some(d);
        match is {
            Some(DosyaIs::Incele) => self.kodu_incele(&ctx),
            Some(DosyaIs::Sonraki) => self.gec(1),
            None if resp.clicked() => self.dosya_kapa(),
            None => {}
        }
    }

    fn dosya_icerik(&mut self, ui: &mut Ui, d: &mut Dosya, r: Rect) -> Option<DosyaIs> {
        let mut is = None;
        let t0 = d.bas;
        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
        let g = grup(d.tag);
        let renk = grup_renk(g);
        ui.add_space(12.0);
        let e = self.ui.gir(t0, 0.28, 0.5);
        let karar = GRUPLAR[g].2;
        ui.add(Label::new(RichText::new(karar).size(16.0).color(renk.gamma_multiply(e))).selectable(false));
        // başlık: uzun adlarda küçülür
        let en = r.width() * 0.66;
        let mut b = boy(r.width() * 0.06, 38.0, 88.0);
        let olc = yaz(ui, &d.ad, &Stil::baslik(b, theme::TEXT)).size().x;
        if olc > en {
            b = ((b * en / olc / 2.0).floor() * 2.0).max(30.0);
        }
        let mut st = Stil::baslik(b, theme::TEXT).satir(1.12);
        let mut gl = sar(ui, &d.ad, &st, en, 4);
        // ölçü yuvarlamadan dolayı kıl payı taşabilir
        while gl.rows.len() > 1 && b > 30.0 {
            b -= 2.0;
            st = Stil::baslik(b, theme::TEXT).satir(1.12);
            gl = sar(ui, &d.ad, &st, en, 4);
        }
        let (br, _) = ui.allocate_exact_size(gl.size(), Sense::hover());
        self.ui.sec_yer = ui
            .clip_rect()
            .contains(br.left_top() + vec2(0.0, 8.0))
            .then_some((br.min, b));
        if gl.rows.len() > 1 && self.ui.ucus.as_ref().is_some_and(|u| u.kim == "baslik") {
            self.ui.ucus = None;
            d.harfli = true;
        }
        if !self.ui.uc(ui, "baslik", br.min, &d.ad, &st) {
            let t = if d.harfli { self.ui.gecen(t0) } else { 999.0 };
            belir(ui.painter(), br.min, &gl, theme::TEXT, t, 0.022, false);
        }
        ui.add_space((r.height() * 0.05).max(20.0));
        let genis = r.width() > 1280.0;
        let en_ana = if genis { 600.0 } else { (r.width() * 0.60).min(600.0) };
        let ust = ui.cursor().min;
        let mut ana = ui.new_child(
            egui::UiBuilder::new()
                .id_salt("ana")
                .max_rect(Rect::from_min_size(ust, vec2(en_ana, f32::INFINITY))),
        );
        if let Some(x) = self.dosya_ana(&mut ana, d, renk) {
            is = Some(x);
        }
        let mut alt = ana.min_rect().bottom();
        let yan = if genis {
            Rect::from_min_size(ust + vec2(en_ana + 72.0, 0.0), vec2(250.0, f32::INFINITY))
        } else {
            Rect::from_min_size(pos2(ust.x, alt + 32.0), vec2(460.0_f32.min(en_ana), f32::INFINITY))
        };
        let mut y = ui.new_child(egui::UiBuilder::new().id_salt("yan").max_rect(yan));
        let e = self.ui.gir(t0, 0.42, 0.8);
        y.multiply_opacity(e);
        y.with_visual_transform(
            egui::emath::TSTransform::from_translation(vec2(0.0, (1.0 - e) * 10.0)),
            |ui| dosya_yan(ui, d, renk),
        );
        alt = alt.max(y.min_rect().bottom());
        ui.allocate_rect(Rect::from_min_max(ust, pos2(ust.x + en, alt)), Sense::hover());
        // sıradaki bulgu
        let son = self
            .sira()
            .and_then(|(i, _)| self.ui.liste.ogeler.get(i + 1).copied())
            .map(|o| self.satir(&o).text.trim_start_matches(['└', ' ']).to_string());
        if let Some(ad) = son {
            ui.add_space(48.0);
            let g1 = yaz(ui, "Sıradaki bulgu", &Stil::duz(14.0, theme::SUB));
            let sb = Stil::baslik(boy(r.width() * 0.034, 26.0, 46.0), Color32::from_rgb(0x7d, 0x7d, 0x82));
            let g2 = sar(ui, &ad, &sb, en, 1);
            let (k, _) =
                ui.allocate_exact_size(vec2(g2.size().x.max(120.0) + 14.0, 20.0 + g2.size().y), Sense::hover());
            let resp = alan(ui, k, "sirada");
            let t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.25);
            ui.painter().galley(k.min, g1, theme::SUB);
            ui.painter().galley_with_override_text_color(
                k.min + vec2(14.0 * t, 20.0),
                g2,
                mix(sb.renk, Color32::WHITE, t),
            );
            if resp.clicked() {
                is = Some(DosyaIs::Sonraki);
            }
        }
        ui.add_space(60.0);
        is
    }

    fn dosya_ana(&mut self, ui: &mut Ui, d: &mut Dosya, renk: Color32) -> Option<DosyaIs> {
        let mut is = None;
        let t0 = d.bas;
        let n = d.a.bulgular.len();
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        if n == 0 {
            let e = self.ui.gir(t0, 0.29, 0.8);
            let neden = d.neden.clone();
            self.soluk_akis(ui, e, |ui| {
                metin(ui, &neden, 28.0, theme::TEXT, true);
                ui.add_space(14.0);
                // bulgu başlığı olmayan kayıtlarda (tarayıcı, journal, süreç) kalan bilginin tamamı burada
                for l in d.a.ham.iter().take(40).filter(|l| l.trim() != neden) {
                    satir_metni(ui, l);
                }
                if d.a.ham.len() > 40 {
                    metin(
                        ui,
                        &format!("{} satır daha var, tamamı aşağıda.", d.a.ham.len() - 40),
                        14.0,
                        theme::SUB,
                        false,
                    );
                }
            });
            ui.add_space(24.0);
        }
        for (i, b) in d.a.bulgular.iter().enumerate() {
            let e = self.ui.gir(t0, 0.2 + (i + 1).min(6) as f32 * 0.09, 0.8);
            let c = if b.renk == theme::INFO { renk } else { b.renk };
            let al = d.alinti.get(i).and_then(Option::as_ref);
            // aşağıdaki bulgular ekrana girince belirir ve işaretli satırları o an boyanır
            if d.gorundu.len() <= i {
                let gorunur = ui.cursor().top() < ui.clip_rect().bottom() - 24.0;
                if gorunur && d.gorundu.len() == i {
                    d.gorundu.push(self.ui.simdi);
                    self.ui.canlan(2.4);
                }
            }
            let g0 = d.gorundu.get(i).copied();
            let e = g0.map_or(0.0, |g| e.min(self.ui.gir(g, 0.04, 0.75)));
            let at = g0.map_or(0.0, |g| self.ui.gecen(d.alinti_bas.max(g)));
            let incelenir = d.incelenir && i == 0;
            let bekliyor = self.ui.insp_bekle.is_some();
            let okunuyor = d.kod_bekle.is_some() && i == 0;
            let tik = self.soluk_akis(ui, e, |ui| bulgu(ui, b, c, al, at, incelenir, bekliyor, okunuyor));
            if tik {
                is = Some(DosyaIs::Incele);
            }
            ui.add_space(56.0);
        }
        let e = self.ui.gir(t0, 0.5, 0.8);
        self.soluk_akis(ui, e, |ui| {
            if n > 0 {
                for l in d.a.ham.iter().take(12) {
                    satir_metni(ui, l);
                }
                if !d.a.ham.is_empty() {
                    ui.add_space(20.0);
                }
            }
            // elenen eşleşmelerin ve kesinlik denetiminin notları
            for (_, v) in d.a.kv.iter().filter(|(k, _)| k == "Not") {
                metin(ui, v.trim_start_matches("- "), 14.0, theme::SUB, false);
                ui.add_space(8.0);
            }
            if d.a.kv.iter().any(|(k, _)| k == "Not") {
                ui.add_space(16.0);
            }
            if d.incelenir && n == 0 {
                let m = if self.ui.insp_bekle.is_some() {
                    "Kod açılıyor"
                } else {
                    "Kodu incele"
                };
                if altli(ui, m, 14.0, theme::TEXT).clicked() {
                    is = Some(DosyaIs::Incele);
                }
                ui.add_space(18.0);
            }
            let m = if d.ham_acik {
                "Teknik ayrıntıyı gizle"
            } else {
                "Teknik ayrıntının tamamı"
            };
            if altli(ui, m, 14.0, theme::SUB).clicked() {
                d.ham_acik = !d.ham_acik;
            }
            if d.ham_acik {
                ui.add_space(14.0);
                let t = RichText::new(d.satirlar.join("\n"))
                    .monospace()
                    .size(12.5)
                    .line_height(Some(21.0))
                    .color(Color32::from_rgb(0xb4, 0xb4, 0xb9));
                ui.add(Label::new(t).wrap());
            }
        });
        is
    }

    /// Akış içindeki içeriği belirerek ve hafifçe yükselerek çizer.
    fn soluk_akis<R>(&self, ui: &mut Ui, e: f32, f: impl FnOnce(&mut Ui) -> R) -> R {
        ui.scope(|ui| {
            ui.multiply_opacity(e);
            let t = egui::emath::TSTransform::from_translation(vec2(0.0, (1.0 - e) * 10.0));
            ui.with_visual_transform(t, f).inner
        })
        .inner
    }
}

fn kayan(y: f32, icerik: f32, ic: Rect) -> (f32, f32) {
    (y, (icerik - ic.height()).max(0.0))
}

/// Kayan alanın üstünde ve altında yazı kesilmez, zemine karışarak kaybolur.
fn kenar_soldur(ui: &Ui, k: Rect, (y, en_cok): (f32, f32)) {
    let (u, a) = ((y / 40.0).clamp(0.0, 1.0), ((en_cok - y) / 40.0).clamp(0.0, 1.0));
    if u > 0.0 {
        perde(ui, k.left(), k.right(), &[(k.top(), u), (k.top() + 30.0, 0.0)], 120.0);
    }
    if a > 0.0 {
        perde(
            ui,
            k.left(),
            k.right(),
            &[(k.bottom() - 54.0, 0.0), (k.bottom(), a)],
            120.0,
        );
    }
}

enum DosyaIs {
    Incele,
    Sonraki,
}

/// Yolun okunur kısa hâli: son klasör ve dosya.
pub fn kisa_yol(p: &str) -> String {
    let yol = p.contains(":\\") || p.starts_with("\\\\") || p.starts_with('/');
    if !yol {
        return p.to_string();
    }
    let ana = p.split(" !/ ").next().unwrap_or(p);
    let v: Vec<&str> = ana.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    match v.as_slice() {
        [.., a, b, _] if v.len() > 3 => format!("…\\{a}\\{b}"),
        _ => p.to_string(),
    }
}

fn metin(ui: &mut Ui, s: &str, b: f32, c: Color32, baslik: bool) {
    let mut t = RichText::new(s).size(b).color(c);
    if baslik {
        t = t
            .font(theme::sb(b))
            .extra_letter_spacing(-0.02 * b)
            .line_height(Some(b * 1.24));
    } else {
        t = t.line_height(Some(b * 1.5));
    }
    ui.add(Label::new(t).wrap());
}

/// Ayrıştırılmamış satır; girintisi ve karar rengi korunur.
fn satir_metni(ui: &mut Ui, l: &str) {
    let gir = l.len() - l.trim_start().len();
    let t = l.trim();
    let c = if t.starts_with('[') || t.starts_with(">>") {
        verdict_col(t)
    } else {
        theme::SUB
    };
    let c = if c == theme::INFO { theme::SUB } else { c };
    ui.horizontal_top(|ui| {
        ui.add_space((gir as f32 * 3.0).min(48.0));
        metin(ui, t, 14.0, c, false);
    });
}

fn altli(ui: &mut Ui, m: &str, b: f32, c: Color32) -> egui::Response {
    let s = Stil::duz(b, c);
    let g = yaz(ui, m, &s);
    let (r, _) = ui.allocate_exact_size(g.size() + vec2(0.0, 3.0), Sense::hover());
    baglanti(ui, r.min, m, &s, Color32::WHITE, true, m)
}

#[allow(clippy::too_many_arguments)]
fn bulgu(
    ui: &mut Ui,
    b: &Bulgu,
    c: Color32,
    al: Option<&Alinti>,
    at: f32,
    incelenir: bool,
    bekliyor: bool,
    okunuyor: bool,
) -> bool {
    let bas = if b.kisaca.is_empty() { &b.ad } else { &b.kisaca };
    metin(ui, bas, 28.0, theme::TEXT, true);
    ui.add_space(10.0);
    let mut job = egui::text::LayoutJob::default();
    let f = |c| egui::TextFormat {
        font_id: FontId::proportional(16.0),
        line_height: Some(24.5),
        color: c,
        ..Default::default()
    };
    if !b.kisaca.is_empty() && !b.kisaca.contains(&b.ad) {
        job.append(&format!("{}. ", b.ad.trim_end_matches('.')), 0.0, f(c));
    }
    job.append(&b.ne, 0.0, f(Color32::from_rgb(0xc9, 0xc9, 0xcd)));
    if !job.is_empty() {
        ui.add(Label::new(job).wrap());
    }
    let mut notlar: HashSet<&str> = HashSet::new();
    if let Some(a) = al {
        ui.add_space(20.0);
        for (i, (kod, not, im)) in a.satirlar.iter().enumerate() {
            let e = yumusak((at - i as f32 * 0.045) / 0.5);
            let yer = ui.painter().add(egui::Shape::Noop);
            // kutu harflerin gerçek yerine göre çizilir: satır yüksekliğinin boşluğu harflerin altında kalıyor
            let (mut tepe, mut dip) = (0.0, 0.0);
            ui.scope(|ui| {
                ui.multiply_opacity(e);
                let kc = if *im {
                    ui.add_space(6.0);
                    Color32::WHITE
                } else {
                    Color32::from_rgb(0x85, 0x85, 0x8a)
                };
                let t = RichText::new(kod)
                    .monospace()
                    .size(14.0)
                    .line_height(Some(25.0))
                    .color(kc);
                let (yk, g, resp) = Label::new(t).wrap().layout_in_ui(ui);
                let tb = taban(&g);
                tepe = yk.y + tb - 10.0;
                dip = yk.y + g.size().y - 25.0 + tb;
                egui::text_selection::LabelSelectionState::label_text_selection(ui, &resp, yk, g, kc, Stroke::NONE);
                if !not.is_empty() {
                    notlar.insert(not.as_str());
                    ui.horizontal_top(|ui| {
                        let g = kod.len() - kod.trim_start().len();
                        ui.add_space((g as f32 * 7.7).min(120.0));
                        let c = Color32::from_rgb(0xe8, 0xe0, 0xe0);
                        let t = RichText::new(not).size(14.0).line_height(Some(21.0)).color(c);
                        let (yk, g, resp) = Label::new(t).wrap().layout_in_ui(ui);
                        dip = yk.y + g.size().y - 21.0 + taban(&g);
                        egui::text_selection::LabelSelectionState::label_text_selection(
                            ui,
                            &resp,
                            yk,
                            g,
                            c,
                            Stroke::NONE,
                        );
                    });
                }
                if *im {
                    ui.add_space(if not.is_empty() { 6.0 } else { 11.0 });
                }
            });
            if *im {
                // boya soldan sağa sürülür
                let t = ((at - 0.35 - i as f32 * 0.13) / 0.8).clamp(0.0, 1.0);
                let t = t * t * (3.0 - 2.0 * t);
                let mut r = Rect::from_min_max(
                    pos2(ui.max_rect().left() - 16.0, tepe - 9.0),
                    pos2(ui.max_rect().right(), dip + 9.0),
                );
                r.set_width(r.width() * t);
                ui.painter()
                    .set(yer, egui::Shape::rect_filled(r, 0.0, mix(theme::BG, c, 0.30)));
            }
        }
    } else if okunuyor {
        ui.add_space(14.0);
        metin(ui, "Kod okunuyor", 14.0, theme::MUTED, false);
    }
    let kanit: Vec<_> = b
        .kanit
        .iter()
        .filter(|k| k.not.is_empty() || !notlar.contains(k.not.as_str()))
        .collect();
    if !kanit.is_empty() {
        ui.add_space(14.0);
    }
    for k in kanit {
        ui.add_space(6.0);
        let t = RichText::new(&k.metin)
            .monospace()
            .size(14.0)
            .line_height(Some(22.0))
            .color(Color32::WHITE);
        ui.add(Label::new(t).wrap()).on_hover_text(&k.tur);
        if !k.not.is_empty() {
            metin(ui, &k.not, 14.0, theme::SUB, false);
        }
    }
    for x in &b.diger {
        ui.add_space(4.0);
        metin(ui, x, 14.0, theme::SUB, false);
    }
    for (yer, rol) in &b.yerler {
        ui.add_space(14.0);
        let m = if rol.is_empty() {
            yer.clone()
        } else {
            format!("{yer}. {}.", rol.trim_end_matches('.'))
        };
        metin(ui, &m, 14.0, theme::SUB, false);
    }
    let mut tik = false;
    if incelenir {
        ui.add_space(8.0);
        let m = if bekliyor {
            "Kod açılıyor"
        } else {
            "Bütün sınıfları aç"
        };
        tik = altli(ui, m, 14.0, theme::TEXT).clicked() && !bekliyor;
    }
    tik
}

/// Yan sütun: zaman çizgisi ve dosya bilgisi.
fn dosya_yan(ui: &mut Ui, d: &Dosya, renk: Color32) {
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    if !d.zamanlar.is_empty() {
        metin(ui, "Ne oldu", 15.0, theme::TEXT, true);
        ui.add_space(8.0);
        for (i, (z, m)) in d.zamanlar.iter().enumerate() {
            metin(ui, z, 13.0, theme::SUB, false);
            let c = if i + 1 == d.zamanlar.len() { renk } else { theme::TEXT };
            metin(ui, m, 14.0, c, false);
            ui.add_space(10.0);
        }
        ui.add_space(26.0);
    }
    metin(ui, "Dosya", 15.0, theme::TEXT, true);
    ui.add_space(8.0);
    let mut kv = |k: &str, v: &str| {
        metin(ui, k, 13.0, theme::SUB, false);
        let mut j = egui::text::LayoutJob::single_section(
            v.to_string(),
            egui::TextFormat {
                font_id: FontId::proportional(14.0),
                line_height: Some(20.5),
                color: theme::TEXT,
                ..Default::default()
            },
        );
        j.wrap.break_anywhere = !v.contains(' ') || v.contains(":\\");
        j.wrap.max_width = ui.available_width();
        let g = ui.fonts(|f| f.layout_job(j));
        ui.add(Label::new(g));
        ui.add_space(10.0);
    };
    let neden = d.neden.clone();
    let mut yol_var = false;
    for (k, v) in &d.a.kv {
        if *v == neden || k == "Not" {
            continue;
        }
        yol_var |= d.yol.is_empty() || v.contains(&basename(&d.yol));
        kv(k, v);
    }
    if !yol_var && !d.yol.is_empty() {
        kv("Yer", &d.yol);
    }
    kv("Kategori", d.p.name());
}
