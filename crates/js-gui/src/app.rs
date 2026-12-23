use crate::api::{self, utail};
use crate::model::{ListDetail, PAGES};
use crate::scans::{Msg, Tx};
use crate::theme;
use crate::widgets;
use egui::{Align, Layout, RichText};
use js_core::browser::BrowserScan;
use js_core::client::ClientResult;
use js_core::devices::DeviceResult;
use js_core::disk::DiskResult;
use js_core::dllscan::DllScanResult;
use js_core::envscan::EnvScan;
use js_core::events::EventResult;
use js_core::jar::ScanResult;
use js_core::journal::JournalScan;
use js_core::logs::LogScan;
use js_core::prefetch::PrefetchResult;
use js_core::util::StopFlag;
use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
pub enum CItem {
    Info,
    Proc(usize),
    Finding(usize, usize),
    Jar(usize, usize),
    Other(usize),
    Inj(usize),
}

#[derive(Clone, Copy, Debug)]
pub enum DItem {
    Group(u8),
    Bt(usize),
    Usb(usize),
    BtRun(usize),
    BtFile(usize),
}

#[derive(Clone, Copy, Default)]
pub struct DiskUi {
    pub files: i64,
    pub done: i64,
    pub est_total: i64,
    pub eta_secs: f64,
    pub flagged: i64,
    pub archives: i64,
}

pub struct App {
    /// "Kodu incele" penceresi (açıksa).
    pub insp: Option<crate::inspect_ui::InspectWin>,
    pub tx: Tx,
    pub rx: Receiver<Msg>,
    pub is_admin: bool,
    pub show_about: bool,
    pub icon_big: Option<egui::TextureHandle>,
    pub gh_tex: Option<egui::TextureHandle>,
    pub confirm_clear: bool,
    pub learn_n: usize,

    pub ui: crate::arayuz::Arayuz,
    pub ld: Vec<ListDetail>,
    pub sum_lines: Vec<String>,
    pub evt_lines: Vec<String>,
    pub nav_state: Vec<String>,
    pub nav_tag: Vec<char>,

    pub status_title: (String, char),
    pub status_desc: (String, char),
    pub foot: (String, char),
    pub prog: f32,
    pub counts: BTreeMap<String, BTreeMap<char, i32>>,
    pub cnt_vals: [String; 5],
    pub verdict: Option<String>,
    pub mods_dir: String,
    pub disk_mod: js_core::disk::DiskMode,
    pub lbl_disk: (String, char),
    pub lbl_dll: (String, char),
    pub lbl_str: (String, char),
    pub lbl_brow: (String, char),
    pub lbl_jrnl: (String, char),
    pub lbl_env: (String, char),

    pub has_mod: bool,
    pub mod_err: String,
    pub mod_dirs: Vec<String>,
    pub jar_results: Vec<ScanResult>,
    pub order: Vec<usize>,
    pub event_result: EventResult,
    pub prefetch: PrefetchResult,
    pub has_prefetch: bool,
    pub logs: LogScan,
    pub has_logs: bool,
    pub dev: DeviceResult,
    pub has_dev: bool,
    pub client: ClientResult,
    pub has_client: bool,
    pub disk: DiskResult,
    pub has_disk: bool,
    pub disk_live: Vec<ScanResult>,
    pub disk_seen: std::collections::HashSet<String>,
    pub disk_ui: DiskUi,
    pub disk_t0: Option<Instant>,
    pub dll: DllScanResult,
    pub has_dll: bool,
    pub browser: BrowserScan,
    pub has_browser: bool,
    pub journal: JournalScan,
    pub has_journal: bool,
    pub env: EnvScan,
    pub has_env: bool,
    pub full_report: String,
    pub disk_full_report: String,
    pub c_items: HashMap<String, CItem>,
    pub d_items: HashMap<String, DItem>,
    pub dev_head: Vec<String>,

    pub mod_running: bool,
    pub log_running: bool,
    pub dev_running: bool,
    pub evt_running: bool,
    pub disk_running: bool,
    pub client_running: bool,
    pub dll_running: bool,
    pub brow_running: bool,
    pub jrnl_running: bool,
    pub env_running: bool,
    pub disk_stop: Arc<StopFlag>,
    pub client_stop: Arc<StopFlag>,
    pub app_stop: Arc<StopFlag>,
    pub dll_stop: Arc<StopFlag>,
    pub brow_stop: Arc<StopFlag>,
    pub jrnl_stop: Arc<StopFlag>,
    pub env_stop: Arc<StopFlag>,
    pub shot: crate::shot::Shot,
    kanca: Option<String>,
    kanca_bekle: f64,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::setup(&cc.egui_ctx);
        crate::pencere::kur();
        let (txs, rx) = std::sync::mpsc::channel();
        let md = {
            let base = std::env::var("APPDATA").unwrap_or_else(|_| std::env::var("USERPROFILE").unwrap_or_default());
            format!("{}\\.minecraft\\mods", base)
        };
        let mut app = App {
            tx: Tx::new(txs, cc.egui_ctx.clone()),
            rx,
            is_admin: is_admin(),
            show_about: false,
            icon_big: png_texture(&cc.egui_ctx, "icon_big", include_bytes!("../assets/icon.png"), 96),
            gh_tex: png_texture(&cc.egui_ctx, "github", include_bytes!("../assets/github.png"), 0),
            confirm_clear: false,
            learn_n: 0,
            ui: crate::arayuz::Arayuz::new(cc),
            ld: PAGES.iter().map(|_| ListDetail::default()).collect(),
            sum_lines: Vec::new(),
            evt_lines: Vec::new(),
            nav_state: PAGES.iter().map(|_| String::new()).collect(),
            nav_tag: PAGES.iter().map(|_| 'n').collect(),
            status_title: ("Hazır.".into(), 'x'),
            status_desc: (String::new(), 'n'),
            foot: (String::new(), 'n'),
            prog: 0.0,
            counts: BTreeMap::new(),
            cnt_vals: std::array::from_fn(|_| "0".to_string()),
            verdict: None,
            mods_dir: md,
            disk_mod: js_core::disk::DiskMode::Quick,
            lbl_disk: (String::new(), 'n'),
            lbl_dll: (String::new(), 'n'),
            lbl_str: (String::new(), 'n'),
            lbl_brow: (String::new(), 'n'),
            lbl_jrnl: (String::new(), 'n'),
            lbl_env: (String::new(), 'n'),
            has_mod: false,
            mod_err: String::new(),
            mod_dirs: Vec::new(),
            jar_results: Vec::new(),
            order: Vec::new(),
            event_result: EventResult::default(),
            prefetch: PrefetchResult::default(),
            has_prefetch: false,
            logs: LogScan::default(),
            has_logs: false,
            dev: DeviceResult::default(),
            has_dev: false,
            client: ClientResult::default(),
            has_client: false,
            disk: DiskResult::default(),
            has_disk: false,
            disk_live: Vec::new(),
            insp: None,
            disk_seen: Default::default(),
            disk_ui: DiskUi::default(),
            disk_t0: None,
            dll: DllScanResult::default(),
            has_dll: false,
            browser: BrowserScan::default(),
            has_browser: false,
            journal: JournalScan::default(),
            has_journal: false,
            env: EnvScan::default(),
            has_env: false,
            full_report: String::new(),
            disk_full_report: String::new(),
            c_items: HashMap::new(),
            d_items: HashMap::new(),
            dev_head: Vec::new(),
            mod_running: false,
            log_running: false,
            dev_running: false,
            evt_running: false,
            disk_running: false,
            client_running: false,
            dll_running: false,
            brow_running: false,
            jrnl_running: false,
            env_running: false,
            disk_stop: Arc::new(StopFlag::new()),
            client_stop: Arc::new(StopFlag::new()),
            app_stop: Arc::new(StopFlag::new()),
            dll_stop: Arc::new(StopFlag::new()),
            brow_stop: Arc::new(StopFlag::new()),
            jrnl_stop: Arc::new(StopFlag::new()),
            env_stop: Arc::new(StopFlag::new()),
            shot: crate::shot::Shot::from_env(),
            kanca: std::env::var("JS_GUI_EKRAN").ok(),
            kanca_bekle: 0.0,
        };
        for p in PAGES {
            app.nav_set_now(p, "taranmadı", 'n');
        }
        crate::scans::guard_ui(js_core::learn::learn_load);
        app.learn_refresh();
        app
    }

    pub fn learn_refresh(&mut self) {
        self.learn_n = crate::scans::guard_ui(api::learn_count).unwrap_or(0);
    }

    pub fn set_foot(&mut self, s: impl Into<String>, tag: char) {
        self.foot = (s.into(), tag);
    }

    /// Ban kanıt kanalı için tek mesajlık özet (Discord sınırı için kısa tutulur).
    pub fn evidence_summary(&self) -> String {
        use crate::model::PAGES;
        let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for f in &self.logs.files {
            if let Some(u) = &f.user {
                names.insert(u.clone());
            }
        }
        let mut lines = vec![
            format!(
                "**JournalScanner {} - kanıt özeti** ({})",
                env!("CARGO_PKG_VERSION"),
                js_core::util::fmt_dt(Some(js_core::util::now_epoch()))
            ),
            format!(
                "Minecraft adı: {}",
                if names.is_empty() {
                    "(loglarda bulunamadı)".to_string()
                } else {
                    names.iter().cloned().collect::<Vec<_>>().join(", ")
                }
            ),
        ];
        let (mut nk, mut ny, mut ns) = (0, 0, 0);
        let mut items: Vec<String> = Vec::new();
        for p in PAGES {
            let rows = &self.ld[p.idx()].rows;
            for r in rows.iter().filter(|r| r.parent.is_empty()) {
                match r.tag {
                    'k' => nk += 1,
                    'y' => ny += 1,
                    's' => {
                        ns += 1;
                        continue;
                    }
                    _ => continue,
                }
                let det = self.detail_lines(p, &r.iid);
                let mut it = format!(
                    "- [{}] {}: {}",
                    if r.tag == 'k' {
                        "KESİN HİLE"
                    } else {
                        "YASAKLI İŞLEV"
                    },
                    p.name(),
                    js_core::util::uslice(&r.text, 90)
                );
                if !r.v2.is_empty() {
                    it.push_str(&format!("\n  Konum: {}", js_core::util::uslice(&r.v2, 120)));
                }
                if let Some(d) = det {
                    for x in d
                        .iter()
                        .map(|x| x.trim())
                        .filter(|x| {
                            [
                                "Kanıt",
                                "İçerik",
                                "SHA1",
                                "Silinme",
                                "kaynağı",
                                "Karar",
                                "Sürüm bilgisi",
                            ]
                            .iter()
                            .any(|k| x.contains(k))
                                && x.len() > 12
                        })
                        .take(2)
                    {
                        it.push_str(&format!("\n  {}", js_core::util::uslice(x, 140)));
                    }
                }
                items.push(it);
            }
        }
        lines.push(format!("Sonuç: {} kesin · {} yasaklı · {} şüpheli", nk, ny, ns));
        let mut out = lines.join("\n");
        for it in items {
            if out.len() + it.len() + 60 > 1900 {
                out.push_str("\n- ... (devamı kaydedilen raporda)");
                break;
            }
            out.push('\n');
            out.push_str(&it);
        }
        if nk + ny == 0 {
            out.push_str("\nKESİN / YASAKLI bulgu yok.");
        }
        out
    }

    pub fn copy_text(&mut self, ctx: &egui::Context, s: &str) {
        ctx.copy_text(s.to_string());
        self.set_foot(format!("Panoya kopyalandı: {}", utail(s, 90)), 'x');
    }

    pub fn open_folder(&mut self, p: &str) {
        if p.is_empty() {
            return;
        }
        let outer = p
            .split(" !/ ")
            .next()
            .unwrap_or("")
            .split("  (")
            .next()
            .unwrap_or("")
            .to_string();
        let path = std::path::Path::new(&outer);
        if path.is_file() {
            use std::os::windows::process::CommandExt;
            let _ = std::process::Command::new("explorer.exe")
                .raw_arg(format!("/select,\"{}\"", outer))
                .spawn();
        } else if path.is_dir() {
            let _ = std::process::Command::new("explorer.exe").arg(&outer).spawn();
        } else {
            self.set_foot(
                format!(
                    "Dosya artık yerinde değil (ya da bir dosya yolu değil): {}",
                    utail(&outer, 90)
                ),
                'y',
            );
        }
    }

    pub fn browse(&mut self) {
        if let Some(p) = rfd::FileDialog::new().set_title("Mods klasörünü seç").pick_folder() {
            self.mods_dir = p.to_string_lossy().into_owned();
        }
    }

    pub fn save_report(&mut self) {
        if !self.any_scanned() {
            self.set_foot("Kaydedilecek sonuç yok.", 'x');
            return;
        }
        let ad = format!(
            "journalscanner_rapor_{}.html",
            js_core::util::fmt_local(js_core::util::now_epoch(), "%Y%m%d_%H%M")
        );
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(&ad)
            .add_filter("HTML raporu (*.html)", &["html", "htm"])
            .add_filter("CSV tablosu (*.csv)", &["csv"])
            .add_filter("JSON verisi (*.json)", &["json"])
            .add_filter("Metin (*.txt)", &["txt"])
            .save_file()
        else {
            return;
        };
        self.rapor_yaz(&path);
    }

    fn rapor_yaz(&mut self, path: &std::path::Path) {
        let mut data = self.full_report.clone();
        if !self.disk_full_report.is_empty() {
            data += &format!("\n\n{}", self.disk_full_report);
        }
        if self.has_dll {
            data += "\n\n";
            for l in crate::pages::str_overview_lines(&self.dll) {
                data += &l;
                data += "\n";
            }
            for f in &self.dll.findings {
                if self.is_memory(f) {
                    data += "\n";
                    for l in &f.detail {
                        data += l;
                        data += "\n";
                    }
                }
            }
            if !self.dll.full_log.is_empty() {
                data += &format!("\n\n{}", self.dll.full_log);
            }
        }
        if self.has_browser {
            data += "\n\n";
            for l in js_core::browser::browser_overview_lines(&self.browser) {
                data += &l;
                data += "\n";
            }
            for h in &self.browser.hits {
                if h.tag == 't' {
                    continue; // işaretsiz indirme / site: yalnızca ekranda, rapora yazılmaz
                }
                data += "\n";
                for l in js_core::browser::browser_hit_lines(h) {
                    data += &l;
                    data += "\n";
                }
            }
        }
        if self.has_journal {
            data += "\n\n";
            for l in js_core::journal::journal_overview_lines(&self.journal) {
                data += &l;
                data += "\n";
            }
            for h in &self.journal.hits {
                data += "\n";
                for l in js_core::journal::journal_hit_lines(h) {
                    data += &l;
                    data += "\n";
                }
            }
        }
        if self.has_env {
            data += "\n\n";
            for l in js_core::envscan::env_report_lines(&self.env) {
                data += &l;
                data += "\n";
            }
        }
        let bicim = crate::export::Bicim::uzantidan(path);
        let path = if path.extension().is_none() {
            path.with_extension("html")
        } else {
            path.to_path_buf()
        };
        // ekrandaki kararla aynı: bütün kategorilerin en kötüsü
        let genel_etiket = self.ui.liste.en_kotu();
        let genel_karar = match genel_etiket {
            'k' => "KESIN HILE",
            'y' => "YASAKLI ISLEV",
            's' => "SUPHELI",
            _ => "TEMIZ",
        };
        let n = self.ui.liste.sayi;
        let sayilar = [n[0] + n[1] + n[2] + n[4], n[0], n[1], n[2], n[4]].map(|x| x.to_string());
        let ayrintilar = if bicim == crate::export::Bicim::Html {
            self.rapor_ayrintilari()
        } else {
            Vec::new()
        };
        let rapor = crate::export::Rapor {
            surum: env!("CARGO_PKG_VERSION"),
            tarih: js_core::util::fmt_local(js_core::util::now_epoch(), "%d.%m.%Y %H:%M:%S"),
            genel_karar: Some(js_core::report::goster(genel_karar)),
            genel_etiket,
            sayilar,
            sekmeler: PAGES
                .iter()
                .filter(|p| p.has_list())
                .map(|p| crate::export::Sekme {
                    ad: p.title(),
                    basliklar: p.heads(),
                    satirlar: &self.ld[p.idx()].rows,
                })
                .collect(),
            ayrintilar,
            metin: data,
        };
        let bytes = crate::export::uret(&rapor, bicim);
        let p = path.to_string_lossy().into_owned();
        match std::fs::write(&path, bytes) {
            Ok(()) => self.set_foot(format!("Rapor kaydedildi: {}", p), 'x'),
            Err(_) => self.set_foot(format!("Rapor kaydedilemedi: {}", p), 'k'),
        }
    }

    /// HTML rapor için her işaretli satırın (kesin / yasaklı / şüpheli) ayrıntı metni ve dosya okunabiliyorsa
    /// kod incelemesi. Aynı ayrıntıyı gösteren alt satırlar tek kayıtta birleşir.
    fn rapor_ayrintilari(&self) -> Vec<js_core::htmlrep::Ayrinti> {
        use js_core::htmlrep::{kod_raporu, Ayrinti};
        const AZAMI_KAYIT: usize = 200;
        let mut butce = js_core::htmlrep::KOD_BUTCESI;
        let mut out: Vec<Ayrinti> = Vec::new();
        for p in PAGES.iter().filter(|p| p.has_list()) {
            let mut satir: Vec<&crate::model::TRow> = self.ld[p.idx()]
                .rows
                .iter()
                .filter(|r| matches!(r.tag, 'k' | 'y' | 's'))
                .collect();
            let sira = |t: char| match t {
                'k' => 0,
                'y' => 1,
                _ => 2,
            };
            satir.sort_by_key(|r| sira(r.tag));
            let bas = out.len();
            for r in satir {
                if out.len() >= AZAMI_KAYIT {
                    break;
                }
                let Some(detay) = self.detail_lines(*p, &r.iid) else {
                    continue;
                };
                if let Some(a) = out[bas..].iter_mut().find(|a| a.detay == detay) {
                    a.ek_iid.push(r.iid.clone());
                    continue;
                }
                let hedef = self.inspect_target(*p, &r.iid);
                let yol = hedef.as_ref().map(|h| h.0.clone()).unwrap_or_else(|| r.v2.clone());
                let kod = hedef.map(|(yol, res)| kod_raporu(&yol, res.as_ref(), &mut butce));
                out.push(Ayrinti {
                    sekme: p.title().to_string(),
                    iid: r.iid.clone(),
                    ek_iid: Vec::new(),
                    baslik: r.text.clone(),
                    karar: r.v1.clone(),
                    tag: r.tag,
                    yol,
                    detay,
                    kod,
                });
            }
        }
        out
    }

    pub fn is_memory(&self, f: &js_core::dllscan::DllFinding) -> bool {
        js_core::dllscan::dll_finding_is_memory(f)
    }

    pub fn save_learn_list(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("yeni_hile_listesi.txt")
            .add_filter("Metin (*.txt)", &["txt"])
            .save_file()
        else {
            return;
        };
        let mut data = String::new();
        for l in crate::scans::guard_ui(js_core::learn::learn_export_lines).unwrap_or_default() {
            data += &l;
            data += "\r\n";
        }
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(data.as_bytes());
        let p = path.to_string_lossy().into_owned();
        if std::fs::write(&path, bytes).is_ok() {
            self.set_foot(
                format!("Yeni hile listesi kaydedildi ({} kayıt): {}", self.learn_n, p),
                'x',
            );
        } else {
            self.set_foot(format!("Liste kaydedilemedi: {}", p), 'k');
        }
    }

    fn clear_learn(&mut self) {
        self.confirm_clear = false;
        if crate::scans::guard_ui(js_core::learn::learn_clear).unwrap_or(false) {
            self.set_foot("Hafıza temizlendi.", 'x');
        } else {
            self.set_foot(format!("Hafıza temizlenemedi: {}", api::learn_path()), 'k');
        }
        self.learn_refresh();
    }

    /// Geliştirme kancası: `JS_GUI_EKRAN="tara dizin dosya:2 menu"` ekranları sırayla açar (ekran görüntüsü için).
    fn gelistirme_kancasi(&mut self, ctx: &egui::Context) {
        use crate::arayuz::Ekran;
        let Some(k) = self.kanca.clone() else { return };
        ctx.request_repaint();
        // "hemen" ile başlayan adımlar taramanın ya da hareketin bitmesini beklemez
        let hemen = k.starts_with("hemen-");
        let k = k.trim_start_matches("hemen-").to_string();
        if self.shot.cekiliyor()
            || self.ui.simdi < self.kanca_bekle
            || !hemen && (self.running_count() > 0 || self.ui.mesgul())
        {
            return;
        }
        let (ad, kalan) = k.split_once(' ').unwrap_or((&k, ""));
        let (ad, n) = ad.split_once(':').unwrap_or((ad, "0"));
        let n: usize = n.parse().unwrap_or(0);
        match ad {
            "tara" => self.taramayi_baslat(),
            "mod" => self.start_mod_scan(),
            "karar" => self.ui.git(Ekran::Karar),
            "dizin" => self.ui.git(Ekran::Dizin),
            "kategori" => self.kategori_ac(PAGES[n.min(12)]),
            "sec" => self.sec_kaydir(n as i32),
            "dosya" => self.dosya_ac(),
            "gec" => self.gec(1),
            "kay" => self.ui.kayma.git(n as f32),
            "html" => {
                let p = std::env::var("JS_GUI_CEK").unwrap_or_default() + ".html";
                self.rapor_yaz(std::path::Path::new(&p));
            }
            "geri" => self.geri(),
            "menu" => self.ui.menu_acik = true,
            "katlar" => self.ui.kat_acik = true,
            "bilgi" => self.show_about = true,
            "rapor" => self.metin_ac("Tam rapor".into(), self.sum_lines.clone()),
            "incele" => self.kodu_incele(ctx),
            "arama" => self.disk_mod = js_core::disk::DiskMode::ALL[n.min(2)],
            "durdur" => self.hepsini_durdur(),
            "cek" => self.shot.cek(ctx, n),
            "boy" => ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                n as f32,
                (n * 10 / 16) as f32,
            ))),
            "bekle" => self.kanca_bekle = self.ui.simdi + n as f64 / 1000.0,
            "olc" => eprintln!("{:.2} sn, halka {:.2} ms", self.ui.simdi, self.ui.halka.sure_ms()),
            "kapat" => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            _ => {}
        }
        self.kanca = (!kalan.is_empty()).then(|| kalan.to_string());
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        let kapat = crate::about::show(
            ctx,
            self.icon_big.as_ref(),
            self.gh_tex.as_ref(),
            env!("CARGO_PKG_VERSION"),
            env!("JS_DERLEME"),
        );
        if kapat {
            self.show_about = false;
        }
    }
}

fn png_texture(ctx: &egui::Context, ad: &str, png: &[u8], boy: usize) -> Option<egui::TextureHandle> {
    let d = eframe::icon_data::from_png_bytes(png).ok()?;
    let (w, h) = (d.width as usize, d.height as usize);
    let img = if boy > 0 && boy < w && w == h {
        let mut rgba = vec![0u8; boy * boy * 4];
        for y in 0..boy {
            for x in 0..boy {
                let (x0, x1) = (x * w / boy, ((x + 1) * w / boy).max(x * w / boy + 1));
                let (y0, y1) = (y * h / boy, ((y + 1) * h / boy).max(y * h / boy + 1));
                let (mut r, mut g, mut b, mut a, mut n) = (0u32, 0u32, 0u32, 0u32, 0u32);
                for yy in y0..y1 {
                    for xx in x0..x1 {
                        let i = (yy * w + xx) * 4;
                        let al = d.rgba[i + 3] as u32;
                        r += d.rgba[i] as u32 * al;
                        g += d.rgba[i + 1] as u32 * al;
                        b += d.rgba[i + 2] as u32 * al;
                        a += al;
                        n += 1;
                    }
                }
                let o = (y * boy + x) * 4;
                if let (Some(rr), Some(gg), Some(bb)) = (r.checked_div(a), g.checked_div(a), b.checked_div(a)) {
                    rgba[o] = rr as u8;
                    rgba[o + 1] = gg as u8;
                    rgba[o + 2] = bb as u8;
                    rgba[o + 3] = (a / n) as u8;
                }
            }
        }
        egui::ColorImage::from_rgba_unmultiplied([boy, boy], &rgba)
    } else {
        egui::ColorImage::from_rgba_unmultiplied([w, h], &d.rgba)
    };
    Some(ctx.load_texture(ad, img, egui::TextureOptions::LINEAR))
}

pub fn fmt_n(n: i64) -> String {
    let s = n.max(0).to_string();
    let mut o = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            o.push('.');
        }
        o.push(c);
    }
    o
}

pub fn fmt_dur(secs: f64) -> String {
    let s = secs.max(0.0).round() as u64;
    if s < 60 {
        format!("{} sn", s)
    } else if s < 3600 {
        format!("{} dk {} sn", s / 60, s % 60)
    } else {
        format!("{} sa {:02} dk", s / 3600, (s % 3600) / 60)
    }
}

fn is_admin() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

impl eframe::App for App {
    fn raw_input_hook(&mut self, _ctx: &egui::Context, r: &mut egui::RawInput) {
        self.ui.kayma.olaylar(r);
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ui.kayma.basla(ctx);
        self.drain_msgs();
        self.shot.tick(ctx);
        self.gelistirme_kancasi(ctx);
        if ctx.input(|i| i.viewport().close_requested()) {
            for s in [
                &self.disk_stop,
                &self.client_stop,
                &self.dll_stop,
                &self.brow_stop,
                &self.jrnl_stop,
                &self.env_stop,
                &self.app_stop,
            ] {
                s.set();
            }
        }
        if let Some(w) = self.ui.insp_bekle.as_ref() {
            use std::sync::mpsc::TryRecvError;
            match w.try_recv() {
                Ok(w) => {
                    self.insp = Some(w);
                    self.ui.insp_bekle = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.ui.insp_bekle = None;
                    self.set_foot("Kod açılamadı.", 'k');
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        self.arayuz(ctx);
        if self.show_about {
            self.about_window(ctx);
        }
        if let Some(w) = &mut self.insp {
            w.show(ctx);
            if !w.open {
                self.insp = None;
            }
        }
        if self.confirm_clear {
            egui::Window::new("Hafızayı temizle")
                .title_bar(false)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .frame(widgets::dialog_frame())
                .show(ctx, |ui| {
                    ui.set_width(360.0);
                    ui.label(
                        RichText::new("Hafıza temizlensin mi?")
                            .size(16.0)
                            .strong()
                            .color(theme::TEXT),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Hafızadaki {} kayıt silinecek. Önce 'Yeni hile listesini kaydet' ile listeyi kaydedip gönderdiğinizden emin olun.",
                            self.learn_n
                        ))
                        .color(theme::SUB),
                    );
                    ui.add_space(10.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::primary_button(ui, "Evet, sil").clicked() {
                            self.clear_learn();
                        }
                        if widgets::ghost_button(ui, "Vazgeç").clicked() {
                            self.confirm_clear = false;
                        }
                    });
                });
        }
    }
}
