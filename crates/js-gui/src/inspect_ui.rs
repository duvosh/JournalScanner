//! "Kodu incele" penceresi: JD-GUI / Recaf benzeri sınıf ve kod görüntüleyici.
//!
//! Sol: dosyanın içindeki öğeler (sınıflar, gömülü jar'lar, DLL'ler), önem sırasına göre gruplu
//! (KESİN HİLE -> YASAKLI -> ŞÜPHELİ -> BİLGİ -> temiz). Sağ üst: seçili öğe nedir ve NEDEN
//! işaretlendi (bulgu, sade özet, her kanıt ve o kodun ne işe yaradığı). Sağ alt: çözülmüş kod;
//! kanıt satırları renkli, yanında açıklaması; sağ kenarda işaretlerin haritası.

use crate::api::basename;
use crate::theme::{self, mix, sb};
use crate::widgets::{self, Kind};
use egui::text::{LayoutJob, TextFormat};
use egui::{pos2, vec2, Align, Color32, FontId, Layout, Rect, RichText, Sense, Stroke, Ui};
use js_core::disasm::LKind;
use js_core::inspect::{category, sev_name, EKind, Inspect, Mark, View};
use js_core::jar::ScanResult;
use std::collections::{BTreeMap, HashSet};

pub fn sev_color(s: i8) -> Color32 {
    match s {
        3 => theme::BAD,
        2 => theme::WARN,
        1 => theme::SUS,
        0 => theme::INFO,
        _ => theme::FAINT,
    }
}

/// Bağlantı rengi: kendisinde kanıt olmayan ama işaretli sınıflarla birlikte çalışan kod.
pub const LINK: Color32 = Color32::from_rgb(0xb4, 0x8c, 0xff);

const GROUPS: [(i8, &str); 5] = [
    (3, "KESİN HİLE"),
    (2, "YASAKLI İŞLEV"),
    (1, "ŞÜPHELİ"),
    (0, "BİLGİ"),
    (-1, "TEMİZ / İŞARETSİZ"),
];

enum Row {
    Head(i8, usize),
    /// İşaretli sınıflarla bağlantılı (kendisinde kanıt yok) öğeler başlığı.
    RelHead(usize),
    /// Temiz öğelerde tür alt başlığı: (tür sırası, başlık, sayı, açık mı).
    Sub(u8, &'static str, usize, bool),
    Item(usize),
}

/// Klasör ağacı düğümü (JD-GUI gibi). Arşivler ("x.jar!/") klasör gibi açılır.
#[derive(Default)]
struct Dir {
    dirs: BTreeMap<String, Dir>,
    files: Vec<(String, usize)>,
    /// Altındaki en yüksek kanıt önemi.
    sev: i8,
    /// Altındaki işaretli öğe sayısı.
    marked: usize,
    /// Altındaki öğe sayısı.
    count: usize,
    /// Bu klasör aynı zamanda bir öğe ise (gömülü jar / DLL) o öğenin sırası.
    entry: Option<usize>,
}

impl Dir {
    fn build(ins: &Inspect) -> Dir {
        let mut root = Dir {
            sev: -1,
            ..Default::default()
        };
        for (i, e) in ins.entries.iter().enumerate() {
            let norm = e.path.replace("!/", "/");
            let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
            if parts.is_empty() {
                continue;
            }
            let mut cur = &mut root;
            for p in &parts[..parts.len() - 1] {
                cur.count += 1;
                cur.sev = cur.sev.max(e.sev);
                cur.marked += (e.sev >= 0) as usize;
                cur = cur.dirs.entry((*p).to_string()).or_insert_with(|| Dir {
                    sev: -1,
                    ..Default::default()
                });
            }
            cur.count += 1;
            cur.sev = cur.sev.max(e.sev);
            cur.marked += (e.sev >= 0) as usize;
            cur.files.push((parts[parts.len() - 1].to_string(), i));
        }
        // arşiv öğesi ile aynı adlı klasör birleşir: klasör satırı o öğeyi de açar
        fn merge(d: &mut Dir, ins: &Inspect) {
            let names: Vec<String> = d.dirs.keys().cloned().collect();
            for n in names {
                if let Some(pos) = d.files.iter().position(|(f, _)| *f == n) {
                    let (_, idx) = d.files.remove(pos);
                    if let Some(sub) = d.dirs.get_mut(&n) {
                        sub.entry = Some(idx);
                    }
                }
            }
            // klasörün dosyaları: önce sınıflar, sonra jar, dll, yapılandırma (JSON), resim / ses, diğer
            d.files
                .sort_by_key(|a| (category(&ins.entries[a.1]).0, a.0.to_lowercase()));
            for sub in d.dirs.values_mut() {
                merge(sub, ins);
            }
        }
        merge(&mut root, ins);
        root
    }
}

enum TRow {
    Dir {
        key: String,
        name: String,
        depth: usize,
        open: bool,
        sev: i8,
        marked: usize,
        count: usize,
        entry: Option<usize>,
    },
    File {
        name: String,
        depth: usize,
        idx: usize,
    },
}

pub struct InspectWin {
    pub open: bool,
    ins: Inspect,
    sel: usize,
    view: View,
    query: String,
    code_query: String,
    show_clean: bool,
    only_marked: bool,
    scroll_to: Option<usize>,
    /// Kod görünümünün son konumu (öğe, konum); aynı öğede kanıttan kanıta kayarak gidilir.
    kod_yer: Option<(usize, f32)>,
    /// Süren kayma: başlangıç, hedef, başlama anı.
    kod_kay: Option<(f32, f32, f64)>,
    focus_line: Option<usize>,
    sel_reason: Option<usize>,
    reason_scroll: bool,
    /// Hedef satıra kaç kararlı karede kaydırıldı.
    scroll_tries: u8,
    /// Arka arkaya kaç karedir yerleşim kararlı (pencerenin ilk boyut geçişinde ölçüler geçersizdir).
    stable_frames: u8,
    last_h: f32,
    /// 0 = önem sırası, 1 = klasör ağacı
    mode: usize,
    root: Dir,
    expanded: HashSet<String>,
    /// Klasör ağacı seçili öğeye kaydırılsın mı.
    tree_scroll: bool,
    only_decoded: bool,
    /// Temiz öğelerde kapalı tür alt başlıkları.
    closed_cats: HashSet<u8>,
    /// Seçili işaretli sınıfa bağlı (onu kullanan / onun kullandığı) öğeler.
    back_links: Vec<usize>,
    /// Satır açıklama panelini kullanıcı kapattı mı (yeni satır seçilince yeniden açılır).
    hide_explain: bool,
}

impl InspectWin {
    pub fn new(path: &str, res: Option<&ScanResult>) -> Self {
        let ins = Inspect::open(path, res);
        let view = ins.view(0);
        let root = Dir::build(&ins);
        let any_marked = ins.entries.iter().any(|e| e.sev >= 0);
        let mut w = InspectWin {
            open: true,
            ins,
            sel: 0,
            view,
            query: String::new(),
            code_query: String::new(),
            show_clean: false,
            only_marked: false,
            scroll_to: None,
            kod_yer: None,
            kod_kay: None,
            focus_line: None,
            sel_reason: None,
            reason_scroll: false,
            scroll_tries: 0,
            stable_frames: 0,
            last_h: 0.0,
            mode: if any_marked { 0 } else { 1 },
            root,
            expanded: HashSet::new(),
            tree_scroll: true,
            only_decoded: false,
            closed_cats: [5u8, 6].into_iter().collect(),
            back_links: Vec::new(),
            hide_explain: false,
        };
        w.back_links = w.compute_back_links();
        w.hide_explain = !w.view.reasons.is_empty();
        w.show_clean = true;
        w.auto_expand();
        w.jump_first_mark();
        w
    }

    /// Yolunda `needle` geçen ilk öğeyi seçer (önizleme / test kancası).
    #[allow(dead_code)]
    pub fn select_path(&mut self, needle: &str) -> bool {
        match self.ins.entries.iter().position(|e| e.path.contains(needle)) {
            Some(i) => {
                self.select(i);
                true
            }
            None => false,
        }
    }

    /// Sol paneli önem sırası (0) / klasör ağacı (1) yapar (önizleme / test kancası).
    #[allow(dead_code)]
    pub fn set_mode(&mut self, m: usize) {
        self.mode = m.min(1);
    }

    /// Yalnız çözülen metin satırlarını gösterir (önizleme / test kancası).
    #[allow(dead_code)]
    pub fn set_only_decoded(&mut self, on: bool) {
        self.only_decoded = on;
    }

    /// Bir satıra gidip açıklamasını açar (önizleme / test kancası). `no` 0'dan başlar; None: ilk işaretli satır.
    #[allow(dead_code)]
    pub fn show_line(&mut self, no: Option<usize>) {
        let no = no.or_else(|| self.marked_lines().first().copied());
        if let Some(n) = no {
            self.focus_line = Some(n);
            self.scroll_to = Some(n);
            self.hide_explain = false;
        }
    }

    /// İlk bağlantılı (kanıtsız ama işaretli sınıfla çalışan) öğeyi seçer (önizleme / test kancası).
    #[allow(dead_code)]
    pub fn select_first_related(&mut self) {
        if let Some(i) = self.ins.entries.iter().position(|e| e.sev < 0 && !e.rel.is_empty()) {
            self.select(i);
        }
    }

    /// Bir kanıtı seçip koddaki satırına gider (önizleme / test kancası).
    #[allow(dead_code)]
    pub fn focus_reason(&mut self, i: usize) {
        if let Some(l) = self.view.reason_line.get(i).copied().flatten() {
            self.sel_reason = Some(i);
            self.focus_line = Some(l);
            self.scroll_to = Some(l);
            self.reason_scroll = true;
        }
    }

    /// "Kodda ara" kutusunu doldurup ilk eşleşmeye gider (önizleme / test kancası).
    #[allow(dead_code)]
    pub fn find(&mut self, q: &str) {
        self.code_query = q.to_string();
        self.find_code();
    }

    /// Klasör ağacında işaretli öğelere giden klasörler açılır; az öğeli dosyada hepsi açılır.
    fn auto_expand(&mut self) {
        let all = self.ins.entries.len() <= 150;
        fn walk(d: &Dir, key: &str, all: bool, depth: usize, out: &mut HashSet<String>) {
            for (n, sub) in &d.dirs {
                let k = format!("{key}/{n}");
                if all || sub.marked > 0 || (depth == 0 && d.dirs.len() == 1) {
                    out.insert(k.clone());
                    walk(sub, &k, all, depth + 1, out);
                }
            }
        }
        walk(&self.root, "", all, 0, &mut self.expanded);
        let sel_path = self
            .ins
            .entries
            .get(self.sel)
            .map(|e| e.path.clone())
            .unwrap_or_default();
        self.reveal(&sel_path);
    }

    /// Bir öğenin klasörlerini açar.
    fn reveal(&mut self, path: &str) {
        let norm = path.replace("!/", "/");
        let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
        let mut k = String::new();
        for p in parts.iter().take(parts.len().saturating_sub(1)) {
            k = format!("{k}/{p}");
            self.expanded.insert(k.clone());
        }
    }

    fn tree_rows(&self) -> Vec<TRow> {
        fn walk(d: &Dir, key: &str, depth: usize, exp: &HashSet<String>, out: &mut Vec<TRow>) {
            // önce klasörler (işaretliler önde), sonra dosyalar
            let mut dirs: Vec<(&String, &Dir)> = d.dirs.iter().collect();
            dirs.sort_by(|a, b| b.1.sev.cmp(&a.1.sev).then(a.0.to_lowercase().cmp(&b.0.to_lowercase())));
            for (n, sub) in dirs {
                let k = format!("{key}/{n}");
                let open = exp.contains(&k);
                out.push(TRow::Dir {
                    key: k.clone(),
                    name: n.clone(),
                    depth,
                    open,
                    sev: sub.sev,
                    marked: sub.marked,
                    count: sub.count,
                    entry: sub.entry,
                });
                if open && out.len() < 200_000 {
                    walk(sub, &k, depth + 1, exp, out);
                }
            }
            for (n, i) in &d.files {
                out.push(TRow::File {
                    name: n.clone(),
                    depth,
                    idx: *i,
                });
            }
        }
        let mut out = Vec::new();
        walk(&self.root, "", 0, &self.expanded, &mut out);
        out
    }

    fn select(&mut self, i: usize) {
        if i == self.sel {
            return;
        }
        self.sel = i;
        self.view = self.ins.view(i);
        self.back_links = self.compute_back_links();
        // kanıtı olan öğede önce kanıt listesi; yalnız bağlantısı olanda doğrudan satır açıklaması
        self.hide_explain = !self.view.reasons.is_empty();
        if let Some(p) = self.ins.entries.get(i).map(|e| e.path.clone()) {
            self.reveal(&p);
        }
        self.tree_scroll = true;
        self.only_decoded = false;
        self.sel_reason = None;
        self.focus_line = None;
        self.scroll_to = Some(0);
        self.jump_first_mark();
    }

    fn jump_first_mark(&mut self) {
        let first = self.view.lines.iter().position(|l| l.sev >= 1).or_else(|| {
            self.view
                .lines
                .iter()
                .position(|l| l.link >= 0 && l.kind != LKind::Header)
        });
        if let Some(l) = first {
            self.focus_line = Some(l);
            self.scroll_to = Some(l);
        }
    }

    /// Kanıt satırları ve bağlantı satırları (Önceki / Sonraki bunlarda gezer).
    fn marked_lines(&self) -> Vec<usize> {
        self.view
            .lines
            .iter()
            .filter(|l| l.sev >= 0 || l.link >= 0)
            .map(|l| l.no)
            .collect()
    }

    /// Seçili öğeye bağlı öğeler (seçili öğe işaretli bir sınıfsa).
    fn compute_back_links(&self) -> Vec<usize> {
        let Some(e) = self.ins.entries.get(self.sel) else {
            return Vec::new();
        };
        if e.sev < 1 {
            return Vec::new();
        }
        self.ins
            .entries
            .iter()
            .enumerate()
            .filter(|(_, x)| x.rel.iter().any(|r| r.to_path == e.path))
            .map(|(i, _)| i)
            .collect()
    }

    fn step_mark(&mut self, fwd: bool) {
        let m = self.marked_lines();
        if m.is_empty() {
            return;
        }
        let cur = self.focus_line.unwrap_or(0);
        let next = if fwd {
            m.iter().copied().find(|&x| x > cur).unwrap_or(m[0])
        } else {
            m.iter()
                .rev()
                .copied()
                .find(|&x| x < cur)
                .unwrap_or(*m.last().unwrap_or(&0))
        };
        self.focus_line = Some(next);
        self.scroll_to = Some(next);
        self.hide_explain = false;
    }

    fn find_code(&mut self) {
        let q = self.code_query.to_lowercase();
        if q.is_empty() {
            return;
        }
        let start = self.focus_line.map_or(0, |x| x + 1);
        let n = self.view.lines.len();
        for k in 0..n {
            let i = (start + k) % n.max(1);
            if self.view.lines[i].text.to_lowercase().contains(&q) {
                self.focus_line = Some(i);
                self.scroll_to = Some(i);
                return;
            }
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let screen = ctx.screen_rect();
        // boyut her karede ekrandan hesaplanır: içerik pencereyi büyütemez, uygulama penceresiyle birlikte ölçeklenir
        let size = vec2((screen.width() - 72.0).max(560.0), (screen.height() - 152.0).max(320.0));
        let mut open = self.open;
        let title = format!("Kod İnceleme — {}", basename(&self.ins.file));
        egui::Window::new(RichText::new(title).font(sb(14.0)).color(theme::TEXT))
            .id(egui::Id::new("kod_inceleme"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(size)
            .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -14.0])
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .stroke(Stroke::new(1.0_f32, theme::BORDER_STRONG))
                    .corner_radius(12.0)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| self.body(ui));
        self.open = open;
    }

    fn body(&mut self, ui: &mut Ui) {
        self.header(ui);
        ui.add_space(6.0);
        if !self.ins.error.is_empty() {
            ui.colored_label(theme::BAD, &self.ins.error);
            return;
        }
        // yerleşim kesin dikdörtgenlerle: pencere içi paneller ilk karede kararsız boyut verdiği için kullanılmaz
        let rect = ui.available_rect_before_wrap();
        ui.allocate_rect(rect, Sense::hover());
        let left_w = (rect.width() * 0.27).clamp(230.0, 420.0);
        let left = Rect::from_min_size(rect.min, vec2(left_w, rect.height()));
        let right = Rect::from_min_max(pos2(left.right() + 10.0, rect.top()), rect.max);
        ui.painter().rect(
            left,
            12.0,
            theme::SURFACE,
            Stroke::new(1.0_f32, theme::BORDER),
            egui::StrokeKind::Inside,
        );
        let mut lu = ui.new_child(egui::UiBuilder::new().max_rect(left.shrink(8.0)));
        self.tree(&mut lu);
        let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(right));
        self.right(&mut ru);
    }

    fn header(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let rk = self.ins.rank.clamp(0, 3) as i8;
            let (vc, vt) = if self.ins.verdict.is_empty() {
                (theme::INFO, "İNCELEME".to_string())
            } else if rk == 0 {
                (theme::OK, "TEMİZ".to_string())
            } else {
                (sev_color(rk), sev_name(rk).to_string())
            };
            widgets::badge(ui, &vt, vc, theme::SURFACE);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                legend(ui);
                ui.add_space(10.0);
                let c = self.ins.counts();
                let nrel = self
                    .ins
                    .entries
                    .iter()
                    .filter(|e| e.sev < 0 && !e.rel.is_empty())
                    .count();
                if nrel > 0 {
                    widgets::badge(ui, &format!("Bağlantılı: {nrel}"), LINK, theme::BG);
                }
                for (s, label) in [(0i8, "Bilgi"), (1, "Şüpheli"), (2, "Yasaklı"), (3, "Kesin")] {
                    let n = c[s as usize];
                    if n > 0 {
                        widgets::badge(ui, &format!("{label}: {n}"), sev_color(s), theme::BG);
                    }
                }
                ui.label(
                    RichText::new(format!("{} öğe", self.ins.entries.len()))
                        .size(12.0)
                        .color(theme::FAINT),
                );
                // dosya adı kalan genişliğe sığdırılır (sağdaki rozetlerle çakışmaz)
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(basename(&self.ins.file))
                                .font(sb(15.0))
                                .color(theme::TEXT),
                        )
                        .truncate(),
                    );
                });
            });
        });
        if !self.ins.file_marks.is_empty() {
            // dosya geneli kanıtlar tek satırda (kod alanına yer kalsın); ayrıntı üzerine gelince
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(RichText::new("Dosyanın geneli:").size(12.0).color(theme::FAINT));
                for m in self.ins.file_marks.iter().take(3) {
                    widgets::badge(ui, sev_name(m.sev), sev_color(m.sev), theme::SURFACE);
                    let r = ui.label(RichText::new(&m.label).font(sb(12.5)).color(theme::TEXT));
                    if !m.detail.is_empty() || !m.summary.is_empty() {
                        r.on_hover_text(format!("{}\n{}", m.summary, m.detail));
                    }
                    ui.add_space(6.0);
                }
                if self.ins.file_marks.len() > 3 {
                    ui.label(
                        RichText::new(format!("+{}", self.ins.file_marks.len() - 3))
                            .size(12.0)
                            .color(theme::FAINT),
                    );
                }
            });
        }
    }

    fn rows(&self) -> Vec<Row> {
        let q = self.query.to_lowercase();
        let want = |i: usize| q.is_empty() || self.ins.entries[i].path.to_lowercase().contains(&q);
        let mut out = Vec::new();
        // işaretli öğeler: önem gruplarına göre (sıralama çekirdekte: tür, kanıt sayısı, yol)
        for (s, _) in GROUPS.iter().filter(|g| g.0 >= 0) {
            let items: Vec<usize> = (0..self.ins.entries.len())
                .filter(|&i| self.ins.entries[i].sev == *s && want(i))
                .collect();
            if !items.is_empty() {
                out.push(Row::Head(*s, items.len()));
                out.extend(items.into_iter().map(Row::Item));
            }
        }
        // kendisinde kanıt olmayan ama işaretli sınıflarla birlikte çalışanlar
        let rel: Vec<usize> = (0..self.ins.entries.len())
            .filter(|&i| {
                let e = &self.ins.entries[i];
                e.sev < 0 && !e.rel.is_empty() && want(i)
            })
            .collect();
        if !rel.is_empty() {
            out.push(Row::RelHead(rel.len()));
            out.extend(rel.into_iter().map(Row::Item));
        }
        // temiz öğeler: türe göre alt başlıklar (sınıflar, iç jar'lar, DLL'ler, yapılandırma, resim/ses, diğer)
        let clean: Vec<usize> = (0..self.ins.entries.len())
            .filter(|&i| {
                let e = &self.ins.entries[i];
                e.sev < 0 && e.rel.is_empty() && want(i)
            })
            .collect();
        if clean.is_empty() {
            return out;
        }
        let only = out.is_empty();
        out.push(Row::Head(-1, clean.len()));
        if !self.show_clean && q.is_empty() && !only {
            return out;
        }
        let mut cats: BTreeMap<u8, (&'static str, Vec<usize>)> = BTreeMap::new();
        for i in clean {
            let (k, label) = category(&self.ins.entries[i]);
            cats.entry(k).or_insert((label, Vec::new())).1.push(i);
        }
        let many = cats.len() > 1;
        for (k, (label, items)) in cats {
            let open = !q.is_empty() || !self.closed_cats.contains(&k) || !many;
            if many {
                out.push(Row::Sub(k, label, items.len(), open));
            }
            if open {
                out.extend(items.into_iter().map(Row::Item));
            }
        }
        out
    }

    fn tree(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            widgets::segmented(ui, &mut self.mode, &["Önem sırası", "Klasör ağacı"]);
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Sınıf / dosya ara...")
                    .desired_width(ui.available_width()),
            );
        });
        ui.add_space(4.0);
        if self.mode == 1 && self.query.is_empty() {
            self.folder_tree(ui);
            return;
        }
        let rows = self.rows();
        let rh = 38.0;
        let mut clicked: Option<usize> = None;
        let mut toggle_clean = false;
        let mut toggle_cat: Option<u8> = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical()
            .id_salt("insp_tree")
            .auto_shrink([false, false])
            .show_rows(ui, rh, rows.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for r in &rows[range] {
                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), rh), Sense::click());
                    let p = ui.painter();
                    match r {
                        Row::Head(s, n) => {
                            let c = sev_color(*s);
                            let label = GROUPS.iter().find(|g| g.0 == *s).map_or("", |g| g.1);
                            p.circle_filled(pos2(rect.left() + 8.0, rect.center().y + 4.0), 4.0, c);
                            p.text(
                                pos2(rect.left() + 18.0, rect.center().y + 4.0),
                                egui::Align2::LEFT_CENTER,
                                format!("{label}  ·  {n}"),
                                sb(11.5),
                                c,
                            );
                            if *s < 0 && self.query.is_empty() {
                                let t = if self.show_clean { "gizle" } else { "göster" };
                                p.text(
                                    pos2(rect.right() - 6.0, rect.center().y + 4.0),
                                    egui::Align2::RIGHT_CENTER,
                                    t,
                                    FontId::proportional(11.5),
                                    theme::ACCENT_HI,
                                );
                                if resp.clicked() {
                                    toggle_clean = true;
                                }
                            }
                        }
                        Row::RelHead(n) => {
                            p.circle_filled(pos2(rect.left() + 8.0, rect.center().y + 4.0), 4.0, LINK);
                            p.text(
                                pos2(rect.left() + 18.0, rect.center().y + 4.0),
                                egui::Align2::LEFT_CENTER,
                                format!("BAĞLANTILI SINIFLAR  ·  {n}"),
                                sb(11.5),
                                LINK,
                            );
                            resp.on_hover_text(
                                "Kendisinde kanıt yok; ama işaretli (hile / yasaklı) sınıfları kullanıyor ya da onların kodu bunları kullanıyor.",
                            );
                        }
                        Row::Sub(k, label, n, open) => {
                            if resp.hovered() {
                                p.rect_filled(rect.shrink2(vec2(0.0, 2.0)), 6.0, theme::HOVER_ROW);
                            }
                            p.text(
                                pos2(rect.left() + 10.0, rect.center().y + 2.0),
                                egui::Align2::LEFT_CENTER,
                                if *open { "▾" } else { "▸" },
                                FontId::proportional(12.0),
                                theme::MUTED,
                            );
                            p.text(
                                pos2(rect.left() + 26.0, rect.center().y + 2.0),
                                egui::Align2::LEFT_CENTER,
                                format!("{label}  ({n})"),
                                sb(12.0),
                                theme::SUB,
                            );
                            if resp.clicked() {
                                toggle_cat = Some(*k);
                            }
                        }
                        Row::Item(i) => {
                            let e = &self.ins.entries[*i];
                            let sel = *i == self.sel;
                            let related = e.sev < 0 && !e.rel.is_empty();
                            let c = if e.sev >= 0 {
                                sev_color(e.sev)
                            } else if related {
                                LINK
                            } else {
                                theme::FAINT
                            };
                            let bg = if sel {
                                theme::SELECT
                            } else if resp.hovered() {
                                theme::HOVER_ROW
                            } else {
                                Color32::TRANSPARENT
                            };
                            p.rect_filled(rect.shrink2(vec2(0.0, 1.0)), 6.0, bg);
                            if e.sev >= 0 || related {
                                p.rect_filled(
                                    Rect::from_min_size(
                                        pos2(rect.left() + 2.0, rect.top() + 6.0),
                                        vec2(3.0, rh - 12.0),
                                    ),
                                    2.0,
                                    c,
                                );
                            }
                            let (dir, file) = match e.path.rfind('/') {
                                Some(k) => (&e.path[..k], &e.path[k + 1..]),
                                None => ("", e.path.as_str()),
                            };
                            let kind = match e.kind {
                                EKind::Class => "",
                                EKind::Archive => "  [jar]",
                                EKind::Native => "  [dll/exe]",
                                EKind::Resource => "",
                            };
                            let badge_w = if e.marks.is_empty() && !related { 6.0 } else { 40.0 };
                            let w = rect.width() - 14.0 - badge_w;
                            // satır 1: dosya adı + (soluk) paketi
                            let used = widgets::text_at(
                                ui,
                                rect.left() + 12.0,
                                rect.top() + 12.0,
                                w,
                                &format!("{file}{kind}"),
                                FontId::proportional(13.0),
                                if e.sev >= 0 || related { theme::TEXT } else { theme::SUB },
                            );
                            let pkg = dir.replace("!/", " › ").replace('/', ".");
                            if !pkg.is_empty() && used + 40.0 < w {
                                widgets::text_at(
                                    ui,
                                    rect.left() + 12.0 + used + 8.0,
                                    rect.top() + 12.0,
                                    w - used - 8.0,
                                    &pkg,
                                    FontId::proportional(11.0),
                                    theme::FAINT,
                                );
                            }
                            // satır 2: bulgu / bağlantı / tür ve boyut
                            let sub = if let Some(m) = e.marks.first() {
                                short(&m.label)
                            } else if related {
                                let r = &e.rel[0];
                                if r.uses {
                                    format!("↔ {} sınıfını kullanıyor · {}", r.to_name, short(&r.finding))
                                } else {
                                    format!("↔ {} sınıfının hile kodu bunu kullanıyor", r.to_name)
                                }
                            } else {
                                js_core::inspect::human_size(e.size)
                            };
                            widgets::text_at(
                                ui,
                                rect.left() + 12.0,
                                rect.top() + 27.0,
                                w,
                                &sub,
                                FontId::proportional(11.5),
                                if e.sev >= 0 {
                                    mix(c, theme::SUB, 0.25)
                                } else if related {
                                    mix(LINK, theme::SUB, 0.3)
                                } else {
                                    theme::FAINT
                                },
                            );
                            let count = if !e.marks.is_empty() { e.marks.len() } else { e.rel.len() };
                            if count > 0 && (e.sev >= 0 || related) {
                                let t = count.to_string();
                                let g = ui.painter().layout_no_wrap(t, FontId::proportional(11.0), c);
                                let br = Rect::from_center_size(
                                    pos2(rect.right() - 18.0, rect.center().y),
                                    vec2(g.size().x + 12.0, 18.0),
                                );
                                ui.painter().rect_filled(br, 9.0, mix(theme::SURFACE, c, 0.18));
                                ui.painter().galley(br.center() - g.size() / 2.0, g, c);
                            }
                            if resp.clicked() {
                                clicked = Some(*i);
                            }
                            resp.on_hover_text(&e.path);
                        }
                    }
                }
            });
        if toggle_clean {
            self.show_clean = !self.show_clean;
        }
        if let Some(k) = toggle_cat {
            if !self.closed_cats.remove(&k) {
                self.closed_cats.insert(k);
            }
        }
        if let Some(i) = clicked {
            self.select(i);
        }
    }

    fn folder_tree(&mut self, ui: &mut Ui) {
        let rows = self.tree_rows();
        let rh = 24.0;
        let mut clicked: Option<usize> = None;
        let mut toggle: Option<String> = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut sa = egui::ScrollArea::both()
            .id_salt("insp_folders")
            .auto_shrink([false, false]);
        if self.tree_scroll && self.stable_frames >= 2 {
            let at = rows.iter().position(|r| match r {
                TRow::File { idx, .. } => *idx == self.sel,
                TRow::Dir { entry, .. } => *entry == Some(self.sel),
            });
            if let Some(at) = at {
                let h = ui.available_height();
                sa = sa.vertical_scroll_offset((at as f32 * rh + rh / 2.0 - h / 2.0).max(0.0));
            }
            self.tree_scroll = false;
        }
        sa.show_rows(ui, rh, rows.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let w = ui.available_width();
            for r in &rows[range] {
                let (rect, resp) = ui.allocate_exact_size(vec2(w, rh), Sense::click());
                let (depth, sel) = match r {
                    TRow::Dir { depth, entry, .. } => (*depth, entry.is_some_and(|e| e == self.sel)),
                    TRow::File { depth, idx, .. } => (*depth, *idx == self.sel),
                };
                let p = ui.painter();
                let bg = if sel {
                    theme::SELECT
                } else if resp.hovered() {
                    theme::HOVER_ROW
                } else {
                    Color32::TRANSPARENT
                };
                p.rect_filled(rect, 4.0, bg);
                let x = rect.left() + 4.0 + depth as f32 * 14.0;
                let cy = rect.center().y;
                match r {
                    TRow::Dir {
                        key,
                        name,
                        open,
                        sev,
                        marked,
                        count,
                        entry,
                        ..
                    } => {
                        let c = sev_color(*sev);
                        p.text(
                            pos2(x, cy),
                            egui::Align2::LEFT_CENTER,
                            if *open { "▾" } else { "▸" },
                            FontId::proportional(12.0),
                            theme::MUTED,
                        );
                        let arch = entry.is_some();
                        let icon_c = if arch {
                            Color32::from_rgb(0xe8, 0xc0, 0x7a)
                        } else {
                            Color32::from_rgb(0x8a, 0x9b, 0xb8)
                        };
                        p.rect_filled(
                            Rect::from_center_size(pos2(x + 20.0, cy), vec2(12.0, 9.0)),
                            2.0,
                            mix(theme::SURFACE, icon_c, 0.55),
                        );
                        let used = widgets::text_at(
                            ui,
                            x + 31.0,
                            cy,
                            (rect.right() - x - 80.0).max(40.0),
                            name,
                            FontId::proportional(12.5),
                            if *sev >= 0 {
                                mix(c, theme::TEXT, 0.35)
                            } else {
                                theme::SUB
                            },
                        );
                        let t = if *marked > 0 {
                            format!("{marked}/{count}")
                        } else {
                            count.to_string()
                        };
                        let p = ui.painter();
                        p.text(
                            pos2(x + 31.0 + used + 8.0, cy),
                            egui::Align2::LEFT_CENTER,
                            t,
                            FontId::proportional(10.5),
                            if *marked > 0 { c } else { theme::FAINT },
                        );
                        if resp.clicked() {
                            toggle = Some(key.clone());
                            if let Some(e) = entry {
                                clicked = Some(*e);
                            }
                        }
                    }
                    TRow::File { name, idx, .. } => {
                        let e = &self.ins.entries[*idx];
                        let related = e.sev < 0 && !e.rel.is_empty();
                        let c = if related { LINK } else { sev_color(e.sev) };
                        let (tag, tc) = match e.kind {
                            EKind::Class => ("C", Color32::from_rgb(0x7a, 0xa3, 0xff)),
                            EKind::Archive => ("J", Color32::from_rgb(0xe8, 0xc0, 0x7a)),
                            EKind::Native => ("D", Color32::from_rgb(0xff, 0x8a, 0x3d)),
                            EKind::Resource => {
                                let l = name.to_lowercase();
                                if l.ends_with(".json") || l.ends_with(".mcmeta") {
                                    ("{}", Color32::from_rgb(0xa5, 0xd6, 0xa7))
                                } else {
                                    ("·", theme::FAINT)
                                }
                            }
                        };
                        let ir = Rect::from_center_size(pos2(x + 20.0, cy), vec2(16.0, 14.0));
                        p.rect_filled(ir, 3.0, mix(theme::SURFACE, tc, 0.22));
                        p.text(
                            ir.center(),
                            egui::Align2::CENTER_CENTER,
                            tag,
                            FontId::monospace(9.5),
                            tc,
                        );
                        if e.sev >= 0 || related {
                            p.rect_filled(
                                Rect::from_min_size(pos2(rect.left(), rect.top() + 4.0), vec2(3.0, rh - 8.0)),
                                1.5,
                                c,
                            );
                        }
                        widgets::text_at(
                            ui,
                            x + 31.0,
                            cy,
                            (rect.right() - x - 40.0).max(40.0),
                            name,
                            FontId::proportional(12.5),
                            if e.sev >= 0 || related {
                                mix(c, theme::TEXT, 0.35)
                            } else {
                                theme::TEXT
                            },
                        );
                        if resp.clicked() {
                            clicked = Some(*idx);
                        }
                    }
                }
            }
        });
        if clicked.is_some() {
            // ağaçtan yapılan seçimde ağaç yerinde kalır
            self.tree_scroll = false;
        }
        if let Some(k) = toggle {
            if !self.expanded.remove(&k) {
                self.expanded.insert(k);
            }
        }
        if let Some(i) = clicked {
            self.select(i);
            self.tree_scroll = false;
        }
    }

    fn right(&mut self, ui: &mut Ui) {
        let e = match self.ins.entries.get(self.sel) {
            Some(e) => e.clone(),
            None => return,
        };
        let mut open_path: Option<String> = None;
        let mut open_idx: Option<usize> = None;
        // --- öğe kartı: ne olduğu
        widgets::card(8).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let c = sev_color(e.sev);
                let (t, bc) = if e.sev >= 0 {
                    (sev_name(e.sev), c)
                } else if self.ins.verdict.is_empty() {
                    ("İŞARETSİZ", theme::SUB)
                } else {
                    ("TEMİZ", theme::OK)
                };
                widgets::badge(ui, t, bc, theme::SURFACE);
                ui.add(egui::Label::new(RichText::new(&e.path).monospace().size(12.5).color(theme::TEXT)).truncate());
            });
            if !self.view.facts.is_empty() {
                // bilgiler alt satırda, sığmazsa kendiliğinden alta kayar (kartı taşırmaz)
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for (k, v) in &self.view.facts {
                        ui.label(RichText::new(format!("{k}:")).size(11.5).color(theme::FAINT));
                        let c = if k.starts_with("Çözülen") { C_DEC } else { theme::SUB };
                        ui.label(RichText::new(v).size(11.5).color(c));
                        ui.add_space(10.0);
                    }
                });
            }
            if !self.view.role.is_empty() {
                ui.add(egui::Label::new(RichText::new(&self.view.role).size(12.5).color(theme::SUB)).wrap());
            }
            // bağlantılar: bu sınıf hangi işaretli sınıfla birlikte çalışıyor
            for r in self.view.links.iter().take(2) {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(RichText::new("↔").size(12.5).color(LINK));
                    ui.label(
                        RichText::new(r.sentence())
                            .size(12.5)
                            .color(mix(LINK, theme::TEXT, 0.45)),
                    );
                    if ui
                        .link(
                            RichText::new(format!("{} aç →", r.to_name))
                                .size(12.0)
                                .color(theme::ACCENT_HI),
                        )
                        .clicked()
                    {
                        open_path = Some(r.to_path.clone());
                    }
                });
            }
            if self.view.links.len() > 2 {
                ui.label(
                    RichText::new(format!("(+{} bağlantı daha)", self.view.links.len() - 2))
                        .size(11.5)
                        .color(theme::FAINT),
                );
            }
            if !self.back_links.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        RichText::new(format!(
                            "↔ Bu sınıfla birlikte çalışan {} sınıf (listede BAĞLANTILI SINIFLAR):",
                            self.back_links.len()
                        ))
                        .size(12.0)
                        .color(LINK),
                    );
                    for &i in self.back_links.iter().take(8) {
                        let n = self.ins.entries[i].path.rsplit('/').next().unwrap_or("").to_string();
                        if ui.link(RichText::new(n).size(12.0).color(theme::ACCENT_HI)).clicked() {
                            open_idx = Some(i);
                        }
                    }
                    if self.back_links.len() > 8 {
                        ui.label(
                            RichText::new(format!("+{}", self.back_links.len() - 8))
                                .size(11.5)
                                .color(theme::FAINT),
                        );
                    }
                });
            }
            if !self.view.error.is_empty() {
                ui.colored_label(theme::WARN, &self.view.error);
            }
        });
        ui.add_space(6.0);
        // --- neden işaretlendi
        // aynı kartta ya kanıt listesi ya da seçili satırın açıklaması gösterilir (kod alanı küçülmesin)
        let explain_on = self.explain_active();
        if !self.view.reasons.is_empty() || explain_on {
            let h = (ui.available_height() * 0.26).clamp(90.0, 220.0);
            let mut back = false;
            widgets::card(10).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if explain_on {
                    ui.horizontal(|ui| {
                        widgets::section_label(ui, "SEÇİLİ SATIRIN AÇIKLAMASI");
                        if !self.view.reasons.is_empty() {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .link(RichText::new("← Tüm kanıtlar").size(12.0).color(theme::ACCENT_HI))
                                    .clicked()
                                {
                                    back = true;
                                }
                            });
                        }
                    });
                    egui::ScrollArea::vertical()
                        .id_salt(("explain", self.sel))
                        .max_height(h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| self.explain(ui));
                } else {
                    widgets::section_label(
                        ui,
                        "NEDEN İŞARETLENDİ  —  bir kanıta tıklayınca koddaki satırına gider; koddaki renkli satıra tıklayınca açıklaması açılır",
                    );
                    egui::ScrollArea::vertical()
                        .id_salt(("reasons", self.sel))
                        .max_height(h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| self.reasons(ui));
                }
            });
            if back {
                self.hide_explain = true;
            }
            ui.add_space(6.0);
        }
        self.toolbar(ui);
        ui.add_space(4.0);
        self.code(ui);
        if let Some(p) = open_path {
            if let Some(i) = self.ins.entries.iter().position(|x| x.path == p) {
                self.select(i);
            }
        } else if let Some(i) = open_idx {
            self.select(i);
        }
    }

    /// Seçili bir kanıt / bağlantı satırı var ve açıklaması gösterilecek mi.
    fn explain_active(&self) -> bool {
        !self.hide_explain
            && self
                .focus_line
                .and_then(|no| self.view.lines.get(no))
                .is_some_and(|l| !l.marks.is_empty() || l.link >= 0)
    }

    /// Seçili satırın açıklaması: bulgu, bu satır ne yapıyor, neden önemli, aynı bulgunun diğer satırları.
    fn explain(&mut self, ui: &mut Ui) {
        let Some(no) = self.focus_line else { return };
        let Some(l) = self.view.lines.get(no) else { return };
        if l.marks.is_empty() && l.link < 0 {
            return;
        }
        let mut goto: Option<usize> = None;
        let mut open_path: Option<String> = None;
        let mut close = false;
        let (c, badge) = if !l.marks.is_empty() {
            (sev_color(l.sev.max(0)), sev_name(l.sev.max(0)).to_string())
        } else {
            (LINK, "BAĞLANTI".to_string())
        };
        {
            {
                {
                    {
                        if !l.marks.is_empty() {
                            let mi = self
                                .sel_reason
                                .filter(|r| l.marks.contains(r))
                                .or_else(|| l.marks.iter().copied().max_by_key(|&i| self.view.reasons[i].sev))
                                .unwrap_or(l.marks[0]);
                            let m: &Mark = &self.view.reasons[mi];
                            ui.horizontal(|ui| {
                                widgets::badge(ui, &badge, c, theme::SURFACE);
                                ui.label(
                                    RichText::new(format!("Satır {}", no + 1))
                                        .size(12.0)
                                        .color(theme::FAINT),
                                );
                                ui.label(RichText::new(&m.label).font(sb(13.5)).color(theme::TEXT));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("✕").on_hover_text("Açıklamayı gizle").clicked() {
                                        close = true;
                                    }
                                });
                            });
                            let what = if !m.concept_tr.is_empty() {
                                m.concept_tr.clone()
                            } else {
                                format!("{}: {}", js_core::concepts::kind_plain(&m.kind), m.detail)
                            };
                            exp_row(ui, "Bu satır ne yapıyor", &what, theme::TEXT);
                            if !m.summary.is_empty() {
                                exp_row(ui, "Bulgu ne demek", &m.summary, theme::SUB);
                            }
                            let wh = if m.method.is_empty() {
                                "sınıfın geneli".to_string()
                            } else {
                                format!("{}() metodu", m.method)
                            };
                            exp_row(ui, "Kanıtın yeri", &format!("{wh} · {}", m.detail), theme::SUB);
                            if l.marks.len() > 1 {
                                let others: Vec<String> = l
                                    .marks
                                    .iter()
                                    .filter(|&&i| i != mi)
                                    .map(|&i| short(&self.view.reasons[i].label))
                                    .collect::<Vec<_>>();
                                let mut uniq: Vec<String> = Vec::new();
                                for o in others {
                                    if !uniq.contains(&o) {
                                        uniq.push(o);
                                    }
                                }
                                if !uniq.is_empty() {
                                    exp_row(ui, "Bu satırdaki diğer kanıtlar", &uniq.join(", "), theme::SUB);
                                }
                            }
                            // aynı bulgunun koddaki diğer satırları
                            let same: Vec<usize> = self
                                .view
                                .lines
                                .iter()
                                .filter(|x| {
                                    x.no != no && x.marks.iter().any(|&i| self.view.reasons[i].label == m.label)
                                })
                                .map(|x| x.no)
                                .collect();
                            if !same.is_empty() {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(
                                        RichText::new("Aynı bulgunun diğer satırları:")
                                            .size(12.0)
                                            .color(theme::FAINT),
                                    );
                                    for &x in same.iter().take(16) {
                                        if ui
                                            .link(RichText::new((x + 1).to_string()).size(12.0).color(theme::ACCENT_HI))
                                            .clicked()
                                        {
                                            goto = Some(x);
                                        }
                                    }
                                    if same.len() > 16 {
                                        ui.label(
                                            RichText::new(format!("+{}", same.len() - 16))
                                                .size(11.5)
                                                .color(theme::FAINT),
                                        );
                                    }
                                });
                            }
                        } else {
                            ui.horizontal(|ui| {
                                widgets::badge(ui, &badge, c, theme::SURFACE);
                                ui.label(
                                    RichText::new(format!("Satır {}", no + 1))
                                        .size(12.0)
                                        .color(theme::FAINT),
                                );
                                ui.label(
                                    RichText::new("İşaretli kodla birlikte çalışan satır")
                                        .font(sb(13.5))
                                        .color(theme::TEXT),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("✕").on_hover_text("Açıklamayı gizle").clicked() {
                                        close = true;
                                    }
                                });
                            });
                            exp_row(ui, "Bu satır", &l.note, theme::TEXT);
                            exp_row(
                                ui,
                                "Ne demek",
                                "Bu satırda kendi başına kanıt yok. Ama işaretli (hile / yasaklı) bir sınıfla birlikte çalışıyor: \
                                 hilenin çalışması için gereken parçalardan biri olabilir. Karar, bağlı sınıfın kanıtına göre verilir.",
                                theme::SUB,
                            );
                            for r in self.view.links.iter().take(3) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(RichText::new(r.sentence()).size(12.0).color(theme::SUB));
                                    if ui
                                        .link(
                                            RichText::new(format!("{} aç →", r.to_name))
                                                .size(12.0)
                                                .color(theme::ACCENT_HI),
                                        )
                                        .clicked()
                                    {
                                        open_path = Some(r.to_path.clone());
                                    }
                                });
                            }
                        }
                    }
                }
            }
        }
        if close {
            self.hide_explain = true;
        }
        if let Some(x) = goto {
            self.focus_line = Some(x);
            self.scroll_to = Some(x);
        }
        if let Some(p) = open_path {
            if let Some(i) = self.ins.entries.iter().position(|x| x.path == p) {
                self.select(i);
            }
        }
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let marks = self.marked_lines();
            let pos = self
                .focus_line
                .and_then(|f| marks.iter().position(|&m| m == f))
                .map(|p| (p + 1).to_string())
                .unwrap_or_else(|| "-".into());
            if widgets::button(ui, "◀ Önceki", Kind::Small).clicked() {
                self.step_mark(false);
            }
            ui.label(
                RichText::new(format!("işaretli satır {pos} / {}", marks.len()))
                    .size(12.0)
                    .color(theme::SUB),
            );
            if widgets::button(ui, "Sonraki ▶", Kind::Small).clicked() {
                self.step_mark(true);
            }
            ui.checkbox(
                &mut self.only_marked,
                RichText::new("Yalnız işaretli satırlar").size(12.0),
            );
            if self.view.decoded > 0 {
                ui.checkbox(
                    &mut self.only_decoded,
                    RichText::new(format!("Yalnız çözülen metinler ({})", self.view.decoded))
                        .size(12.0)
                        .color(C_DEC),
                );
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Bul", Kind::Small).clicked() {
                    self.find_code();
                }
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.code_query)
                        .hint_text("Kodda ara...")
                        .desired_width((ui.available_width() - 8.0).clamp(90.0, 170.0)),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.find_code();
                    r.request_focus();
                }
            });
        });
    }

    fn reasons(&mut self, ui: &mut Ui) {
        // aynı bulguya ait kanıtlar tek başlık altında
        let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, m) in self.view.reasons.iter().enumerate() {
            match groups.iter_mut().find(|g| g.0 == m.label) {
                Some(g) => g.1.push(i),
                None => groups.push((m.label.clone(), vec![i])),
            }
        }
        let mut goto: Option<(usize, usize)> = None;
        for (label, idx) in &groups {
            let m0: &Mark = &self.view.reasons[idx[0]];
            let c = sev_color(m0.sev);
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                widgets::badge(ui, sev_name(m0.sev), c, theme::SURFACE);
                ui.label(RichText::new(label).font(sb(13.5)).color(theme::TEXT));
            });
            ui.horizontal_top(|ui| {
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(&m0.summary).size(12.5).color(theme::SUB)).wrap());
            });
            for &i in idx.iter().take(40) {
                let m = &self.view.reasons[i];
                if m.detail.is_empty() {
                    continue;
                }
                let line = self.view.reason_line.get(i).copied().flatten();
                let sel = self.sel_reason == Some(i);
                let fr = egui::Frame::new()
                    .fill(if sel {
                        mix(theme::SURFACE, c, 0.14)
                    } else {
                        theme::SURFACE2
                    })
                    .stroke(Stroke::new(1.0_f32, if sel { c } else { theme::BORDER }))
                    .corner_radius(8.0)
                    .inner_margin(egui::Margin::symmetric(8, 5));
                let resp = fr
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(6.0, 14.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.0, c);
                            let wh = if m.method.is_empty() {
                                "sınıf geneli".to_string()
                            } else {
                                format!("{}()", m.method)
                            };
                            ui.label(RichText::new(wh).monospace().size(11.5).color(theme::ACCENT_HI));
                            ui.add(
                                egui::Label::new(RichText::new(&m.detail).monospace().size(11.5).color(theme::TEXT))
                                    .truncate(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let t = match line {
                                    Some(l) => format!("satır {} →", l + 1),
                                    None => "satırda yok".into(),
                                };
                                ui.label(RichText::new(t).size(11.5).color(theme::FAINT));
                            });
                        });
                        if !m.concept_tr.is_empty() {
                            ui.horizontal_top(|ui| {
                                ui.add_space(14.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("↳ {}", m.concept_tr))
                                            .size(12.0)
                                            .color(theme::SUB),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                    })
                    .response
                    .interact(Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if sel && self.reason_scroll && self.stable_frames >= 2 {
                    resp.scroll_to_me(Some(Align::Center));
                    self.reason_scroll = false;
                }
                if resp.clicked() {
                    goto = Some((i, line.unwrap_or(0)));
                }
            }
            if idx.len() > 40 {
                ui.label(
                    RichText::new(format!("(+{} kanıt daha)", idx.len() - 40))
                        .size(11.5)
                        .color(theme::FAINT),
                );
            }
            ui.add_space(4.0);
        }
        if let Some((i, l)) = goto {
            self.sel_reason = Some(i);
            self.focus_line = Some(l);
            self.scroll_to = Some(l);
            self.only_marked = false;
        }
    }

    fn code(&mut self, ui: &mut Ui) {
        let shown: Vec<usize> = if self.only_decoded {
            self.view
                .lines
                .iter()
                .filter(|l| l.text.contains("   \u{2192} ") || matches!(l.kind, LKind::Method))
                .map(|l| l.no)
                .collect()
        } else if self.only_marked {
            self.view
                .lines
                .iter()
                .filter(|l| l.sev >= 0 || l.link >= 0 || matches!(l.kind, LKind::Method | LKind::Header))
                .map(|l| l.no)
                .collect()
        } else {
            (0..self.view.lines.len()).collect()
        };
        let rh = 19.0;
        let map_w = 12.0;
        // kod alanı kesin dikdörtgenlerle çizilir (pencere boyutuyla geri besleme olmasın)
        let (outer, _) = ui.allocate_exact_size(ui.available_size(), Sense::hover());
        ui.painter().rect(
            outer,
            10.0,
            theme::CONTENT,
            Stroke::new(1.0_f32, theme::BORDER),
            egui::StrokeKind::Inside,
        );
        let inner = outer.shrink(4.0);
        let map_rect = Rect::from_min_max(pos2(inner.right() - map_w, inner.top()), inner.max);
        let code_rect = Rect::from_min_max(inner.min, pos2(map_rect.left() - 4.0, inner.bottom()));
        let height = code_rect.height();
        let code_w = code_rect.width();
        let mut cui = ui.new_child(egui::UiBuilder::new().max_rect(code_rect));
        cui.spacing_mut().item_spacing.y = 0.0;
        let mut sa = egui::ScrollArea::both()
            .id_salt(("code", self.sel))
            .auto_shrink([false, false])
            .max_width(code_w)
            .max_height(height);
        // pencerenin ilk boyut geçişinde ölçüler geçersizdir; kod alanının yüksekliği art arda karelerde
        // değişmeyene kadar kaydırma yapılmaz. Yeni açılan öğede hedef satır doğrudan ortalanır, aynı öğede oraya kayılır.
        let same = height > 0.0 && (height - self.last_h).abs() < 0.5;
        self.last_h = height;
        self.stable_frames = if same { self.stable_frames.saturating_add(1) } else { 0 };
        let stable = self.stable_frames >= 2;
        let pending = self.scroll_to;
        if let (Some(t), true) = (pending, stable) {
            let row = shown.iter().position(|&x| x >= t).unwrap_or(0);
            let en_cok = (shown.len() as f32 * rh - height).max(0.0);
            let hedef = (row as f32 * rh + rh / 2.0 - height / 2.0).clamp(0.0, en_cok);
            match self.kod_yer.filter(|k| k.0 == self.sel && self.scroll_tries == 0) {
                Some((_, y)) if !crate::halka::animasyon_kapali() => {
                    // uzak satırda yolun yalnızca son bölümü gösterilir
                    let uzak = height * 2.5;
                    self.kod_kay = Some((y.clamp(hedef - uzak, hedef + uzak), hedef, ui.input(|i| i.time)));
                    self.scroll_to = None;
                }
                _ => sa = sa.vertical_scroll_offset(hedef),
            }
        }
        if let Some((a, b, t0)) = self.kod_kay {
            let tekerlek = ui.input(|i| i.smooth_scroll_delta.y != 0.0 || i.pointer.any_down());
            let t = ((ui.input(|i| i.time) - t0) / 0.42) as f32;
            if tekerlek && t > 0.1 || self.kod_yer.is_none_or(|k| k.0 != self.sel) {
                self.kod_kay = None;
            } else {
                sa = sa.vertical_scroll_offset(a + (b - a) * (1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(4)));
                if t >= 1.0 {
                    self.kod_kay = None;
                }
                ui.ctx().request_repaint();
            }
        }
        let focus = self.focus_line;
        let sel_reason = self.sel_reason;
        let lang = self.view.lang;
        let digits = self.view.lines.len().to_string().len().max(3);
        let gutter = 10.0 + digits as f32 * 8.0;
        let mut clicked_line: Option<usize> = None;
        let cikti = sa.show_rows(&mut cui, rh, shown.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for &no in &shown[range] {
                let l = &self.view.lines[no];
                let txt = if l.text.is_empty() { " " } else { l.text.as_str() };
                let tcol = text_color(l.kind, l.sev);
                let g = ui.painter().layout_job(highlight(txt, l.kind, lang));
                // satır seçili kanıta aitse not o kanıtı anlatır, değilse satırın en önemli kanıtını
                let sel_m = sel_reason
                    .filter(|r| l.marks.contains(r))
                    .map(|r| &self.view.reasons[r]);
                let note = match sel_m {
                    Some(m) if !m.concept_tr.is_empty() => format!("{} — {}", short(&m.label), m.concept_tr),
                    Some(m) => short(&m.label),
                    None => l.note.clone(),
                };
                let linked = l.sev < 0 && l.link >= 0;
                let note_c = if linked { LINK } else { sev_color(l.sev) };
                let note_g = (!note.is_empty()).then(|| {
                    ui.painter()
                        .layout_no_wrap(format!("◀ {note}"), FontId::proportional(12.0), note_c)
                });
                let full_w = gutter + 10.0 + g.size().x + note_g.as_ref().map_or(0.0, |n| n.size().x + 24.0);
                let (rect, resp) = ui.allocate_exact_size(vec2(code_w.max(full_w), rh), Sense::click());
                let p = ui.painter();
                let c = sev_color(l.sev);
                let is_focus = focus == Some(no);
                let in_sel = sel_reason.is_some_and(|r| l.marks.contains(&r));
                if l.sev >= 0 {
                    let a = if is_focus || in_sel { 0.30 } else { 0.13 };
                    p.rect_filled(rect, 0.0, mix(theme::CONTENT, c, a));
                    p.rect_filled(
                        Rect::from_min_size(rect.left_top() + vec2(gutter, 0.0), vec2(3.0, rh)),
                        0.0,
                        c,
                    );
                } else if linked {
                    let a = if is_focus { 0.24 } else { 0.09 };
                    p.rect_filled(rect, 0.0, mix(theme::CONTENT, LINK, a));
                    // bağlantı satırı: kesik şerit (kanıttan ayırt edilsin)
                    let mut y = rect.top();
                    while y < rect.bottom() {
                        p.rect_filled(
                            Rect::from_min_size(pos2(rect.left() + gutter, y), vec2(3.0, 5.0)),
                            0.0,
                            LINK,
                        );
                        y += 8.0;
                    }
                } else if is_focus {
                    p.rect_filled(rect, 0.0, theme::SELECT);
                } else if resp.hovered() {
                    p.rect_filled(rect, 0.0, theme::SURFACE);
                }
                p.text(
                    pos2(rect.left() + gutter - 6.0, rect.center().y),
                    egui::Align2::RIGHT_CENTER,
                    (no + 1).to_string(),
                    FontId::monospace(11.0),
                    if l.sev >= 0 {
                        c
                    } else if linked {
                        LINK
                    } else {
                        theme::FAINT
                    },
                );
                let tx = rect.left() + gutter + 10.0;
                let gw = g.size().x;
                p.galley(pos2(tx, rect.center().y - g.size().y / 2.0), g, tcol);
                if let Some(ng) = note_g {
                    p.galley(pos2(tx + gw + 24.0, rect.center().y - ng.size().y / 2.0), ng, note_c);
                }
                if resp.clicked() {
                    clicked_line = Some(no);
                }
            }
        });
        if stable {
            self.kod_yer = Some((self.sel, cikti.state.offset.y));
        }
        if self.scroll_to.is_some() && stable {
            self.scroll_tries += 1;
            if self.scroll_tries >= 2 {
                self.scroll_to = None;
                self.scroll_tries = 0;
            }
        }
        // işaret haritası (sağ kenar): renkli çizgiler kanıt satırlarıdır, tıklayınca oraya gider
        let mresp = ui.interact(map_rect, egui::Id::new(("insp_map", self.sel)), Sense::click());
        let p = ui.painter();
        p.rect_filled(map_rect, 4.0, theme::SURFACE);
        let n = shown.len().max(1) as f32;
        for (row, &no) in shown.iter().enumerate() {
            let ln = &self.view.lines[no];
            if ln.sev >= 0 || ln.link >= 0 {
                let y = map_rect.top() + (row as f32 / n) * map_rect.height();
                p.rect_filled(
                    Rect::from_min_size(pos2(map_rect.left() + 2.0, y), vec2(map_w - 4.0, 3.0)),
                    1.0,
                    if ln.sev >= 0 { sev_color(ln.sev) } else { LINK },
                );
            }
        }
        if mresp.clicked() {
            if let Some(pp) = mresp.interact_pointer_pos() {
                let f = ((pp.y - map_rect.top()) / map_rect.height()).clamp(0.0, 1.0);
                let row = ((f * n) as usize).min(shown.len().saturating_sub(1));
                if let Some(&no) = shown.get(row) {
                    self.scroll_to = Some(no);
                    self.focus_line = Some(no);
                }
            }
        }
        mresp.on_hover_text("İşaret haritası: renkli çizgiler kanıt satırlarıdır, tıklayınca oraya gider");
        if let Some(no) = clicked_line {
            self.hide_explain = false;
            self.focus_line = Some(no);
            self.sel_reason = self.view.lines[no].marks.first().copied();
            self.reason_scroll = self.sel_reason.is_some();
        }
    }
}

/// Açıklama panelinde "Başlık: metin" satırı (metin sarar).
fn exp_row(ui: &mut Ui, k: &str, v: &str, c: Color32) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.add_sized(
            vec2(150.0, 16.0),
            egui::Label::new(RichText::new(format!("{k}:")).size(12.0).color(theme::FAINT)),
        );
        ui.add(egui::Label::new(RichText::new(v).size(12.5).color(c)).wrap());
    });
}

fn short(l: &str) -> String {
    if l.ends_with(')') {
        if let Some(p) = l.rfind(" (") {
            return l[..p].to_string();
        }
    }
    l.to_string()
}

fn text_color(k: LKind, sev: i8) -> Color32 {
    if sev >= 1 {
        return theme::TEXT;
    }
    match k {
        LKind::Annot => Color32::from_rgb(0xc7, 0x92, 0xea),
        LKind::Method => theme::ACCENT_HI,
        LKind::Header => Color32::from_rgb(0xe8, 0xc0, 0x7a),
        LKind::Field => Color32::from_rgb(0x9c, 0xdc, 0xc8),
        LKind::Comment => theme::FAINT,
        LKind::Blank => theme::FAINT,
        LKind::Code => theme::SUB,
    }
}

/// Renk açıklaması (sağdan sola düzende çağrılır).
fn legend(ui: &mut Ui) {
    ui.label(RichText::new("bağlantı").size(11.5).color(theme::FAINT));
    let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    ui.painter().rect_filled(r, 2.0, LINK);
    for (s, t) in [(0i8, "bilgi"), (1, "şüpheli"), (2, "yasaklı"), (3, "kesin")] {
        ui.label(RichText::new(t).size(11.5).color(theme::FAINT));
        let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        ui.painter().rect_filled(r, 2.0, sev_color(s));
    }
    ui.label(RichText::new("Renkler:").size(11.5).color(theme::FAINT));
}

// ---------------------------------------------------------------- sözdizimi renklendirme

const C_KW: Color32 = Color32::from_rgb(0xc7, 0x92, 0xea);
const C_STR: Color32 = Color32::from_rgb(0xa5, 0xd6, 0xa7);
const C_NUM: Color32 = Color32::from_rgb(0xf7, 0xa7, 0x6c);
const C_TYPE: Color32 = Color32::from_rgb(0xe8, 0xc0, 0x7a);
const C_FIELD: Color32 = Color32::from_rgb(0x9c, 0xdc, 0xc8);
const C_CALL: Color32 = Color32::from_rgb(0x82, 0xaa, 0xff);
const C_DEC: Color32 = Color32::from_rgb(0xff, 0xd8, 0x66);
const C_KEY: Color32 = Color32::from_rgb(0x89, 0xdd, 0xff);

const KEYWORDS: &[&str] = &[
    "public",
    "private",
    "protected",
    "static",
    "final",
    "abstract",
    "native",
    "synchronized",
    "transient",
    "volatile",
    "class",
    "interface",
    "enum",
    "record",
    "extends",
    "implements",
    "package",
    "import",
    "void",
    "int",
    "long",
    "short",
    "byte",
    "char",
    "boolean",
    "float",
    "double",
    "true",
    "false",
    "null",
    "new",
    "return",
    "this",
    "super",
    "strictfp",
    "default",
    "throws",
];

fn put(job: &mut LayoutJob, s: &str, c: Color32) {
    if !s.is_empty() {
        job.append(s, 0.0, TextFormat::simple(FontId::monospace(12.5), c));
    }
}

/// Genel kod parçası: metinler, sayılar, anahtar kelimeler, çağrılar, yorumlar.
fn code_tokens(job: &mut LayoutJob, s: &str, base: Color32) {
    let ch: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < ch.len() {
        let (bi, c) = ch[i];
        if c == '/' && ch.get(i + 1).map(|x| x.1) == Some('/') {
            put(job, &s[bi..], theme::FAINT);
            return;
        }
        if c == '"' {
            let mut j = i + 1;
            let mut esc = false;
            while j < ch.len() {
                let cj = ch[j].1;
                if esc {
                    esc = false;
                } else if cj == '\\' {
                    esc = true;
                } else if cj == '"' {
                    break;
                }
                j += 1;
            }
            let end = ch.get(j + 1).map_or(s.len(), |x| x.0);
            put(job, &s[bi..end], C_STR);
            i = j + 1;
            continue;
        }
        if c.is_ascii_digit()
            || (c == '-'
                && ch.get(i + 1).is_some_and(|x| x.1.is_ascii_digit())
                && (i == 0 || !ch[i - 1].1.is_alphanumeric()))
        {
            let mut j = i + 1;
            while j < ch.len() && (ch[j].1.is_ascii_alphanumeric() || ch[j].1 == '.') {
                j += 1;
            }
            let end = ch.get(j).map_or(s.len(), |x| x.0);
            put(job, &s[bi..end], C_NUM);
            i = j;
            continue;
        }
        if c.is_alphabetic()
            || c == '_'
            || c == '$'
            || c == '<' && ch.get(i + 1).is_some_and(|x| x.1 == 'i' || x.1 == 'c')
        {
            let mut j = i + 1;
            while j < ch.len() && (ch[j].1.is_alphanumeric() || matches!(ch[j].1, '_' | '$' | '.' | '>' | '<')) {
                if ch[j].1 == '>' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            let end = ch.get(j).map_or(s.len(), |x| x.0);
            let w = &s[bi..end];
            let next = ch.get(j).map(|x| x.1);
            let col = if KEYWORDS.contains(&w) {
                C_KW
            } else if next == Some('(') {
                C_CALL
            } else if w.chars().next().is_some_and(|x| x.is_uppercase()) {
                C_TYPE
            } else {
                base
            };
            put(job, w, col);
            i = j;
            continue;
        }
        let mut j = i + 1;
        while j < ch.len() {
            let cj = ch[j].1;
            if cj == '"' || cj.is_alphanumeric() || matches!(cj, '_' | '$' | '-' | '/') {
                break;
            }
            j += 1;
        }
        let end = ch.get(j).map_or(s.len(), |x| x.0);
        put(
            job,
            &s[bi..end],
            if s[bi..end].trim().is_empty() {
                base
            } else {
                theme::MUTED
            },
        );
        i = j;
    }
}

fn opcode_color(op: &str) -> Color32 {
    if op.starts_with("invoke") {
        C_CALL
    } else if op.starts_with("get") || op.starts_with("put") {
        C_FIELD
    } else if op.starts_with("ldc") || op.ends_with("push") || op.starts_with("iconst") || op.starts_with("lconst") {
        C_NUM
    } else if op.starts_with("if")
        || op.starts_with("goto")
        || op.ends_with("switch")
        || op.ends_with("return")
        || op == "athrow"
    {
        C_KW
    } else if op == "new" || op.starts_with("new") || op == "checkcast" || op == "instanceof" {
        C_TYPE
    } else {
        theme::SUB
    }
}

/// Bir satırı diline göre renklendirir.
fn highlight(text: &str, kind: LKind, lang: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    let base = text_color(kind, -1);
    match lang {
        "bytecode" => {
            if kind == LKind::Code {
                // "   123: opcode   argümanlar   → "çözülen metin""
                let (code, dec) = match text.find("   \u{2192} ") {
                    Some(p) => (&text[..p], Some(&text[p..])),
                    None => (text, None),
                };
                let t = code.trim_start();
                let lead = code.len() - t.len();
                if let Some(colon) = t.find(": ").filter(|&c| t[..c].chars().all(|x| x.is_ascii_digit())) {
                    put(&mut job, &code[..lead + colon + 2], theme::FAINT);
                    let rest = &t[colon + 2..];
                    let op_end = rest.find(' ').unwrap_or(rest.len());
                    put(&mut job, &rest[..op_end], opcode_color(&rest[..op_end]));
                    code_tokens(&mut job, &rest[op_end..], theme::TEXT);
                } else {
                    code_tokens(&mut job, code, base);
                }
                if let Some(d) = dec {
                    job.append(
                        d,
                        0.0,
                        TextFormat {
                            font_id: FontId::monospace(12.5),
                            color: C_DEC,
                            background: Color32::from_rgba_unmultiplied(0xff, 0xd8, 0x66, 18),
                            ..Default::default()
                        },
                    );
                }
            } else if kind == LKind::Comment {
                put(&mut job, text, theme::FAINT);
            } else {
                code_tokens(&mut job, text, base);
            }
        }
        "json" => json_tokens(&mut job, text),
        "manifest" => match text.split_once(':') {
            Some((k, v)) if !k.starts_with(' ') => {
                put(&mut job, k, C_KEY);
                put(&mut job, ":", theme::FAINT);
                put(&mut job, v, theme::TEXT);
            }
            _ => put(&mut job, text, theme::TEXT),
        },
        "hex" => {
            let (off, rest) = text.split_at(text.len().min(8));
            put(&mut job, off, theme::FAINT);
            let hex_end = (10 + 48).min(rest.len());
            put(&mut job, &rest[..hex_end], theme::SUB);
            put(&mut job, &rest[hex_end..], C_STR);
        }
        "pe" => {
            if kind == LKind::Comment {
                put(&mut job, text, theme::FAINT);
            } else if kind == LKind::Header {
                put(&mut job, text, C_TYPE);
            } else if text.trim_start().starts_with("0x") {
                code_tokens(&mut job, text, theme::TEXT);
            } else {
                put(&mut job, text, theme::TEXT);
            }
        }
        _ => put(&mut job, text, if lang == "text" { theme::TEXT } else { base }),
    }
    job
}

fn json_tokens(job: &mut LayoutJob, s: &str) {
    let ch: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < ch.len() {
        let (bi, c) = ch[i];
        if c == '"' {
            let mut j = i + 1;
            let mut esc = false;
            while j < ch.len() {
                let cj = ch[j].1;
                if esc {
                    esc = false;
                } else if cj == '\\' {
                    esc = true;
                } else if cj == '"' {
                    break;
                }
                j += 1;
            }
            let end = ch.get(j + 1).map_or(s.len(), |x| x.0);
            // ardından ':' geliyorsa anahtar
            let mut k = j + 1;
            while k < ch.len() && ch[k].1 == ' ' {
                k += 1;
            }
            let is_key = ch.get(k).map(|x| x.1) == Some(':');
            put(job, &s[bi..end], if is_key { C_KEY } else { C_STR });
            i = j + 1;
            continue;
        }
        if c.is_ascii_digit() || c == '-' {
            let mut j = i + 1;
            while j < ch.len() && (ch[j].1.is_ascii_digit() || matches!(ch[j].1, '.' | 'e' | 'E' | '+' | '-')) {
                j += 1;
            }
            let end = ch.get(j).map_or(s.len(), |x| x.0);
            put(job, &s[bi..end], C_NUM);
            i = j;
            continue;
        }
        if c.is_alphabetic() {
            let mut j = i + 1;
            while j < ch.len() && ch[j].1.is_alphabetic() {
                j += 1;
            }
            let end = ch.get(j).map_or(s.len(), |x| x.0);
            put(job, &s[bi..end], C_KW);
            i = j;
            continue;
        }
        let end = ch.get(i + 1).map_or(s.len(), |x| x.0);
        put(
            job,
            &s[bi..end],
            if c.is_whitespace() { theme::TEXT } else { theme::MUTED },
        );
        i += 1;
    }
}
