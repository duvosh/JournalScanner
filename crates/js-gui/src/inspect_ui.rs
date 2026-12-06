//! "Kodu incele" penceresi: JD-GUI / Recaf benzeri sınıf ve kod görüntüleyici.
//!
//! Sol: dosyanın içindeki öğeler (sınıflar, gömülü jar'lar, DLL'ler), önem sırasına göre gruplu
//! (KESİN HİLE -> YASAKLI -> ŞÜPHELİ -> BİLGİ -> temiz). Sağ üst: seçili öğe nedir ve NEDEN
//! işaretlendi (bulgu, sade özet, her kanıt ve o kodun ne işe yaradığı). Sağ alt: çözülmüş kod;
//! kanıt satırları renkli, yanında açıklaması; sağ kenarda işaretlerin haritası.

use crate::api::basename;
use crate::icons::Icon;
use crate::theme::{self, mix, sb};
use crate::widgets::{self, Kind};
use egui::{pos2, vec2, Align, Color32, FontId, Layout, Rect, RichText, Sense, Stroke, Ui};
use js_core::disasm::LKind;
use js_core::inspect::{sev_name, EKind, Inspect, Mark, View};
use js_core::jar::ScanResult;

pub fn sev_color(s: i8) -> Color32 {
    match s {
        3 => theme::BAD,
        2 => theme::WARN,
        1 => theme::SUS,
        0 => theme::INFO,
        _ => theme::FAINT,
    }
}

const GROUPS: [(i8, &str); 5] = [
    (3, "KESİN HİLE"),
    (2, "YASAKLI İŞLEV"),
    (1, "ŞÜPHELİ"),
    (0, "BİLGİ"),
    (-1, "TEMİZ / İŞARETSİZ"),
];

enum Row {
    Head(i8, usize),
    Item(usize),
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
    focus_line: Option<usize>,
    sel_reason: Option<usize>,
    reason_scroll: bool,
    /// Hedef satıra kaç kararlı karede kaydırıldı.
    scroll_tries: u8,
    /// Arka arkaya kaç karedir yerleşim kararlı (pencerenin ilk boyut geçişinde ölçüler geçersizdir).
    stable_frames: u8,
    last_h: f32,
}

impl InspectWin {
    pub fn new(path: &str, res: Option<&ScanResult>) -> Self {
        let ins = Inspect::open(path, res);
        let view = ins.view(0);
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
            focus_line: None,
            sel_reason: None,
            reason_scroll: false,
            scroll_tries: 0,
            stable_frames: 0,
            last_h: 0.0,
        };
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

    fn select(&mut self, i: usize) {
        if i == self.sel {
            return;
        }
        self.sel = i;
        self.view = self.ins.view(i);
        self.sel_reason = None;
        self.focus_line = None;
        self.scroll_to = Some(0);
        self.jump_first_mark();
    }

    fn jump_first_mark(&mut self) {
        if let Some(l) = self.view.lines.iter().position(|l| l.sev >= 1) {
            self.focus_line = Some(l);
            self.scroll_to = Some(l);
        }
    }

    fn marked_lines(&self) -> Vec<usize> {
        self.view.lines.iter().filter(|l| l.sev >= 0).map(|l| l.no).collect()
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
        let size = vec2((screen.width() - 72.0).max(560.0), (screen.height() - 104.0).max(360.0));
        let mut open = self.open;
        let title = format!("Kod İnceleme — {}", basename(&self.ins.file));
        egui::Window::new(RichText::new(title).font(sb(14.0)).color(theme::TEXT))
            .id(egui::Id::new("kod_inceleme"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size(size)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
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
            ui.add(
                egui::Label::new(
                    RichText::new(basename(&self.ins.file))
                        .font(sb(15.0))
                        .color(theme::TEXT),
                )
                .truncate(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                legend(ui);
                ui.add_space(10.0);
                let c = self.ins.counts();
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
            });
        });
        if !self.ins.file_marks.is_empty() {
            ui.add_space(4.0);
            widgets::card(8).show(ui, |ui| {
                widgets::section_label(ui, "DOSYANIN GENELİNE AİT KANITLAR");
                for m in self.ins.file_marks.iter().take(6) {
                    ui.horizontal_wrapped(|ui| {
                        widgets::badge(ui, sev_name(m.sev), sev_color(m.sev), theme::SURFACE);
                        ui.label(RichText::new(&m.label).font(sb(13.0)).color(theme::TEXT));
                        if !m.detail.is_empty() {
                            ui.label(RichText::new(&m.detail).monospace().size(12.0).color(theme::MUTED));
                        }
                    });
                }
            });
        }
    }

    fn rows(&self) -> Vec<Row> {
        let q = self.query.to_lowercase();
        let mut out = Vec::new();
        for (s, _) in GROUPS {
            let items: Vec<usize> = self
                .ins
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.sev == s && (q.is_empty() || e.path.to_lowercase().contains(&q)))
                .map(|(i, _)| i)
                .collect();
            if items.is_empty() {
                continue;
            }
            let only_group = out.is_empty();
            out.push(Row::Head(s, items.len()));
            if s < 0 && !self.show_clean && q.is_empty() && !only_group {
                continue;
            }
            out.extend(items.into_iter().map(Row::Item));
        }
        out
    }

    fn tree(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Sınıf / dosya ara...")
                    .desired_width(ui.available_width()),
            );
        });
        ui.add_space(4.0);
        let rows = self.rows();
        let rh = 38.0;
        let mut clicked: Option<usize> = None;
        let mut toggle_clean = false;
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
                        Row::Item(i) => {
                            let e = &self.ins.entries[*i];
                            let sel = *i == self.sel;
                            let c = sev_color(e.sev);
                            let bg = if sel {
                                theme::SELECT
                            } else if resp.hovered() {
                                theme::HOVER_ROW
                            } else {
                                Color32::TRANSPARENT
                            };
                            p.rect_filled(rect.shrink2(vec2(0.0, 1.0)), 6.0, bg);
                            if e.sev >= 0 {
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
                            let w = rect.width() - 52.0;
                            widgets::text_at(
                                ui,
                                rect.left() + 12.0,
                                rect.top() + 12.0,
                                w,
                                &format!("{file}{kind}"),
                                FontId::proportional(13.0),
                                if e.sev >= 0 { theme::TEXT } else { theme::SUB },
                            );
                            let sub = match e.marks.first() {
                                Some(m) => short(&m.label),
                                None => dir.replace('/', "."),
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
                                } else {
                                    theme::FAINT
                                },
                            );
                            if !e.marks.is_empty() {
                                let t = e.marks.len().to_string();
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
        if let Some(i) = clicked {
            self.select(i);
        }
    }

    fn right(&mut self, ui: &mut Ui) {
        let e = match self.ins.entries.get(self.sel) {
            Some(e) => e.clone(),
            None => return,
        };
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
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    for (k, v) in self.view.facts.iter().rev() {
                        ui.label(RichText::new(v).size(11.5).color(theme::SUB));
                        ui.label(RichText::new(format!("{k}:")).size(11.5).color(theme::FAINT));
                    }
                });
            });
            if !self.view.role.is_empty() {
                ui.add(egui::Label::new(RichText::new(&self.view.role).size(12.5).color(theme::SUB)).wrap());
            }
            if !self.view.error.is_empty() {
                ui.colored_label(theme::WARN, &self.view.error);
            }
        });
        ui.add_space(6.0);
        // --- neden işaretlendi
        if !self.view.reasons.is_empty() {
            let h = (ui.available_height() * 0.30).clamp(100.0, 250.0);
            widgets::card(10).show(ui, |ui| {
                ui.set_width(ui.available_width());
                widgets::section_label(ui, "NEDEN İŞARETLENDİ  —  bir kanıta tıklayınca koddaki satırına gider");
                egui::ScrollArea::vertical()
                    .id_salt(("reasons", self.sel))
                    .max_height(h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| self.reasons(ui));
            });
            ui.add_space(6.0);
        }
        self.toolbar(ui);
        ui.add_space(4.0);
        self.code(ui);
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
            if widgets::button(ui, None, "◀ Önceki", Kind::Small).clicked() {
                self.step_mark(false);
            }
            ui.label(
                RichText::new(format!("işaretli satır {pos} / {}", marks.len()))
                    .size(12.0)
                    .color(theme::SUB),
            );
            if widgets::button(ui, None, "Sonraki ▶", Kind::Small).clicked() {
                self.step_mark(true);
            }
            ui.checkbox(
                &mut self.only_marked,
                RichText::new("Yalnız işaretli satırlar").size(12.0),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, Some(Icon::Search), "Bul", Kind::Small).clicked() {
                    self.find_code();
                }
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.code_query)
                        .hint_text("Kodda ara...")
                        .desired_width(170.0),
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
        let shown: Vec<usize> = if self.only_marked {
            self.view
                .lines
                .iter()
                .filter(|l| l.sev >= 0 || matches!(l.kind, LKind::Method | LKind::Header))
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
        // değişmeyene kadar kaydırma yapılmaz. Kararlı karelerde hedef satır doğrudan ortalanır (animasyonsuz).
        let same = height > 0.0 && (height - self.last_h).abs() < 0.5;
        self.last_h = height;
        self.stable_frames = if same { self.stable_frames.saturating_add(1) } else { 0 };
        let stable = self.stable_frames >= 2;
        let pending = self.scroll_to;
        if let (Some(t), true) = (pending, stable) {
            let row = shown.iter().position(|&x| x >= t).unwrap_or(0);
            sa = sa.vertical_scroll_offset((row as f32 * rh + rh / 2.0 - height / 2.0).max(0.0));
        }
        let focus = self.focus_line;
        let sel_reason = self.sel_reason;
        let digits = self.view.lines.len().to_string().len().max(3);
        let gutter = 10.0 + digits as f32 * 8.0;
        let mut clicked_line: Option<usize> = None;
        sa.show_rows(&mut cui, rh, shown.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for &no in &shown[range] {
                let l = &self.view.lines[no];
                let txt = if l.text.is_empty() { " " } else { l.text.as_str() };
                let tcol = text_color(l.kind, l.sev);
                let g = ui
                    .painter()
                    .layout_no_wrap(txt.to_string(), FontId::monospace(12.5), tcol);
                // satır seçili kanıta aitse not o kanıtı anlatır, değilse satırın en önemli kanıtını
                let sel_m = sel_reason
                    .filter(|r| l.marks.contains(r))
                    .map(|r| &self.view.reasons[r]);
                let note = match sel_m {
                    Some(m) if !m.concept_tr.is_empty() => format!("{} — {}", short(&m.label), m.concept_tr),
                    Some(m) => short(&m.label),
                    None => l.note.clone(),
                };
                let note_g = (!note.is_empty()).then(|| {
                    ui.painter()
                        .layout_no_wrap(format!("◀ {note}"), FontId::proportional(12.0), sev_color(l.sev))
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
                } else if is_focus {
                    p.rect_filled(rect, 0.0, theme::SELECT);
                } else if resp.hovered() {
                    p.rect_filled(rect, 0.0, theme::ALT_ROW);
                }
                p.text(
                    pos2(rect.left() + gutter - 6.0, rect.center().y),
                    egui::Align2::RIGHT_CENTER,
                    (no + 1).to_string(),
                    FontId::monospace(11.0),
                    if l.sev >= 0 { c } else { theme::FAINT },
                );
                let tx = rect.left() + gutter + 10.0;
                let gw = g.size().x;
                p.galley(pos2(tx, rect.center().y - g.size().y / 2.0), g, tcol);
                if let Some(ng) = note_g {
                    p.galley(pos2(tx + gw + 24.0, rect.center().y - ng.size().y / 2.0), ng, c);
                }
                if resp.clicked() {
                    clicked_line = Some(no);
                }
            }
        });
        if pending.is_some() && stable {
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
            if self.view.lines[no].sev >= 0 {
                let y = map_rect.top() + (row as f32 / n) * map_rect.height();
                p.rect_filled(
                    Rect::from_min_size(pos2(map_rect.left() + 2.0, y), vec2(map_w - 4.0, 3.0)),
                    1.0,
                    sev_color(self.view.lines[no].sev),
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
            self.focus_line = Some(no);
            self.sel_reason = self.view.lines[no].marks.first().copied();
            self.reason_scroll = self.sel_reason.is_some();
        }
    }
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
    for (s, t) in [(0i8, "bilgi"), (1, "şüpheli"), (2, "yasaklı"), (3, "kesin")] {
        ui.label(RichText::new(t).size(11.5).color(theme::FAINT));
        let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        ui.painter().rect_filled(r, 2.0, sev_color(s));
    }
    ui.label(RichText::new("Renkler:").size(11.5).color(theme::FAINT));
}
