//! Yazı ve hareket yardımcıları: harf aralıklı büyük yazı, harf harf / kelime kelime belirme, ölçekli yazı.

use crate::theme::{bi, sb, BG};
use egui::text::{LayoutJob, TextFormat, TextWrapping};
use egui::{pos2, vec2, Color32, FontId, Galley, Painter, Pos2, Rect, Response, Sense, Shape, Ui};
use std::sync::Arc;

/// Hızlı başlayıp yumuşak duran geçiş (0..1).
pub fn yumusak(t: f32) -> f32 {
    if t >= 1.0 {
        1.0
    } else {
        1.0 - 2f32.powf(-10.0 * t.max(0.0))
    }
}

/// `bas` anında başlayan hareketin yumuşatılmış ilerlemesi.
pub fn gir(simdi: f64, bas: f64, gecikme: f32, sure: f32) -> f32 {
    yumusak(((simdi - bas) as f32 - gecikme) / sure)
}

/// Pencere boyuna göre değişen yazı boyu. Her ara boy yazı atlasını büyütmesin diye 2 piksele yuvarlanır.
pub fn boy(deger: f32, en_az: f32, en_cok: f32) -> f32 {
    (deger.clamp(en_az, en_cok) / 2.0).round() * 2.0
}

#[derive(Clone)]
pub struct Stil {
    pub font: FontId,
    /// Harf aralığı, yazı boyuna oranla.
    pub aralik: f32,
    /// Satır yüksekliği, yazı boyuna oranla (0 = yazı tipinin kendisi).
    pub satir: f32,
    pub renk: Color32,
}

impl Stil {
    /// Kalın başlık yazısı.
    pub fn baslik(boy: f32, renk: Color32) -> Self {
        Stil {
            font: sb(boy),
            aralik: if boy >= 38.0 {
                -0.03
            } else if boy >= 24.0 {
                -0.018
            } else {
                -0.008
            },
            satir: 0.0,
            renk,
        }
    }
    /// Kalın eğik başlık: bulunan şeyin adı ve karar.
    pub fn egik(boy: f32, renk: Color32) -> Self {
        Stil {
            font: bi(boy),
            ..Self::baslik(boy, renk)
        }
    }
    pub fn duz(boy: f32, renk: Color32) -> Self {
        Stil {
            font: FontId::proportional(boy),
            aralik: 0.0,
            satir: 0.0,
            renk,
        }
    }
    pub fn satir(mut self, s: f32) -> Self {
        self.satir = s;
        self
    }
    fn bicim(&self) -> TextFormat {
        TextFormat {
            font_id: self.font.clone(),
            extra_letter_spacing: self.aralik * self.font.size,
            line_height: (self.satir > 0.0).then_some(self.satir * self.font.size),
            color: self.renk,
            ..Default::default()
        }
    }
}

pub fn yaz(ui: &Ui, metin: &str, s: &Stil) -> Arc<Galley> {
    sar(ui, metin, s, f32::INFINITY, usize::MAX)
}

/// Yazıyı `en` genişliğinde sarar; `satir` satırdan fazlası "…" ile kesilir.
pub fn sar(ui: &Ui, metin: &str, s: &Stil, en: f32, satir: usize) -> Arc<Galley> {
    let mut job = LayoutJob::single_section(metin.to_string(), s.bicim());
    job.wrap = TextWrapping {
        max_width: en,
        max_rows: satir,
        break_anywhere: satir == 1,
        overflow_character: Some('…'),
    };
    ui.fonts(|f| f.layout_job(job))
}

pub fn sar_ortala(ui: &Ui, metin: &str, s: &Stil, en: f32, satir: usize) -> Arc<Galley> {
    let mut job = LayoutJob::single_section(metin.to_string(), s.bicim());
    job.wrap = TextWrapping {
        max_width: en,
        max_rows: satir,
        break_anywhere: false,
        overflow_character: Some('…'),
    };
    job.halign = egui::Align::Center;
    ui.fonts(|f| f.layout_job(job))
}

/// Yazıyı harf harf (ya da kelime kelime) alttan yükselterek çizer. Bitince `true` döner.
pub fn belir(p: &Painter, pos: Pos2, g: &Arc<Galley>, renk: Color32, gecen: f32, adim: f32, kelime: bool) -> bool {
    const SURE: f32 = 0.75;
    let n: usize = g.rows.iter().map(|r| r.glyphs.len()).sum();
    if gecen >= SURE + n as f32 * adim {
        p.galley(pos, g.clone(), renk);
        return true;
    }
    let mut sira = 0usize;
    for r in &g.rows {
        let kutu = r.rect.translate(pos.to_vec2());
        let kp = p.with_clip_rect(
            kutu.expand2(vec2(kutu.height(), kutu.height() * 0.08))
                .intersect(p.clip_rect()),
        );
        for h in &r.glyphs {
            if h.chr == ' ' {
                sira += 1;
                continue;
            }
            let e = yumusak((gecen - sira as f32 * adim) / SURE);
            if !kelime {
                sira += 1;
            }
            if e <= 0.0 {
                continue;
            }
            let f = &g.job.sections[h.section_index as usize].format;
            let hg = p.layout_no_wrap(h.chr.to_string(), f.font_id.clone(), renk);
            let y = pos.y + r.rect.top() + (r.rect.height() - hg.size().y) / 2.0;
            kp.galley(pos2(pos.x + h.pos.x, y + (1.0 - e) * kutu.height() * 1.15), hg, renk);
        }
    }
    false
}

/// Yazıyı `olcek` katında çizer (uçan başlıklar için; yeni yazı boyu üretmez).
pub fn olcekli(p: &Painter, pos: Pos2, g: &Arc<Galley>, olcek: f32, renk: Color32) {
    let mut s: Shape = egui::epaint::TextShape::new(Pos2::ZERO, g.clone(), renk)
        .with_override_text_color(renk)
        .into();
    s.transform(egui::emath::TSTransform::new(pos.to_vec2(), olcek));
    p.add(s);
}

/// Görünmez tıklama alanı; klavyeyle gelince ince çerçeve gösterir.
pub fn alan(ui: &Ui, r: Rect, id: impl std::hash::Hash) -> Response {
    let resp = ui.interact(r, ui.id().with(id), Sense::click());
    if resp.has_focus() {
        ui.painter().rect_stroke(
            r.expand(3.0),
            4.0,
            egui::Stroke::new(1.5_f32, Color32::from_gray(0x8a)),
            egui::StrokeKind::Outside,
        );
    }
    if ui.is_enabled() {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Yazı düğmesi: üstüne gelince `parlak` renge döner. `alti`: altı çizili.
pub fn baglanti(
    ui: &Ui,
    pos: Pos2,
    metin: &str,
    s: &Stil,
    parlak: Color32,
    alti: bool,
    id: impl std::hash::Hash,
) -> Response {
    let g = yaz(ui, metin, s);
    let r = Rect::from_min_size(pos, g.size());
    let resp = alan(ui, r.expand2(vec2(2.0, 3.0)), id);
    let t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), 0.15);
    let c = crate::theme::mix(s.renk, parlak, t);
    ui.painter().galley_with_override_text_color(pos, g, c);
    if alti {
        ui.painter().hline(
            r.x_range(),
            r.bottom() + 0.5,
            egui::Stroke::new(1.0_f32, c.gamma_multiply(0.5)),
        );
    }
    resp
}

/// Galerinin ilk satırının taban çizgisi (yan yana duran farklı boyları hizalamak için).
pub fn taban(g: &Galley) -> f32 {
    g.rows.first().and_then(|r| r.glyphs.first()).map_or(0.0, |h| h.pos.y)
}

/// Yazının altındaki efekti yumuşakça karartır. `ys`: (yükseklik, koyuluk); `sag`: sağ kenarda sönme payı.
pub fn perde(ui: &Ui, x0: f32, x1: f32, ys: &[(f32, f32)], sag: f32) {
    let xs = [(x0, 1.0), (x1 - sag, 1.0), (x1, if sag > 0.0 { 0.0 } else { 1.0 })];
    let mut m = egui::Mesh::default();
    for &(y, k) in ys {
        for (x, kx) in xs {
            m.colored_vertex(pos2(x, y), BG.gamma_multiply(k * kx));
        }
    }
    for i in 0..ys.len() as u32 - 1 {
        for j in 0..2 {
            let a = i * 3 + j;
            m.add_triangle(a, a + 1, a + 3);
            m.add_triangle(a + 1, a + 4, a + 3);
        }
    }
    ui.painter().add(Shape::mesh(m));
}
