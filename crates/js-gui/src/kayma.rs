//! Yumuşak kaydırma: tekerlek adımları bir yaya verilir, içerik hızlanıp yavaşlayarak yerine oturur.
//! Listenin ucuna gelince içerik hafifçe esneyip döner.

use egui::{vec2, Event, MouseWheelUnit, RawInput, Vec2};

/// Tekerleğin bir adımı (nokta).
const ADIM: f32 = 92.0;

/// Kalan yolu kritik sönümlü yayla sıfıra indirir: yeni adım gelince hız korunur, sıçrama olmaz.
#[derive(Clone, Copy, Default)]
struct Yay {
    kalan: f32,
    hiz: f32,
}

impl Yay {
    fn ekle(&mut self, d: f32) {
        // yön değişince önceki hareketin artığı beklenmez
        if self.kalan * d < 0.0 {
            *self = Yay::default();
        }
        self.kalan += d;
    }

    /// `dt` kadar ilerler, bu karede alınan yolu verir.
    fn adim(&mut self, w: f32, dt: f32) -> f32 {
        let once = self.kalan;
        let j = self.hiz + w * self.kalan;
        let e = (-w * dt).exp();
        self.kalan = (once + j * dt) * e;
        self.hiz = (self.hiz - w * j * dt) * e;
        if self.kalan.abs() < 0.3 && self.hiz.abs() < 12.0 {
            *self = Yay::default();
        }
        once - self.kalan
    }

    fn durgun(&self) -> bool {
        self.kalan == 0.0 && self.hiz == 0.0
    }
}

#[derive(Default)]
pub struct Kayma {
    x: Yay,
    y: Yay,
    tus: Yay,
    /// Bu karede klavyeyle alınacak yol.
    tus_yol: f32,
    esneme: Yay,
    /// Bu karede tekerlekle alınan yol.
    yol: f32,
    sakin: bool,
}

impl Kayma {
    pub fn new(sakin: bool) -> Self {
        Kayma {
            sakin,
            ..Default::default()
        }
    }

    /// Tekerlek olaylarını egui'den önce alır. Ctrl ile yakınlaştırma ve dokunmatik yüzeyin kendi akışı egui'de kalır.
    pub fn olaylar(&mut self, r: &mut RawInput) {
        if self.sakin {
            return;
        }
        let sayfa = r.screen_rect.map_or(600.0, |s| s.height() * 0.85);
        r.events.retain(|e| {
            let Event::MouseWheel { unit, delta, modifiers } = e else {
                return true;
            };
            let k = match unit {
                MouseWheelUnit::Line => ADIM,
                MouseWheelUnit::Page => sayfa,
                MouseWheelUnit::Point => return true,
            };
            if modifiers.ctrl || modifiers.command {
                return true;
            }
            let d = if modifiers.shift {
                vec2(delta.x + delta.y, 0.0)
            } else {
                *delta
            } * k;
            if d.x != 0.0 {
                self.x.ekle(d.x);
            }
            if d.y != 0.0 {
                self.y.ekle(d.y);
            }
            false
        });
    }

    /// Karenin başında: bu karenin payını egui'ye verir.
    pub fn basla(&mut self, ctx: &egui::Context) {
        let dt = ctx.input(|i| i.stable_dt).min(0.05);
        let d = Vec2::new(self.x.adim(15.0, dt), self.y.adim(15.0, dt));
        self.tus_yol = self.tus.adim(if self.sakin { 400.0 } else { 11.0 }, dt);
        self.esneme.adim(13.0, dt);
        self.yol = d.y;
        if d != Vec2::ZERO {
            ctx.input_mut(|i| i.smooth_scroll_delta += d);
        }
        if !(self.x.durgun() && self.y.durgun() && self.tus.durgun() && self.esneme.durgun()) {
            ctx.request_repaint();
        }
    }

    /// Klavyeyle kaydırma; `d` aşağı doğru artı.
    pub fn git(&mut self, d: f32) {
        self.tus.ekle(d);
    }

    /// Kayan alan: klavyenin yolunu uygular, uçta esnemeye izin verir. Dönen: alanın yeni konumu (değişecekse).
    pub fn alan(&mut self, simdiki: f32, en_cok: f32, ustunde: bool) -> Option<f32> {
        let ucta = self.yol < 0.0 && simdiki >= en_cok - 1.0 || self.yol > 0.0 && simdiki <= 0.5;
        if ustunde && en_cok > 1.0 && ucta {
            // kalan yolun hepsi bir itmeye döner; ters yöne dönüş gecikmez
            let itme = (self.yol + self.y.kalan) * 5.0;
            self.esneme.hiz = (self.esneme.hiz + itme).clamp(-1100.0, 1100.0);
            self.y = Yay::default();
        }
        let y = std::mem::take(&mut self.tus_yol);
        (y != 0.0).then(|| (simdiki + y).clamp(0.0, en_cok.max(0.0)))
    }

    /// Uçtaki esneme payı (nokta).
    pub fn esneme(&self) -> f32 {
        self.esneme.kalan
    }
}
