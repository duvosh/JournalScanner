//! "Bilgi" penceresi: sürüm, derleme, kaynak kod ve emeği geçenler.
use crate::theme::{self, mix};
use crate::widgets;
use egui::load::SizedTexture;
use egui::{
    pos2, vec2, Align, Align2, Color32, FontId, Layout, Rect, RichText, Sense, Stroke, StrokeKind, TextureHandle, Ui,
};

/// Rust portu satırının vurgu rengi (temadaki mavi ile karışmasın diye mor).
const MOR: Color32 = Color32::from_rgb(0xa7, 0x8b, 0xfa);
const KAYNAK: &str = "https://github.com/duvofan/JournalScanner";

struct Kisi {
    ad: &'static str,
    roller: &'static [&'static str],
    hesap: &'static str,
    url: &'static str,
    renk: Color32,
}

const KISILER: [Kisi; 2] = [
    Kisi {
        ad: "Jestron",
        roller: &["ANA GELİŞTİRİCİ", "FİKİR"],
        hesap: "jesthub25",
        url: "https://github.com/jesthub25",
        renk: theme::ACCENT,
    },
    Kisi {
        ad: "duvo",
        roller: &["RUST PORTU"],
        hesap: "duvofan",
        url: "https://github.com/duvofan",
        renk: MOR,
    },
];

/// Yuvarlak köşeli küçük etiket çizer; sağ kenarının x'ini döndürür.
fn pill(ui: &Ui, x: f32, cy: f32, text: &str, c: Color32) -> f32 {
    let p = ui.painter();
    let g = p.layout_no_wrap(text.to_string(), theme::sb(9.5), c);
    let r = Rect::from_min_size(pos2(x, cy - 9.0), vec2(g.size().x + 14.0, 18.0));
    p.rect(
        r,
        9.0,
        mix(theme::SURFACE, c, 0.14),
        Stroke::new(1.0_f32, mix(theme::SURFACE, c, 0.38)),
        StrokeKind::Inside,
    );
    p.galley(pos2(r.left() + 7.0, cy - g.size().y / 2.0), g, c);
    r.right()
}

/// Bir kişinin kartı: renkli avatar, ad + rol etiketleri, GitHub hesabı; tüm kart tıklanır.
fn kisi_karti(ui: &mut Ui, k: &Kisi, gh: Option<&TextureHandle>) {
    let w = ui.available_width();
    let (r, resp) = ui.allocate_exact_size(vec2(w, 62.0), Sense::click());
    let hov = resp.hovered();
    let p = ui.painter();
    let (fill, kenar) = if hov {
        (mix(theme::SURFACE2, k.renk, 0.07), mix(theme::BORDER, k.renk, 0.55))
    } else {
        (theme::SURFACE2, theme::BORDER)
    };
    p.rect(r, 10.0, fill, Stroke::new(1.0_f32, kenar), StrokeKind::Inside);
    // Sol kenarda ince renk şeridi.
    let serit = Rect::from_min_max(
        pos2(r.left() + 1.0, r.top() + 14.0),
        pos2(r.left() + 3.5, r.bottom() - 14.0),
    );
    p.rect_filled(serit, 2.0, mix(theme::SURFACE2, k.renk, if hov { 1.0 } else { 0.7 }));

    // Avatar: rengin açık tonunda daire + halka + baş harf.
    let c = pos2(r.left() + 34.0, r.center().y);
    p.circle_filled(c, 19.0, mix(theme::SURFACE, k.renk, 0.22));
    p.circle_stroke(c, 19.0, Stroke::new(1.5_f32, mix(theme::SURFACE, k.renk, 0.75)));
    let harf: String = k.ad.chars().next().unwrap_or('?').to_uppercase().collect();
    p.text(c, Align2::CENTER_CENTER, harf, theme::sb(16.0), k.renk);

    // Ad ve rol etiketleri.
    let x = r.left() + 64.0;
    let ust = r.center().y - 10.0;
    let ad = p.layout_no_wrap(k.ad.to_string(), theme::sb(14.5), theme::TEXT);
    let ad_w = ad.size().x;
    p.galley(pos2(x, ust - ad.size().y / 2.0), ad, theme::TEXT);
    let mut bx = x + ad_w + 9.0;
    for rol in k.roller {
        bx = pill(ui, bx, ust, rol, k.renk) + 5.0;
    }
    // Alt satır: GitHub hesabı.
    p.text(
        pos2(x, r.center().y + 11.0),
        Align2::LEFT_CENTER,
        format!("github.com/{}", k.hesap),
        FontId::monospace(11.5),
        if hov { theme::SUB } else { theme::FAINT },
    );

    // Sağda GitHub simgesi (beyaz simge temaya göre boyanır).
    let gr = Rect::from_center_size(pos2(r.right() - 28.0, r.center().y), vec2(32.0, 32.0));
    if hov {
        p.rect_filled(gr, 8.0, mix(theme::SURFACE2, k.renk, 0.16));
    }
    let tc = if hov { theme::TEXT } else { theme::MUTED };
    match gh {
        Some(t) => {
            egui::Image::new(SizedTexture::new(t.id(), [18.0, 18.0]))
                .tint(tc)
                .paint_at(ui, Rect::from_center_size(gr.center(), vec2(18.0, 18.0)));
        }
        None => {
            p.text(
                gr.center(),
                Align2::CENTER_CENTER,
                "GitHub",
                FontId::proportional(11.0),
                tc,
            );
        }
    }

    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.on_hover_text(format!("GitHub profilini aç: {}", k.url)).clicked() {
        ui.ctx().open_url(egui::OpenUrl::new_tab(k.url));
    }
}

/// Pencereyi çizer; kapatılması istenirse `true` döner (Kapat, Esc ya da dışarı tıklama).
pub fn show(
    ctx: &egui::Context,
    icon_big: Option<&TextureHandle>,
    gh_tex: Option<&TextureHandle>,
    surum: &str,
    derleme: &str,
) -> bool {
    let cevap = egui::Modal::new(egui::Id::new("bilgi_penceresi"))
        .frame(widgets::dialog_frame())
        .backdrop_color(Color32::from_black_alpha(150))
        .show(ctx, |ui| {
            let mut kapat = false;
            ui.set_width(470.0);
            ui.spacing_mut().item_spacing = vec2(10.0, 6.0);

            // Başlık: simge kutusu, ad + sürüm etiketi, kısa açıklama.
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(56.0, 56.0), Sense::hover());
                ui.painter().rect(
                    r,
                    14.0,
                    mix(theme::SURFACE, theme::ACCENT, 0.12),
                    Stroke::new(1.0_f32, mix(theme::SURFACE, theme::ACCENT, 0.32)),
                    StrokeKind::Inside,
                );
                if let Some(t) = icon_big {
                    egui::Image::new(SizedTexture::new(t.id(), [40.0, 40.0]))
                        .paint_at(ui, Rect::from_center_size(r.center(), vec2(40.0, 40.0)));
                }
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.add_space(5.0);
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("JournalScanner").font(theme::sb(21.0)).color(theme::TEXT));
                        widgets::badge(ui, &format!("v{surum}"), theme::ACCENT_HI, theme::SURFACE);
                    });
                    ui.label(
                        RichText::new("AvenorCraft Minecraft hile tarayıcısı")
                            .size(12.5)
                            .color(theme::SUB),
                    );
                });
            });
            ui.add_space(10.0);

            widgets::card(12).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new("bilgi_izgara")
                    .num_columns(2)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        let anahtar = |ui: &mut Ui, t: &str| {
                            ui.label(RichText::new(t).size(12.5).color(theme::FAINT));
                        };
                        let deger = |ui: &mut Ui, t: &str| {
                            ui.label(RichText::new(t).monospace().size(12.5).color(theme::TEXT));
                        };
                        anahtar(ui, "Derleme");
                        deger(ui, derleme);
                        ui.end_row();
                        anahtar(ui, "Arayüz");
                        deger(ui, "egui (OpenGL)");
                        ui.end_row();
                        anahtar(ui, "Lisans");
                        deger(ui, "MIT");
                        ui.end_row();
                        anahtar(ui, "Kaynak kod");
                        if ui
                            .link(
                                RichText::new("github.com/duvofan/JournalScanner")
                                    .monospace()
                                    .size(12.5),
                            )
                            .on_hover_text(KAYNAK)
                            .clicked()
                        {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(KAYNAK));
                        }
                        ui.end_row();
                    });
            });

            ui.add_space(12.0);
            widgets::section_label(ui, "EMEĞİ GEÇENLER");
            ui.add_space(2.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            for k in &KISILER {
                kisi_karti(ui, k, gh_tex);
            }

            ui.add_space(8.0);
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), 32.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.label(
                        RichText::new("Esc ya da dışarı tıklayarak da kapanır")
                            .size(11.5)
                            .color(theme::FAINT),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::ghost_button(ui, "Kapat").clicked() {
                            kapat = true;
                        }
                    });
                },
            );
            kapat
        });
    cevap.inner || cevap.should_close()
}
