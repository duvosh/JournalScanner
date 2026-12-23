//! "Bilgi" ekranı: sürüm, derleme, kaynak kod ve emeği geçenler. Kararan arka planın üstünde çerçevesiz yazı.
use crate::theme;
use crate::yazi::{yaz, Stil};
use egui::{pos2, vec2, Align2, Color32, Rect, Sense, Stroke, Ui};

const EN: f32 = 560.0;
const KAYNAK: &str = "https://github.com/duvosh/JournalScanner";

struct Kisi {
    ad: &'static str,
    roller: &'static str,
    discord: &'static str,
    url: &'static str,
}

const KISILER: [Kisi; 2] = [
    Kisi {
        ad: "Jestron",
        roller: "Ana geliştirici, fikir",
        discord: "jestron_",
        url: "https://github.com/jesthub25",
    },
    Kisi {
        ad: "duvo",
        roller: "Rust portu, arayüz",
        discord: "dduvo",
        url: "https://github.com/duvosh",
    },
];

fn kisa(url: &str) -> &str {
    url.trim_start_matches("https://")
}

/// Sağ kenarı `x` olan altı çizili bağlantı; sol kenarının x'ini ve tıklanıp tıklanmadığını döndürür.
fn baglanti(ui: &Ui, id: &str, x: f32, cy: f32, metin: &str, ipucu: &str) -> (f32, bool) {
    let g = yaz(ui, metin, &Stil::duz(14.0, Color32::PLACEHOLDER));
    let r = Rect::from_min_size(pos2(x - g.size().x, cy - g.size().y / 2.0), g.size());
    let resp = ui.interact(r.expand(5.0), egui::Id::new(("bilgi", id)), Sense::click());
    let c = if resp.hovered() || resp.has_focus() {
        theme::ACCENT_HI
    } else {
        theme::SUB
    };
    ui.painter().galley(r.min, g, c);
    ui.painter().hline(
        r.x_range(),
        r.bottom() + 1.0,
        Stroke::new(1.0_f32, c.gamma_multiply(0.6)),
    );
    let tik = resp
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(ipucu)
        .clicked();
    (r.left(), tik)
}

fn cizgi(ui: &mut Ui, ust: f32, alt: f32) {
    ui.add_space(ust);
    let (r, _) = ui.allocate_exact_size(vec2(EN, 1.0), Sense::hover());
    ui.painter()
        .hline(r.x_range(), r.center().y, Stroke::new(1.0_f32, theme::BORDER_STRONG));
    ui.add_space(alt);
}

fn satir(ui: &mut Ui, ad: &str) -> Rect {
    let (r, _) = ui.allocate_exact_size(vec2(EN, 30.0), Sense::hover());
    let g = yaz(ui, ad, &Stil::duz(14.0, theme::SUB));
    ui.painter()
        .galley(pos2(r.left(), r.center().y - g.size().y / 2.0), g, theme::SUB);
    r
}

fn bilgi(ui: &mut Ui, ad: &str, deger: &str) {
    let r = satir(ui, ad);
    let g = yaz(ui, deger, &Stil::duz(14.0, theme::TEXT));
    ui.painter().galley(
        pos2(r.right() - g.size().x, r.center().y - g.size().y / 2.0),
        g,
        theme::TEXT,
    );
}

/// Ad ve görev solda, GitHub ve Discord sağda. Discord adına tıklanınca ad panoya kopyalanır.
fn kisi(ui: &mut Ui, k: &Kisi) {
    let (r, _) = ui.allocate_exact_size(vec2(EN, 58.0), Sense::hover());
    let ad = yaz(ui, k.ad, &Stil::baslik(24.0, theme::TEXT));
    let ad_h = ad.size().y;
    ui.painter().galley(r.min, ad, theme::TEXT);
    let rol = yaz(ui, k.roller, &Stil::duz(14.0, theme::SUB));
    ui.painter()
        .galley(pos2(r.left(), r.top() + ad_h + 2.0), rol, theme::SUB);

    let cy = r.top() + ad_h / 2.0;
    if baglanti(ui, k.url, r.right(), cy, kisa(k.url), "GitHub profilini aç").1 {
        ui.ctx().open_url(egui::OpenUrl::new_tab(k.url));
    }
    let id = egui::Id::new(("discord_kopya", k.ad));
    let simdi = ui.input(|i| i.time);
    let kopyalandi = ui.data(|d| d.get_temp::<f64>(id)).is_some_and(|t| simdi - t < 1.4);
    let alt = r.top() + ad_h + 11.0;
    let metin = if kopyalandi { "kopyalandı" } else { k.discord };
    let (sol, tik) = baglanti(ui, k.discord, r.right(), alt, metin, "Discord adını kopyala");
    ui.painter().text(
        pos2(sol - 8.0, alt),
        Align2::RIGHT_CENTER,
        "Discord",
        egui::FontId::proportional(14.0),
        theme::FAINT,
    );
    if tik {
        ui.ctx().copy_text(k.discord.to_string());
        ui.data_mut(|d| d.insert_temp(id, simdi));
    }
    if kopyalandi {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
    }
}

/// Ekranı çizer; kapatılması istenirse `true` döner (Kapat, Esc ya da dışarı tıklama).
pub fn show(ctx: &egui::Context, surum: &str, derleme: &str) -> bool {
    let cevap = egui::Modal::new(egui::Id::new("bilgi_penceresi"))
        .frame(egui::Frame::NONE.inner_margin(24.0))
        .backdrop_color(Color32::from_black_alpha(200))
        .show(ctx, |ui| {
            ui.set_width(EN);
            ui.spacing_mut().item_spacing = vec2(0.0, 0.0);

            let g = yaz(ui, "JournalScanner", &Stil::baslik(48.0, theme::TEXT));
            let (r, _) = ui.allocate_exact_size(vec2(EN, g.size().y), Sense::hover());
            ui.painter().galley(r.min, g, theme::TEXT);
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("AvenorCraft Minecraft hile tarayıcısı")
                    .size(15.0)
                    .color(theme::SUB),
            );

            cizgi(ui, 24.0, 12.0);
            bilgi(ui, "Sürüm", surum);
            bilgi(ui, "Derleme", derleme);
            bilgi(ui, "Lisans", "GPL-3.0");
            let r = satir(ui, "Kaynak kod");
            if baglanti(
                ui,
                "kaynak",
                r.right(),
                r.center().y,
                kisa(KAYNAK),
                "GitHub sayfasını aç",
            )
            .1
            {
                ui.ctx().open_url(egui::OpenUrl::new_tab(KAYNAK));
            }

            cizgi(ui, 12.0, 22.0);
            for (i, k) in KISILER.iter().enumerate() {
                if i > 0 {
                    ui.add_space(16.0);
                }
                kisi(ui, k);
            }

            ui.add_space(26.0);
            let (r, resp) = ui.allocate_exact_size(vec2(96.0, 38.0), Sense::click());
            let zemin = if resp.hovered() {
                theme::ACCENT_HI
            } else {
                theme::ACCENT
            };
            ui.painter().rect_filled(r, 8.0, zemin);
            ui.painter()
                .text(r.center(), Align2::CENTER_CENTER, "Kapat", theme::sb(14.0), theme::BG);
            resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
        });
    cevap.inner || cevap.should_close()
}
