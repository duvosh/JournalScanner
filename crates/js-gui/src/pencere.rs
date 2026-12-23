//! Pencerenin kendi üst kısmı: Windows başlık çubuğu yerine sürükleme alanı, kenardan boyutlandırma ve üç düğme.

use crate::theme::{self, mix};
use egui::{pos2, vec2, Color32, CursorIcon, Pos2, Rect, ResizeDirection, Sense, Stroke, Ui, ViewportCommand};

/// Sürüklenebilen üst şeridin yüksekliği.
const UST: f32 = 58.0;
/// Düğmelerin sağdan kapladığı yer; bu şeride başka şey konmaz.
pub const DUGME_EN: f32 = 134.0;
const KENAR: f32 = 5.0;

fn buyuk(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

/// Üst şeritten tutup taşıma, çift tıkla büyütme. İçerikten önce çağrılır, böylece üstündeki düğmeler öncelikli kalır.
pub fn tut(ui: &Ui, tum: Rect) {
    let r = Rect::from_min_size(tum.min, vec2(tum.width(), UST));
    let resp = ui.interact(r, ui.id().with("tut"), Sense::click_and_drag());
    if resp.double_clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Maximized(!buyuk(ui.ctx())));
    } else if resp.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }
}

pub fn dugmeler(ui: &Ui, tum: Rect) {
    let ctx = ui.ctx();
    let max = buyuk(ctx);
    let y = tum.top() + 30.0;
    for (i, ad) in ["Kapat", if max { "Küçült" } else { "Büyüt" }, "Simge durumu"]
        .into_iter()
        .enumerate()
    {
        let o = pos2(tum.right() - 30.0 - 40.0 * i as f32, y);
        // tıklama alanı köşeye kadar uzanır: imleci köşeye atıp kapatmak çalışır
        let sag = if i == 0 { tum.right() } else { o.x + 20.0 };
        let alan = Rect::from_min_max(pos2(o.x - 20.0, tum.top()), pos2(sag, y + 20.0));
        let resp = ui.interact(alan, ui.id().with(("pencere", i)), Sense::click());
        let t = ctx.animate_bool_with_time(resp.id, resp.hovered(), 0.14);
        let p = ui.painter();
        let zemin = if i == 0 {
            theme::BAD
        } else {
            Color32::from_rgb(0x3a, 0x3a, 0x3e)
        };
        p.circle_filled(o, 11.0 + 5.0 * t, theme::BG.gamma_multiply(0.72));
        p.circle_filled(o, 11.0 + 5.0 * t, zemin.gamma_multiply(t));
        let s = Stroke::new(1.4_f32, mix(Color32::from_gray(0xc4), Color32::WHITE, t));
        let c = |a: (f32, f32), b: (f32, f32)| {
            p.line_segment([o + vec2(a.0, a.1), o + vec2(b.0, b.1)], s);
        };
        match i {
            0 => {
                c((-4.0, -4.0), (4.0, 4.0));
                c((4.0, -4.0), (-4.0, 4.0));
            }
            1 if max => {
                p.circle_stroke(o + vec2(-1.5, 1.5), 3.2, s);
                p.circle_stroke(o + vec2(2.0, -2.0), 3.2, s);
            }
            1 => {
                p.circle_stroke(o, 4.6, s);
            }
            _ => c((-4.5, 0.0), (4.5, 0.0)),
        }
        if resp.clicked() {
            ctx.send_viewport_cmd(match i {
                0 => ViewportCommand::Close,
                1 => ViewportCommand::Maximized(!max),
                _ => ViewportCommand::Minimized(true),
            });
        }
        resp.on_hover_text(ad);
    }
}

fn yon(p: Pos2, r: Rect) -> Option<ResizeDirection> {
    use ResizeDirection as Y;
    // köşelerde tutma payı daha geniş
    let k = |a: f32, b: f32, pay: f32| (a - b).abs() < pay;
    let kose = KENAR * 2.5;
    let (sol, sag) = (k(p.x, r.left(), KENAR), k(p.x, r.right(), KENAR));
    let (ust, alt) = (k(p.y, r.top(), KENAR), k(p.y, r.bottom(), KENAR));
    let (ksol, ksag) = (k(p.x, r.left(), kose), k(p.x, r.right(), kose));
    let (kust, kalt) = (k(p.y, r.top(), kose), k(p.y, r.bottom(), kose));
    Some(match () {
        _ if (ust && ksol) || (sol && kust) => Y::NorthWest,
        _ if (ust && ksag) || (sag && kust) => Y::NorthEast,
        _ if (alt && ksol) || (sol && kalt) => Y::SouthWest,
        _ if (alt && ksag) || (sag && kalt) => Y::SouthEast,
        _ if ust => Y::North,
        _ if alt => Y::South,
        _ if sol => Y::West,
        _ if sag => Y::East,
        _ => return None,
    })
}

/// Pencere kenarlarından boyutlandırma ve ince dış çizgi. Karenin sonunda çağrılır.
pub fn kenarlar(ctx: &egui::Context) {
    if buyuk(ctx) {
        return;
    }
    let r = ctx.screen_rect();
    ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("dis_cizgi")))
        .rect_stroke(
            r,
            0.0,
            Stroke::new(1.0_f32, theme::BORDER_STRONG),
            egui::StrokeKind::Inside,
        );
    let Some(y) = ctx.input(|i| i.pointer.hover_pos()).and_then(|p| yon(p, r)) else {
        return;
    };
    ctx.set_cursor_icon(match y {
        ResizeDirection::North | ResizeDirection::South => CursorIcon::ResizeVertical,
        ResizeDirection::East | ResizeDirection::West => CursorIcon::ResizeHorizontal,
        ResizeDirection::NorthWest | ResizeDirection::SouthEast => CursorIcon::ResizeNwSe,
        _ => CursorIcon::ResizeNeSw,
    });
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(y));
    }
}

/// Başlıksız pencere büyütülünce ekranın tamamını kaplar ve otomatik gizlenen görev çubuğu bir daha çıkmaz.
/// Tarayıcılar gibi, çubuğun olduğu kenarda bir piksel boş bırakılır.
pub fn kur() {
    use windows::core::BOOL;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Shell::{
        DefSubclassProc, SHAppBarMessage, SetWindowSubclass, ABM_GETSTATE, ABM_GETTASKBARPOS, ABS_AUTOHIDE, APPBARDATA,
    };
    use windows::Win32::UI::WindowsAndMessaging::{EnumThreadWindows, GetWindowTextLengthW, IsZoomed, WM_NCCALCSIZE};

    unsafe extern "system" fn islev(h: HWND, m: u32, w: WPARAM, l: LPARAM, _: usize, _: usize) -> LRESULT {
        let s = DefSubclassProc(h, m, w, l);
        if m == WM_NCCALCSIZE && w.0 != 0 && l.0 != 0 && IsZoomed(h).as_bool() {
            let mut a = APPBARDATA {
                cbSize: std::mem::size_of::<APPBARDATA>() as u32,
                ..Default::default()
            };
            if SHAppBarMessage(ABM_GETSTATE, &mut a) as u32 & ABS_AUTOHIDE != 0 {
                SHAppBarMessage(ABM_GETTASKBARPOS, &mut a);
                // NCCALCSIZE_PARAMS'ın ilk alanı pencerenin iç dikdörtgenidir
                let r = &mut *(l.0 as *mut RECT);
                match a.uEdge {
                    0 => r.left += 1,
                    1 => r.top += 1,
                    2 => r.right -= 1,
                    _ => r.bottom -= 1,
                }
            }
        }
        s
    }
    unsafe extern "system" fn bul(h: HWND, _: LPARAM) -> BOOL {
        if GetWindowTextLengthW(h) > 0 {
            let _ = SetWindowSubclass(h, Some(islev), 1, 0);
        }
        true.into()
    }
    // SAFETY: yalnızca bu iş parçacığının pencereleri gezilir; işlevler program boyunca yaşar.
    unsafe {
        let _ = EnumThreadWindows(GetCurrentThreadId(), Some(bul), LPARAM(0));
    }
}
