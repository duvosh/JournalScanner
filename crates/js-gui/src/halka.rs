//! Arka plandaki halka efekti. Gölgelendirici ayrı bir dokuya çizilir, pencere her yenilendiğinde yalnızca o doku
//! ekrana kopyalanır; böylece fare hareketi gibi sık yenilemeler ekran kartına yük bindirmez. Ağır olan
//! yumuşak ışık yarı çözünürlükte hesaplanır, nokta ve kum hep tam çözünürlüktedir. Çizim süresi ölçülür, yavaş ekran
//! kartında yalnızca kare hızı düşer. OpenGL 3 yoksa düz arka plan kalır.

use eframe::egui_glow;
use eframe::glow::{self, HasContext as _};
use egui::{Pos2, Rect};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

/// Halkanın renkleri: orta, dış, parlak ton.
const PALET: [[f32; 9]; 5] = [
    [0.42, 0.44, 0.48, 0.10, 0.11, 0.13, 0.86, 0.88, 0.92],
    [0.94, 0.01, 0.08, 0.25, 0.0, 0.07, 1.0, 0.20, 0.10],
    [0.0, 0.66, 0.34, 0.0, 0.17, 0.13, 0.16, 1.0, 0.55],
    [0.98, 0.34, 0.0, 0.27, 0.07, 0.0, 1.0, 0.58, 0.06],
    [0.97, 0.66, 0.0, 0.24, 0.14, 0.0, 1.0, 0.85, 0.12],
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Renk {
    Beyaz = 0,
    Kirmizi = 1,
    Yesil = 2,
    Turuncu = 3,
    Sari = 4,
}

impl Renk {
    pub fn etiketten(t: char) -> Renk {
        match t {
            'k' => Renk::Kirmizi,
            'y' => Renk::Turuncu,
            's' => Renk::Sari,
            't' => Renk::Yesil,
            _ => Renk::Beyaz,
        }
    }
}

/// Halkanın ekrandaki yeri ve işi.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sahne {
    Acilis {
        parla: bool,
    },
    /// Tarama: halka sağda ilerleme göstergesi olur (0..1).
    Tarama(f32),
    Karar,
    /// Bulgu listesi: halka sağda mercek.
    Dizin,
    /// Açık bulgu: halka sağ kenarda.
    Dosya,
}

/// Yavaşça hedefe giden değerler.
#[derive(Clone, Copy, Default)]
struct Deger {
    x: f32,
    y: f32,
    kenar: f32,
    mercek: f32,
    ilerleme: f32,
    guc: f32,
    enerji: f32,
    hiz: f32,
    fare: [f32; 3],
}

#[derive(Clone, Copy)]
struct Cizim {
    d: Deger,
    zaman: f32,
    renk: [Renk; 2],
    yayilma: [f32; 3],
    dalga: [[f32; 4]; 4],
    olcek: f32,
}

pub struct Halka {
    cizici: Option<Arc<Mutex<Cizici>>>,
    /// Ölçülen çizim süresi (mikrosaniye).
    sure_us: Arc<AtomicU32>,
    pub acik: bool,
    /// Windows'ta animasyonlar kapalıysa halka durur, yalnızca rengi ve yeri değişir.
    pub sakin: bool,
    d: Deger,
    ilk: bool,
    renk: [Renk; 2],
    yayilma: [f32; 3],
    dalga: Vec<[f32; 4]>,
    zaman: f32,
    son: f64,
    son_hareket: f64,
    hizli_son: f64,
    boyut: egui::Vec2,
}

impl Halka {
    pub fn new(gl: Option<&Arc<glow::Context>>, sakin: bool) -> Self {
        let sure_us = Arc::new(AtomicU32::new(0));
        let cizici = gl.and_then(|gl| Cizici::new(gl, sure_us.clone()));
        Halka {
            cizici: cizici.map(|c| Arc::new(Mutex::new(c))),
            sure_us,
            acik: true,
            sakin,
            d: Deger {
                hiz: 1.0,
                ..Default::default()
            },
            ilk: true,
            renk: [Renk::Beyaz; 2],
            yayilma: [0.0, 0.0, 9.0],
            dalga: Vec::new(),
            zaman: 3.0,
            son: 0.0,
            son_hareket: 0.0,
            hizli_son: 0.0,
            boyut: egui::vec2(1.0, 1.0),
        }
    }

    pub fn var(&self) -> bool {
        self.cizici.is_some()
    }

    fn nk(&self, p: Pos2) -> [f32; 2] {
        let b = self.boyut;
        [(p.x - b.x / 2.0) / b.y, (b.y / 2.0 - p.y) / b.y]
    }

    /// Rengi değiştirir; yeni renk `p` noktasından yayılır.
    pub fn renklendir(&mut self, r: Renk, p: Pos2) {
        if self.renk[1] == r {
            return;
        }
        let [x, y] = self.nk(p);
        self.renk = [self.renk[1], r];
        self.yayilma = [x, y, if self.sakin { 9.0 } else { 0.0 }];
    }

    pub fn dalgalan(&mut self, p: Pos2, guc: f32) {
        if self.sakin {
            return;
        }
        let [x, y] = self.nk(p);
        self.dalga.push([x, y, 0.0, guc]);
        if self.dalga.len() > 4 {
            self.dalga.remove(0);
        }
    }

    /// Duran halkayı birkaç saniyeliğine yeniden hareket ettirir.
    pub fn uyan(&mut self, simdi: f64) {
        self.son_hareket = simdi;
    }

    pub fn hizlan(&mut self, simdi: f64) {
        self.hizli_son = simdi + 0.42;
        self.uyan(simdi);
    }

    /// Bir karelik ilerleme ve çizim. Dönen değer: sonraki kareye kadar beklenecek süre (yoksa halka duruyor).
    pub fn ciz(&mut self, ui: &egui::Ui, alan: Rect, sahne: Sahne, odakta: bool) -> Option<std::time::Duration> {
        let cizici = self.cizici.clone().filter(|_| self.acik)?;
        let ctx = ui.ctx();
        self.boyut = alan.size();
        let simdi = ctx.input(|i| i.time);
        let us = self.sure_us.load(Ordering::Relaxed) as f64;
        // ekran kartının en fazla dörtte birini kullan: 16 ms ile 120 ms arası
        let taban: f64 = if matches!(sahne, Sahne::Tarama(_)) {
            0.033
        } else {
            0.0155
        };
        let aralik = (us * 4e-6).clamp(taban, 0.12);
        let gecen = simdi - self.son;
        let mut yeni = self.ilk || gecen >= aralik - 0.002;
        let uyanik = simdi - self.son_hareket < 4.5;
        let bekleyebilir = matches!(sahne, Sahne::Dizin | Sahne::Dosya);
        // pencere arkadayken yeni kare çizilmez; ama başlamış geçiş yarım kalmasın diye önce yerine oturur
        let dinlen = !odakta && !uyanik && !matches!(sahne, Sahne::Tarama(_));
        let oturdu = !self.ilk
            && self.dalga.is_empty()
            && self.yayilma[2] >= 9.0
            && (dinlen || (bekleyebilir && !uyanik && self.d.hiz < 0.02));
        if oturdu && !matches!(sahne, Sahne::Tarama(_)) && (dinlen || bekleyebilir) {
            yeni = false;
        }
        if yeni {
            let dt = if self.ilk { 0.016 } else { gecen.min(0.3) as f32 };
            self.son = simdi;
            let fare = ctx.input(|i| i.pointer.hover_pos()).map(|p| self.nk(p));
            self.ilerlet(sahne, dt, simdi, fare);
            self.ilk = false;
        }
        let mut dalga = [[0.0; 4]; 4];
        for (h, d) in dalga.iter_mut().zip(&self.dalga) {
            *h = *d;
        }
        let c = Cizim {
            d: self.d,
            zaman: self.zaman,
            renk: self.renk,
            yayilma: self.yayilma,
            dalga,
            olcek: ctx.pixels_per_point(),
        };
        ui.painter().add(egui::PaintCallback {
            rect: alan,
            callback: Arc::new(egui_glow::CallbackFn::new(move |bilgi, p| {
                if let Ok(mut z) = cizici.lock() {
                    let v = bilgi.viewport_in_pixels();
                    z.ciz(p.gl(), &c, v.width_px, v.height_px, yeni);
                }
            })),
        });
        (!oturdu).then(|| std::time::Duration::from_secs_f64((aralik - (simdi - self.son)).max(0.001)))
    }

    fn ilerlet(&mut self, sahne: Sahne, dt: f32, simdi: f64, fare: Option<[f32; 2]>) {
        let oran = self.boyut.y / self.boyut.x;
        let uyanik = simdi - self.son_hareket < 4.5;
        let mut h = Deger {
            guc: 1.0,
            enerji: 1.0,
            hiz: 1.0,
            ..Default::default()
        };
        let mut parla = false;
        match sahne {
            Sahne::Acilis { parla: p } => {
                parla = p;
                h.enerji = if p { 1.34 } else { 1.0 };
                h.hiz = if p { 2.4 } else { 1.0 };
            }
            Sahne::Tarama(i) => {
                (h.x, h.mercek, h.ilerleme) = (0.42, 1.0, i);
                (h.enerji, h.hiz) = (0.8 + 0.2 * i, 3.0);
            }
            Sahne::Karar => (h.enerji, h.hiz) = (1.22, 1.5),
            Sahne::Dizin => {
                (h.x, h.mercek, h.ilerleme) = (0.42, 1.0, 1.0);
                h.hiz = if uyanik { 1.6 } else { 0.0 };
            }
            Sahne::Dosya => {
                (h.x, h.y, h.kenar) = ((0.5 + 0.13 * oran) / 0.62, 0.04, 1.0);
                (h.enerji, h.hiz) = (0.95, if uyanik { 1.6 } else { 0.0 });
            }
        }
        if simdi < self.hizli_son {
            h.hiz = 7.0;
        }
        let s = &mut self.d;
        match sahne {
            Sahne::Dizin if s.mercek < 0.3 => s.ilerleme = 1.0,
            Sahne::Tarama(_) | Sahne::Dizin => {}
            _ if s.mercek < 0.02 => s.ilerleme = 0.0,
            _ => h.ilerleme = s.ilerleme,
        }
        if let Some([x, y]) = fare {
            if s.fare[2] < 0.02 {
                (s.fare[0], s.fare[1]) = (x, y);
            }
            let etkin = matches!(sahne, Sahne::Acilis { .. } | Sahne::Karar | Sahne::Tarama(_));
            h.fare = [x, y, if etkin { 1.0 } else { 0.0 }];
        } else {
            h.fare = [s.fare[0], s.fare[1], 0.0];
        }
        let sakin = self.sakin;
        let git = |a: &mut f32, b: f32, hiz: f32| *a += (b - *a) * if sakin { 1.0 } else { 1.0 - (-dt * hiz).exp() };
        git(&mut s.x, h.x, 4.2);
        git(&mut s.y, h.y, 3.2);
        git(&mut s.kenar, h.kenar, 3.2);
        git(&mut s.mercek, h.mercek, 5.0);
        git(&mut s.ilerleme, h.ilerleme, 3.2);
        git(&mut s.guc, h.guc, 2.6);
        git(&mut s.enerji, h.enerji, if parla { 5.0 } else { 1.9 });
        git(&mut s.hiz, h.hiz, 2.0);
        git(&mut s.fare[0], h.fare[0], 9.0);
        git(&mut s.fare[1], h.fare[1], 9.0);
        git(&mut s.fare[2], h.fare[2], 4.0);
        for d in &mut self.dalga {
            d[2] += dt;
        }
        self.dalga.retain(|d| d[2] < 2.4);
        self.yayilma[2] = (self.yayilma[2] + dt * (1.0 + self.yayilma[2] * 1.3)).min(9.0);
        if !self.sakin {
            self.zaman += dt * self.d.hiz;
        }
    }

    pub fn sure_ms(&self) -> f32 {
        self.sure_us.load(Ordering::Relaxed) as f32 / 1000.0
    }
}

const DEGISKENLER: [&str; 16] = [
    "R", "S", "T", "X", "G", "M", "E", "I", "Y", "Q", "F", "W", "A", "B", "D", "alan",
];

struct Program {
    p: glow::Program,
    yer: Vec<Option<glow::UniformLocation>>,
}

struct Hedef {
    fbo: glow::Framebuffer,
    doku: glow::Texture,
    boyut: (i32, i32),
}

struct Cizici {
    /// Nokta + kum; `alan` yoksa ışığı da kendisi hesaplar.
    halka: Program,
    /// Yarı çözünürlükte ışık. Ekran kartı kayan noktalı dokuya çizemiyorsa yok.
    alan: Option<(Program, Hedef)>,
    kopya: glow::Program,
    vao: glow::VertexArray,
    resim: Hedef,
    sorgu: Option<glow::Query>,
    sorgu_acik: bool,
    olcum: u32,
    en_az: u32,
    sure_us: Arc<AtomicU32>,
    dolu: bool,
}

const KOSE: &str = "void main(){vec2 a=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);gl_Position=vec4(a,0.,1.);}";
const KOPYA: &str = "uniform sampler2D doku;uniform vec2 R;void main(){renk_cikis=texture(doku,gl_FragCoord.xy/R);}";

unsafe fn program(gl: &glow::Context, bas: &str, frag: &str) -> Option<glow::Program> {
    let p = gl.create_program().ok()?;
    let parcalar = [
        (glow::VERTEX_SHADER, format!("{bas}{KOSE}")),
        (glow::FRAGMENT_SHADER, format!("{bas}out vec4 renk_cikis;\n{frag}")),
    ];
    let mut tamam = true;
    for (tur, kod) in parcalar {
        let s = gl.create_shader(tur).ok()?;
        gl.shader_source(s, &kod);
        gl.compile_shader(s);
        if !gl.get_shader_compile_status(s) {
            tamam = false;
            if cfg!(debug_assertions) {
                eprintln!("{}", gl.get_shader_info_log(s));
            }
        }
        gl.attach_shader(p, s);
        gl.delete_shader(s);
    }
    if tamam {
        gl.link_program(p);
    }
    if !tamam || !gl.get_program_link_status(p) {
        gl.delete_program(p);
        return None;
    }
    Some(p)
}

impl Program {
    unsafe fn new(gl: &glow::Context, bas: &str, frag: &str) -> Option<Self> {
        let p = program(gl, bas, frag)?;
        let yer = DEGISKENLER.iter().map(|n| gl.get_uniform_location(p, n)).collect();
        Some(Program { p, yer })
    }

    fn u(&self, ad: &str) -> Option<&glow::UniformLocation> {
        let i = DEGISKENLER.iter().position(|n| *n == ad)?;
        self.yer[i].as_ref()
    }
}

impl Hedef {
    unsafe fn new(gl: &glow::Context) -> Option<Self> {
        Some(Hedef {
            fbo: gl.create_framebuffer().ok()?,
            doku: gl.create_texture().ok()?,
            boyut: (0, 0),
        })
    }

    /// Dokuyu istenen boya getirir ve çizim hedefi yapar. Ekran kartı bu biçime çizemiyorsa `false`.
    unsafe fn bagla(&mut self, gl: &glow::Context, ic: (i32, i32), kayan: bool) -> bool {
        gl.bind_framebuffer(glow::FRAMEBUFFER, Some(self.fbo));
        let mut tamam = true;
        if ic != self.boyut {
            self.boyut = ic;
            let (bicim, tur) = if kayan {
                (glow::RGBA16F, glow::HALF_FLOAT)
            } else {
                (glow::RGBA8, glow::UNSIGNED_BYTE)
            };
            gl.active_texture(glow::TEXTURE0);
            gl.bind_texture(glow::TEXTURE_2D, Some(self.doku));
            let bos = glow::PixelUnpackData::Slice(None);
            gl.tex_image_2d(glow::TEXTURE_2D, 0, bicim as i32, ic.0, ic.1, 0, glow::RGBA, tur, bos);
            for (k, v) in [
                (glow::TEXTURE_MIN_FILTER, glow::LINEAR),
                (glow::TEXTURE_MAG_FILTER, glow::LINEAR),
                (glow::TEXTURE_WRAP_S, glow::CLAMP_TO_EDGE),
                (glow::TEXTURE_WRAP_T, glow::CLAMP_TO_EDGE),
            ] {
                gl.tex_parameter_i32(glow::TEXTURE_2D, k, v as i32);
            }
            let (fb, ek) = (glow::FRAMEBUFFER, glow::COLOR_ATTACHMENT0);
            gl.framebuffer_texture_2d(fb, ek, glow::TEXTURE_2D, Some(self.doku), 0);
            tamam = gl.check_framebuffer_status(fb) == glow::FRAMEBUFFER_COMPLETE;
            gl.bind_texture(glow::TEXTURE_2D, None);
        }
        gl.viewport(0, 0, ic.0, ic.1);
        tamam
    }
}

const FRAG: &str = include_str!("halka.frag");

impl Cizici {
    fn new(gl: &Arc<glow::Context>, sure_us: Arc<AtomicU32>) -> Option<Self> {
        let v = gl.version();
        if v.major < 3 {
            return None;
        }
        let bas = if v.is_embedded {
            "#version 300 es\nprecision highp float;\n"
        } else {
            "#version 130\n"
        };
        let bas140 = "#version 140\n";
        // SAFETY: bağlam bu iş parçacığında etkin (pencere kurulurken çağrılır); OpenGL 3 işlevleri sürümle denetlendi.
        unsafe {
            let (tek, bas) = match Program::new(gl, bas, FRAG) {
                Some(p) => (p, bas),
                None if !v.is_embedded => (Program::new(gl, bas140, FRAG)?, bas140),
                None => return None,
            };
            let (halka, alan) = match Self::iki_gecis(gl, bas) {
                Some((h, a)) => {
                    gl.delete_program(tek.p);
                    (h, Some(a))
                }
                None => (tek, None),
            };
            let kopya = program(gl, bas, KOPYA)?;
            let sorgu = (!v.is_embedded && (v.major, v.minor) >= (3, 3))
                .then(|| gl.create_query().ok())
                .flatten();
            Some(Cizici {
                halka,
                alan,
                kopya,
                vao: gl.create_vertex_array().ok()?,
                resim: Hedef::new(gl)?,
                sorgu,
                sorgu_acik: false,
                olcum: 0,
                en_az: u32::MAX,
                sure_us,
                dolu: false,
            })
        }
    }

    /// Işık + doku programları; ışığın kayan noktalı hedefi küçük bir boyla denenir.
    unsafe fn iki_gecis(gl: &glow::Context, bas: &str) -> Option<(Program, (Program, Hedef))> {
        let alan = Program::new(gl, &format!("{bas}#define ALAN\n"), FRAG)?;
        let doku = Program::new(gl, &format!("{bas}#define DOKU\n"), FRAG)?;
        let mut hedef = Hedef::new(gl)?;
        let onceki = gl.get_parameter_framebuffer(glow::DRAW_FRAMEBUFFER_BINDING);
        let tamam = hedef.bagla(gl, (4, 4), true);
        gl.bind_framebuffer(glow::FRAMEBUFFER, onceki);
        tamam.then_some((doku, (alan, hedef)))
    }

    /// Biten ölçümü okur. Kartı başka işler de kullanırken tek tek ölçümler şişer; her sekiz ölçümün en kısası alınır.
    unsafe fn olc(&mut self, gl: &glow::Context) {
        let Some(q) = self.sorgu else { return };
        if self.sorgu_acik && gl.get_query_parameter_u32(q, glow::QUERY_RESULT_AVAILABLE) != 0 {
            self.sorgu_acik = false;
            self.en_az = self.en_az.min(gl.get_query_parameter_u32(q, glow::QUERY_RESULT) / 1000);
            self.olcum += 1;
            if self.olcum.is_multiple_of(8) {
                self.sure_us.store(self.en_az, Ordering::Relaxed);
                self.en_az = u32::MAX;
            }
        }
    }

    fn ciz(&mut self, gl: &glow::Context, c: &Cizim, w: i32, h: i32, yeni: bool) {
        if w < 2 || h < 2 {
            return;
        }
        // SAFETY: egui çizim sırasında çağırır, bağlam etkin. Değiştirilen durum (program, VAO, hedef, görünüm) egui
        // tarafından geri kurulur; çizim hedefi burada geri bağlanır.
        unsafe {
            gl.disable(glow::BLEND);
            gl.bind_vertex_array(Some(self.vao));
            self.olc(gl);
            if yeni || (w, h) != self.resim.boyut || !self.dolu {
                let onceki = gl.get_parameter_framebuffer(glow::DRAW_FRAMEBUFFER_BINDING);
                gl.disable(glow::SCISSOR_TEST);
                let olc = self.sorgu.filter(|_| !self.sorgu_acik);
                if let Some(q) = olc {
                    gl.begin_query(glow::TIME_ELAPSED, q);
                }
                if let Some((p, hedef)) = &mut self.alan {
                    let ic = ((w + 1) / 2, (h + 1) / 2);
                    hedef.bagla(gl, ic, true);
                    halka_ciz(gl, p, c, ic, c.olcek / 2.0);
                }
                self.resim.bagla(gl, (w, h), false);
                if let Some((_, hedef)) = &self.alan {
                    gl.active_texture(glow::TEXTURE0);
                    gl.bind_texture(glow::TEXTURE_2D, Some(hedef.doku));
                }
                halka_ciz(gl, &self.halka, c, (w, h), c.olcek);
                if olc.is_some() {
                    gl.end_query(glow::TIME_ELAPSED);
                    self.sorgu_acik = true;
                }
                gl.bind_framebuffer(glow::FRAMEBUFFER, onceki);
                gl.enable(glow::SCISSOR_TEST);
                gl.viewport(0, 0, w, h);
                self.dolu = true;
            }
            gl.use_program(Some(self.kopya));
            gl.active_texture(glow::TEXTURE0);
            gl.bind_texture(glow::TEXTURE_2D, Some(self.resim.doku));
            let y = |n| gl.get_uniform_location(self.kopya, n);
            gl.uniform_1_i32(y("doku").as_ref(), 0);
            gl.uniform_2_f32(y("R").as_ref(), w as f32, h as f32);
            gl.draw_arrays(glow::TRIANGLES, 0, 3);
            gl.bind_vertex_array(None);
            gl.enable(glow::BLEND);
        }
    }
}

unsafe fn halka_ciz(gl: &glow::Context, p: &Program, c: &Cizim, (w, h): (i32, i32), olcek: f32) {
    gl.use_program(Some(p.p));
    let (wf, hf) = (w as f32, h as f32);
    gl.uniform_2_f32(p.u("R"), wf, hf);
    let bir = [
        ("S", olcek),
        ("T", c.zaman),
        ("X", c.d.x * wf / hf * 0.62),
        ("G", c.d.guc),
        ("M", c.d.mercek),
        ("E", c.d.enerji),
        ("I", c.d.ilerleme),
        ("Y", c.d.y),
        ("Q", c.d.kenar),
    ];
    for (n, v) in bir {
        gl.uniform_1_f32(p.u(n), v);
    }
    gl.uniform_3_f32(p.u("F"), c.d.fare[0], c.d.fare[1], c.d.fare[2]);
    let [x, y, r] = c.yayilma;
    gl.uniform_4_f32(p.u("W"), x, y, r, if r < 3.0 { 1.0 } else { 0.0 });
    gl.uniform_3_f32_slice(p.u("A"), &PALET[c.renk[0] as usize]);
    gl.uniform_3_f32_slice(p.u("B"), &PALET[c.renk[1] as usize]);
    gl.uniform_4_f32_slice(p.u("D"), c.dalga.as_flattened());
    gl.uniform_1_i32(p.u("alan"), 0);
    gl.draw_arrays(glow::TRIANGLES, 0, 3);
}

/// Windows ayarı: "Animasyon efektleri" kapalı mı.
pub fn animasyon_kapali() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    };
    let mut acik = windows::core::BOOL(1);
    // SAFETY: işlev verilen BOOL'a yazar; değişken çağrı boyunca yaşar.
    let tamam = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some(&mut acik as *mut _ as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    tamam.is_ok() && !acik.as_bool()
}
