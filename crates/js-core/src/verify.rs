//! Bulgu doğrulama: sınıfın bytecode'u baştan sona okunup her metot için soyut yorumlama
//! (abstract interpretation) yapılır. Bir oyuncu eylemi (elytra kalkışı, zıplama, bakış çevirme,
//! uçma yetkisi ...) bulunduğunda bu eylemin KİM üzerinde ve HANGİ bağlamda yapıldığı çıkarılır:
//!
//! - Oyuncunun kendisi (MinecraftClient.player / ClientPlayerEntity türünde değer) ya da oyun
//!   istemcisi (MinecraftClient, etkileşim yöneticisi, ağ işleyicisi) üzerinden → gerçek eylem.
//! - Kodla `new` ile oluşturulmuş bir varlık (önizleme / kozmetik modeli, sahte oyuncu) → eylem değil.
//! - Çizim (render) metodu içinde, çizilen modele (parametre / alan) uygulanıyor → eylem değil.
//!
//! Analiz edilemeyen (bozuk / korumalı) metotlar ya da yöntem tutamacıyla (method handle)
//! kullanılan üyeler için hiçbir şey reddedilmez: doğrulama tespit gücünü düşürmez, yalnızca
//! kanıtlanabilir yanlış eşleşmeleri ayıklar.

use std::collections::{HashMap, HashSet};

/// Değerin kaynağı.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Base {
    /// Yerel oyuncu (ClientPlayerEntity türünde ya da MinecraftClient.player).
    Local,
    /// Oyun istemcisi ve ona bağlı nesneler (MinecraftClient, etkileşim yöneticisi, ağ işleyicisi).
    Client,
    /// Bu metotta `new` ile oluşturulmuş nesne (ya da yalnızca böyle atanan alan).
    New,
    /// Metot parametresi.
    Param,
    /// `this` (mixin değilse modun kendi sınıfının nesnesi).
    This,
    /// Statik alan / bilinmeyen.
    Other,
    /// Sayı / sabit.
    Prim,
    /// Mixin geri çağırma nesnesi (CallbackInfo / CallbackInfoReturnable) parametresi.
    Ci,
    /// Sunucu tarafı oyuncu nesnesi (ServerPlayerEntity): istemci modunda yerel gölge / tahmin
    /// sunucusunun ya da tek oyunculu sunucunun oyuncusu; istemcinin kendi oyuncusu değil.
    Server,
}

#[derive(Clone, Copy, Debug)]
struct V {
    b: Base,
    /// Bu sınıfın bir alanından okunduysa alan kimliği (sınıf genelinde çözülecek).
    f: u32,
    /// long / double (2 yuva).
    w: bool,
    /// Değer bir çağrının sonucuysa çağrı kaydı (`CiState::prov` sırası).
    s: u32,
}
const NOF: u32 = u32::MAX;
impl V {
    fn of(b: Base) -> V {
        V {
            b,
            f: NOF,
            w: false,
            s: NOF,
        }
    }
    fn prim(w: bool) -> V {
        V {
            b: Base::Prim,
            f: NOF,
            w,
            s: NOF,
        }
    }
}

/// Geri çağırma nesnesi (CallbackInfo) üzerindeki işlemler.
#[derive(Default)]
struct CiState {
    /// cancel / setReturnValue çağrılıyor.
    cancel: bool,
    /// CallbackInfo başka yere veriliyor.
    escape: bool,
    /// Düz `cancel()` çağrısı var.
    plain_cancel: bool,
    /// Her setReturnValue çağrısına verilen değerin kaynağı: (çağrılan metot adı, alıcı).
    rets: Vec<Option<(String, Base)>>,
    /// Çağrı sonuçlarının kaydı.
    prov: Vec<(String, Base)>,
}

/// Bir üyeye yapılan erişim noktası.
#[derive(Clone, Debug)]
pub struct Site {
    /// Metot sırası (`Flow::methods`).
    pub m: usize,
    /// b'c' çağrı, b'p' alana yazma, b'g' alandan okuma.
    pub kind: u8,
    pub owner: String,
    pub name: String,
    pub desc: String,
    pub recv: Base,
}

#[derive(Clone, Debug, Default)]
pub struct MethodInfo {
    pub name: String,
    pub desc: String,
    /// Çizim bağlamı: parametrelerinde MatrixStack / DrawContext / VertexConsumer(Provider) var.
    pub render: bool,
    /// Bytecode sonuna kadar yorumlanabildi.
    pub ok: bool,
    /// CallbackInfo parametresi var.
    pub has_ci: bool,
    /// CallbackInfo üzerinde `cancel` / `setReturnValue` çağrılıyor (orijinal metodu iptal eder / sonucunu değiştirir).
    pub ci_cancel: bool,
    /// CallbackInfo başka bir metoda / alana / diziye / lambdaya veriliyor (orada iptal edilebilir).
    pub ci_escape: bool,
    /// Düz `cancel()` çağrısı var (setReturnValue dışında).
    pub ci_plain_cancel: bool,
    /// Her `setReturnValue` çağrısına verilen değerin kaynağı: (çağrılan metodun adı, alıcısı);
    /// kaynak bilinmiyorsa `None`.
    pub ci_rets: Vec<Option<(String, Base)>>,
}

#[derive(Clone, Debug, Default)]
pub struct Flow {
    pub class: String,
    pub super_: String,
    pub methods: Vec<MethodInfo>,
    pub sites: Vec<Site>,
    /// Yöntem tutamacıyla (lambda / method reference) kullanılan üyeler: (sahip, ad).
    pub handles: HashSet<(String, String)>,
    /// Tüm metotlar yorumlanabildi.
    pub complete: bool,
}

const LOCAL_TYPES: &[&str] = &[
    "net/minecraft/class_746",
    "net/minecraft/client/network/ClientPlayerEntity",
    "net/minecraft/client/player/LocalPlayer",
];
const CLIENT_TYPES: &[&str] = &[
    "net/minecraft/class_310",
    "net/minecraft/client/MinecraftClient",
    "net/minecraft/client/Minecraft",
    "net/minecraft/class_636",
    "net/minecraft/client/network/ClientPlayerInteractionManager",
    "net/minecraft/client/multiplayer/MultiPlayerGameMode",
    "net/minecraft/class_634",
    "net/minecraft/client/network/ClientPlayNetworkHandler",
    "net/minecraft/client/multiplayer/ClientPacketListener",
];
const SERVER_TYPES: &[&str] = &[
    "net/minecraft/class_3222",
    "net/minecraft/server/network/ServerPlayerEntity",
    "net/minecraft/server/level/ServerPlayer",
    "net/minecraft/entity/player/EntityPlayerMP",
];
const CI_TYPES: &[&str] = &[
    "org/spongepowered/asm/mixin/injection/callback/CallbackInfo",
    "org/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable",
];
const RENDER_TYPES: &[&str] = &[
    "net/minecraft/class_4587",
    "net/minecraft/class_332",
    "net/minecraft/class_4597",
    "net/minecraft/class_4588",
    "net/minecraft/client/util/math/MatrixStack",
    "net/minecraft/client/gui/DrawContext",
    "net/minecraft/client/render/VertexConsumerProvider",
    "net/minecraft/client/render/VertexConsumer",
    "com/mojang/blaze3d/vertex/PoseStack",
    "com/mojang/blaze3d/vertex/VertexConsumer",
    "net/minecraft/client/gui/GuiGraphics",
    "net/minecraft/client/renderer/MultiBufferSource",
];

/// Oyuncunun parçası olan nesneler (yetenekler, envanter): oyuncu / önizleme kaynağını taşır.
const PLAYER_PART_TYPES: &[&str] = &[
    "net/minecraft/class_1656",
    "net/minecraft/entity/player/PlayerAbilities",
    "net/minecraft/world/entity/player/Abilities",
    "net/minecraft/class_1661",
    "net/minecraft/entity/player/PlayerInventory",
    "net/minecraft/world/entity/player/Inventory",
];

/// Alıcıdan türetilen değerin kaynağı: yalnızca oyuncunun parçaları (yetenekler / envanter)
/// oyuncunun / önizlemenin kaynağını taşır; parametre kaynağı korunur (çizim bağlamı); diğer her
/// dönüş bilinmeyendir (sarmalayıcı nesneler yanlışlıkla "önizleme" sayılmasın).
fn derived(ob: Base, desc: &str) -> Base {
    let part = desc
        .strip_prefix('L')
        .and_then(|x| x.strip_suffix(';'))
        .is_some_and(|x| PLAYER_PART_TYPES.contains(&x));
    match ob {
        Base::Local | Base::New if part => ob,
        Base::Param => Base::Param,
        _ => Base::Other,
    }
}

/// Tür tanımlayıcısından (`Lx/y/Z;`) bilinen kaynak.
fn type_base(desc: &str) -> Option<Base> {
    let t = desc.strip_prefix('L')?.strip_suffix(';')?;
    if CI_TYPES.contains(&t) {
        Some(Base::Ci)
    } else if LOCAL_TYPES.contains(&t) {
        Some(Base::Local)
    } else if CLIENT_TYPES.contains(&t) {
        Some(Base::Client)
    } else if SERVER_TYPES.contains(&t) {
        Some(Base::Server)
    } else {
        None
    }
}

/// Metot tanımlayıcısının parametre türleri ve dönüş türü.
fn split_desc(desc: &str) -> (Vec<String>, String) {
    let b = desc.as_bytes();
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < b.len() && b[i] != b')' {
        let s = i;
        while i < b.len() && b[i] == b'[' {
            i += 1;
        }
        if i < b.len() && b[i] == b'L' {
            while i < b.len() && b[i] != b';' {
                i += 1;
            }
        }
        i += 1;
        out.push(desc.get(s..i.min(desc.len())).unwrap_or("").to_string());
    }
    let ret = desc.get(i + 1..).unwrap_or("V").to_string();
    (out, ret)
}

fn is_wide(t: &str) -> bool {
    t == "J" || t == "D"
}

#[derive(Clone, Copy)]
enum Cp {
    None,
    Utf8(u32, u32),
    Class(u16),
    Ref(u16, u16),
    Nat(u16, u16),
    Handle(u16),
    /// float / double sabiti.
    Real(f64),
    Wide,
    Other,
}

struct Pool<'a> {
    d: &'a [u8],
    e: Vec<Cp>,
}
impl<'a> Pool<'a> {
    fn utf(&self, i: u16) -> String {
        match self.e.get(i as usize) {
            Some(Cp::Utf8(s, n)) => {
                let raw = &self.d[*s as usize..(*s + *n) as usize];
                String::from_utf8_lossy(raw).into_owned()
            }
            _ => String::new(),
        }
    }
    fn class(&self, i: u16) -> String {
        match self.e.get(i as usize) {
            Some(Cp::Class(n)) => self.utf(*n),
            _ => String::new(),
        }
    }
    fn member(&self, i: u16) -> Option<(String, String, String)> {
        match self.e.get(i as usize) {
            Some(Cp::Ref(c, nt)) => match self.e.get(*nt as usize) {
                Some(Cp::Nat(n, t)) => Some((self.class(*c), self.utf(*n), self.utf(*t))),
                _ => None,
            },
            _ => None,
        }
    }
    fn class_at(&self, i: u16) -> Option<String> {
        matches!(self.e.get(i as usize), Some(Cp::Class(_))).then(|| self.class(i))
    }
    /// Komut sayısal bir sabit yüklüyorsa değeri.
    fn num_const(&self, code: &[u8], ins: (usize, u8, usize)) -> Option<f64> {
        let (p, op, _) = ins;
        let real = |i: u16| match self.e.get(i as usize) {
            Some(Cp::Real(v)) => Some(*v),
            _ => None,
        };
        match op {
            0x0b..=0x0d => Some(f64::from(op - 0x0b)),
            0x0e | 0x0f => Some(f64::from(op - 0x0e)),
            0x12 => real(u16::from(code[p + 1])),
            0x13 | 0x14 => real(u16::from_be_bytes([code[p + 1], code[p + 2]])),
            _ => None,
        }
    }
    fn nat_desc(&self, i: u16) -> String {
        // invokedynamic: (bsm, nat)
        match self.e.get(i as usize) {
            Some(Cp::Ref(_, nt)) => match self.e.get(*nt as usize) {
                Some(Cp::Nat(_, t)) => self.utf(*t),
                _ => String::new(),
            },
            _ => String::new(),
        }
    }
}

struct R<'a> {
    d: &'a [u8],
    p: usize,
}
impl<'a> R<'a> {
    fn u1(&mut self) -> Option<u8> {
        let v = *self.d.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u2(&mut self) -> Option<u16> {
        let v = self.d.get(self.p..self.p + 2)?;
        self.p += 2;
        Some(u16::from_be_bytes([v[0], v[1]]))
    }
    fn u4(&mut self) -> Option<u32> {
        let v = self.d.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        if self.p + n > self.d.len() {
            return None;
        }
        self.p += n;
        Some(())
    }
}

struct RawMethod {
    access: u16,
    name: String,
    desc: String,
    max_locals: usize,
    code: Option<(usize, usize)>,
    /// İstisna yakalayıcılarının kod içi başlangıçları.
    handlers: Vec<usize>,
}

/// Ayrıştırılmış sınıf: sabit havuzu, sınıf / üst sınıf adı, metotlar, yöntem tutamaçları.
struct Parsed<'a> {
    pool: Pool<'a>,
    class: String,
    super_: String,
    raws: Vec<RawMethod>,
    handles: HashSet<(String, String)>,
}

fn parse(data: &[u8]) -> Option<Parsed<'_>> {
    let mut r = R { d: data, p: 0 };
    if r.u4()? != 0xCAFE_BABE {
        return None;
    }
    r.skip(4)?;
    let n = r.u2()? as usize;
    let mut e = vec![Cp::None; n.max(1)];
    let mut i = 1;
    while i < n {
        let tag = r.u1()?;
        match tag {
            1 => {
                let l = r.u2()? as u32;
                e[i] = Cp::Utf8(r.p as u32, l);
                r.skip(l as usize)?;
            }
            3 => {
                r.skip(4)?;
                e[i] = Cp::Other;
            }
            4 => {
                e[i] = Cp::Real(f32::from_bits(r.u4()?) as f64);
            }
            5 => {
                r.skip(8)?;
                e[i] = Cp::Other;
                i += 1;
                if i < n {
                    e[i] = Cp::Wide;
                }
            }
            6 => {
                let hi = r.u4()? as u64;
                let lo = r.u4()? as u64;
                e[i] = Cp::Real(f64::from_bits((hi << 32) | lo));
                i += 1;
                if i < n {
                    e[i] = Cp::Wide;
                }
            }
            7 => e[i] = Cp::Class(r.u2()?),
            8 | 16 | 19 | 20 => {
                r.skip(2)?;
                e[i] = Cp::Other;
            }
            9..=11 => {
                let c = r.u2()?;
                let t = r.u2()?;
                e[i] = Cp::Ref(c, t);
            }
            12 => {
                let a = r.u2()?;
                let b = r.u2()?;
                e[i] = Cp::Nat(a, b);
            }
            15 => {
                r.skip(1)?;
                e[i] = Cp::Handle(r.u2()?);
            }
            17 | 18 => {
                let a = r.u2()?;
                let b = r.u2()?;
                e[i] = Cp::Ref(a, b);
            }
            _ => return None,
        }
        i += 1;
    }
    let pool = Pool { d: data, e };
    let mut handles: HashSet<(String, String)> = HashSet::new();
    for x in pool.e.iter() {
        if let Cp::Handle(rf) = x {
            if let Some((o, nm, _)) = pool.member(*rf) {
                handles.insert((o, nm));
            }
        }
    }
    r.skip(2)?;
    let this_i = r.u2()?;
    let super_i = r.u2()?;
    let class = pool.class(this_i);
    let super_ = pool.class(super_i);
    let ni = r.u2()? as usize;
    r.skip(ni * 2)?;
    // alanlar
    let nf = r.u2()? as usize;
    for _ in 0..nf {
        r.skip(6)?;
        let na = r.u2()? as usize;
        for _ in 0..na {
            r.skip(2)?;
            let l = r.u4()? as usize;
            r.skip(l)?;
        }
    }
    // metotlar
    let nm = r.u2()? as usize;
    let mut raws: Vec<RawMethod> = Vec::with_capacity(nm);
    for _ in 0..nm {
        let access = r.u2()?;
        let name = pool.utf(r.u2()?);
        let desc = pool.utf(r.u2()?);
        let na = r.u2()? as usize;
        let mut code = None;
        let mut max_locals = 0usize;
        let mut handlers: Vec<usize> = Vec::new();
        for _ in 0..na {
            let an = pool.utf(r.u2()?);
            let l = r.u4()? as usize;
            let s = r.p;
            if an == "Code" && l >= 8 {
                let mut c = R { d: data, p: s };
                c.skip(2)?;
                max_locals = c.u2()? as usize;
                let cl = c.u4()? as usize;
                if c.p + cl <= data.len() {
                    code = Some((c.p, cl));
                    // istisna tablosu: yakalayıcı başlangıçları (akış analizinde giriş noktası)
                    let mut x = R { d: data, p: c.p + cl };
                    if let Some(ne) = x.u2() {
                        for _ in 0..ne {
                            let (Some(_), Some(_), Some(h), Some(_)) = (x.u2(), x.u2(), x.u2(), x.u2()) else {
                                break;
                            };
                            handlers.push(h as usize);
                        }
                    }
                }
            }
            r.skip(l)?;
        }
        raws.push(RawMethod {
            access,
            name,
            desc,
            max_locals,
            code,
            handlers,
        });
    }
    Some(Parsed {
        pool,
        class,
        super_,
        raws,
        handles,
    })
}

/// Sınıfı okuyup akış analizini yapar. `want(sahip, ad)` yalnızca ilgilenilen üyelerin erişim
/// noktalarını kaydettirir (hız). Biçim bozuksa `None`.
pub fn analyze(data: &[u8], want: &dyn Fn(&str, &str) -> bool) -> Option<Flow> {
    let Parsed {
        pool,
        class,
        super_,
        raws,
        handles,
    } = parse(data)?;
    let mut flow = Flow {
        class,
        super_,
        handles,
        ..Default::default()
    };
    // Alan çözümü için iki tur: 1) bu sınıfın alanlarına yazılan değerlerin kaynağı,
    // 2) asıl tur (alan okumaları çözülmüş kaynakla).
    let mut fids: HashMap<String, u32> = HashMap::new();
    let mut fbase: HashMap<u32, Base> = HashMap::new();
    for pass in 0..2 {
        let mut puts: HashMap<u32, Vec<Base>> = HashMap::new();
        let mut sites: Vec<Site> = Vec::new();
        let mut methods: Vec<MethodInfo> = Vec::new();
        let mut complete = true;
        for (mi, m) in raws.iter().enumerate() {
            let (params, _) = split_desc(&m.desc);
            let render = params.iter().any(|t| {
                t.strip_prefix('L')
                    .and_then(|x| x.strip_suffix(';'))
                    .is_some_and(|x| RENDER_TYPES.contains(&x))
            });
            let mut info = MethodInfo {
                name: m.name.clone(),
                desc: m.desc.clone(),
                render,
                ok: true,
                has_ci: params.iter().any(|t| type_base(t) == Some(Base::Ci)),
                ..Default::default()
            };
            if let Some((s, l)) = m.code {
                let st = m.access & 0x0008 != 0;
                let mut ci = CiState::default();
                let ok = interp(
                    &pool,
                    &data[s..s + l],
                    st,
                    &params,
                    m.max_locals,
                    &flow.class,
                    mi,
                    want,
                    &mut fids,
                    &fbase,
                    &mut puts,
                    &mut sites,
                    &mut ci,
                );
                info.ok = ok;
                info.ci_cancel = ci.cancel;
                info.ci_escape = ci.escape;
                info.ci_plain_cancel = ci.plain_cancel;
                info.ci_rets = ci.rets;
                if !ok {
                    complete = false;
                }
            }
            methods.push(info);
        }
        if pass == 0 {
            for (f, bs) in puts {
                let b = if bs.iter().all(|b| *b == Base::New) {
                    Base::New
                } else if bs.iter().all(|b| *b == Base::Local) {
                    Base::Local
                } else if bs.iter().all(|b| matches!(b, Base::Local | Base::Client)) {
                    Base::Client
                } else {
                    Base::Other
                };
                fbase.insert(f, b);
            }
        } else {
            flow.sites = sites;
            flow.methods = methods;
            flow.complete = complete;
        }
    }
    Some(flow)
}

#[allow(clippy::too_many_arguments)]
fn interp(
    pool: &Pool,
    code: &[u8],
    is_static: bool,
    params: &[String],
    max_locals: usize,
    this_class: &str,
    mi: usize,
    want: &dyn Fn(&str, &str) -> bool,
    fids: &mut HashMap<String, u32>,
    fbase: &HashMap<u32, Base>,
    puts: &mut HashMap<u32, Vec<Base>>,
    sites: &mut Vec<Site>,
    ci: &mut CiState,
) -> bool {
    let mut loc: Vec<V> = vec![V::of(Base::Other); max_locals.max(1) + 4];
    let mut li = 0usize;
    if !is_static {
        loc[0] = V::of(Base::This);
        li = 1;
    }
    for t in params {
        if li >= loc.len() {
            loc.resize(li + 2, V::of(Base::Other));
        }
        let w = is_wide(t);
        let b = type_base(t).unwrap_or(if t.starts_with('L') || t.starts_with('[') {
            Base::Param
        } else {
            Base::Prim
        });
        loc[li] = V { b, f: NOF, w, s: NOF };
        li += if w { 2 } else { 1 };
    }
    let resolve = |v: V| -> Base {
        if v.f != NOF {
            if let Some(b) = fbase.get(&v.f) {
                return *b;
            }
            return Base::Other;
        }
        v.b
    };
    let mut st: Vec<V> = Vec::with_capacity(16);
    macro_rules! pop {
        () => {
            st.pop().unwrap_or(V::of(Base::Other))
        };
    }
    let rd2 = |p: usize| -> u16 { u16::from_be_bytes([code[p], code[p + 1]]) };
    let mut p = 0usize;
    let n = code.len();
    let mut steps = 0u32;
    // Dallanma hedeflerindeki yığın durumu: koşulsuz geçişten (goto / return / throw / switch)
    // sonra gelen komut, kendisine dallanan noktadaki yığınla başlar (üçlü ifadeler doğru izlenir).
    let mut states: HashMap<usize, Vec<V>> = HashMap::new();
    let mut dead = false;
    let rel16 = |p: usize| -> i64 { p as i64 + i16::from_be_bytes([code[p + 1], code[p + 2]]) as i64 };
    while p < n {
        steps += 1;
        if steps > 400_000 || st.len() > 4096 {
            return false;
        }
        if dead {
            st = states.get(&p).cloned().unwrap_or_default();
            dead = false;
        }
        let op = code[p];
        let need = |k: usize| p + k < n;
        let mut len = 1usize;
        match op {
            0x00 => {}
            0x01 => st.push(V::of(Base::Other)),
            0x02..=0x08 | 0x0b..=0x0d => st.push(V::prim(false)),
            0x09 | 0x0a | 0x0e | 0x0f => st.push(V::prim(true)),
            0x10 => {
                st.push(V::prim(false));
                len = 2;
            }
            0x11 => {
                st.push(V::prim(false));
                len = 3;
            }
            0x12 => {
                st.push(V::of(Base::Other));
                len = 2;
            }
            0x13 => {
                st.push(V::of(Base::Other));
                len = 3;
            }
            0x14 => {
                st.push(V::prim(true));
                len = 3;
            }
            // xload idx
            0x15..=0x19 => {
                if !need(1) {
                    return false;
                }
                let i = code[p + 1] as usize;
                st.push(*loc.get(i).unwrap_or(&V::of(Base::Other)));
                len = 2;
            }
            0x1a..=0x2d => {
                let i = ((op - 0x1a) % 4) as usize;
                st.push(*loc.get(i).unwrap_or(&V::of(Base::Other)));
            }
            // array load
            0x2e..=0x35 => {
                pop!();
                pop!();
                st.push(if op == 0x2f || op == 0x31 {
                    V::prim(true)
                } else if op == 0x32 {
                    V::of(Base::Other)
                } else {
                    V::prim(false)
                });
            }
            // xstore idx
            0x36..=0x3a => {
                if !need(1) {
                    return false;
                }
                let i = code[p + 1] as usize;
                let v = pop!();
                if i >= loc.len() {
                    loc.resize(i + 2, V::of(Base::Other));
                }
                loc[i] = v;
                len = 2;
            }
            0x3b..=0x4e => {
                let i = ((op - 0x3b) % 4) as usize;
                let v = pop!();
                if i >= loc.len() {
                    loc.resize(i + 2, V::of(Base::Other));
                }
                loc[i] = v;
            }
            0x4f..=0x56 => {
                if pop!().b == Base::Ci {
                    ci.escape = true;
                }
                pop!();
                pop!();
            }
            0x57 => {
                pop!();
            }
            0x58 => {
                let a = pop!();
                if !a.w {
                    pop!();
                }
            }
            0x59 => {
                let a = pop!();
                st.push(a);
                st.push(a);
            }
            0x5a => {
                let a = pop!();
                let b = pop!();
                st.push(a);
                st.push(b);
                st.push(a);
            }
            0x5b => {
                let a = pop!();
                let b = pop!();
                if b.w {
                    st.push(a);
                    st.push(b);
                    st.push(a);
                } else {
                    let c = pop!();
                    st.push(a);
                    st.push(c);
                    st.push(b);
                    st.push(a);
                }
            }
            0x5c => {
                let a = pop!();
                if a.w {
                    st.push(a);
                    st.push(a);
                } else {
                    let b = pop!();
                    st.push(b);
                    st.push(a);
                    st.push(b);
                    st.push(a);
                }
            }
            0x5d => {
                let a = pop!();
                if a.w {
                    let b = pop!();
                    st.push(a);
                    st.push(b);
                    st.push(a);
                } else {
                    let b = pop!();
                    let c = pop!();
                    st.push(b);
                    st.push(a);
                    st.push(c);
                    st.push(b);
                    st.push(a);
                }
            }
            0x5e => {
                // dup2_x2: kaba yaklaşım (nadir)
                let a = pop!();
                let b = if a.w { a } else { pop!() };
                let c = pop!();
                let d = if c.w { c } else { pop!() };
                if !a.w {
                    st.push(b);
                }
                st.push(a);
                if !c.w {
                    st.push(d);
                }
                st.push(c);
                if !a.w {
                    st.push(b);
                }
                st.push(a);
            }
            0x5f => {
                let a = pop!();
                let b = pop!();
                st.push(a);
                st.push(b);
            }
            // aritmetik: ikili (kaydırmalarda sonuç türü soldaki işlenenden)
            0x60..=0x73 | 0x78..=0x83 => {
                let a = pop!();
                let b = pop!();
                st.push(V::prim(if (0x78..=0x7d).contains(&op) { b.w } else { a.w }));
            }
            // neg
            0x74..=0x77 => {
                let a = pop!();
                st.push(V::prim(a.w));
            }
            0x84 => len = 3,
            // dönüşümler
            0x85..=0x93 => {
                pop!();
                st.push(V::prim(matches!(op, 0x85 | 0x87 | 0x8a | 0x8c | 0x8d | 0x8f)));
            }
            0x94..=0x98 => {
                pop!();
                pop!();
                st.push(V::prim(false));
            }
            0x99..=0x9e | 0xc6 | 0xc7 => {
                if !need(2) {
                    return false;
                }
                pop!();
                states.entry(rel16(p) as usize).or_insert_with(|| st.clone());
                len = 3;
            }
            0x9f..=0xa6 => {
                if !need(2) {
                    return false;
                }
                pop!();
                pop!();
                states.entry(rel16(p) as usize).or_insert_with(|| st.clone());
                len = 3;
            }
            0xa7 => {
                if !need(2) {
                    return false;
                }
                states.entry(rel16(p) as usize).or_insert_with(|| st.clone());
                dead = true;
                len = 3;
            }
            0xa8 => {
                st.push(V::of(Base::Other));
                len = 3;
            }
            0xa9 => len = 2,
            0xaa | 0xab => {
                pop!();
                let mut q = p + 1;
                q += (4 - (q % 4)) % 4;
                let be = |k: usize| -> Option<i32> {
                    code.get(k..k + 4).map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                };
                let mut tg: Vec<i64> = Vec::new();
                let Some(def) = be(q) else { return false };
                tg.push(p as i64 + def as i64);
                if op == 0xaa {
                    let (Some(lo), Some(hi)) = (be(q + 4), be(q + 8)) else {
                        return false;
                    };
                    if hi < lo || (hi as i64 - lo as i64) > 65535 {
                        return false;
                    }
                    let k = (hi - lo + 1) as usize;
                    for j in 0..k {
                        let Some(o) = be(q + 12 + j * 4) else { return false };
                        tg.push(p as i64 + o as i64);
                    }
                    q += 12 + k * 4;
                } else {
                    let Some(np) = be(q + 4) else { return false };
                    if !(0..=65535).contains(&np) {
                        return false;
                    }
                    for j in 0..np as usize {
                        let Some(o) = be(q + 8 + j * 8 + 4) else { return false };
                        tg.push(p as i64 + o as i64);
                    }
                    q += 8 + (np as usize) * 8;
                }
                for t in tg {
                    if t >= 0 {
                        states.entry(t as usize).or_insert_with(|| st.clone());
                    }
                }
                dead = true;
                len = q - p;
            }
            0xac..=0xb1 => {
                if op == 0xb0 && st.last().is_some_and(|v| v.b == Base::Ci) {
                    ci.escape = true;
                }
                st.clear();
                dead = true;
            }
            // getstatic / putstatic / getfield / putfield
            0xb2..=0xb5 => {
                if !need(2) {
                    return false;
                }
                let Some((o, nm, d)) = pool.member(rd2(p + 1)) else {
                    return false;
                };
                let w = is_wide(&d);
                len = 3;
                match op {
                    0xb2 => {
                        let b = type_base(&d).unwrap_or(Base::Other);
                        if want(&o, &nm) {
                            sites.push(Site {
                                m: mi,
                                kind: b'g',
                                owner: o,
                                name: nm,
                                desc: d,
                                recv: Base::Other,
                            });
                        }
                        st.push(V { b, f: NOF, w, s: NOF });
                    }
                    0xb3 => {
                        if pop!().b == Base::Ci {
                            ci.escape = true;
                        }
                    }
                    0xb4 => {
                        let obj = pop!();
                        let ob = resolve(obj);
                        if want(&o, &nm) {
                            sites.push(Site {
                                m: mi,
                                kind: b'g',
                                owner: o.clone(),
                                name: nm.clone(),
                                desc: d.clone(),
                                recv: ob,
                            });
                        }
                        let mut v = V {
                            b: type_base(&d).unwrap_or_else(|| derived(ob, &d)),
                            f: NOF,
                            w,
                            s: NOF,
                        };
                        if o == this_class && obj.b == Base::This && type_base(&d).is_none() {
                            let k = fids.len() as u32;
                            v.f = *fids.entry(nm.clone()).or_insert(k);
                        }
                        st.push(v);
                    }
                    _ => {
                        let val = pop!();
                        if val.b == Base::Ci {
                            ci.escape = true;
                        }
                        let obj = pop!();
                        let ob = resolve(obj);
                        if o == this_class && obj.b == Base::This {
                            let k = fids.len() as u32;
                            let id = *fids.entry(nm.clone()).or_insert(k);
                            puts.entry(id).or_default().push(resolve(val));
                        }
                        if want(&o, &nm) {
                            sites.push(Site {
                                m: mi,
                                kind: b'p',
                                owner: o,
                                name: nm,
                                desc: d,
                                recv: ob,
                            });
                        }
                    }
                }
            }
            // invoke*
            0xb6..=0xb9 => {
                if !need(2) {
                    return false;
                }
                let Some((o, nm, d)) = pool.member(rd2(p + 1)) else {
                    return false;
                };
                len = if op == 0xb9 { 5 } else { 3 };
                let (ps, ret) = split_desc(&d);
                let mut args: Vec<V> = Vec::with_capacity(ps.len());
                for _ in 0..ps.len() {
                    let a = pop!();
                    if a.b == Base::Ci {
                        ci.escape = true;
                    }
                    args.push(a);
                }
                let recv = if op == 0xb8 { V::of(Base::Other) } else { pop!() };
                if recv.b == Base::Ci && (nm == "cancel" || nm == "setReturnValue") {
                    ci.cancel = true;
                    if nm == "cancel" {
                        ci.plain_cancel = true;
                    } else {
                        let a = args.first().copied().unwrap_or(V::of(Base::Other));
                        ci.rets.push(ci.prov.get(a.s as usize).cloned());
                    }
                }
                let rb = resolve(recv);
                if want(&o, &nm) {
                    sites.push(Site {
                        m: mi,
                        kind: b'c',
                        owner: o.clone(),
                        name: nm.clone(),
                        desc: d.clone(),
                        recv: if op == 0xb8 { Base::Other } else { rb },
                    });
                }
                if ret != "V" {
                    // Dönen değer: türü biliniyorsa o; değilse `derived` (oyuncu.getAbilities() → oyuncu,
                    // önizleme.getAbilities() → önizleme, başka her şey → bilinmeyen).
                    let b = type_base(&ret).unwrap_or_else(|| if op == 0xb8 { Base::Other } else { derived(rb, &ret) });
                    let mut v = if ret.starts_with('L') || ret.starts_with('[') {
                        V::of(b)
                    } else {
                        V::prim(is_wide(&ret))
                    };
                    // Sonucun kaynağı: alıcılı çağrı (ad + alıcı); kutulama (Boolean.valueOf ...) kaynağı taşır.
                    if op != 0xb8 && ci.prov.len() < 4096 {
                        v.s = ci.prov.len() as u32;
                        ci.prov.push((nm.clone(), rb));
                    } else if op == 0xb8 && nm == "valueOf" && o.starts_with("java/lang/") && args.len() == 1 {
                        v.s = args[0].s;
                    }
                    st.push(v);
                }
            }
            0xba => {
                if !need(4) {
                    return false;
                }
                let d = pool.nat_desc(rd2(p + 1));
                let (ps, ret) = split_desc(&d);
                for _ in 0..ps.len() {
                    if pop!().b == Base::Ci {
                        ci.escape = true;
                    }
                }
                if ret != "V" {
                    st.push(V {
                        b: Base::Other,
                        f: NOF,
                        w: is_wide(&ret),
                        s: NOF,
                    });
                }
                len = 5;
            }
            0xbb => {
                st.push(V::of(Base::New));
                len = 3;
            }
            0xbc => {
                pop!();
                st.push(V::of(Base::Other));
                len = 2;
            }
            0xbd => {
                pop!();
                st.push(V::of(Base::Other));
                len = 3;
            }
            0xbe => {
                pop!();
                st.push(V::prim(false));
            }
            0xbf => {
                st.clear();
                dead = true;
            }
            0xc0 => {
                if !need(2) {
                    return false;
                }
                let v = pop!();
                let c = pool.class(rd2(p + 1));
                let b = type_base(&format!("L{};", c)).unwrap_or(v.b);
                // Önizleme nesnesi kalıba sokulsa da önizlemedir.
                st.push(V {
                    b: if v.b == Base::New { Base::New } else { b },
                    f: v.f,
                    w: false,
                    s: v.s,
                });
                len = 3;
            }
            0xc1 => {
                pop!();
                st.push(V::prim(false));
                len = 3;
            }
            0xc2 | 0xc3 => {
                pop!();
            }
            0xc4 => {
                if !need(3) {
                    return false;
                }
                let o2 = code[p + 1];
                let i = rd2(p + 2) as usize;
                if i >= loc.len() {
                    loc.resize(i + 2, V::of(Base::Other));
                }
                match o2 {
                    0x15..=0x19 => st.push(loc[i]),
                    0x36..=0x3a => {
                        let v = pop!();
                        loc[i] = v;
                    }
                    _ => {}
                }
                len = if o2 == 0x84 { 6 } else { 4 };
            }
            0xc5 => {
                if !need(3) {
                    return false;
                }
                let dims = code[p + 3];
                for _ in 0..dims {
                    pop!();
                }
                st.push(V::of(Base::Other));
                len = 4;
            }
            0xc8 => {
                if !need(4) {
                    return false;
                }
                let o = i32::from_be_bytes([code[p + 1], code[p + 2], code[p + 3], code[p + 4]]) as i64;
                if p as i64 + o >= 0 {
                    states.entry((p as i64 + o) as usize).or_insert_with(|| st.clone());
                }
                dead = true;
                len = 5;
            }
            0xc9 => {
                st.push(V::of(Base::Other));
                len = 5;
            }
            _ => return false,
        }
        p += len;
    }
    true
}

/// Komut uzunluğu (tableswitch / lookupswitch / wide dahil). Bozuksa `None`.
fn insn_len(code: &[u8], p: usize) -> Option<usize> {
    let op = *code.get(p)?;
    let be = |k: usize| -> Option<i32> { code.get(k..k + 4).map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]])) };
    Some(match op {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
        0x11 | 0x13 | 0x14 | 0x84 | 0x99..=0xa8 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => 3,
        0xc5 => 4,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0xc4 => {
            if *code.get(p + 1)? == 0x84 {
                6
            } else {
                4
            }
        }
        0xaa => {
            let q = p + 1 + (4 - ((p + 1) % 4)) % 4;
            let (lo, hi) = (be(q + 4)?, be(q + 8)?);
            if hi < lo || (hi as i64 - lo as i64) > 65535 {
                return None;
            }
            q + 12 + (hi - lo + 1) as usize * 4 - p
        }
        0xab => {
            let q = p + 1 + (4 - ((p + 1) % 4)) % 4;
            let np = be(q + 4)?;
            if !(0..=65535).contains(&np) {
                return None;
            }
            q + 8 + np as usize * 8 - p
        }
        0xcb..=0xfd => return None,
        _ => 1,
    })
}

/// Komut dizisi: (konum, işlem kodu, uzunluk).
fn decode(code: &[u8]) -> Option<Vec<(usize, u8, usize)>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < code.len() {
        let l = insn_len(code, p)?;
        out.push((p, code[p], l));
        p += l;
    }
    (p == code.len()).then_some(out)
}

/// Komutun ardılları (konum). `None`: jsr / ret (desteklenmez).
fn succs(code: &[u8], p: usize, op: u8, len: usize) -> Option<Vec<usize>> {
    let r16 = |p: usize| -> i64 { p as i64 + i16::from_be_bytes([code[p + 1], code[p + 2]]) as i64 };
    let be = |k: usize| -> Option<i32> { code.get(k..k + 4).map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]])) };
    let ok = |t: i64| -> Option<usize> { (t >= 0 && (t as usize) < code.len()).then_some(t as usize) };
    Some(match op {
        0x99..=0xa6 | 0xc6 | 0xc7 => vec![p + len, ok(r16(p))?],
        0xa7 => vec![ok(r16(p))?],
        0xc8 => vec![ok(p as i64 + be(p + 1)? as i64)?],
        0xa8 | 0xa9 | 0xc9 => return None,
        0xaa | 0xab => {
            let q = p + 1 + (4 - ((p + 1) % 4)) % 4;
            let mut v = vec![ok(p as i64 + be(q)? as i64)?];
            if op == 0xaa {
                let (lo, hi) = (be(q + 4)?, be(q + 8)?);
                for j in 0..(hi - lo + 1) as usize {
                    v.push(ok(p as i64 + be(q + 12 + j * 4)? as i64)?);
                }
            } else {
                for j in 0..be(q + 4)? as usize {
                    v.push(ok(p as i64 + be(q + 8 + j * 8 + 4)? as i64)?);
                }
            }
            v
        }
        0xac..=0xb1 | 0xbf => Vec::new(),
        _ => vec![p + len],
    })
}

/// Oyuna / mod yükleyicisine / JDK'ya ait olmayan (modun kendi) sınıfı mı.
fn own_class(o: &str) -> bool {
    !(o.is_empty()
        || o.starts_with('[')
        || o.starts_with("java/")
        || o.starts_with("javax/")
        || o.starts_with("jdk/")
        || o.starts_with("sun/")
        || o.starts_with("net/minecraft/")
        || o.starts_with("com/mojang/")
        || o.starts_with("org/spongepowered/")
        || o.starts_with("net/fabricmc/")
        || o.starts_with("com/llamalad7/"))
}

/// Mixin işleyicisinde geri çağırma iptalinin (cancel / setReturnValue) hangi koşula bağlı olduğu.
///
/// İşleyicinin kontrol akışı çıkarılır; iptale giden HER yol, işleyicinin paket (nesne) parametresini
/// alan, modun kendi sınıfındaki bir `boolean` yüklemin (predicate) `true` sonucundan geçiyorsa bu
/// yüklemler döner: (sahip, ad, tanımlayıcı). Koşulsuz ya da başka bir koşula bağlı bir iptal noktası
/// varsa, akış çıkarılamazsa ya da iptal yoksa `None`.
pub fn cancel_gates(data: &[u8], mname: &str, mdesc: &str, need_pkt: bool) -> Option<Vec<(String, String, String)>> {
    let pr = parse(data)?;
    let m = pr.raws.iter().find(|m| m.name == mname && m.desc == mdesc)?;
    let (cs, cl) = m.code?;
    let code = &data[cs..cs + cl];
    let ins = decode(code)?;
    let at: HashMap<usize, usize> = ins.iter().enumerate().map(|(i, x)| (x.0, i)).collect();
    let (params, _) = split_desc(mdesc);
    let pkt: Vec<&str> = params
        .iter()
        .filter(|t| t.starts_with('L') && type_base(t) != Some(Base::Ci))
        .map(|t| t.as_str())
        .collect();
    if need_pkt && pkt.is_empty() {
        return None;
    }
    let mut preds: Vec<(String, String, String)> = Vec::new();
    // dallanma komutu sırası -> (yüklem sırası, doğru ardıl konumu)
    let mut gate_at: HashMap<usize, (usize, usize)> = HashMap::new();
    for (i, &(p, op, _)) in ins.iter().enumerate() {
        if !matches!(op, 0xb6 | 0xb8 | 0xb9) {
            continue;
        }
        let Some((o, n, d)) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]])) else {
            continue;
        };
        let (ps, ret) = split_desc(&d);
        if ret != "Z" || !own_class(&o) || (need_pkt && !ps.iter().any(|t| pkt.contains(&t.as_str()))) {
            continue;
        }
        let Some(&(bp, bop, bl)) = ins.get(i + 1) else { continue };
        if bop != 0x99 && bop != 0x9a {
            continue;
        }
        let tgt = (bp as i64 + i16::from_be_bytes([code[bp + 1], code[bp + 2]]) as i64) as usize;
        let tru = if bop == 0x99 { bp + bl } else { tgt };
        let k = match preds.iter().position(|x| x.0 == o && x.1 == n && x.2 == d) {
            Some(k) => k,
            None => {
                preds.push((o, n, d));
                preds.len() - 1
            }
        };
        gate_at.insert(i + 1, (k, tru));
    }
    // Akış: her komutta (iptal koşullu mu, geçilen yüklemler). Birleşimde: koşullu = hepsi koşullu.
    type Fact = (bool, u64);
    let mut fact: Vec<Option<Fact>> = vec![None; ins.len()];
    let mut work: Vec<usize> = Vec::new();
    let put = |idx: usize, f: Fact, fact: &mut [Option<Fact>], work: &mut Vec<usize>| {
        let nf = match fact[idx] {
            None => f,
            Some(o) => (o.0 && f.0, o.1 | f.1),
        };
        if fact[idx] != Some(nf) {
            fact[idx] = Some(nf);
            work.push(idx);
        }
    };
    put(0, (false, 0), &mut fact, &mut work);
    for h in &m.handlers {
        if let Some(&i) = at.get(h) {
            put(i, (false, 0), &mut fact, &mut work);
        }
    }
    let mut steps = 0usize;
    while let Some(i) = work.pop() {
        steps += 1;
        if steps > 200_000 || preds.len() > 63 {
            return None;
        }
        let Some(f) = fact[i] else { continue };
        let (p, op, l) = ins[i];
        let ss = succs(code, p, op, l)?;
        for sp in ss {
            let &j = at.get(&sp)?;
            let nf = match gate_at.get(&i) {
                Some(&(k, tru)) if sp == tru => (true, f.1 | (1u64 << k)),
                _ => f,
            };
            put(j, nf, &mut fact, &mut work);
        }
    }
    let mut used: u64 = 0;
    let mut any = false;
    for (i, &(p, op, _)) in ins.iter().enumerate() {
        if !matches!(op, 0xb6 | 0xb9) {
            continue;
        }
        let Some((o, n, _)) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]])) else {
            continue;
        };
        if !CI_TYPES.contains(&o.as_str()) || (n != "cancel" && n != "setReturnValue") {
            continue;
        }
        let Some(f) = fact[i] else { continue };
        if !f.0 {
            return None;
        }
        any = true;
        used |= f.1;
    }
    if !any {
        return None;
    }
    Some(
        preds
            .into_iter()
            .enumerate()
            .filter(|(k, _)| used & (1u64 << k) != 0)
            .map(|(_, x)| x)
            .collect(),
    )
}

/// Statik koleksiyon / alan okumaları arasında yalnızca `ok(sahip, ad)` koşulunu sağlayan statik `boolean`
/// alanlara bakar: iptale (cancel / setReturnValue) giden HER yol böyle bir alanın `true` dalından geçiyorsa
/// bu alanları döndürür. Tek bir koşulsuz (ya da başka koşula bağlı) iptal varsa `None`.
pub fn cancel_static_gates(
    data: &[u8],
    mname: &str,
    mdesc: &str,
    ok: &dyn Fn(&str, &str) -> bool,
) -> Option<Vec<(String, String)>> {
    let pr = parse(data)?;
    let m = pr.raws.iter().find(|m| m.name == mname && m.desc == mdesc)?;
    let (cs, cl) = m.code?;
    let code = &data[cs..cs + cl];
    let ins = decode(code)?;
    let at: HashMap<usize, usize> = ins.iter().enumerate().map(|(i, x)| (x.0, i)).collect();
    let mut fields: Vec<(String, String)> = Vec::new();
    // dallanma komutu sırası -> doğru ardıl konumu
    let mut gate_at: HashMap<usize, usize> = HashMap::new();
    for (i, &(p, op, _)) in ins.iter().enumerate() {
        if op != 0xb2 {
            continue;
        }
        let Some((o, n, d)) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]])) else {
            continue;
        };
        if d != "Z" || !ok(&o, &n) {
            continue;
        }
        let Some(&(bp, bop, bl)) = ins.get(i + 1) else { continue };
        if bop != 0x99 && bop != 0x9a {
            continue;
        }
        let tgt = (bp as i64 + i16::from_be_bytes([code[bp + 1], code[bp + 2]]) as i64) as usize;
        gate_at.insert(i + 1, if bop == 0x99 { bp + bl } else { tgt });
        if !fields.iter().any(|f| f.0 == o && f.1 == n) {
            fields.push((o, n));
        }
    }
    if fields.is_empty() {
        return None;
    }
    // Akış: her yol en az bir alanın doğru dalından geçti mi (birleşimde: hepsi).
    let mut fact: Vec<Option<bool>> = vec![None; ins.len()];
    let mut work: Vec<usize> = Vec::new();
    let put = |idx: usize, f: bool, fact: &mut [Option<bool>], work: &mut Vec<usize>| {
        let nf = fact[idx].map_or(f, |o| o && f);
        if fact[idx] != Some(nf) {
            fact[idx] = Some(nf);
            work.push(idx);
        }
    };
    put(0, false, &mut fact, &mut work);
    for h in &m.handlers {
        if let Some(&i) = at.get(h) {
            put(i, false, &mut fact, &mut work);
        }
    }
    let mut steps = 0usize;
    while let Some(i) = work.pop() {
        steps += 1;
        if steps > 200_000 {
            return None;
        }
        let Some(f) = fact[i] else { continue };
        let (p, op, l) = ins[i];
        for sp in succs(code, p, op, l)? {
            let &j = at.get(&sp)?;
            put(j, f || gate_at.get(&i) == Some(&sp), &mut fact, &mut work);
        }
    }
    let mut any = false;
    for (i, &(p, op, _)) in ins.iter().enumerate() {
        if !matches!(op, 0xb6 | 0xb9) {
            continue;
        }
        let Some((o, n, _)) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]])) else {
            continue;
        };
        if CI_TYPES.contains(&o.as_str()) && (n == "cancel" || n == "setReturnValue") {
            match fact[i] {
                Some(true) => any = true,
                Some(false) => return None,
                None => {}
            }
        }
    }
    any.then_some(fields)
}

/// İşleyicinin tek etkisi hedef metodun sonucunu `false` yapmak mı: her `setReturnValue` çağrısına sabit
/// `false` veriliyor, düz `cancel()` yok. (Kalkışı yalnızca engelleyen / geciktiren kod, kalkışı başlatmaz.)
pub fn only_returns_false(data: &[u8], mname: &str, mdesc: &str) -> bool {
    let f = || -> Option<bool> {
        let pr = parse(data)?;
        let m = pr.raws.iter().find(|m| m.name == mname && m.desc == mdesc)?;
        let (cs, cl) = m.code?;
        let code = &data[cs..cs + cl];
        let ins = decode(code)?;
        let mut any = false;
        for (i, &(p, op, _)) in ins.iter().enumerate() {
            if !matches!(op, 0xb6 | 0xb9) {
                continue;
            }
            let (o, n, _) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]]))?;
            if !CI_TYPES.contains(&o.as_str()) {
                continue;
            }
            match n.as_str() {
                "cancel" => return Some(false),
                "setReturnValue" => {
                    // iconst_0; Boolean.valueOf; setReturnValue
                    if i < 2 || ins[i - 2].1 != 0x03 || ins[i - 1].1 != 0xb8 {
                        return Some(false);
                    }
                    let q = ins[i - 1].0;
                    let (bo, bn, _) = pr.pool.member(u16::from_be_bytes([code[q + 1], code[q + 2]]))?;
                    if bo != "java/lang/Boolean" || bn != "valueOf" {
                        return Some(false);
                    }
                    any = true;
                }
                _ => {}
            }
        }
        Some(any)
    };
    f().unwrap_or(false)
}

/// Menzil / uzaklık değeri döndüren bir mixin işleyicisinin değere ne yaptığı.
#[derive(Clone, Debug, PartialEq)]
pub enum ReachEffect {
    /// Menzille ilgisi yok (sayı döndürmüyor) ya da özgün değeri / sunucunun gönderdiği özniteliği kullanıyor.
    None,
    /// Oyunun kendi menzilinden büyük sabit bir değer döndürüyor.
    Fixed(f64),
    /// Değeri ayardan / hesaplayarak değiştiriyor.
    Scaled,
    /// Nişangâh sonucunun kendisini (hedef) başka bir nesneyle değiştiriyor.
    Target,
}

const HIT_TYPES: &[&str] = &[
    "Lnet/minecraft/class_239;",
    "Lnet/minecraft/class_3965;",
    "Lnet/minecraft/class_3966;",
    "Lnet/minecraft/util/hit/HitResult;",
    "Lnet/minecraft/util/hit/BlockHitResult;",
    "Lnet/minecraft/util/hit/EntityHitResult;",
    "Lnet/minecraft/world/phys/HitResult;",
    "Lnet/minecraft/world/phys/BlockHitResult;",
    "Lnet/minecraft/world/phys/EntityHitResult;",
];
/// Oyunun en büyük hayatta kalma menzili (blok); bundan büyük sabitler menzili uzatır.
const VANILLA_REACH: f64 = 4.5;

/// İşleyicinin menzile etkisi. `attr`: sunucunun gönderdiği varlık özniteliğini okuyan üye adları.
/// Değer başka bir metotta hesaplanıyorsa `look(sahip, ad, tanımlayıcı)` ile (jar içinden) izlenir.
pub fn reach_effect<'x>(
    data: &'x [u8],
    mname: &str,
    mdesc: &str,
    attr: &dyn Fn(&str) -> bool,
    look: &dyn Fn(&str) -> Option<&'x [u8]>,
) -> Option<ReachEffect> {
    let (_, ret) = split_desc(mdesc);
    if HIT_TYPES.contains(&ret.as_str()) {
        return Some(ReachEffect::Target);
    }
    if ret != "D" && ret != "F" {
        return Some(ReachEffect::None);
    }
    let mut cur: (&[u8], String, String) = (data, mname.to_string(), mdesc.to_string());
    for _ in 0..4 {
        let (d, mn, md) = (&cur.0, cur.1.as_str(), cur.2.as_str());
        let pr = parse(d)?;
        let m = pr.raws.iter().find(|m| m.name == mn && m.desc == md)?;
        let (cs, cl) = m.code?;
        let code = &d[cs..cs + cl];
        let ins = decode(code)?;
        let mut arith = false;
        let mut own_value = false;
        let mut delegate: Option<(String, String, String)> = None;
        for (i, &(p, op, l)) in ins.iter().enumerate() {
            match op {
                // f/d toplama, çıkarma, çarpma, bölme
                0x62 | 0x63 | 0x66 | 0x67 | 0x6a | 0x6b | 0x6e | 0x6f => arith = true,
                0xae | 0xaf if i > 0 => {
                    if let Some(v) = pr.pool.num_const(code, ins[i - 1]) {
                        if v > VANILLA_REACH && v < 1.0e6 {
                            return Some(ReachEffect::Fixed(v));
                        }
                    }
                }
                0xb2 | 0xb4 => {
                    if let Some((o, _, fd)) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]])) {
                        own_value |= own_class(&o) && (fd == "D" || fd == "F");
                    }
                }
                0xb6 | 0xb8 | 0xb9 if l >= 3 => {
                    let (o, n, dd) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]]))?;
                    if attr(&n) {
                        return Some(ReachEffect::None);
                    }
                    let (ps, r) = split_desc(&dd);
                    if own_class(&o) && matches!(r.as_str(), "D" | "F" | "Ljava/lang/Double;" | "Ljava/lang/Float;") {
                        if ps.iter().any(|t| t == "D" || t == "F") {
                            delegate = Some((o, n, dd));
                        } else {
                            own_value = true;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some((o, n, dd)) = delegate {
            let Some(nd) = look(&o) else {
                // Değer dosyada olmayan bir kütüphanede hesaplanıyor: arttığına dair kanıt yok.
                return Some(ReachEffect::None);
            };
            cur = (nd, n, dd);
            continue;
        }
        return Some(if arith || own_value {
            ReachEffect::Scaled
        } else {
            ReachEffect::None
        });
    }
    Some(ReachEffect::Scaled)
}

/// Metot gövdesinde `instanceof <modun kendi sınıfı>` denetimi var mı ve bu denetim `call` adlı ilk çağrıdan
/// önce mi: çağrı yalnızca modun kendi türündeki bir nesne (ör. modun eklediği elytra) için yapılıyor.
pub fn own_type_guard(data: &[u8], mname: &str, mdesc: &str, call: &dyn Fn(&str) -> bool) -> Option<String> {
    let pr = parse(data)?;
    let m = pr.raws.iter().find(|m| m.name == mname && m.desc == mdesc)?;
    let (cs, cl) = m.code?;
    let code = &data[cs..cs + cl];
    let ins = decode(code)?;
    let mut guard: Option<String> = None;
    for (i, &(p, op, l)) in ins.iter().enumerate() {
        if op == 0xc1 {
            let c = pr.pool.class_at(u16::from_be_bytes([code[p + 1], code[p + 2]]))?;
            // hemen ardından "değilse atla" dalı
            if own_class(&c) && ins.get(i + 1).is_some_and(|x| x.1 == 0x99) && guard.is_none() {
                guard = Some(c);
            }
        } else if matches!(op, 0xb6..=0xb9) && l >= 3 {
            let (_, n, _) = pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]]))?;
            if call(&n) {
                return guard;
            }
        }
    }
    None
}

/// Oyuncuya hız / itme uygulayan metotlar.
const VELOCITY_SETTERS: &[&str] = &[
    "method_18799",
    "method_18800",
    "method_45319",
    "method_5762",
    "setVelocity",
    "addVelocity",
    "setDeltaMovement",
    "addDeltaMovement",
    "push",
];

/// Yüklem, modun YEREL TAHMİNİYLE birebir eşleşen sunucu paketini tanıyan bir tekrar ayıklayıcı mı
/// (gecikme telafisi: istemci olayı kendisi önceden uygular, sunucunun aynı olayı tekrar uygulamasını
/// engeller). Hepsi gerekir:
/// 1. `true` dönüşlerinin her biri, kuyruktaki bir kaydı tüketmenin (Iterator.remove ya da kayda
///    `true` bayrağı yazma) hemen ardından; başka türlü `true` dönülmüyor.
/// 2. Yüklem bir koleksiyon alanını dolaşıyor ve aynı sınıf bu alana başka bir metotta kayıt ekliyor.
/// 3. Paket değeri bir sabitle / kayıtla çok küçük toleransla (≤ 0.001) eşitlik karşılaştırması yapılıyor.
/// 4. Aynı sınıf itmeyi yerel oyuncuya KENDİSİ uyguluyor (setVelocity / addVelocity).
///
/// Sağlanırsa kısa gerekçe döner.
pub fn dedup_predicate(data: &[u8], name: &str, desc: &str) -> Option<String> {
    let pr = parse(data)?;
    let m = pr.raws.iter().find(|m| m.name == name && m.desc == desc)?;
    let (cs, cl) = m.code?;
    let code = &data[cs..cs + cl];
    let ins = decode(code)?;
    let mref = |p: usize| pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]]));
    // dallanma hedefleri
    let mut targets: HashSet<usize> = m.handlers.iter().copied().collect();
    for &(p, op, l) in &ins {
        if matches!(op, 0x99..=0xa7 | 0xc6 | 0xc7 | 0xc8 | 0xaa | 0xab) {
            for t in succs(code, p, op, l)? {
                if t != p + l || op == 0xa7 || op == 0xc8 {
                    targets.insert(t);
                }
            }
        }
    }
    // 1) true dönüşleri yalnızca tüketmenin ardından
    let mut trues = 0;
    for (k, &(p, op, _)) in ins.iter().enumerate() {
        if op != 0xac {
            continue;
        }
        if targets.contains(&p) || k == 0 {
            return None;
        }
        let (pp, pop, _) = ins[k - 1];
        if pop == 0x03 {
            continue;
        }
        if pop != 0x04 || targets.contains(&pp) || k < 2 {
            return None;
        }
        let (bp, bop, _) = ins[k - 2];
        let consumed = match bop {
            0xb6 | 0xb9 => mref(bp).is_some_and(|(o, n, d)| o == "java/util/Iterator" && n == "remove" && d == "()V"),
            0xb5 => mref(bp).is_some_and(|(_, _, d)| d == "Z") && k >= 3 && ins[k - 3].1 == 0x04,
            _ => false,
        };
        if !consumed {
            return None;
        }
        trues += 1;
    }
    if trues == 0 {
        return None;
    }
    // 2) koleksiyon alanı dolaşılıyor
    let mut coll: Option<(String, String)> = None;
    for (k, &(p, op, _)) in ins.iter().enumerate() {
        if op != 0xb2 && op != 0xb4 {
            continue;
        }
        let Some((o, n, d)) = mref(p) else { continue };
        if !d.starts_with("Ljava/util/") {
            continue;
        }
        if let Some(&(np, nop, _)) = ins.get(k + 1) {
            if matches!(nop, 0xb6 | 0xb9)
                && mref(np).is_some_and(|(io, inm, _)| io.starts_with("java/util/") && inm == "iterator")
            {
                coll = Some((o, n));
                break;
            }
        }
    }
    let coll = coll?;
    // 3) küçük toleranslı eşitlik karşılaştırması
    let mut eps = false;
    for w in ins.windows(2) {
        let (p, op, _) = w[0];
        if !matches!(w[1].1, 0x95..=0x98) {
            continue;
        }
        let idx = match op {
            0x12 => code[p + 1] as u16,
            0x13 | 0x14 => u16::from_be_bytes([code[p + 1], code[p + 2]]),
            _ => continue,
        };
        if let Some(Cp::Real(c)) = pr.pool.e.get(idx as usize) {
            if *c > 0.0 && *c <= 1e-3 {
                eps = true;
            }
        }
    }
    if !eps {
        return None;
    }
    // 2b) aynı alana başka metotta kayıt ekleniyor; 4) itme yerel oyuncuya uygulanıyor
    let mut adds = false;
    let mut applies = false;
    for om in &pr.raws {
        let Some((s2, l2)) = om.code else { continue };
        let c2 = &data[s2..s2 + l2];
        let Some(i2) = decode(c2) else { continue };
        let mr2 = |p: usize| pr.pool.member(u16::from_be_bytes([c2[p + 1], c2[p + 2]]));
        let other = !(om.name == name && om.desc == desc);
        for (k, &(p, op, _)) in i2.iter().enumerate() {
            if other && (op == 0xb2 || op == 0xb4) && mr2(p).is_some_and(|(o, n, _)| o == coll.0 && n == coll.1) {
                for &(q, qop, _) in i2.iter().skip(k + 1).take(16) {
                    if matches!(qop, 0xb6 | 0xb9)
                        && mr2(q).is_some_and(|(o, n, _)| {
                            o.starts_with("java/util/")
                                && matches!(
                                    n.as_str(),
                                    "add" | "addLast" | "addFirst" | "offer" | "offerLast" | "offerFirst" | "push"
                                )
                        })
                    {
                        adds = true;
                    }
                }
            }
            if matches!(op, 0xb6 | 0xb9)
                && mr2(p).is_some_and(|(o, n, _)| {
                    LOCAL_TYPES.contains(&o.as_str()) && VELOCITY_SETTERS.contains(&n.as_str())
                })
            {
                applies = true;
            }
        }
    }
    (adds && applies).then(|| {
        format!(
            "{}.{}: sunucu paketini yalnızca modun yerel tahmin kuyruğundaki ({}) birebir eşleşen kaydı tüketerek \
             tanıyor; itmeyi oyuncuya modun kendisi uyguluyor",
            pr.class.rsplit('/').next().unwrap_or(&pr.class),
            name,
            coll.1
        )
    })
}

/// Tek oyunculu (yerel sunucu) olup olmadığını soran MinecraftClient metotları.
const SP_CHECKS: &[&str] = &[
    "method_1542",
    "method_1496",
    "method_47392",
    "isInSingleplayer",
    "isIntegratedServerRunning",
    "isConnectedToLocalServer",
    "isLocalServer",
    "hasSingleplayerServer",
    "isSingleplayer",
];

/// Koleksiyondan yalnızca okuyan / azaltan işlemler.
const COLL_READ: &[&str] = &[
    "contains",
    "containsKey",
    "containsAll",
    "isEmpty",
    "size",
    "iterator",
    "stream",
    "forEach",
    "get",
    "getOrDefault",
    "toString",
    "hashCode",
    "equals",
    "clear",
    "remove",
    "removeAll",
    "retainAll",
    "removeIf",
    "toArray",
    "copyOf",
];

/// Ayrıştırılmış sınıflar üzerinde komut gezinme yardımcıları.
/// Çözülmüş komut dizisi: (konum, işlem kodu, uzunluk).
type Insns = Vec<(usize, u8, usize)>;

fn methods_of<'a>(pr: &'a Parsed<'a>, data: &'a [u8]) -> Vec<(&'a RawMethod, &'a [u8], Insns)> {
    let mut out = Vec::new();
    for m in &pr.raws {
        let Some((s, l)) = m.code else { continue };
        let code = &data[s..s + l];
        if let Some(ins) = decode(code) {
            out.push((m, code, ins));
        }
    }
    out
}

/// Modun kayıt ettiği SUNUCUDAN İSTEMCİYE özel paket (payload) türleri: PayloadTypeRegistry.playS2C() /
/// configurationS2C() kaydı ya da ClientPlayNetworking / ClientConfigurationNetworking alıcısı.
pub fn s2c_payload_types(classes: &[(&str, &[u8])]) -> HashSet<String> {
    let mut out: HashSet<String> = HashSet::new();
    for (_, data) in classes {
        if memchr::memmem::find(data, b"PayloadTypeRegistry").is_none()
            && memchr::memmem::find(data, b"registerGlobalReceiver").is_none()
        {
            continue;
        }
        let Some(pr) = parse(data) else { continue };
        for (_, code, ins) in methods_of(&pr, data) {
            let mr = |p: usize| pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]]));
            for (k, &(p, op, _)) in ins.iter().enumerate() {
                if !matches!(op, 0xb6 | 0xb8 | 0xb9) {
                    continue;
                }
                let Some((o, n, d)) = mr(p) else { continue };
                let s2c_reg = o.ends_with("/PayloadTypeRegistry") && (n == "playS2C" || n == "configurationS2C");
                let recv = (o.ends_with("/ClientPlayNetworking") || o.ends_with("/ClientConfigurationNetworking"))
                    && n == "registerGlobalReceiver";
                if s2c_reg {
                    for &(q, qop, _) in ins.iter().skip(k + 1).take(4) {
                        if qop == 0xb2 {
                            if let Some((fo, _, _)) = mr(q) {
                                if own_class(&fo) {
                                    out.insert(fo);
                                }
                            }
                        }
                    }
                }
                if recv {
                    for &(q, qop, _) in ins.iter().take(k).rev().take(4) {
                        if qop == 0xb2 {
                            if let Some((fo, _, _)) = mr(q) {
                                if own_class(&fo) {
                                    out.insert(fo);
                                }
                            }
                        }
                    }
                    // Eski API: ham bayt arabelleği (PacketByteBuf) ile alıcı.
                    if d.contains("Lnet/minecraft/class_2960;")
                        || d.contains("Lnet/minecraft/util/Identifier;")
                        || d.contains("Lnet/minecraft/resources/ResourceLocation;")
                    {
                        for t in [
                            "net/minecraft/class_2540",
                            "net/minecraft/network/PacketByteBuf",
                            "net/minecraft/network/FriendlyByteBuf",
                        ] {
                            out.insert(t.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Yüklem SUNUCU İZNİNE bağlı mı: çok oyunculu oyunda yalnızca sunucunun gönderdiği özel paketle
/// doldurulan bir koleksiyonda (ör. sunucunun açtığı özellikler) üyelik varsa `true` dönüyor; tek
/// oyunculu modda (yerel sunucu) kullanıcı ayarı da olabilir. Hepsi gerekir:
/// 1. Yüklemin `true` dönebildiği her yol, ya bir statik koleksiyon alanında `contains` sonucunun ya da
///    tek oyunculu kontrolünün `true` dalından geçiyor (en az bir koleksiyon kontrolü var).
/// 2. Bu alanlara modun hiçbir yerinde ekleme yapılmıyor; yalnızca parametresinde modun SUNUCUDAN
///    İSTEMCİYE özel paket türü bulunan (paket alıcısı) metotlarda ekleniyor; temizleme / okuma serbest.
///
/// Sağlanırsa kısa gerekçe döner.
pub fn server_gate(
    data: &[u8],
    name: &str,
    desc: &str,
    classes: &[(&str, &[u8])],
    s2c: &HashSet<String>,
) -> Option<String> {
    if s2c.is_empty() {
        return None;
    }
    let pr = parse(data)?;
    let m = pr.raws.iter().find(|m| m.name == name && m.desc == desc)?;
    let (cs, cl) = m.code?;
    let code = &data[cs..cs + cl];
    let ins = decode(code)?;
    let at: HashMap<usize, usize> = ins.iter().enumerate().map(|(i, x)| (x.0, i)).collect();
    let mr = |p: usize| pr.pool.member(u16::from_be_bytes([code[p + 1], code[p + 2]]));
    // gate komutları: dallanma sırası -> doğru ardıl konumu
    let mut gate_at: HashMap<usize, usize> = HashMap::new();
    // izin kontrolü çağrıları (sonucu doğrudan döndürülebilir: `return F.contains(x)`)
    let mut gate_calls: HashSet<usize> = HashSet::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    for (i, &(p, op, _)) in ins.iter().enumerate() {
        if !matches!(op, 0xb6 | 0xb9) {
            continue;
        }
        let Some((o, n, d)) = mr(p) else { continue };
        if !d.ends_with(")Z") {
            continue;
        }
        let mut is_gate = false;
        if o.starts_with("java/util/") && (n == "contains" || n == "containsKey") {
            // alıcı: argümanlar tek değer yükleyen komutlarla (alan / yerel / sabit) yüklendiyse, onlardan
            // hemen önce yüklenen statik koleksiyon alanı
            let nargs = split_desc(&d).0.len();
            let simple = |op: u8| matches!(op, 0x01..=0x19 | 0x1a..=0x2d | 0xb2);
            if i > nargs {
                let back: Vec<&(usize, u8, usize)> = ins[i - nargs - 1..i].iter().collect();
                if back.iter().all(|x| {
                    simple(x.1)
                        && !matches!(x.1, 0x09 | 0x0a | 0x0e | 0x0f | 0x14 | 0x16 | 0x18 | 0x1e..=0x21 | 0x26..=0x29)
                }) && back[0].1 == 0xb2
                {
                    if let Some((fo, fnm, fd)) = mr(back[0].0) {
                        if fd.starts_with("Ljava/util/") && own_class(&fo) {
                            if !fields.iter().any(|x| x.0 == fo && x.1 == fnm) {
                                fields.push((fo, fnm));
                            }
                            is_gate = true;
                        }
                    }
                }
            }
        } else if CLIENT_TYPES.contains(&o.as_str()) && SP_CHECKS.contains(&n.as_str()) {
            is_gate = true;
        }
        if !is_gate {
            continue;
        }
        gate_calls.insert(i);
        let Some(&(bp, bop, bl)) = ins.get(i + 1) else { continue };
        if bop != 0x99 && bop != 0x9a {
            continue;
        }
        let tgt = (bp as i64 + i16::from_be_bytes([code[bp + 1], code[bp + 2]]) as i64) as usize;
        gate_at.insert(i + 1, if bop == 0x99 { bp + bl } else { tgt });
    }
    if fields.is_empty() {
        return None;
    }
    // Akış: (g: tüm yollar bir izin dalından geçti, z: yığın üstü sabit 0, ok: g || z)
    type F3 = (bool, bool, bool);
    let mut fact: Vec<Option<F3>> = vec![None; ins.len()];
    let mut work: Vec<usize> = Vec::new();
    let put = |idx: usize, f: F3, fact: &mut [Option<F3>], work: &mut Vec<usize>| {
        let nf = match fact[idx] {
            None => f,
            Some(o) => (o.0 && f.0, o.1 && f.1, o.2 && f.2),
        };
        if fact[idx] != Some(nf) {
            fact[idx] = Some(nf);
            work.push(idx);
        }
    };
    put(0, (false, false, false), &mut fact, &mut work);
    for h in &m.handlers {
        if let Some(&i) = at.get(h) {
            put(i, (false, false, false), &mut fact, &mut work);
        }
    }
    let mut steps = 0usize;
    while let Some(i) = work.pop() {
        steps += 1;
        if steps > 200_000 {
            return None;
        }
        let Some(f) = fact[i] else { continue };
        let (p, op, l) = ins[i];
        // komuttan sonraki durum (dallanmasız ardıl için)
        let after: F3 = match op {
            0x03 => (f.0, true, true),
            0x00 | 0xa7 | 0xc8 => f,
            _ if gate_calls.contains(&i) => (f.0, false, true),
            _ => (f.0, false, f.0),
        };
        for sp in succs(code, p, op, l)? {
            let &j = at.get(&sp)?;
            let nf = match gate_at.get(&i) {
                Some(&tru) if sp == tru => (true, false, true),
                _ => after,
            };
            put(j, nf, &mut fact, &mut work);
        }
    }
    for (i, &(_, op, _)) in ins.iter().enumerate() {
        if op == 0xac {
            if let Some(f) = fact[i] {
                if !f.2 {
                    return None;
                }
            }
        }
    }
    // Alanlara yalnızca sunucu paketi alıcısında ekleme yapılıyor mu
    for (fo, fnm) in &fields {
        for (cn, cd) in classes {
            if memchr::memmem::find(cd, fnm.as_bytes()).is_none() || memchr::memmem::find(cd, fo.as_bytes()).is_none() {
                continue;
            }
            let cp = parse(cd)?;
            for (om, c2, i2) in methods_of(&cp, cd) {
                let mr2 = |p: usize| cp.pool.member(u16::from_be_bytes([c2[p + 1], c2[p + 2]]));
                let (ops, _) = split_desc(&om.desc);
                let payload_param = ops.iter().any(|t| {
                    t.strip_prefix('L')
                        .and_then(|x| x.strip_suffix(';'))
                        .is_some_and(|x| s2c.contains(x))
                });
                for (k, &(p, op, _)) in i2.iter().enumerate() {
                    if !matches!(op, 0xb2 | 0xb3) || !mr2(p).is_some_and(|(o, n, _)| o == *fo && n == *fnm) {
                        continue;
                    }
                    if op == 0xb3 {
                        if om.name != "<clinit>" || cn.trim_end_matches(".class") != fo {
                            return None;
                        }
                        continue;
                    }
                    // tüketen ilk java/util çağrısı
                    let mut used: Option<String> = None;
                    for &(q, qop, _) in i2.iter().skip(k + 1).take(8) {
                        if matches!(qop, 0xb6 | 0xb9) {
                            if let Some((qo, qn, _)) = mr2(q) {
                                if qo.starts_with("java/util/") {
                                    used = Some(qn);
                                    break;
                                }
                            }
                        }
                    }
                    match used {
                        Some(u) if COLL_READ.contains(&u.as_str()) => {}
                        Some(_) if payload_param => {}
                        _ => return None,
                    }
                }
            }
        }
    }
    Some(format!(
        "{}.{}: değişiklik yalnızca sunucunun modun özel paketiyle açtığı özellik listesinde ({}) varsa ya da \
         tek oyunculu modda çalışıyor — sunucu izni",
        pr.class.rsplit('/').next().unwrap_or(&pr.class),
        name,
        fields.iter().map(|f| f.1.as_str()).collect::<Vec<_>>().join(", ")
    ))
}

/// Erişim noktası neden gerçek bir oyuncu eylemi DEĞİL (yoksa `None`).
/// `this_player`: sınıf oyuncu sınıfına uygulanan bir mixin (this = oyunun kendi oyuncu nesnesi).
pub fn rejection(flow: &Flow, s: &Site, this_player: bool) -> Option<&'static str> {
    let render = flow.methods.get(s.m).is_some_and(|m| m.render);
    match s.recv {
        Base::Local | Base::Client => None,
        Base::New => Some("kodla oluşturulan (new) bir varlık / önizleme modeli üzerinde, oyuncunun kendisi değil"),
        Base::Server => Some(
            "sunucu tarafı oyuncu nesnesi (ServerPlayerEntity: modun yerel gölge / tahmin sunucusu ya da tek oyunculu \
             sunucu) üzerinde, istemcinin kendi oyuncusu değil",
        ),
        Base::This if this_player => None,
        Base::This if !flow.super_.starts_with("java/") => Some(
            "modun kendi varlık sınıfının nesnesi üzerinde (ör. sahte / önizleme oyuncusu), oyuncunun kendisi değil",
        ),
        Base::Param | Base::This | Base::Other if render => {
            Some("çizim (render) kodunun içinde, ekranda çizilen modele uygulanıyor")
        }
        _ => None,
    }
}

/// Erişim noktası için doğrulama açıklaması.
pub fn confirmation(s: &Site, this_player: bool) -> Option<&'static str> {
    match s.recv {
        Base::Local => Some("OYUNCUNUN KENDİSİ üzerinde (MinecraftClient.player / ClientPlayerEntity)"),
        Base::Client => Some("oyun istemcisi üzerinden (MinecraftClient / etkileşim yöneticisi / ağ işleyicisi)"),
        Base::This if this_player => Some("oyuncu sınıfına uygulanan mixin içinde, oyuncunun kendisi üzerinde"),
        _ => None,
    }
}

/// Testlerde sınıf dosyası üretmek için (verify ve jar testleri).
#[cfg(test)]
pub(crate) mod testkit {
    /// Test sınıfı üretici: sabit havuzunu kurar, üye / sınıf indekslerini döndürür.
    #[derive(Default)]
    pub(crate) struct Cb {
        cp: Vec<Vec<u8>>,
        /// Alanlar (`build_ex`): ad, tanımlayıcı, ek açıklamalar.
        pub(crate) fields: Vec<(&'static str, &'static str, Vec<Vec<u8>>)>,
    }
    impl Cb {
        pub(crate) fn add(&mut self, b: Vec<u8>) -> u16 {
            if let Some(i) = self.cp.iter().position(|x| *x == b) {
                return (i + 1) as u16;
            }
            self.cp.push(b);
            self.cp.len() as u16
        }
        pub(crate) fn utf(&mut self, s: &str) -> u16 {
            let mut b = vec![1u8];
            b.extend_from_slice(&(s.len() as u16).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
            self.add(b)
        }
        pub(crate) fn class(&mut self, s: &str) -> u16 {
            let u = self.utf(s);
            let mut b = vec![7u8];
            b.extend_from_slice(&u.to_be_bytes());
            self.add(b)
        }
        pub(crate) fn string(&mut self, v: &str) -> u16 {
            let u = self.utf(v);
            let mut b = vec![8u8];
            b.extend_from_slice(&u.to_be_bytes());
            self.add(b)
        }
        pub(crate) fn mref(&mut self, tag: u8, o: &str, n: &str, d: &str) -> u16 {
            let c = self.class(o);
            let nu = self.utf(n);
            let du = self.utf(d);
            let mut nat = vec![12u8];
            nat.extend_from_slice(&nu.to_be_bytes());
            nat.extend_from_slice(&du.to_be_bytes());
            let nt = self.add(nat);
            let mut r = vec![tag];
            r.extend_from_slice(&c.to_be_bytes());
            r.extend_from_slice(&nt.to_be_bytes());
            self.add(r)
        }
        pub(crate) fn float(&mut self, v: f32) -> u16 {
            let mut b = vec![4u8];
            b.extend_from_slice(&v.to_bits().to_be_bytes());
            self.add(b)
        }
        pub(crate) fn double(&mut self, v: f64) -> u16 {
            let mut b = vec![6u8];
            b.extend_from_slice(&v.to_bits().to_be_bytes());
            let i = self.add(b);
            // double sabiti havuzda iki yer kaplar
            if self.cp.len() == i as usize {
                self.cp.push(Vec::new());
            }
            i
        }
        pub(crate) fn int(&mut self, v: i32) -> u16 {
            let mut b = vec![3u8];
            b.extend_from_slice(&v.to_be_bytes());
            self.add(b)
        }
        /// Ek açıklama kodlar: (tür tanımlayıcısı, [(ad, değer)]).
        pub(crate) fn ann(&mut self, ty: &str, pairs: &[(&str, Av)]) -> Vec<u8> {
            let mut o = Vec::new();
            let t = self.utf(ty);
            o.extend_from_slice(&t.to_be_bytes());
            o.extend_from_slice(&(pairs.len() as u16).to_be_bytes());
            for (k, v) in pairs {
                let ki = self.utf(k);
                o.extend_from_slice(&ki.to_be_bytes());
                self.ev(v, &mut o);
            }
            o
        }
        fn ev(&mut self, v: &Av, o: &mut Vec<u8>) {
            match v {
                Av::S(x) => {
                    o.push(b's');
                    let i = self.utf(x);
                    o.extend_from_slice(&i.to_be_bytes());
                }
                Av::C(x) => {
                    o.push(b'c');
                    let i = self.utf(x);
                    o.extend_from_slice(&i.to_be_bytes());
                }
                Av::Z(b) => {
                    o.push(b'Z');
                    let i = self.int(*b as i32);
                    o.extend_from_slice(&i.to_be_bytes());
                }
                Av::Arr(xs) => {
                    o.push(b'[');
                    o.extend_from_slice(&(xs.len() as u16).to_be_bytes());
                    for x in xs {
                        self.ev(x, o);
                    }
                }
                Av::Ann(ty, pairs) => {
                    o.push(b'@');
                    let a = self.ann(ty, pairs);
                    o.extend_from_slice(&a);
                }
            }
        }
        fn ann_attr(&mut self, anns: &[Vec<u8>], out: &mut Vec<u8>) {
            let an = self.utf("RuntimeInvisibleAnnotations");
            out.extend_from_slice(&an.to_be_bytes());
            let body: Vec<u8> = anns.concat();
            out.extend_from_slice(&((body.len() + 2) as u32).to_be_bytes());
            out.extend_from_slice(&(anns.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
        }
        /// Ek açıklamalı sınıf: sınıf ek açıklamaları + metot başına ek açıklamalar.
        pub(crate) fn build_ex(
            mut self,
            name: &str,
            sup: &str,
            class_anns: &[Vec<u8>],
            methods: &[(&str, &str, u16, u16, Vec<u8>, Vec<Vec<u8>>)],
        ) -> Vec<u8> {
            let this_c = self.class(name);
            let sup_c = self.class(sup);
            let code_u = self.utf("Code");
            let mn: Vec<(u16, u16)> = methods.iter().map(|m| (self.utf(m.0), self.utf(m.1))).collect();
            // ek açıklama özniteliklerini önce kur (havuz tamamlansın)
            let mut mattrs: Vec<Vec<u8>> = Vec::new();
            for m in methods {
                let mut a = Vec::new();
                if !m.5.is_empty() {
                    self.ann_attr(&m.5, &mut a);
                }
                mattrs.push(a);
            }
            let mut cattr = Vec::new();
            if !class_anns.is_empty() {
                self.ann_attr(class_anns, &mut cattr);
            }
            let fields = std::mem::take(&mut self.fields);
            let mut fout: Vec<u8> = (fields.len() as u16).to_be_bytes().to_vec();
            for (n, d, anns) in &fields {
                fout.extend_from_slice(&[0, 9]);
                fout.extend_from_slice(&self.utf(n).to_be_bytes());
                fout.extend_from_slice(&self.utf(d).to_be_bytes());
                fout.extend_from_slice(&(u16::from(!anns.is_empty())).to_be_bytes());
                if !anns.is_empty() {
                    self.ann_attr(anns, &mut fout);
                }
            }
            let mut out = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52];
            out.extend_from_slice(&((self.cp.len() + 1) as u16).to_be_bytes());
            for e in &self.cp {
                out.extend_from_slice(e);
            }
            out.extend_from_slice(&[0, 0x21]);
            out.extend_from_slice(&this_c.to_be_bytes());
            out.extend_from_slice(&sup_c.to_be_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&fout);
            out.extend_from_slice(&(methods.len() as u16).to_be_bytes());
            for (i, (_, _, acc, ml, code, anns)) in methods.iter().enumerate() {
                out.extend_from_slice(&acc.to_be_bytes());
                out.extend_from_slice(&mn[i].0.to_be_bytes());
                out.extend_from_slice(&mn[i].1.to_be_bytes());
                out.extend_from_slice(&(if anns.is_empty() { 1u16 } else { 2u16 }).to_be_bytes());
                out.extend_from_slice(&code_u.to_be_bytes());
                out.extend_from_slice(&((12 + code.len()) as u32).to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&ml.to_be_bytes());
                out.extend_from_slice(&(code.len() as u32).to_be_bytes());
                out.extend_from_slice(code);
                out.extend_from_slice(&[0, 0, 0, 0]);
                out.extend_from_slice(&mattrs[i]);
            }
            if cattr.is_empty() {
                out.extend_from_slice(&[0, 0]);
            } else {
                out.extend_from_slice(&[0, 1]);
                out.extend_from_slice(&cattr);
            }
            out
        }
        pub(crate) fn build(mut self, name: &str, sup: &str, methods: &[(&str, &str, u16, u16, Vec<u8>)]) -> Vec<u8> {
            let this_c = self.class(name);
            let sup_c = self.class(sup);
            let code_u = self.utf("Code");
            let mn: Vec<(u16, u16)> = methods.iter().map(|m| (self.utf(m.0), self.utf(m.1))).collect();
            let mut out = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52];
            out.extend_from_slice(&((self.cp.len() + 1) as u16).to_be_bytes());
            for e in &self.cp {
                out.extend_from_slice(e);
            }
            out.extend_from_slice(&[0, 0x21]);
            out.extend_from_slice(&this_c.to_be_bytes());
            out.extend_from_slice(&sup_c.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&(methods.len() as u16).to_be_bytes());
            for (i, (_, _, acc, ml, code)) in methods.iter().enumerate() {
                out.extend_from_slice(&acc.to_be_bytes());
                out.extend_from_slice(&mn[i].0.to_be_bytes());
                out.extend_from_slice(&mn[i].1.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&code_u.to_be_bytes());
                out.extend_from_slice(&((12 + code.len()) as u32).to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&ml.to_be_bytes());
                out.extend_from_slice(&(code.len() as u32).to_be_bytes());
                out.extend_from_slice(code);
                out.extend_from_slice(&[0, 0, 0, 0]);
            }
            out.extend_from_slice(&[0, 0]);
            out
        }
    }

    /// Ek açıklama değeri (test).
    pub(crate) enum Av {
        S(String),
        C(String),
        Z(bool),
        Arr(Vec<Av>),
        /// İç içe ek açıklama (ör. @At).
        Ann(String, Vec<(&'static str, Av)>),
    }

    pub(crate) fn op(o: u8, i: u16) -> Vec<u8> {
        let mut v = vec![o];
        v.extend_from_slice(&i.to_be_bytes());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::testkit::{op, Cb};

    #[test]
    fn alici_kaynagi_ve_baglam() {
        let mut cb = Cb::default();
        let gi = cb.mref(
            10,
            "net/minecraft/class_310",
            "method_1551",
            "()Lnet/minecraft/class_310;",
        );
        let pl = cb.mref(9, "net/minecraft/class_310", "field_1724", "Lnet/minecraft/class_746;");
        let sf = cb.mref(10, "net/minecraft/class_1657", "method_23669", "()V");
        let c745 = cb.class("net/minecraft/class_745");
        let ini = cb.mref(10, "net/minecraft/class_745", "<init>", "()V");
        let fd = cb.mref(9, "a/B", "dummy", "Lnet/minecraft/class_1657;");
        // m1: MinecraftClient.getInstance().player.startFallFlying() → oyuncunun kendisi
        let m1 = [op(0xb8, gi), op(0xb4, pl), op(0xb6, sf), vec![0xb1]].concat();
        // m2: render(MatrixStack, PlayerEntity p) { p.startFallFlying(); } → çizim bağlamı
        let m2 = [vec![0x2c], op(0xb6, sf), vec![0xb1]].concat();
        // m3: PlayerEntity d = new OtherClientPlayerEntity(); d.startFallFlying(); → önizleme
        let m3 = [
            op(0xbb, c745),
            vec![0x59],
            op(0xb7, ini),
            vec![0x4c, 0x2b],
            op(0xb6, sf),
            vec![0xb1],
        ]
        .concat();
        // m4: this.dummy = new ...; m5: this.dummy.startFallFlying() → alan yalnızca new ile atanmış
        let m4 = [
            vec![0x2a],
            op(0xbb, c745),
            vec![0x59],
            op(0xb7, ini),
            op(0xb5, fd),
            vec![0xb1],
        ]
        .concat();
        let m5 = [vec![0x2a], op(0xb4, fd), op(0xb6, sf), vec![0xb1]].concat();
        // m6: üçlü ifade: (z ? player : player).startFallFlying() — dallanma sonrası yığın doğru
        //   iload_1; ifeq +11; getstatic-less: invokestatic gi; getfield pl; goto +8; invokestatic gi; getfield pl; invokevirtual sf
        let mut m6 = vec![0x1b, 0x99, 0x00, 0x0c];
        m6.extend(op(0xb8, gi));
        m6.extend(op(0xb4, pl));
        m6.extend([0xa7, 0x00, 0x09]);
        m6.extend(op(0xb8, gi));
        m6.extend(op(0xb4, pl));
        m6.extend(op(0xb6, sf));
        m6.push(0xb1);
        let data = cb.build(
            "a/B",
            "java/lang/Object",
            &[
                ("m1", "()V", 1, 2, m1),
                (
                    "m2",
                    "(Lnet/minecraft/class_4587;Lnet/minecraft/class_1657;)V",
                    1,
                    3,
                    m2,
                ),
                ("m3", "()V", 1, 2, m3),
                ("m4", "()V", 1, 2, m4),
                ("m5", "()V", 1, 2, m5),
                ("m6", "(Z)V", 1, 2, m6),
            ],
        );
        let want = |o: &str, n: &str| o == "net/minecraft/class_1657" && n == "method_23669";
        let fl = analyze(&data, &want).unwrap();
        assert!(fl.complete, "{:?}", fl.methods);
        let by = |m: &str| fl.sites.iter().find(|s| fl.methods[s.m].name == m).unwrap().clone();
        let s1 = by("m1");
        assert_eq!(s1.recv, Base::Local);
        assert!(rejection(&fl, &s1, false).is_none());
        assert!(confirmation(&s1, false).unwrap().contains("OYUNCUNUN"));
        let s2 = by("m2");
        assert!(rejection(&fl, &s2, false).unwrap().contains("çizim"));
        let s3 = by("m3");
        assert!(rejection(&fl, &s3, false).unwrap().contains("new"));
        let s5 = by("m5");
        assert_eq!(s5.recv, Base::New);
        let s6 = by("m6");
        assert_eq!(s6.recv, Base::Local);
        // mixin içinde this = oyuncu
        let mut cb2 = Cb::default();
        let sf2 = cb2.mref(10, "net/minecraft/class_1657", "method_23669", "()V");
        let mx = [vec![0x2a], op(0xb6, sf2), vec![0xb1]].concat();
        let d2 = cb2.build("a/Mx", "java/lang/Object", &[("h", "()V", 1, 1, mx)]);
        let f2 = analyze(&d2, &want).unwrap();
        assert!(rejection(&f2, &f2.sites[0], true).is_none());
        // modun kendi varlık sınıfı (sahte oyuncu) → this oyuncu değil
        let mut cb3 = Cb::default();
        let sf3 = cb3.mref(10, "net/minecraft/class_1657", "method_23669", "()V");
        let mx3 = [vec![0x2a], op(0xb6, sf3), vec![0xb1]].concat();
        let d3 = cb3.build("a/Fake", "net/minecraft/class_745", &[("h", "()V", 1, 1, mx3)]);
        let f3 = analyze(&d3, &want).unwrap();
        assert!(rejection(&f3, &f3.sites[0], false).is_some());
        // bozuk bayt: analiz yok (hiçbir şey reddedilmez)
        assert!(analyze(b"\xCA\xFE\xBA\xBE", &want).is_none());
    }

    #[test]
    fn geri_cagirma_iptali() {
        let cit = "org/spongepowered/asm/mixin/injection/callback/CallbackInfo";
        let mut cb = Cb::default();
        let cancel = cb.mref(10, cit, "cancel", "()V");
        let is_c = cb.mref(10, cit, "isCancelled", "()Z");
        let post = cb.mref(10, "a/Bus", "post", "(Ljava/lang/Object;)V");
        let d = "(Lnet/minecraft/class_2743;Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V";
        // h1: yalnızca gözlem (paket okunur, ci'ye dokunulmaz)
        let h1 = vec![0xb1];
        // h2: ci.cancel()
        let h2 = [vec![0x2c], op(0xb6, cancel), vec![0xb1]].concat();
        // h3: ci olay sistemine veriliyor (orada iptal edilebilir)
        let h3 = [vec![0x2c], op(0xb8, post), vec![0xb1]].concat();
        // h4: yalnızca ci.isCancelled() okunuyor
        let h4 = [vec![0x2c], op(0xb6, is_c), vec![0x57, 0xb1]].concat();
        let data = cb.build(
            "a/Mx",
            "java/lang/Object",
            &[
                ("h1", d, 2, 3, h1),
                ("h2", d, 2, 3, h2),
                ("h3", d, 2, 3, h3),
                ("h4", d, 2, 3, h4),
            ],
        );
        let fl = analyze(&data, &|_, _| false).unwrap();
        let m = |n: &str| fl.methods.iter().find(|x| x.name == n).unwrap().clone();
        assert!(m("h1").has_ci && !m("h1").ci_cancel && !m("h1").ci_escape);
        assert!(m("h2").ci_cancel);
        assert!(m("h3").ci_escape && !m("h3").ci_cancel);
        assert!(!m("h4").ci_cancel && !m("h4").ci_escape);
    }

    #[test]
    fn tanimlayici() {
        let (p, r) = split_desc("(JLa/B;[I[[Lc/D;Z)Lnet/minecraft/class_746;");
        assert_eq!(p, vec!["J", "La/B;", "[I", "[[Lc/D;", "Z"]);
        assert_eq!(type_base(&r), Some(Base::Local));
        assert_eq!(type_base("Lnet/minecraft/class_310;"), Some(Base::Client));
    }
}
