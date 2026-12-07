//! Mini JVM: karartılmış (obfuscated) jar'lardaki şifreli metinleri çözmek için bayt kodu yorumlayıcısı.
//!
//! Karartıcılar (Allatori, ZKM, Stringer, Skidfuscator, özel araçlar ...) metinleri şifreleyip çalışma
//! anında bir "çözücü" statik metotla açar: `ldc "x9#..."; ldc 1234; invokestatic a.b(String,int)String`.
//! Burada o çözücü metot GÜVENLİ bir sanal makinede çalıştırılır ve sonuç (asıl metin) gösterilir.
//!
//! Güvenlik: yalnızca jar'ın kendi sınıf baytları yorumlanır; dosya, ağ, süreç, yansıma (reflection),
//! sınıf yükleyici YOKTUR. Desteklenmeyen her işlemde hesap durur (hata değil, "çözülemedi").
//! Adım, derinlik, dizi ve metin boyu sınırlıdır: kötü niyetli kod sonsuz döngüye / belleğe sokamaz.

use crate::disasm::{parse_raw, Cp, RawClass};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

const MAX_DEPTH: usize = 48;
const MAX_ARRAY: usize = 1 << 20;
const MAX_STR: usize = 1 << 20;
const MAX_HEAP: usize = 400_000;
/// Bir çözümde yüklenebilecek en fazla sınıf (büyük modlarda tüm modun static bloklarını çalıştırmasın).
const MAX_CLASSES: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq)]
enum V {
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Null,
    Ref(u32),
    /// long/double'ın ikinci yerel değişken yuvası
    Top,
    /// İzleme kipinde bilinmeyen dış değer (Minecraft nesnesi vb.). Hesaba girerse işlem durur.
    Unk(bool),
}

impl V {
    fn wide(&self) -> bool {
        matches!(self, V::Long(_) | V::Double(_) | V::Unk(true))
    }
}

#[derive(Debug, Clone)]
enum Obj {
    Str(Vec<u16>),
    Arr(Vec<V>),
    Builder(Vec<u16>),
    Class(String),
    /// java.util.Map (anahtar sırası korunur; anahtarlar değer olarak karşılaştırılır)
    Map(Vec<(V, V)>),
    /// Kütüphane nesneleri: ("charset","UTF-8"), ("b64",""), ("lookup", sınıf), ("thread",""),
    /// ("throwable", yığın izi kodu), ("ste", "sınıf\0metot"), ("obj", tür)
    Op(&'static str, String),
}

type R<T> = Result<T, &'static str>;

/// Bir çözülmüş metin: hangi metotta, hangi bayt kodu konumundaki çağrının sonucu.
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    /// Metodun sınıftaki sırası (aynı adlı aşırı yüklemeleri ayırmak için).
    pub midx: usize,
    pub method: String,
    pub desc: String,
    /// Çözücü çağrısının (invokestatic) bayt kodu konumu.
    pub call_off: i32,
    /// Çağrılan çözücü: "sınıf.metot".
    pub decoder: String,
    pub text: String,
}

pub struct Vm<'a> {
    loader: &'a dyn Fn(&str) -> Option<Vec<u8>>,
    classes: HashMap<String, Option<Rc<RawClass>>>,
    statics: HashMap<(String, String), V>,
    inited: HashSet<String>,
    heap: Vec<Obj>,
    steps: u64,
    budget: u64,
    /// Çağrı yığını (sınıf, metot): yığın izi kullanan karartıcılar için.
    stack: Vec<(String, String)>,
    descs: Vec<String>,
    /// İzleme kipi: bilinmeyen dış çağrı/alanlar "bilinmez" değer olur (yalnız static blok izlenirken).
    lenient: bool,
    /// İzlenen sınıf ve içinde yakalanan çözücü sonuçları.
    target: String,
    traced: Vec<Decoded>,
    /// Çözücü çağrılarından çıkan metin nesneleri -> çözücü adı.
    produced: HashMap<u32, String>,
    /// Değeri çözücüden gelen static alanlar -> çözücü adı.
    dec_statics: HashMap<(String, String), String>,
    /// Static bloğu tamamlanamayan sınıflar.
    failed: HashSet<String>,
    /// Bu hesapta yarım kalmış bir sınıfın alanı okundu mu (o zaman sonuç gösterilmez).
    tainted: bool,
}

fn desc_args(desc: &str) -> Vec<char> {
    let d = desc.as_bytes();
    let mut out = Vec::new();
    let mut i = 1;
    while i < d.len() && d[i] != b')' {
        let start = d[i];
        let mut c = start;
        while c == b'[' {
            i += 1;
            c = *d.get(i).unwrap_or(&b'V');
        }
        if c == b'L' {
            while i < d.len() && d[i] != b';' {
                i += 1;
            }
        }
        i += 1;
        out.push(if start == b'[' { 'A' } else { c as char });
    }
    out
}

fn desc_ret(desc: &str) -> char {
    match desc.rsplit(')').next().and_then(|r| r.chars().next()) {
        Some('[') => 'A',
        Some(c) => c,
        None => 'V',
    }
}

/// Java'nın değiştirilmiş UTF-8'i -> UTF-16 birimleri (vekil çiftler korunur).
fn mutf8_u16(b: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c & 0x80 == 0 {
            out.push(c as u16);
            i += 1;
        } else if c & 0xE0 == 0xC0 && i + 1 < b.len() {
            out.push((((c & 0x1F) as u16) << 6) | (b[i + 1] & 0x3F) as u16);
            i += 2;
        } else if c & 0xF0 == 0xE0 && i + 2 < b.len() {
            out.push((((c & 0x0F) as u16) << 12) | (((b[i + 1] & 0x3F) as u16) << 6) | (b[i + 2] & 0x3F) as u16);
            i += 3;
        } else {
            out.push(0xFFFD);
            i += 1;
        }
    }
    out
}

fn u16s(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn utf8_encode(s: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in char::decode_utf16(s.iter().copied()) {
        match r {
            Ok(c) => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            Err(_) => out.push(b'?'),
        }
    }
    out
}

fn charset_of(name: &str) -> &'static str {
    let n = name.to_ascii_uppercase().replace('_', "-");
    match n.as_str() {
        "ISO-8859-1" | "ISO8859-1" | "LATIN1" | "8859-1" => "ISO-8859-1",
        "US-ASCII" | "ASCII" => "US-ASCII",
        "UTF-16" | "UTF-16BE" => "UTF-16BE",
        "UTF-16LE" => "UTF-16LE",
        _ => "UTF-8",
    }
}

fn encode(s: &[u16], cs: &str) -> Vec<u8> {
    match cs {
        "ISO-8859-1" => s.iter().map(|&c| if c < 256 { c as u8 } else { b'?' }).collect(),
        "US-ASCII" => s.iter().map(|&c| if c < 128 { c as u8 } else { b'?' }).collect(),
        "UTF-16BE" => s.iter().flat_map(|c| c.to_be_bytes()).collect(),
        "UTF-16LE" => s.iter().flat_map(|c| c.to_le_bytes()).collect(),
        _ => utf8_encode(s),
    }
}

fn decode(b: &[u8], cs: &str) -> Vec<u16> {
    match cs {
        "ISO-8859-1" => b.iter().map(|&c| c as u16).collect(),
        "US-ASCII" => b.iter().map(|&c| if c < 128 { c as u16 } else { 0xFFFD }).collect(),
        "UTF-16BE" => b
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect(),
        "UTF-16LE" => b
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect(),
        _ => u16s(&String::from_utf8_lossy(b)),
    }
}

fn b64_val(c: u8, url: bool) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' if !url => Some(62),
        b'/' if !url => Some(63),
        b'-' if url => Some(62),
        b'_' if url => Some(63),
        _ => None,
    }
}

/// java.util.Base64 çözücüsü (temel / URL / MIME).
fn b64_decode(s: &[u8], kind: &str) -> R<Vec<u8>> {
    let url = kind == "url";
    let mime = kind == "mime";
    let mut vals: Vec<u8> = Vec::with_capacity(s.len());
    for &c in s {
        if c == b'=' {
            break;
        }
        match b64_val(c, url) {
            Some(v) => vals.push(v),
            None if mime => {}
            None => return Err("geçersiz Base64"),
        }
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for ch in vals.chunks(4) {
        let n = ch.len();
        if n == 1 {
            return Err("geçersiz Base64");
        }
        let v = |i: usize| *ch.get(i).unwrap_or(&0) as u32;
        let x = (v(0) << 18) | (v(1) << 12) | (v(2) << 6) | v(3);
        out.push((x >> 16) as u8);
        if n > 2 {
            out.push((x >> 8) as u8);
        }
        if n > 3 {
            out.push(x as u8);
        }
    }
    Ok(out)
}

fn java_hash(s: &[u16]) -> i32 {
    s.iter().fold(0i32, |h, &c| h.wrapping_mul(31).wrapping_add(c as i32))
}

/// Bayt kodu talimatının uzunluğu (bilinmeyen talimatta None).
fn insn_len(code: &[u8], pc: usize) -> Option<usize> {
    let op = *code.get(pc)?;
    let rd4 = |p: usize| -> Option<i32> {
        Some(i32::from_be_bytes([
            *code.get(p)?,
            *code.get(p + 1)?,
            *code.get(p + 2)?,
            *code.get(p + 3)?,
        ]))
    };
    Some(match op {
        16 | 18 | 21..=25 | 54..=58 | 169 | 188 => 2,
        17 | 19 | 20 | 132 | 153..=168 | 178..=184 | 187 | 189 | 192 | 193 | 198 | 199 => 3,
        197 => 4,
        185 | 186 | 200 | 201 => 5,
        170 => {
            let a = (pc + 4) & !3;
            let lo = rd4(a + 4)?;
            let hi = rd4(a + 8)?;
            let n = (hi as i64 - lo as i64 + 1).clamp(0, 1 << 16) as usize;
            a + 12 + 4 * n - pc
        }
        171 => {
            let a = (pc + 4) & !3;
            let n = (rd4(a + 4)?).clamp(0, 1 << 16) as usize;
            a + 8 + 8 * n - pc
        }
        196 => {
            if *code.get(pc + 1)? == 132 {
                6
            } else {
                4
            }
        }
        0..=15 | 26..=53 | 59..=131 | 133..=152 | 172..=177 | 190 | 191 | 194 | 195 => 1,
        _ => return None,
    })
}

fn insn_starts(code: &[u8]) -> Vec<usize> {
    let mut v = Vec::new();
    let mut pc = 0;
    while pc < code.len() && v.len() < 200_000 {
        v.push(pc);
        match insn_len(code, pc) {
            Some(n) if n > 0 => pc += n,
            _ => break,
        }
    }
    v
}

impl<'a> Vm<'a> {
    pub fn new(loader: &'a dyn Fn(&str) -> Option<Vec<u8>>) -> Self {
        Vm {
            loader,
            classes: HashMap::new(),
            statics: HashMap::new(),
            inited: HashSet::new(),
            heap: Vec::new(),
            steps: 0,
            budget: 0,
            stack: Vec::new(),
            descs: Vec::new(),
            lenient: false,
            target: String::new(),
            traced: Vec::new(),
            produced: HashMap::new(),
            dec_statics: HashMap::new(),
            failed: HashSet::new(),
            tainted: false,
        }
    }

    fn class(&mut self, name: &str) -> Option<Rc<RawClass>> {
        if let Some(c) = self.classes.get(name) {
            return c.clone();
        }
        if self.classes.len() >= MAX_CLASSES || name.starts_with("java/") || name.starts_with('[') {
            return None;
        }
        let c = (self.loader)(name)
            .and_then(|b| parse_raw(&b).ok())
            .filter(|c| !c.bad)
            .map(Rc::new);
        self.classes.insert(name.to_string(), c.clone());
        c
    }

    fn alloc(&mut self, o: Obj) -> R<V> {
        if self.heap.len() >= MAX_HEAP {
            return Err("bellek sınırı");
        }
        self.heap.push(o);
        Ok(V::Ref((self.heap.len() - 1) as u32))
    }

    fn obj(&self, v: V) -> R<&Obj> {
        match v {
            V::Ref(i) => self.heap.get(i as usize).ok_or("geçersiz başvuru"),
            V::Null => Err("null"),
            _ => Err("nesne değil"),
        }
    }

    fn obj_mut(&mut self, v: V) -> R<&mut Obj> {
        match v {
            V::Ref(i) => self.heap.get_mut(i as usize).ok_or("geçersiz başvuru"),
            V::Null => Err("null"),
            _ => Err("nesne değil"),
        }
    }

    fn str_of(&self, v: V) -> R<Vec<u16>> {
        match self.obj(v)? {
            Obj::Str(s) | Obj::Builder(s) => Ok(s.clone()),
            _ => Err("metin değil"),
        }
    }

    fn new_str(&mut self, s: Vec<u16>) -> R<V> {
        if s.len() > MAX_STR {
            return Err("metin sınırı");
        }
        self.alloc(Obj::Str(s))
    }

    fn arr(&self, v: V) -> R<&Vec<V>> {
        match self.obj(v)? {
            Obj::Arr(a) => Ok(a),
            _ => Err("dizi değil"),
        }
    }

    fn bytes_of(&self, v: V) -> R<Vec<u8>> {
        Ok(self
            .arr(v)?
            .iter()
            .map(|x| if let V::Int(i) = x { *i as u8 } else { 0 })
            .collect())
    }

    fn new_bytes(&mut self, b: &[u8]) -> R<V> {
        if b.len() > MAX_ARRAY {
            return Err("dizi sınırı");
        }
        self.alloc(Obj::Arr(b.iter().map(|&x| V::Int(x as i8 as i32)).collect()))
    }

    fn int(v: V) -> R<i32> {
        match v {
            V::Int(i) => Ok(i),
            _ => Err("int değil"),
        }
    }

    fn default_of(desc: &str) -> V {
        match desc.as_bytes().first() {
            Some(b'J') => V::Long(0),
            Some(b'F') => V::Float(0.0),
            Some(b'D') => V::Double(0.0),
            Some(b'L') | Some(b'[') => V::Null,
            _ => V::Int(0),
        }
    }

    fn cp_value(&mut self, cls: &RawClass, i: u16) -> R<V> {
        match cls.cp.0.get(i as usize) {
            Some(Cp::Int(v)) => Ok(V::Int(*v)),
            Some(Cp::Float(v)) => Ok(V::Float(*v)),
            Some(Cp::Long(v)) => Ok(V::Long(*v)),
            Some(Cp::Double(v)) => Ok(V::Double(*v)),
            Some(Cp::Str(s)) => {
                let raw = mutf8_u16(cls.cp.utf_raw(*s));
                self.new_str(raw)
            }
            Some(Cp::Class(n)) => {
                let name = cls.cp.utf(*n);
                self.alloc(Obj::Class(name))
            }
            _ => Err("desteklenmeyen sabit"),
        }
    }

    /// Sınıfın static {} bloğunu (bir kez) çalıştırır.
    fn ensure_init(&mut self, name: &str) -> R<()> {
        if self.inited.contains(name) {
            return Ok(());
        }
        self.inited.insert(name.to_string());
        let Some(c) = self.class(name) else {
            return Err("sınıf yok");
        };
        for f in &c.fields {
            if f.acc & 0x0008 != 0 {
                let v = match f.cval {
                    Some(i) => self.cp_value(&c, i)?,
                    None => Self::default_of(&f.desc),
                };
                self.statics
                    .insert((name.to_string(), format!("{}:{}", f.name, f.desc)), v);
            }
        }
        if !c.sup.is_empty() && c.sup != "java/lang/Object" && self.class(&c.sup).is_some() {
            let _ = self.ensure_init(&c.sup.clone());
        }
        if c.methods.iter().any(|m| m.name == "<clinit>") {
            // static blok hatası, çözücünün kendisi için ölümcül değildir (alanlar kısmen dolmuş olabilir)
            let r = self.run(name, "<clinit>", "()V", Vec::new());
            if r.is_err() {
                // static bloğu yarıda kalan sınıfın alanları eksik olabilir: onlardan okunan değer güvenilmez
                self.failed.insert(name.to_string());
            }
        }
        Ok(())
    }

    fn static_key(&mut self, owner: &str, field: &str, desc: &str) -> R<(String, String)> {
        // alan üst sınıfta tanımlı olabilir
        let mut cur = owner.to_string();
        for _ in 0..16 {
            let Some(c) = self.class(&cur) else { break };
            if c.fields.iter().any(|f| f.name == field && f.desc == desc) {
                return Ok((cur, format!("{field}:{desc}")));
            }
            if c.sup.is_empty() {
                break;
            }
            cur = c.sup.clone();
        }
        Err("alan yok")
    }

    /// Kütüphane static alanları.
    fn lib_static(&mut self, owner: &str, name: &str) -> Option<R<V>> {
        Some(match (owner, name) {
            ("java/nio/charset/StandardCharsets", n) => {
                let cs = charset_of(n);
                self.alloc(Obj::Op("charset", cs.to_string()))
            }
            (
                "java/lang/Byte"
                | "java/lang/Boolean"
                | "java/lang/Character"
                | "java/lang/Short"
                | "java/lang/Integer"
                | "java/lang/Long"
                | "java/lang/Float"
                | "java/lang/Double"
                | "java/lang/Void",
                "TYPE",
            ) => {
                let p = match owner {
                    "java/lang/Byte" => "byte",
                    "java/lang/Boolean" => "boolean",
                    "java/lang/Character" => "char",
                    "java/lang/Short" => "short",
                    "java/lang/Integer" => "int",
                    "java/lang/Long" => "long",
                    "java/lang/Float" => "float",
                    "java/lang/Double" => "double",
                    _ => "void",
                };
                self.alloc(Obj::Class(p.to_string()))
            }
            ("java/io/File", "separator") => self.new_str(u16s("\\")),
            ("java/io/File", "separatorChar") => Ok(V::Int('\\' as i32)),
            _ => return None,
        })
    }

    /// Bilinen kütüphane metotları. None: kütüphane metodu değil (kullanıcı sınıfında aranır).
    fn native(&mut self, owner: &str, name: &str, desc: &str, recv: Option<V>, a: &[V]) -> Option<R<Option<V>>> {
        let r = recv.unwrap_or(V::Null);
        let s = |vm: &Self, v: V| vm.str_of(v);
        let res: R<Option<V>> = (|| -> R<Option<V>> {
            Ok(match (owner, name, desc) {
                ("java/lang/Object", "<init>", "()V") => None,
                ("java/lang/String", "<init>", _) => {
                    let val: Vec<u16> = match desc {
                        "()V" => Vec::new(),
                        "([C)V" => self
                            .arr(a[0])?
                            .iter()
                            .map(|x| Self::int(*x).unwrap_or(0) as u16)
                            .collect(),
                        "([CII)V" => {
                            let ar = self.arr(a[0])?;
                            let (o, n) = (Self::int(a[1])? as usize, Self::int(a[2])? as usize);
                            ar.get(o..o.checked_add(n).ok_or("aralık")?)
                                .ok_or("aralık")?
                                .iter()
                                .map(|x| Self::int(*x).unwrap_or(0) as u16)
                                .collect()
                        }
                        "([B)V" => decode(&self.bytes_of(a[0])?, "UTF-8"),
                        "([BII)V" => {
                            let b = self.bytes_of(a[0])?;
                            let (o, n) = (Self::int(a[1])? as usize, Self::int(a[2])? as usize);
                            decode(b.get(o..o.checked_add(n).ok_or("aralık")?).ok_or("aralık")?, "UTF-8")
                        }
                        "([BLjava/lang/String;)V" => {
                            let cs = String::from_utf16_lossy(&s(self, a[1])?);
                            decode(&self.bytes_of(a[0])?, charset_of(&cs))
                        }
                        "([BLjava/nio/charset/Charset;)V" => {
                            let cs = match self.obj(a[1])? {
                                Obj::Op("charset", c) => c.clone(),
                                _ => "UTF-8".into(),
                            };
                            decode(&self.bytes_of(a[0])?, charset_of(&cs))
                        }
                        "(Ljava/lang/String;)V" => s(self, a[0])?,
                        "([III)V" => {
                            let ar = self.arr(a[0])?;
                            let (o, n) = (Self::int(a[1])? as usize, Self::int(a[2])? as usize);
                            let cps = ar.get(o..o.checked_add(n).ok_or("aralık")?).ok_or("aralık")?;
                            let st: String = cps
                                .iter()
                                .filter_map(|x| char::from_u32(Self::int(*x).unwrap_or(0) as u32))
                                .collect();
                            u16s(&st)
                        }
                        _ => return Err("String yapıcısı"),
                    };
                    if val.len() > MAX_STR {
                        return Err("metin sınırı");
                    }
                    *self.obj_mut(r)? = Obj::Str(val);
                    None
                }
                ("java/lang/String", "length", _) => Some(V::Int(s(self, r)?.len() as i32)),
                ("java/lang/String", "isEmpty", _) => Some(V::Int(s(self, r)?.is_empty() as i32)),
                ("java/lang/String", "charAt", _) => {
                    let st = s(self, r)?;
                    Some(V::Int(*st.get(Self::int(a[0])? as usize).ok_or("sınır dışı")? as i32))
                }
                ("java/lang/String", "toCharArray", _) => {
                    let st = s(self, r)?;
                    Some(self.alloc(Obj::Arr(st.iter().map(|&c| V::Int(c as i32)).collect()))?)
                }
                ("java/lang/String", "getBytes", "()[B") => {
                    let b = encode(&s(self, r)?, "UTF-8");
                    Some(self.new_bytes(&b)?)
                }
                ("java/lang/String", "getBytes", "(Ljava/lang/String;)[B") => {
                    let cs = String::from_utf16_lossy(&s(self, a[0])?);
                    let b = encode(&s(self, r)?, charset_of(&cs));
                    Some(self.new_bytes(&b)?)
                }
                ("java/lang/String", "getBytes", "(Ljava/nio/charset/Charset;)[B") => {
                    let cs = match self.obj(a[0])? {
                        Obj::Op("charset", c) => c.clone(),
                        _ => "UTF-8".into(),
                    };
                    let b = encode(&s(self, r)?, charset_of(&cs));
                    Some(self.new_bytes(&b)?)
                }
                ("java/lang/String", "hashCode", _) => Some(V::Int(java_hash(&s(self, r)?))),
                ("java/lang/String", "intern" | "toString" | "trim", _) => {
                    if name == "trim" {
                        let st = s(self, r)?;
                        let a0 = st.iter().position(|&c| c > 32).unwrap_or(st.len());
                        let b0 = st.iter().rposition(|&c| c > 32).map_or(a0, |x| x + 1);
                        Some(self.new_str(st[a0..b0].to_vec())?)
                    } else {
                        Some(r)
                    }
                }
                ("java/lang/String", "equals", _) => {
                    let eq = matches!(self.obj(a[0]), Ok(Obj::Str(_))) && s(self, r)? == s(self, a[0])?;
                    Some(V::Int(eq as i32))
                }
                ("java/lang/String", "substring", _) => {
                    let st = s(self, r)?;
                    let b0 = Self::int(a[0])? as usize;
                    let e0 = if a.len() > 1 {
                        Self::int(a[1])? as usize
                    } else {
                        st.len()
                    };
                    Some(self.new_str(st.get(b0..e0).ok_or("sınır dışı")?.to_vec())?)
                }
                ("java/lang/String", "indexOf", "(I)I") => {
                    let st = s(self, r)?;
                    let c = Self::int(a[0])?;
                    Some(V::Int(st.iter().position(|&x| x as i32 == c).map_or(-1, |p| p as i32)))
                }
                ("java/lang/String", "concat", _) => {
                    let mut st = s(self, r)?;
                    st.extend(s(self, a[0])?);
                    Some(self.new_str(st)?)
                }
                ("java/lang/String", "replace", "(CC)Ljava/lang/String;") => {
                    let (f, t) = (Self::int(a[0])? as u16, Self::int(a[1])? as u16);
                    let st: Vec<u16> = s(self, r)?.into_iter().map(|c| if c == f { t } else { c }).collect();
                    Some(self.new_str(st)?)
                }
                ("java/lang/String", "toLowerCase" | "toUpperCase", "()Ljava/lang/String;") => {
                    let st = String::from_utf16_lossy(&s(self, r)?);
                    let t = if name == "toLowerCase" {
                        st.to_lowercase()
                    } else {
                        st.to_uppercase()
                    };
                    Some(self.new_str(u16s(&t))?)
                }
                ("java/lang/String", "valueOf" | "copyValueOf", "([C)Ljava/lang/String;") => {
                    let v: Vec<u16> = self
                        .arr(a[0])?
                        .iter()
                        .map(|x| Self::int(*x).unwrap_or(0) as u16)
                        .collect();
                    Some(self.new_str(v)?)
                }
                ("java/lang/String", "valueOf", "(C)Ljava/lang/String;") => {
                    Some(self.new_str(vec![Self::int(a[0])? as u16])?)
                }
                ("java/lang/String", "valueOf", "(I)Ljava/lang/String;") => {
                    Some(self.new_str(u16s(&Self::int(a[0])?.to_string()))?)
                }
                ("java/lang/String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;") => {
                    let v = s(self, a[0])?;
                    Some(self.new_str(v)?)
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "<init>", _) => {
                    let init = match desc {
                        "(Ljava/lang/String;)V" | "(Ljava/lang/CharSequence;)V" => s(self, a[0])?,
                        _ => Vec::new(),
                    };
                    *self.obj_mut(r)? = Obj::Builder(init);
                    None
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "append", _) => {
                    let add: Vec<u16> = match desc.split(')').next().unwrap_or("").trim_end_matches(';') {
                        "(C" => vec![Self::int(a[0])? as u16],
                        "(I" | "(S" | "(B" => u16s(&Self::int(a[0])?.to_string()),
                        "(Z" => u16s(if Self::int(a[0])? != 0 { "true" } else { "false" }),
                        "(J" => match a[0] {
                            V::Long(l) => u16s(&l.to_string()),
                            _ => return Err("long değil"),
                        },
                        "([C" => self
                            .arr(a[0])?
                            .iter()
                            .map(|x| Self::int(*x).unwrap_or(0) as u16)
                            .collect(),
                        "(Ljava/lang/String" | "(Ljava/lang/CharSequence" | "(Ljava/lang/Object" => {
                            if a[0] == V::Null {
                                u16s("null")
                            } else {
                                s(self, a[0])?
                            }
                        }
                        _ => return Err("append türü"),
                    };
                    match self.obj_mut(r)? {
                        Obj::Builder(b) => {
                            if b.len() + add.len() > MAX_STR {
                                return Err("metin sınırı");
                            }
                            b.extend(add)
                        }
                        _ => return Err("builder değil"),
                    }
                    Some(r)
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "toString", _) => {
                    let v = s(self, r)?;
                    Some(self.new_str(v)?)
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "length", _) => {
                    Some(V::Int(s(self, r)?.len() as i32))
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "charAt", _) => {
                    let st = s(self, r)?;
                    Some(V::Int(*st.get(Self::int(a[0])? as usize).ok_or("sınır dışı")? as i32))
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "setCharAt", _) => {
                    let (i, c) = (Self::int(a[0])? as usize, Self::int(a[1])? as u16);
                    match self.obj_mut(r)? {
                        Obj::Builder(b) => *b.get_mut(i).ok_or("sınır dışı")? = c,
                        _ => return Err("builder değil"),
                    }
                    None
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "reverse", _) => {
                    match self.obj_mut(r)? {
                        Obj::Builder(b) => b.reverse(),
                        _ => return Err("builder değil"),
                    }
                    Some(r)
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "setLength", _) => {
                    let n = Self::int(a[0])?.max(0) as usize;
                    match self.obj_mut(r)? {
                        Obj::Builder(b) => b.resize(n.min(MAX_STR), 0),
                        _ => return Err("builder değil"),
                    }
                    None
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "insert", "(IC)Ljava/lang/StringBuilder;") => {
                    let (i, c) = (Self::int(a[0])? as usize, Self::int(a[1])? as u16);
                    match self.obj_mut(r)? {
                        Obj::Builder(b) if i <= b.len() => b.insert(i, c),
                        _ => return Err("insert"),
                    }
                    Some(r)
                }
                ("java/lang/StringBuilder" | "java/lang/StringBuffer", "deleteCharAt", _) => {
                    let i = Self::int(a[0])? as usize;
                    match self.obj_mut(r)? {
                        Obj::Builder(b) if i < b.len() => {
                            b.remove(i);
                        }
                        _ => return Err("deleteCharAt"),
                    }
                    Some(r)
                }
                ("java/lang/Integer", "parseInt", "(Ljava/lang/String;)I") => {
                    let st = String::from_utf16_lossy(&s(self, a[0])?);
                    Some(V::Int(st.trim().parse::<i32>().map_err(|_| "sayı değil")?))
                }
                ("java/lang/Integer", "parseInt", "(Ljava/lang/String;I)I") => {
                    let st = String::from_utf16_lossy(&s(self, a[0])?);
                    Some(V::Int(
                        i32::from_str_radix(st.trim(), Self::int(a[1])? as u32).map_err(|_| "sayı değil")?,
                    ))
                }
                (
                    "java/lang/Integer"
                    | "java/lang/Character"
                    | "java/lang/Byte"
                    | "java/lang/Short"
                    | "java/lang/Long"
                    | "java/lang/Boolean",
                    "valueOf",
                    _,
                ) if !desc.starts_with("(Ljava/lang/String;") => Some(a[0]),
                ("java/lang/Integer" | "java/lang/Number", "intValue", _) => match r {
                    V::Int(_) => Some(r),
                    V::Long(l) => Some(V::Int(l as i32)),
                    _ => return Err("kutulu sayı değil"),
                },
                ("java/lang/Long" | "java/lang/Number", "longValue", _) => match r {
                    V::Long(_) => Some(r),
                    V::Int(i) => Some(V::Long(i as i64)),
                    _ => return Err("kutulu sayı değil"),
                },
                ("java/lang/Character", "charValue", _) | ("java/lang/Boolean", "booleanValue", _) => Some(r),
                (
                    "java/util/HashMap"
                    | "java/util/LinkedHashMap"
                    | "java/util/TreeMap"
                    | "java/util/Hashtable"
                    | "java/util/concurrent/ConcurrentHashMap",
                    "<init>",
                    "()V" | "(I)V",
                ) => {
                    *self.obj_mut(r)? = Obj::Map(Vec::new());
                    None
                }
                (
                    "java/util/Map"
                    | "java/util/HashMap"
                    | "java/util/LinkedHashMap"
                    | "java/util/TreeMap"
                    | "java/util/Hashtable"
                    | "java/util/concurrent/ConcurrentHashMap"
                    | "java/util/AbstractMap",
                    "get" | "put" | "containsKey" | "getOrDefault" | "putIfAbsent" | "size" | "remove" | "isEmpty",
                    _,
                ) => {
                    let pos = match self.obj(r)? {
                        Obj::Map(m) if !a.is_empty() => {
                            let k = a[0];
                            let mut found = None;
                            for (i, (mk, _)) in m.iter().enumerate() {
                                if self.same_key(*mk, k) {
                                    found = Some(i);
                                    break;
                                }
                            }
                            found
                        }
                        Obj::Map(_) => None,
                        _ => return Err("map değil"),
                    };
                    let Obj::Map(m) = self.obj_mut(r)? else {
                        return Err("map değil");
                    };
                    match name {
                        "size" => Some(V::Int(m.len() as i32)),
                        "isEmpty" => Some(V::Int(m.is_empty() as i32)),
                        "get" => Some(pos.map_or(V::Null, |i| m[i].1)),
                        "getOrDefault" => Some(pos.map_or(a[1], |i| m[i].1)),
                        "containsKey" => Some(V::Int(pos.is_some() as i32)),
                        "remove" => Some(pos.map_or(V::Null, |i| m.remove(i).1)),
                        "putIfAbsent" => match pos {
                            Some(i) => Some(m[i].1),
                            None => {
                                if m.len() >= MAX_ARRAY {
                                    return Err("map sınırı");
                                }
                                m.push((a[0], a[1]));
                                Some(V::Null)
                            }
                        },
                        _ => match pos {
                            Some(i) => Some(std::mem::replace(&mut m[i].1, a[1])),
                            None => {
                                if m.len() >= MAX_ARRAY {
                                    return Err("map sınırı");
                                }
                                m.push((a[0], a[1]));
                                Some(V::Null)
                            }
                        },
                    }
                }
                ("java/lang/Integer", "toString", "(I)Ljava/lang/String;") => {
                    Some(self.new_str(u16s(&Self::int(a[0])?.to_string()))?)
                }
                ("java/lang/Math", "abs", "(I)I") => Some(V::Int(Self::int(a[0])?.wrapping_abs())),
                ("java/lang/Math", "max", "(II)I") => Some(V::Int(Self::int(a[0])?.max(Self::int(a[1])?))),
                ("java/lang/Math", "min", "(II)I") => Some(V::Int(Self::int(a[0])?.min(Self::int(a[1])?))),
                ("java/lang/System", "arraycopy", _) => {
                    let (sp, dp, n) = (
                        Self::int(a[1])? as usize,
                        Self::int(a[3])? as usize,
                        Self::int(a[4])? as usize,
                    );
                    let src = self
                        .arr(a[0])?
                        .get(sp..sp.checked_add(n).ok_or("aralık")?)
                        .ok_or("aralık")?
                        .to_vec();
                    match self.obj_mut(a[2])? {
                        Obj::Arr(d) => {
                            let t = d.get_mut(dp..dp.checked_add(n).ok_or("aralık")?).ok_or("aralık")?;
                            t.copy_from_slice(&src);
                        }
                        _ => return Err("dizi değil"),
                    }
                    None
                }
                ("java/util/Arrays", "copyOf", _) | ("java/util/Arrays", "copyOfRange", _) => {
                    let src = self.arr(a[0])?.clone();
                    let (from, to) = if name == "copyOf" {
                        (0usize, Self::int(a[1])?.max(0) as usize)
                    } else {
                        (Self::int(a[1])?.max(0) as usize, Self::int(a[2])?.max(0) as usize)
                    };
                    if to > MAX_ARRAY || from > to {
                        return Err("dizi sınırı");
                    }
                    let zero = src.first().copied().map_or(V::Int(0), |v| {
                        if matches!(v, V::Int(_)) {
                            V::Int(0)
                        } else {
                            V::Null
                        }
                    });
                    let v: Vec<V> = (from..to).map(|i| src.get(i).copied().unwrap_or(zero)).collect();
                    Some(self.alloc(Obj::Arr(v))?)
                }
                ("java/util/Base64", "getDecoder", _) => Some(self.alloc(Obj::Op("b64", "basic".into()))?),
                ("java/util/Base64", "getUrlDecoder", _) => Some(self.alloc(Obj::Op("b64", "url".into()))?),
                ("java/util/Base64", "getMimeDecoder", _) => Some(self.alloc(Obj::Op("b64", "mime".into()))?),
                ("java/util/Base64$Decoder", "decode", _) => {
                    let kind = match self.obj(r)? {
                        Obj::Op("b64", k) => k.clone(),
                        _ => return Err("decoder değil"),
                    };
                    let input: Vec<u8> = if desc.starts_with("(Ljava/lang/String;") {
                        encode(&s(self, a[0])?, "ISO-8859-1")
                    } else {
                        self.bytes_of(a[0])?
                    };
                    let out = b64_decode(&input, &kind)?;
                    Some(self.new_bytes(&out)?)
                }
                ("java/nio/charset/Charset", "forName", _) => {
                    let n = String::from_utf16_lossy(&s(self, a[0])?);
                    Some(self.alloc(Obj::Op("charset", charset_of(&n).to_string()))?)
                }
                ("java/nio/charset/Charset", "defaultCharset", _) => {
                    Some(self.alloc(Obj::Op("charset", "UTF-8".into()))?)
                }
                ("java/lang/invoke/MethodHandles", "lookup", _) => {
                    let cur = self.stack.last().map(|f| f.0.clone()).unwrap_or_default();
                    Some(self.alloc(Obj::Op("lookup", cur))?)
                }
                ("java/lang/invoke/MethodHandles$Lookup", "lookupClass", _) => {
                    let c = match self.obj(r)? {
                        Obj::Op("lookup", c) => c.clone(),
                        _ => return Err("lookup değil"),
                    };
                    Some(self.alloc(Obj::Class(c))?)
                }
                ("java/lang/Class", "getName" | "getSimpleName" | "getTypeName", _) => {
                    let c = match self.obj(r)? {
                        Obj::Class(c) => c.clone(),
                        _ => return Err("sınıf değil"),
                    };
                    let n = if name == "getSimpleName" {
                        c.rsplit(['/', '$']).next().unwrap_or(&c).to_string()
                    } else {
                        c.replace('/', ".")
                    };
                    Some(self.new_str(u16s(&n))?)
                }
                ("java/lang/Thread", "currentThread", _) => Some(self.alloc(Obj::Op("thread", String::new()))?),
                ("java/lang/Thread", "getStackTrace", _) => {
                    // [0] = getStackTrace, [1] = bu metot, [2] = çağıran ...
                    let mut frames: Vec<(String, String)> = vec![("java.lang.Thread".into(), "getStackTrace".into())];
                    frames.extend(self.stack.iter().rev().map(|(c, m)| (c.replace('/', "."), m.clone())));
                    Some(self.trace(frames)?)
                }
                ("java/lang/Throwable" | "java/lang/Exception" | "java/lang/RuntimeException", "getStackTrace", _) => {
                    let code = match self.obj(r)? {
                        Obj::Op("throwable", c) => c.clone(),
                        _ => return Err("throwable değil"),
                    };
                    let frames: Vec<(String, String)> = code
                        .split('\n')
                        .filter(|l| !l.is_empty())
                        .map(|l| {
                            let (c, m) = l.split_once('\0').unwrap_or((l, ""));
                            (c.to_string(), m.to_string())
                        })
                        .collect();
                    Some(self.trace(frames)?)
                }
                ("java/lang/Throwable" | "java/lang/Exception" | "java/lang/RuntimeException", "<init>", "()V") => {
                    let code: String = self
                        .stack
                        .iter()
                        .rev()
                        .map(|(c, m)| format!("{}\0{}\n", c.replace('/', "."), m))
                        .collect();
                    *self.obj_mut(r)? = Obj::Op("throwable", code);
                    None
                }
                ("java/lang/StackTraceElement", "getClassName" | "getMethodName", _) => {
                    let (c, m) = match self.obj(r)? {
                        Obj::Op("ste", v) => {
                            let (c, m) = v.split_once('\0').unwrap_or((v, ""));
                            (c.to_string(), m.to_string())
                        }
                        _ => return Err("ste değil"),
                    };
                    Some(self.new_str(u16s(if name == "getClassName" { &c } else { &m }))?)
                }
                _ => return Err("__yok__"),
            })
        })();
        match res {
            Err("__yok__") => None,
            other => Some(other),
        }
    }

    /// Map anahtar eşitliği: sayılar değerle, metinler içerikle, diğerleri kimlikle.
    fn same_key(&self, a: V, b: V) -> bool {
        if matches!(a, V::Unk(_)) || matches!(b, V::Unk(_)) {
            return false;
        }
        if a == b {
            return true;
        }
        match (self.obj(a), self.obj(b)) {
            (Ok(Obj::Str(x)), Ok(Obj::Str(y))) => x == y,
            (Ok(Obj::Class(x)), Ok(Obj::Class(y))) => x == y,
            _ => false,
        }
    }

    fn trace(&mut self, frames: Vec<(String, String)>) -> R<V> {
        let mut items = Vec::new();
        for (c, m) in frames {
            items.push(self.alloc(Obj::Op("ste", format!("{c}\0{m}")))?);
        }
        self.alloc(Obj::Arr(items))
    }

    fn find_method(&mut self, owner: &str, name: &str, desc: &str) -> Option<(Rc<RawClass>, usize)> {
        let mut cur = owner.to_string();
        for _ in 0..16 {
            let c = self.class(&cur)?;
            if let Some(i) = c.methods.iter().position(|m| m.name == name && m.desc == desc) {
                return Some((c, i));
            }
            if c.sup.is_empty() {
                return None;
            }
            cur = c.sup.clone();
        }
        None
    }

    /// Bir statik metodu çalıştırır.
    fn run(&mut self, owner: &str, name: &str, desc: &str, args: Vec<V>) -> R<Option<V>> {
        if self.stack.len() >= MAX_DEPTH {
            return Err("çağrı derinliği");
        }
        let (c, mi) = self.find_method(owner, name, desc).ok_or("metot yok")?;
        if name != "<clinit>" {
            self.ensure_init(&c.this.clone())?;
        }
        let m = &c.methods[mi];
        if m.code.is_empty() {
            return Err("gövdesiz metot (native/abstract)");
        }
        let mut locals: Vec<V> = vec![V::Int(0); (m.max_locals as usize).max(args.len() * 2).min(65535)];
        let mut li = 0;
        for a in args {
            if li >= locals.len() {
                return Err("argüman");
            }
            locals[li] = a;
            li += if a.wide() { 2 } else { 1 };
        }
        self.stack.push((c.this.clone(), m.name.clone()));
        self.descs.push(m.desc.clone());
        let mut st: Vec<V> = Vec::with_capacity(16);
        let r = self.exec(&c, &c.methods[mi].code, &mut locals, &mut st, 0, None);
        self.stack.pop();
        self.descs.pop();
        r
    }

    /// Bayt kodu yorumlayıcısı. `stop`: bu konuma gelince durur (yığın `st`'de kalır).
    fn exec(
        &mut self,
        c: &Rc<RawClass>,
        code: &[u8],
        locals: &mut [V],
        st: &mut Vec<V>,
        start: usize,
        stop: Option<usize>,
    ) -> R<Option<V>> {
        let mut pc: usize = start;
        macro_rules! pop {
            () => {
                st.pop().ok_or("yığın boş")?
            };
        }
        macro_rules! popi {
            () => {
                Self::int(pop!())?
            };
        }
        macro_rules! popl {
            () => {
                match pop!() {
                    V::Long(l) => l,
                    _ => return Err("long değil"),
                }
            };
        }
        macro_rules! popf {
            () => {
                match pop!() {
                    V::Float(f) => f,
                    _ => return Err("float değil"),
                }
            };
        }
        macro_rules! popd {
            () => {
                match pop!() {
                    V::Double(f) => f,
                    _ => return Err("double değil"),
                }
            };
        }
        let rd = |p: usize| -> R<u8> { code.get(p).copied().ok_or("kod sonu") };
        let rd2 = |p: usize| -> R<u16> { Ok(((rd(p)? as u16) << 8) | rd(p + 1)? as u16) };
        let rd4 = |p: usize| -> R<i32> { Ok(((rd2(p)? as u32) << 16 | rd2(p + 2)? as u32) as i32) };
        let local = |locals: &[V], i: usize| -> R<V> { locals.get(i).copied().ok_or("yerel yok") };
        loop {
            if Some(pc) == stop {
                return Ok(None);
            }
            self.steps += 1;
            if self.steps > self.budget {
                return Err("adım sınırı");
            }
            if st.len() > 4096 {
                return Err("yığın sınırı");
            }
            let op = rd(pc)?;
            let len = insn_len(code, pc).ok_or("bilinmeyen talimat")?;
            let mut next = pc + len;
            match op {
                0 => {}
                1 => st.push(V::Null),
                2..=8 => st.push(V::Int(op as i32 - 3)),
                9 | 10 => st.push(V::Long(op as i64 - 9)),
                11..=13 => st.push(V::Float((op - 11) as f32)),
                14 | 15 => st.push(V::Double((op - 14) as f64)),
                16 => st.push(V::Int(rd(pc + 1)? as i8 as i32)),
                17 => st.push(V::Int(rd2(pc + 1)? as i16 as i32)),
                18 => {
                    let v = self.cp_value(c, rd(pc + 1)? as u16)?;
                    st.push(v)
                }
                19 | 20 => {
                    let v = self.cp_value(c, rd2(pc + 1)?)?;
                    st.push(v)
                }
                21..=25 => st.push(local(locals, rd(pc + 1)? as usize)?),
                26..=45 => st.push(local(locals, ((op - 26) % 4) as usize)?),
                46..=53 => {
                    let i = popi!();
                    let a = pop!();
                    let ar = self.arr(a)?;
                    let v = *ar
                        .get(usize::try_from(i).map_err(|_| "sınır dışı")?)
                        .ok_or("sınır dışı")?;
                    st.push(v)
                }
                54..=58 => {
                    let v = pop!();
                    let i = rd(pc + 1)? as usize;
                    *locals.get_mut(i).ok_or("yerel yok")? = v;
                }
                59..=78 => {
                    let v = pop!();
                    *locals.get_mut(((op - 59) % 4) as usize).ok_or("yerel yok")? = v;
                }
                79..=86 => {
                    let mut v = pop!();
                    let i = popi!();
                    let a = pop!();
                    if let V::Int(x) = v {
                        v = V::Int(match op {
                            84 => x as i8 as i32,
                            85 => x as u16 as i32,
                            86 => x as i16 as i32,
                            _ => x,
                        });
                    }
                    match self.obj_mut(a)? {
                        Obj::Arr(ar) => {
                            *ar.get_mut(usize::try_from(i).map_err(|_| "sınır dışı")?)
                                .ok_or("sınır dışı")? = v
                        }
                        _ => return Err("dizi değil"),
                    }
                }
                87 => {
                    pop!();
                }
                88 => {
                    let v = pop!();
                    if !v.wide() {
                        pop!();
                    }
                }
                89 => {
                    let v = *st.last().ok_or("yığın boş")?;
                    st.push(v)
                }
                90 => {
                    let v1 = pop!();
                    let v2 = pop!();
                    st.extend([v1, v2, v1]);
                }
                91 => {
                    let v1 = pop!();
                    let v2 = pop!();
                    if v2.wide() {
                        st.extend([v1, v2, v1]);
                    } else {
                        let v3 = pop!();
                        st.extend([v1, v3, v2, v1]);
                    }
                }
                92 => {
                    let v1 = pop!();
                    if v1.wide() {
                        st.extend([v1, v1]);
                    } else {
                        let v2 = pop!();
                        st.extend([v2, v1, v2, v1]);
                    }
                }
                93 => {
                    let v1 = pop!();
                    if v1.wide() {
                        let v2 = pop!();
                        st.extend([v1, v2, v1]);
                    } else {
                        let v2 = pop!();
                        let v3 = pop!();
                        st.extend([v2, v1, v3, v2, v1]);
                    }
                }
                94 => {
                    let v1 = pop!();
                    if v1.wide() {
                        let v2 = pop!();
                        if v2.wide() {
                            st.extend([v1, v2, v1]);
                        } else {
                            let v3 = pop!();
                            st.extend([v1, v3, v2, v1]);
                        }
                    } else {
                        let v2 = pop!();
                        let v3 = pop!();
                        if v3.wide() {
                            st.extend([v2, v1, v3, v2, v1]);
                        } else {
                            let v4 = pop!();
                            st.extend([v2, v1, v4, v3, v2, v1]);
                        }
                    }
                }
                95 => {
                    let v1 = pop!();
                    let v2 = pop!();
                    st.extend([v1, v2]);
                }
                96..=131 => {
                    let k = (op - 96) % 4; // 0 int, 1 long, 2 float, 3 double (aritmetik grupta)
                    match op {
                        96..=115 => {
                            let g = (op - 96) / 4; // add sub mul div rem
                            match k {
                                0 => {
                                    let b = popi!();
                                    let a = popi!();
                                    st.push(V::Int(match g {
                                        0 => a.wrapping_add(b),
                                        1 => a.wrapping_sub(b),
                                        2 => a.wrapping_mul(b),
                                        3 => a
                                            .checked_div(b)
                                            .or(if b == -1 { Some(a.wrapping_neg()) } else { None })
                                            .ok_or("sıfıra bölme")?,
                                        _ => a
                                            .checked_rem(b)
                                            .or(if b == -1 { Some(0) } else { None })
                                            .ok_or("sıfıra bölme")?,
                                    }))
                                }
                                1 => {
                                    let b = popl!();
                                    let a = popl!();
                                    st.push(V::Long(match g {
                                        0 => a.wrapping_add(b),
                                        1 => a.wrapping_sub(b),
                                        2 => a.wrapping_mul(b),
                                        3 => a
                                            .checked_div(b)
                                            .or(if b == -1 { Some(a.wrapping_neg()) } else { None })
                                            .ok_or("sıfıra bölme")?,
                                        _ => a
                                            .checked_rem(b)
                                            .or(if b == -1 { Some(0) } else { None })
                                            .ok_or("sıfıra bölme")?,
                                    }))
                                }
                                2 => {
                                    let b = popf!();
                                    let a = popf!();
                                    st.push(V::Float(match g {
                                        0 => a + b,
                                        1 => a - b,
                                        2 => a * b,
                                        3 => a / b,
                                        _ => a % b,
                                    }))
                                }
                                _ => {
                                    let b = popd!();
                                    let a = popd!();
                                    st.push(V::Double(match g {
                                        0 => a + b,
                                        1 => a - b,
                                        2 => a * b,
                                        3 => a / b,
                                        _ => a % b,
                                    }))
                                }
                            }
                        }
                        116 => {
                            let a = popi!();
                            st.push(V::Int(a.wrapping_neg()))
                        }
                        117 => {
                            let a = popl!();
                            st.push(V::Long(a.wrapping_neg()))
                        }
                        118 => {
                            let a = popf!();
                            st.push(V::Float(-a))
                        }
                        119 => {
                            let a = popd!();
                            st.push(V::Double(-a))
                        }
                        120 | 122 | 124 => {
                            let b = popi!() as u32;
                            let a = popi!();
                            st.push(V::Int(match op {
                                120 => a.wrapping_shl(b & 31),
                                122 => a.wrapping_shr(b & 31),
                                _ => ((a as u32) >> (b & 31)) as i32,
                            }))
                        }
                        121 | 123 | 125 => {
                            let b = popi!() as u32;
                            let a = popl!();
                            st.push(V::Long(match op {
                                121 => a.wrapping_shl(b & 63),
                                123 => a.wrapping_shr(b & 63),
                                _ => ((a as u64) >> (b & 63)) as i64,
                            }))
                        }
                        126 | 128 | 130 => {
                            let b = popi!();
                            let a = popi!();
                            st.push(V::Int(match op {
                                126 => a & b,
                                128 => a | b,
                                _ => a ^ b,
                            }))
                        }
                        _ => {
                            let b = popl!();
                            let a = popl!();
                            st.push(V::Long(match op {
                                127 => a & b,
                                129 => a | b,
                                _ => a ^ b,
                            }))
                        }
                    }
                }
                132 => {
                    let i = rd(pc + 1)? as usize;
                    let d = rd(pc + 2)? as i8 as i32;
                    let v = Self::int(local(locals, i)?)?;
                    locals[i] = V::Int(v.wrapping_add(d));
                }
                133..=147 => {
                    let v = pop!();
                    st.push(match (op, v) {
                        (133, V::Int(i)) => V::Long(i as i64),
                        (134, V::Int(i)) => V::Float(i as f32),
                        (135, V::Int(i)) => V::Double(i as f64),
                        (136, V::Long(l)) => V::Int(l as i32),
                        (137, V::Long(l)) => V::Float(l as f32),
                        (138, V::Long(l)) => V::Double(l as f64),
                        (139, V::Float(f)) => V::Int(f as i32),
                        (140, V::Float(f)) => V::Long(f as i64),
                        (141, V::Float(f)) => V::Double(f as f64),
                        (142, V::Double(d)) => V::Int(d as i32),
                        (143, V::Double(d)) => V::Long(d as i64),
                        (144, V::Double(d)) => V::Float(d as f32),
                        (145, V::Int(i)) => V::Int(i as i8 as i32),
                        (146, V::Int(i)) => V::Int(i as u16 as i32),
                        (147, V::Int(i)) => V::Int(i as i16 as i32),
                        _ => return Err("dönüşüm"),
                    })
                }
                148 => {
                    let b = popl!();
                    let a = popl!();
                    st.push(V::Int((a > b) as i32 - (a < b) as i32))
                }
                149 | 150 => {
                    let b = popf!();
                    let a = popf!();
                    st.push(V::Int(if a.is_nan() || b.is_nan() {
                        if op == 150 {
                            1
                        } else {
                            -1
                        }
                    } else {
                        (a > b) as i32 - (a < b) as i32
                    }))
                }
                151 | 152 => {
                    let b = popd!();
                    let a = popd!();
                    st.push(V::Int(if a.is_nan() || b.is_nan() {
                        if op == 152 {
                            1
                        } else {
                            -1
                        }
                    } else {
                        (a > b) as i32 - (a < b) as i32
                    }))
                }
                153..=166 | 198 | 199 => {
                    let take = match op {
                        153..=158 => {
                            let a = popi!();
                            match op {
                                153 => a == 0,
                                154 => a != 0,
                                155 => a < 0,
                                156 => a >= 0,
                                157 => a > 0,
                                _ => a <= 0,
                            }
                        }
                        159..=164 => {
                            let b = popi!();
                            let a = popi!();
                            match op {
                                159 => a == b,
                                160 => a != b,
                                161 => a < b,
                                162 => a >= b,
                                163 => a > b,
                                _ => a <= b,
                            }
                        }
                        165 | 166 => {
                            let b = pop!();
                            let a = pop!();
                            if matches!(a, V::Unk(_)) || matches!(b, V::Unk(_)) {
                                return Err("bilinmez değere göre dallanma");
                            }
                            (a == b) == (op == 165)
                        }
                        _ => {
                            let a = pop!();
                            if matches!(a, V::Unk(_)) {
                                return Err("bilinmez değere göre dallanma");
                            }
                            (a == V::Null) == (op == 198)
                        }
                    };
                    if take {
                        next = (pc as i64 + rd2(pc + 1)? as i16 as i64) as usize;
                    }
                }
                167 => next = (pc as i64 + rd2(pc + 1)? as i16 as i64) as usize,
                200 => next = (pc as i64 + rd4(pc + 1)? as i64) as usize,
                170 => {
                    let a = (pc + 4) & !3;
                    let key = popi!();
                    let def = rd4(a)?;
                    let lo = rd4(a + 4)?;
                    let hi = rd4(a + 8)?;
                    let off = if key < lo || key > hi {
                        def
                    } else {
                        rd4(a + 12 + 4 * (key as i64 - lo as i64) as usize)?
                    };
                    next = (pc as i64 + off as i64) as usize;
                }
                171 => {
                    let a = (pc + 4) & !3;
                    let key = popi!();
                    let def = rd4(a)?;
                    let n = rd4(a + 4)?.clamp(0, 1 << 16) as usize;
                    let mut off = def;
                    for k in 0..n {
                        if rd4(a + 8 + 8 * k)? == key {
                            off = rd4(a + 12 + 8 * k)?;
                            break;
                        }
                    }
                    next = (pc as i64 + off as i64) as usize;
                }
                172..=176 => return Ok(Some(pop!())),
                177 => return Ok(None),
                178 => {
                    let (o, n, _d) = c.cp.member(rd2(pc + 1)?);
                    if let Some(v) = self.lib_static(&o, &n) {
                        st.push(v?);
                    } else if self.lenient && self.class(&o).is_none() {
                        st.push(V::Unk(matches!(_d.as_bytes().first(), Some(b'J' | b'D'))));
                    } else {
                        self.ensure_init(&o)?;
                        let key = self.static_key(&o, &n, &_d)?;
                        if self.failed.contains(&key.0) {
                            self.tainted = true;
                        }
                        st.push(*self.statics.get(&key).ok_or("alan yok")?);
                    }
                }
                179 => {
                    let (o, n, _d) = c.cp.member(rd2(pc + 1)?);
                    let v = pop!();
                    if self.lenient && self.class(&o).is_none() {
                        pc = next;
                        continue;
                    }
                    self.ensure_init(&o)?;
                    let key = self.static_key(&o, &n, &_d)?;
                    if let V::Ref(r) = v {
                        if let Some(d) = self.produced.get(&r) {
                            self.dec_statics.insert(key.clone(), d.clone());
                        }
                    }
                    self.statics.insert(key, v);
                }
                180 | 181 if self.lenient => {
                    let (_, _, d) = c.cp.member(rd2(pc + 1)?);
                    if op == 181 {
                        pop!();
                    }
                    pop!();
                    if op == 180 {
                        st.push(V::Unk(matches!(d.as_bytes().first(), Some(b'J' | b'D'))));
                    }
                }
                180 | 181 => return Err("nesne alanı (desteklenmiyor)"),
                182..=185 => {
                    let (o, n, d) = c.cp.member(rd2(pc + 1)?);
                    let argc = desc_args(&d).len();
                    if st.len() < argc {
                        return Err("yığın boş");
                    }
                    let args: Vec<V> = st.split_off(st.len() - argc);
                    let recv = if op == 184 { None } else { Some(pop!()) };
                    let has_unk =
                        recv.is_some_and(|r| matches!(r, V::Unk(_))) || args.iter().any(|a| matches!(a, V::Unk(_)));
                    // bilinmez değeri bir Map'e yalnızca KOYMAK güvenlidir (anahtar biliniyorsa); okumak değil
                    let map_store = matches!(n.as_str(), "put" | "putIfAbsent")
                        && recv.is_some_and(|r| matches!(self.obj(r), Ok(Obj::Map(_))))
                        && args.first().is_some_and(|k| !matches!(k, V::Unk(_)));
                    let candidate = op == 184
                        && desc_ret(&d) == 'L'
                        && d.ends_with(")Ljava/lang/String;")
                        && !o.starts_with("java/");
                    let outer_taint = std::mem::replace(&mut self.tainted, false);
                    let res = if has_unk && self.lenient && !map_store {
                        Err("bilinmez argüman")
                    } else {
                        match self.native(&o, &n, &d, recv, &args) {
                            Some(r) => r,
                            None if op != 184 => Err("nesne metodu (desteklenmiyor)"),
                            None => self.run(&o, &n, &d, args.clone()),
                        }
                    };
                    let ret = match res {
                        Ok(r) => r,
                        // izleme kipinde: bilinen dizi/metin nesnesine dokunmayan dış çağrı atlanır
                        Err(e) if self.lenient && e != "adım sınırı" && !self.touches_known(recv, &args) => {
                            if desc_ret(&d) == 'V' {
                                None
                            } else {
                                Some(V::Unk(matches!(desc_ret(&d), 'J' | 'D')))
                            }
                        }
                        Err(e) => return Err(e),
                    };
                    // yarım kalmış bir sınıfın alanını okuyan çözüm gösterilmez (yanlış metin riski)
                    let call_taint = self.tainted;
                    self.tainted |= outer_taint;
                    if candidate && !call_taint && !d.starts_with("()") {
                        if let Some(V::Ref(r)) = ret {
                            if matches!(self.obj(V::Ref(r)), Ok(Obj::Str(_))) {
                                self.produced
                                    .insert(r, format!("{}.{}", o.rsplit('/').next().unwrap_or(&o), n));
                            }
                        }
                    }
                    if candidate && !call_taint && !self.target.is_empty() && c.this == self.target {
                        if let Some(Ok(text)) = ret.map(|v| self.str_of(v)) {
                            let method = self.stack.last().map(|f| f.1.clone()).unwrap_or_default();
                            let mdesc = self.descs.last().cloned().unwrap_or_default();
                            self.traced.push(Decoded {
                                midx: 0,
                                method,
                                desc: mdesc,
                                call_off: pc as i32,
                                decoder: format!("{}.{}", o.rsplit('/').next().unwrap_or(&o), n),
                                text: String::from_utf16_lossy(&text),
                            });
                        }
                    }
                    if desc_ret(&d) != 'V' {
                        st.push(ret.ok_or("dönüş değeri yok")?);
                    }
                }
                186 if self.lenient => {
                    let (_, _, d) = c.cp.member(rd2(pc + 1)?);
                    let argc = desc_args(&d).len();
                    if st.len() < argc {
                        return Err("yığın boş");
                    }
                    let args: Vec<V> = st.split_off(st.len() - argc);
                    if self.touches_known(None, &args) {
                        return Err("invokedynamic");
                    }
                    if desc_ret(&d) != 'V' {
                        st.push(V::Unk(matches!(desc_ret(&d), 'J' | 'D')));
                    }
                }
                186 => return Err("invokedynamic"),
                187 => {
                    let cl = c.cp.class(rd2(pc + 1)?);
                    let o = match cl.as_str() {
                        "java/lang/String" => Obj::Str(Vec::new()),
                        "java/lang/StringBuilder" | "java/lang/StringBuffer" => Obj::Builder(Vec::new()),
                        _ => Obj::Op("obj", cl),
                    };
                    let v = self.alloc(o)?;
                    st.push(v)
                }
                188 => {
                    let n = popi!();
                    let n = usize::try_from(n).map_err(|_| "negatif boy")?;
                    if n > MAX_ARRAY {
                        return Err("dizi sınırı");
                    }
                    let z = match rd(pc + 1)? {
                        6 => V::Float(0.0),
                        7 => V::Double(0.0),
                        11 => V::Long(0),
                        _ => V::Int(0),
                    };
                    let v = self.alloc(Obj::Arr(vec![z; n]))?;
                    st.push(v)
                }
                189 => {
                    let n = popi!();
                    let n = usize::try_from(n).map_err(|_| "negatif boy")?;
                    if n > MAX_ARRAY {
                        return Err("dizi sınırı");
                    }
                    let v = self.alloc(Obj::Arr(vec![V::Null; n]))?;
                    st.push(v)
                }
                190 => {
                    let a = pop!();
                    let n = self.arr(a)?.len();
                    st.push(V::Int(n as i32))
                }
                191 => return Err("istisna fırlatıldı"),
                192 => {}
                193 => {
                    let cl = c.cp.class(rd2(pc + 1)?);
                    let v = pop!();
                    let ok = match (self.obj(v), cl.as_str()) {
                        (Ok(Obj::Str(_)), "java/lang/String") => true,
                        (Ok(Obj::Str(_)), "java/lang/Object" | "java/lang/CharSequence") => true,
                        (Ok(Obj::Arr(_)), _) if cl.starts_with('[') => true,
                        (Ok(Obj::Class(_)), "java/lang/Class") => true,
                        (Err(_), _) => false,
                        _ => return Err("instanceof"),
                    };
                    st.push(V::Int(ok as i32))
                }
                194 | 195 => {
                    pop!();
                }
                196 => {
                    let op2 = rd(pc + 1)?;
                    let i = rd2(pc + 2)? as usize;
                    match op2 {
                        21..=25 => st.push(local(locals, i)?),
                        54..=58 => {
                            let v = pop!();
                            *locals.get_mut(i).ok_or("yerel yok")? = v;
                        }
                        132 => {
                            let d = rd2(pc + 4)? as i16 as i32;
                            let v = Self::int(local(locals, i)?)?;
                            locals[i] = V::Int(v.wrapping_add(d));
                        }
                        _ => return Err("wide"),
                    }
                }
                197 => {
                    let dims = rd(pc + 3)? as usize;
                    if dims != 2 {
                        return Err("çok boyutlu dizi");
                    }
                    let b = usize::try_from(popi!()).map_err(|_| "negatif boy")?;
                    let a = usize::try_from(popi!()).map_err(|_| "negatif boy")?;
                    if a.saturating_mul(b) > MAX_ARRAY {
                        return Err("dizi sınırı");
                    }
                    let mut rows = Vec::with_capacity(a);
                    for _ in 0..a {
                        rows.push(self.alloc(Obj::Arr(vec![V::Int(0); b]))?);
                    }
                    let v = self.alloc(Obj::Arr(rows))?;
                    st.push(v)
                }
                _ => return Err("desteklenmeyen talimat"),
            }
            pc = next;
        }
    }
}

/// Sınıfta şifre çözücü olabilecek bir çağrı var mı: jar'ın kendi sınıfına, argümanlı, String döndüren
/// statik çağrı. Yoksa sanal makine hiç çalıştırılmaz.
pub fn has_decoder_calls(class_bytes: &[u8]) -> bool {
    let Ok(cls) = parse_raw(class_bytes) else {
        return false;
    };
    cls.methods.iter().any(|m| {
        insn_starts(&m.code).into_iter().any(|pc| {
            if m.code[pc] != 184 {
                return false;
            }
            let idx = ((m.code.get(pc + 1).copied().unwrap_or(0) as u16) << 8)
                | m.code.get(pc + 2).copied().unwrap_or(0) as u16;
            let (owner, _, desc) = cls.cp.member(idx);
            !owner.starts_with("java/") && desc.ends_with(")Ljava/lang/String;") && !desc.starts_with("()")
        })
    })
}

/// Bir sınıftaki şifreli metin çağrılarını bulur ve çözücüyü sanal makinede çalıştırarak açar.
/// `loader`: iç adla ("a/b/C") sınıf baytı veren fonksiyon (aynı jar'dan).
pub fn decrypt_strings(class_bytes: &[u8], loader: &dyn Fn(&str) -> Option<Vec<u8>>, budget: u64) -> Vec<Decoded> {
    if !has_decoder_calls(class_bytes) {
        return Vec::new();
    }
    let Ok(cls) = parse_raw(class_bytes) else {
        return Vec::new();
    };
    let cls = Rc::new(cls);
    let mut out = Vec::new();
    let mut vm = Vm::new(loader);
    vm.classes.insert(cls.this.clone(), Some(cls.clone()));
    let total = budget.max(1);
    // 1) static blok izlenir: akış düzleştirmeli karartıcılar anahtarı burada hesaplar
    vm.lenient = true;
    vm.target = cls.this.clone();
    vm.budget = (total / 2).max(1);
    let _ = vm.ensure_init(&cls.this.clone());
    let mut done: HashSet<(String, i32)> = HashSet::new();
    for mut d in std::mem::take(&mut vm.traced) {
        d.midx = cls
            .methods
            .iter()
            .position(|m| m.name == d.method && m.desc == d.desc)
            .unwrap_or(0);
        if done.insert((d.method.clone() + &d.desc, d.call_off)) {
            out.push(d);
        }
    }
    // 2) çözücüden gelen static metin alanları: okundukları her yerde değer gösterilir
    for (mi, m) in cls.methods.iter().enumerate() {
        if m.code.is_empty() {
            continue;
        }
        for pc in insn_starts(&m.code) {
            if m.code[pc] != 178 {
                continue;
            }
            let idx = ((m.code.get(pc + 1).copied().unwrap_or(0) as u16) << 8)
                | m.code.get(pc + 2).copied().unwrap_or(0) as u16;
            let (o, n, d) = cls.cp.member(idx);
            if d != "Ljava/lang/String;" || o.starts_with("java/") || vm.class(&o).is_none() {
                continue;
            }
            if vm.steps < total {
                vm.budget = (vm.steps + 2_000_000).min(total);
                let _ = vm.ensure_init(&o);
            }
            let Ok(key) = vm.static_key(&o, &n, &d) else { continue };
            let Some(dec) = vm.dec_statics.get(&key).cloned() else {
                continue;
            };
            let Some(v) = vm.statics.get(&key).copied() else {
                continue;
            };
            let Ok(text) = vm.str_of(v) else { continue };
            if done.insert((m.name.clone() + &m.desc, pc as i32)) {
                out.push(Decoded {
                    midx: mi,
                    method: m.name.clone(),
                    desc: m.desc.clone(),
                    call_off: pc as i32,
                    decoder: format!("{dec} → {}.{}", o.rsplit('/').next().unwrap_or(&o), n),
                    text: String::from_utf16_lossy(&text),
                });
            }
        }
    }
    vm.lenient = false;
    vm.target.clear();
    // 3) sabit argümanlı çağrılar
    let mut cache: BTreeMap<(String, String, String), Option<String>> = BTreeMap::new();
    for (mi, m) in cls.methods.iter().enumerate() {
        if m.code.is_empty() {
            continue;
        }
        let starts = insn_starts(&m.code);
        for (k, &pc) in starts.iter().enumerate() {
            if m.code[pc] != 184 {
                continue;
            }
            let idx = ((m.code.get(pc + 1).copied().unwrap_or(0) as u16) << 8)
                | m.code.get(pc + 2).copied().unwrap_or(0) as u16;
            let (owner, name, desc) = cls.cp.member(idx);
            if desc_ret(&desc) != 'L' || !desc.ends_with(")Ljava/lang/String;") || owner.starts_with("java/") {
                continue;
            }
            if done.contains(&(m.name.clone() + &m.desc, pc as i32)) {
                continue;
            }
            let argc = desc_args(&desc).len();
            if argc == 0 || vm.class(&owner).is_none() {
                continue;
            }
            if vm.steps >= total {
                return out;
            }
            // argümanlar: çağrıdan geriye doğru, yalnız sabit üreten talimatlardan oluşan en kısa pencere
            let mut args: Option<Vec<V>> = None;
            for back in 1..=k.min(96) {
                let from = starts[k - back];
                match segment(&mut vm, &cls, mi, from, pc) {
                    Ok(stack) if stack.len() == argc => {
                        args = Some(stack);
                        break;
                    }
                    Ok(stack) if stack.len() > argc => break,
                    Ok(_) => {}
                    // pencere bir dizinin ortasından başlıyorsa yığın eksik kalır: daha geriye bakılır
                    Err("yığın boş") => {}
                    Err(_) => break,
                }
            }
            let Some(args) = args else { continue };
            let key_args: Vec<String> = args.iter().map(|a| vm.describe(*a)).collect();
            let ck = (format!("{owner}.{name}{desc}"), key_args.join("\u{1}"), m.name.clone());
            let text = if let Some(t) = cache.get(&ck) {
                t.clone()
            } else {
                vm.budget = (vm.steps + 3_000_000).min(total);
                vm.stack.clear();
                // çağıranın çerçevesi: yığın izi / lookupClass kullanan çözücüler için
                vm.stack.push((cls.this.clone(), m.name.clone()));
                vm.tainted = false;
                let r = vm.run(&owner, &name, &desc, args);
                vm.stack.clear();
                let t = match r {
                    Ok(Some(v)) if !vm.tainted && !vm.failed.contains(&owner) => {
                        vm.str_of(v).ok().map(|s| String::from_utf16_lossy(&s))
                    }
                    _ => None,
                };
                cache.insert(ck, t.clone());
                t
            };
            if let Some(text) = text {
                done.insert((m.name.clone() + &m.desc, pc as i32));
                out.push(Decoded {
                    midx: mi,
                    method: m.name.clone(),
                    desc: m.desc.clone(),
                    call_off: pc as i32,
                    decoder: format!("{}.{}", owner.rsplit('/').next().unwrap_or(&owner), name),
                    text,
                });
            }
        }
    }
    // ikili veri döndüren yardımcılar (metin değil) gösterilmez
    out.retain(|d| readable(&d.text));
    out.sort_by(|a, b| {
        (a.method.as_str(), a.desc.as_str(), a.call_off).cmp(&(b.method.as_str(), b.desc.as_str(), b.call_off))
    });
    out
}

/// Çözülen değer okunabilir bir metin mi? (Bozuk/ikili çıktı yanlış bilgi vermesin diye elenir.)
fn readable(t: &str) -> bool {
    !t.is_empty()
        && t.chars().count() <= 4000
        && !t.chars().any(|c| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || c == '\u{FFFD}'
                || ('\u{E000}'..='\u{F8FF}').contains(&c)
        })
}

impl Vm<'_> {
    /// Argümanlardan biri bilinen bir dizi / metin oluşturucu mu? (Atlanırsa sessizce yanlış sonuç doğabilir.)
    fn touches_known(&self, recv: Option<V>, args: &[V]) -> bool {
        recv.into_iter()
            .chain(args.iter().copied())
            .any(|v| matches!(self.obj(v), Ok(Obj::Arr(_) | Obj::Builder(_) | Obj::Map(_))))
    }

    fn describe(&self, v: V) -> String {
        match v {
            V::Ref(_) => match self.obj(v) {
                Ok(Obj::Str(s)) => format!("s:{}", String::from_utf16_lossy(s)),
                Ok(Obj::Arr(a)) => format!("a:{:?}", a),
                _ => "?".into(),
            },
            other => format!("{other:?}"),
        }
    }
}

/// [from, to) aralığındaki talimatları dallanmasız, yerel değişkensiz çalıştırır; yığını döndürür.
fn segment(vm: &mut Vm, cls: &Rc<RawClass>, mi: usize, from: usize, to: usize) -> R<Vec<V>> {
    let code = &cls.methods[mi].code;
    let mut pc = from;
    while pc < to {
        let op = *code.get(pc).ok_or("aralık")?;
        // dallanma, yerel değişken, dönüş ve (çözücü dışı) çağrı içeren pencere sabit değildir
        if matches!(op, 21..=45 | 54..=78 | 132 | 153..=171 | 172..=177 | 180..=186 | 191 | 196..=201) {
            return Err("sabit değil");
        }
        if op == 178 {
            // yalnız jar'ın kendi static alanları (ve standart karakter kümeleri) okunabilir
            let idx = ((*code.get(pc + 1).ok_or("aralık")? as u16) << 8) | *code.get(pc + 2).ok_or("aralık")? as u16;
            let (o, _, _) = cls.cp.member(idx);
            if o.starts_with("java/") && o != "java/nio/charset/StandardCharsets" {
                return Err("sabit değil");
            }
        }
        pc += insn_len(code, pc).ok_or("talimat")?;
    }
    if pc != to {
        return Err("aralık");
    }
    let mut st = Vec::new();
    vm.budget = vm.steps + 200_000;
    vm.exec(cls, code, &mut [], &mut st, from, Some(to))?;
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENC: &[u8] = include_bytes!("testdata/obf_Enc.class");
    const EVIL: &[u8] = include_bytes!("testdata/obf_Evil.class");

    fn own(name: &'static str, bytes: &'static [u8]) -> impl Fn(&str) -> Option<Vec<u8>> {
        move |n: &str| (n == name).then(|| bytes.to_vec())
    }

    #[test]
    fn decrypts_javac_compiled_obfuscation() {
        // testdata/Enc.java: XOR, Base64 + yığın izi anahtarı, int dizisi; gerçek JVM ile doğrulandı
        let l = own("obf/Enc", ENC);
        let r = decrypt_strings(ENC, &l, 5_000_000);
        let texts: Vec<(&str, &str)> = r.iter().map(|d| (d.method.as_str(), d.text.as_str())).collect();
        assert!(texts.contains(&("<clinit>", "KillAura")), "{texts:?}");
        assert!(texts.contains(&("w", "Merhaba dünya ✓")), "{texts:?}");
        assert!(texts.contains(&("y", "TriggerBot aktif")), "{texts:?}");
        assert!(texts.contains(&("z", "AimBot")), "{texts:?}");
        // static alan okunduğu yerde de değeri gösterilir
        assert!(r
            .iter()
            .any(|d| d.method == "main" && d.text == "KillAura" && d.decoder.contains("Enc.A")));
        // satır eşleşmesi için metot sırası ve konum dolu
        for d in &r {
            assert!(d.call_off >= 0);
            assert!(d.midx < 16);
        }
    }

    #[test]
    fn hostile_decoders_are_contained() {
        // sonsuz döngü, sonsuz özyineleme, sınırsız bellek, dosya sistemi erişimi: hiçbiri çözülmez, hiçbiri takılmaz
        let l = own("obf/Evil", EVIL);
        let t = std::time::Instant::now();
        let r = decrypt_strings(EVIL, &l, 3_000_000);
        assert!(r.is_empty(), "{r:?}");
        assert!(t.elapsed().as_secs() < 20);
    }

    #[test]
    fn junk_never_panics() {
        let l = |_: &str| None;
        assert!(decrypt_strings(&[], &l, 1000).is_empty());
        assert!(decrypt_strings(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52], &l, 1000).is_empty());
        let mut x: u32 = 0x1234_5678;
        for len in [16usize, 300, 3000] {
            let mut b = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52];
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                b.push(x as u8);
            }
            let _ = decrypt_strings(&b, &l, 10_000);
        }
        // gerçek sınıfın her kesilmiş hali
        for cut in (0..ENC.len()).step_by(37) {
            let _ = decrypt_strings(&ENC[..cut], &own("obf/Enc", ENC), 50_000);
        }
    }

    #[test]
    fn helpers() {
        assert_eq!(b64_decode(b"TWVyaGFiYQ==", "basic").unwrap(), b"Merhaba");
        assert!(b64_decode(b"T", "basic").is_err());
        assert_eq!(
            java_hash(&u16s("obf.Ency")),
            "obf.Ency"
                .bytes()
                .fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(c as i32))
        );
        assert_eq!(
            desc_args("(Ljava/lang/String;I[J[[Ljava/lang/Object;D)V"),
            vec!['L', 'I', 'A', 'A', 'D']
        );
        assert_eq!(desc_ret("(I)Ljava/lang/String;"), 'L');
        assert!(readable("Strict"));
        assert!(!readable("a\u{FFFD}b"));
        assert!(!readable("\u{1}\u{2}"));
    }
}
