//! Java sınıf dosyası çözücü: .class -> okunur Java görünümü (JD-GUI / javap benzeri).
//!
//! Tam bir decompiler değildir; sınıf bildirimi, annotation'lar (@Mixin, @Inject ...), alanlar ve
//! metotların bayt kodu okunur biçimde (adlar çözülmüş, Minecraft ara adları okunur adlarla)
//! gösterilir. Kod İnceleme penceresi bu satırları kanıtlarla eşleştirip renklendirir.
//! Bozuk / kasıtlı karıştırılmış dosyalarda panik yapmaz: okunabildiği kadarını döner.

use crate::data::{MC_CLASSES, MC_MEMBERS, MC_READABLE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LKind {
    Header,
    Annot,
    Field,
    Method,
    Code,
    Comment,
    Blank,
}

#[derive(Debug, Clone)]
pub struct DLine {
    pub text: String,
    pub kind: LKind,
    /// Satırın ait olduğu metodun adı (metot dışı satırlarda boş).
    pub method: String,
    /// Eşleştirme için anahtarlar: üye adları, sınıf adları, metin sabitleri (küçük harf).
    pub refs: Vec<String>,
    /// Kod satırının bayt kodu konumu (kod dışı satırlarda -1).
    pub off: i32,
    /// Satırın ait olduğu metodun sınıftaki sırası (metot dışı satırlarda -1).
    pub midx: i32,
}

#[derive(Debug, Clone, Default)]
pub struct ClassListing {
    pub name: String,
    pub super_: String,
    pub interfaces: Vec<String>,
    pub access: u16,
    pub mixin_targets: Vec<String>,
    pub native_methods: usize,
    pub lines: Vec<DLine>,
    pub error: String,
}

const MAX_LINES: usize = 60_000;

#[derive(Debug, Clone)]
pub(crate) enum Cp {
    None,
    Utf8(String, Vec<u8>),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    Str(u16),
    Ref(u16, u16), // owner class, name&type
    Nat(u16, u16),
    MHandle(u8, u16),
    MType(u16),
    Dyn(u16, u16),
    Module(u16),
}

pub(crate) struct R<'a> {
    pub(crate) d: &'a [u8],
    pub(crate) p: usize,
    pub(crate) bad: bool,
}

impl<'a> R<'a> {
    pub(crate) fn u1(&mut self) -> u8 {
        if self.p < self.d.len() {
            self.p += 1;
            self.d[self.p - 1]
        } else {
            self.bad = true;
            0
        }
    }
    pub(crate) fn u2(&mut self) -> u16 {
        ((self.u1() as u16) << 8) | self.u1() as u16
    }
    pub(crate) fn u4(&mut self) -> u32 {
        ((self.u2() as u32) << 16) | self.u2() as u32
    }
    pub(crate) fn take(&mut self, n: usize) -> &'a [u8] {
        if self.p.saturating_add(n) <= self.d.len() {
            let s = &self.d[self.p..self.p + n];
            self.p += n;
            s
        } else {
            self.bad = true;
            self.p = self.d.len();
            &[]
        }
    }
}

/// Değiştirilmiş UTF-8 (Java) -> String; geçersiz baytlar yerine '?' konur.
fn mutf8(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c & 0x80 == 0 {
            out.push(c as char);
            i += 1;
        } else if c & 0xE0 == 0xC0 && i + 1 < b.len() {
            let v = (((c & 0x1F) as u32) << 6) | (b[i + 1] & 0x3F) as u32;
            out.push(char::from_u32(v).unwrap_or('?'));
            i += 2;
        } else if c & 0xF0 == 0xE0 && i + 2 < b.len() {
            let v = (((c & 0x0F) as u32) << 12) | (((b[i + 1] & 0x3F) as u32) << 6) | (b[i + 2] & 0x3F) as u32;
            // vekil (surrogate) çiftleri tek tek gelir; birleştirmek yerine '?' yazılır
            out.push(char::from_u32(v).unwrap_or('?'));
            i += 3;
        } else {
            out.push('?');
            i += 1;
        }
    }
    out
}

pub(crate) struct Pool(pub(crate) Vec<Cp>);

impl Pool {
    pub(crate) fn utf(&self, i: u16) -> String {
        match self.0.get(i as usize) {
            Some(Cp::Utf8(s, _)) => s.clone(),
            _ => String::new(),
        }
    }
    pub(crate) fn utf_raw(&self, i: u16) -> &[u8] {
        match self.0.get(i as usize) {
            Some(Cp::Utf8(_, r)) => r,
            _ => &[],
        }
    }
    pub(crate) fn class(&self, i: u16) -> String {
        match self.0.get(i as usize) {
            Some(Cp::Class(n)) => self.utf(*n),
            _ => String::new(),
        }
    }
    pub(crate) fn nat(&self, i: u16) -> (String, String) {
        match self.0.get(i as usize) {
            Some(Cp::Nat(n, t)) => (self.utf(*n), self.utf(*t)),
            _ => (String::new(), String::new()),
        }
    }
    pub(crate) fn member(&self, i: u16) -> (String, String, String) {
        match self.0.get(i as usize) {
            Some(Cp::Ref(c, nt)) => {
                let (n, t) = self.nat(*nt);
                (self.class(*c), n, t)
            }
            Some(Cp::Dyn(_, nt)) => {
                let (n, t) = self.nat(*nt);
                (String::new(), n, t)
            }
            _ => (String::new(), String::new(), String::new()),
        }
    }
}

fn parse_pool(r: &mut R) -> Pool {
    let n = r.u2() as usize;
    let mut v: Vec<Cp> = vec![Cp::None; n.max(1)];
    let mut i = 1;
    while i < n && !r.bad {
        let tag = r.u1();
        let e = match tag {
            1 => {
                let len = r.u2() as usize;
                let raw = r.take(len);
                Cp::Utf8(mutf8(raw), raw.to_vec())
            }
            3 => Cp::Int(r.u4() as i32),
            4 => Cp::Float(f32::from_bits(r.u4())),
            5 => Cp::Long(((r.u4() as u64) << 32 | r.u4() as u64) as i64),
            6 => Cp::Double(f64::from_bits((r.u4() as u64) << 32 | r.u4() as u64)),
            7 => Cp::Class(r.u2()),
            8 => Cp::Str(r.u2()),
            9..=11 => Cp::Ref(r.u2(), r.u2()),
            12 => Cp::Nat(r.u2(), r.u2()),
            15 => Cp::MHandle(r.u1(), r.u2()),
            16 => Cp::MType(r.u2()),
            17 | 18 => Cp::Dyn(r.u2(), r.u2()),
            19 | 20 => Cp::Module(r.u2()),
            _ => {
                r.bad = true;
                Cp::None
            }
        };
        let wide = matches!(e, Cp::Long(_) | Cp::Double(_));
        v[i] = e;
        i += if wide { 2 } else { 1 };
    }
    Pool(v)
}

// ------------------------------------------------------------------ adlar

fn simple(internal: &str) -> String {
    let s = internal.rsplit('/').next().unwrap_or(internal);
    clean_ident(s)
}

/// Minecraft ara adı (net/minecraft/class_310) için okunur ad (MinecraftClient).
pub fn mc_class_name(internal: &str) -> Option<String> {
    if !internal.starts_with("net/minecraft/class_") {
        return None;
    }
    if !MC_CLASSES.iter().any(|(_, names)| names.contains(&internal)) {
        if let Some((_, r)) = crate::data::MC_READABLE.iter().find(|(k, _)| *k == internal) {
            return Some(r.to_string());
        }
    }
    for (_, names) in MC_CLASSES {
        if names.contains(&internal) {
            // listede ara ad, yarn (Fabric) ve mojmap adları var; Fabric modlarıyla tutarlı olsun diye yarn tercih edilir
            let cands: Vec<&str> = names.iter().copied().filter(|n| !n.contains("/class_")).collect();
            let yarnish = |n: &&str| {
                let s = simple(n);
                s.ends_with("Entity")
                    || s.ends_with("World")
                    || s.ends_with("Client")
                    || s.contains("C2S")
                    || s.contains("S2C")
            };
            if let Some(r) = cands.iter().find(|n| yarnish(n)).or(cands.first()) {
                return Some(simple(r));
            }
        }
    }
    None
}

/// Minecraft ara üye adı (method_2918 / field_1765) için okunur ad.
pub fn mc_member_name(name: &str) -> Option<String> {
    if !(name.starts_with("method_") || name.starts_with("field_") || name.starts_with("func_")) {
        return None;
    }
    if let Some((_, r)) = MC_READABLE.iter().find(|(k, _)| *k == name) {
        return Some(r.rsplit('.').next().unwrap_or(r).to_string());
    }
    for m in MC_MEMBERS {
        if m.inter.contains(&name) {
            // ad listesinde yarn ve mojmap adları karışık sırada; en açıklayıcı (en uzun) olan seçilir
            if let Some(n) = m.names.iter().max_by_key(|n| n.len()) {
                return Some(n.to_string());
            }
        }
    }
    None
}

fn type_name(internal: &str) -> String {
    match mc_class_name(internal) {
        Some(r) => r,
        None => simple(internal),
    }
}

/// Alan / dönüş tanımlayıcısı -> Java tipi (okunur adlarla).
fn desc_type(d: &[u8], i: &mut usize) -> String {
    let mut dims = 0;
    while *i < d.len() && d[*i] == b'[' {
        dims += 1;
        *i += 1;
    }
    let base = if *i >= d.len() {
        "?".to_string()
    } else {
        let c = d[*i];
        *i += 1;
        match c {
            b'B' => "byte".into(),
            b'C' => "char".into(),
            b'D' => "double".into(),
            b'F' => "float".into(),
            b'I' => "int".into(),
            b'J' => "long".into(),
            b'S' => "short".into(),
            b'Z' => "boolean".into(),
            b'V' => "void".into(),
            b'L' => {
                let st = *i;
                while *i < d.len() && d[*i] != b';' {
                    *i += 1;
                }
                let n = String::from_utf8_lossy(&d[st..*i]).to_string();
                *i += 1;
                type_name(&n)
            }
            _ => "?".into(),
        }
    };
    format!("{}{}", base, "[]".repeat(dims))
}

fn field_type(desc: &str) -> String {
    let mut i = 0;
    desc_type(desc.as_bytes(), &mut i)
}

/// (args) ve dönüş tipi.
fn method_sig(desc: &str) -> (Vec<String>, String) {
    let d = desc.as_bytes();
    let mut args = Vec::new();
    let mut i = 1;
    while i < d.len() && d[i] != b')' {
        let before = i;
        args.push(desc_type(d, &mut i));
        if i == before {
            break;
        }
    }
    i += 1;
    let ret = if i <= d.len() { desc_type(d, &mut i) } else { "?".into() };
    (args, ret)
}

fn flags(acc: u16, table: &[(u16, &str)]) -> String {
    let mut s = String::new();
    for (bit, w) in table {
        if acc & bit != 0 {
            s.push_str(w);
            s.push(' ');
        }
    }
    s
}

const CLASS_FLAGS: &[(u16, &str)] = &[(0x0001, "public"), (0x0010, "final"), (0x0400, "abstract")];
const FIELD_FLAGS: &[(u16, &str)] = &[
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0040, "volatile"),
    (0x0080, "transient"),
];
const METHOD_FLAGS: &[(u16, &str)] = &[
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0100, "native"),
    (0x0400, "abstract"),
];

fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars().take(400) {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    if s.chars().count() > 400 {
        o.push('…');
    }
    o.push('"');
    o
}

// ------------------------------------------------------------------ annotation'lar

fn elem_value(r: &mut R, cp: &Pool, refs: &mut Vec<String>, depth: u32) -> String {
    if depth > 8 || r.bad {
        r.bad = true;
        return "?".into();
    }
    let tag = r.u1();
    match tag {
        b'B' | b'C' | b'I' | b'S' | b'Z' => {
            let i = r.u2();
            match cp.0.get(i as usize) {
                Some(Cp::Int(v)) => match tag {
                    b'Z' => (*v != 0).to_string(),
                    b'C' => format!("'{}'", char::from_u32(*v as u32).unwrap_or('?')),
                    _ => v.to_string(),
                },
                _ => "?".into(),
            }
        }
        b'D' | b'F' | b'J' => {
            let i = r.u2();
            match cp.0.get(i as usize) {
                Some(Cp::Double(v)) => v.to_string(),
                Some(Cp::Float(v)) => format!("{v}f"),
                Some(Cp::Long(v)) => format!("{v}L"),
                _ => "?".into(),
            }
        }
        b's' => {
            let s = cp.utf(r.u2());
            refs.push(s.to_lowercase());
            for part in s.split(['(', ';', '/', '.', ':', 'L']) {
                if part.len() > 3 {
                    refs.push(part.to_lowercase());
                }
            }
            quote(&s)
        }
        b'e' => {
            let t = cp.utf(r.u2());
            let n = cp.utf(r.u2());
            format!("{}.{}", field_type(&t), n)
        }
        b'c' => {
            let t = cp.utf(r.u2());
            let tn = if t.starts_with('L') || t.starts_with('[') {
                field_type(&t)
            } else {
                t.clone()
            };
            refs.push(tn.to_lowercase());
            format!("{tn}.class")
        }
        b'@' => annotation(r, cp, refs, depth + 1),
        b'[' => {
            let n = r.u2();
            let mut v = Vec::new();
            for _ in 0..n {
                if r.bad {
                    break;
                }
                v.push(elem_value(r, cp, refs, depth + 1));
            }
            format!("{{{}}}", v.join(", "))
        }
        _ => {
            r.bad = true;
            "?".into()
        }
    }
}

fn annotation(r: &mut R, cp: &Pool, refs: &mut Vec<String>, depth: u32) -> String {
    let t = cp.utf(r.u2());
    let name = field_type(&t);
    refs.push(name.to_lowercase());
    let n = r.u2();
    let mut parts = Vec::new();
    for _ in 0..n {
        if r.bad {
            break;
        }
        let k = cp.utf(r.u2());
        let v = elem_value(r, cp, refs, depth);
        parts.push(if k == "value" && n == 1 {
            v
        } else {
            format!("{k} = {v}")
        });
    }
    if parts.is_empty() {
        format!("@{name}")
    } else {
        format!("@{name}({})", parts.join(", "))
    }
}

fn annotations(data: &[u8], cp: &Pool) -> Vec<(String, Vec<String>)> {
    let mut r = R {
        d: data,
        p: 0,
        bad: false,
    };
    let n = r.u2();
    let mut out = Vec::new();
    for _ in 0..n {
        if r.bad {
            break;
        }
        let mut refs = Vec::new();
        let s = annotation(&mut r, cp, &mut refs, 0);
        out.push((s, refs));
    }
    out
}

// ------------------------------------------------------------------ bayt kodu

const OPS: [&str; 202] = [
    "nop",
    "aconst_null",
    "iconst_m1",
    "iconst_0",
    "iconst_1",
    "iconst_2",
    "iconst_3",
    "iconst_4",
    "iconst_5",
    "lconst_0",
    "lconst_1",
    "fconst_0",
    "fconst_1",
    "fconst_2",
    "dconst_0",
    "dconst_1",
    "bipush",
    "sipush",
    "ldc",
    "ldc_w",
    "ldc2_w",
    "iload",
    "lload",
    "fload",
    "dload",
    "aload",
    "iload_0",
    "iload_1",
    "iload_2",
    "iload_3",
    "lload_0",
    "lload_1",
    "lload_2",
    "lload_3",
    "fload_0",
    "fload_1",
    "fload_2",
    "fload_3",
    "dload_0",
    "dload_1",
    "dload_2",
    "dload_3",
    "aload_0",
    "aload_1",
    "aload_2",
    "aload_3",
    "iaload",
    "laload",
    "faload",
    "daload",
    "aaload",
    "baload",
    "caload",
    "saload",
    "istore",
    "lstore",
    "fstore",
    "dstore",
    "astore",
    "istore_0",
    "istore_1",
    "istore_2",
    "istore_3",
    "lstore_0",
    "lstore_1",
    "lstore_2",
    "lstore_3",
    "fstore_0",
    "fstore_1",
    "fstore_2",
    "fstore_3",
    "dstore_0",
    "dstore_1",
    "dstore_2",
    "dstore_3",
    "astore_0",
    "astore_1",
    "astore_2",
    "astore_3",
    "iastore",
    "lastore",
    "fastore",
    "dastore",
    "aastore",
    "bastore",
    "castore",
    "sastore",
    "pop",
    "pop2",
    "dup",
    "dup_x1",
    "dup_x2",
    "dup2",
    "dup2_x1",
    "dup2_x2",
    "swap",
    "iadd",
    "ladd",
    "fadd",
    "dadd",
    "isub",
    "lsub",
    "fsub",
    "dsub",
    "imul",
    "lmul",
    "fmul",
    "dmul",
    "idiv",
    "ldiv",
    "fdiv",
    "ddiv",
    "irem",
    "lrem",
    "frem",
    "drem",
    "ineg",
    "lneg",
    "fneg",
    "dneg",
    "ishl",
    "lshl",
    "ishr",
    "lshr",
    "iushr",
    "lushr",
    "iand",
    "land",
    "ior",
    "lor",
    "ixor",
    "lxor",
    "iinc",
    "i2l",
    "i2f",
    "i2d",
    "l2i",
    "l2f",
    "l2d",
    "f2i",
    "f2l",
    "f2d",
    "d2i",
    "d2l",
    "d2f",
    "i2b",
    "i2c",
    "i2s",
    "lcmp",
    "fcmpl",
    "fcmpg",
    "dcmpl",
    "dcmpg",
    "ifeq",
    "ifne",
    "iflt",
    "ifge",
    "ifgt",
    "ifle",
    "if_icmpeq",
    "if_icmpne",
    "if_icmplt",
    "if_icmpge",
    "if_icmpgt",
    "if_icmple",
    "if_acmpeq",
    "if_acmpne",
    "goto",
    "jsr",
    "ret",
    "tableswitch",
    "lookupswitch",
    "ireturn",
    "lreturn",
    "freturn",
    "dreturn",
    "areturn",
    "return",
    "getstatic",
    "putstatic",
    "getfield",
    "putfield",
    "invokevirtual",
    "invokespecial",
    "invokestatic",
    "invokeinterface",
    "invokedynamic",
    "new",
    "newarray",
    "anewarray",
    "arraylength",
    "athrow",
    "checkcast",
    "instanceof",
    "monitorenter",
    "monitorexit",
    "wide",
    "multianewarray",
    "ifnull",
    "ifnonnull",
    "goto_w",
    "jsr_w",
];

fn ldc_text(cp: &Pool, i: u16, refs: &mut Vec<String>) -> String {
    match cp.0.get(i as usize) {
        Some(Cp::Str(s)) => {
            let v = cp.utf(*s);
            refs.push(v.to_lowercase());
            quote(&v)
        }
        Some(Cp::Int(v)) => v.to_string(),
        Some(Cp::Float(v)) => format!("{v}f"),
        Some(Cp::Long(v)) => format!("{v}L"),
        Some(Cp::Double(v)) => format!("{v}d"),
        Some(Cp::Class(n)) => {
            let c = cp.utf(*n);
            refs.push(c.to_lowercase());
            format!("{}.class", type_name(&c))
        }
        Some(Cp::MType(d)) => cp.utf(*d),
        Some(Cp::MHandle(_, r)) => {
            let (o, n, _) = cp.member(*r);
            format!("{}::{}", type_name(&o), n)
        }
        Some(Cp::Dyn(_, nt)) => cp.nat(*nt).0,
        _ => format!("#{i}"),
    }
}

/// "Owner.name" + okunur ad yorumu; refs'e eşleştirme anahtarlarını ekler.
fn member_text(owner: &str, name: &str, desc: &str, is_method: bool, refs: &mut Vec<String>) -> String {
    refs.push(name.to_lowercase());
    refs.push(owner.to_lowercase());
    refs.push(simple(owner).to_lowercase());
    let oname = type_name(owner);
    refs.push(oname.to_lowercase());
    let readable = mc_member_name(name);
    if let Some(r) = &readable {
        refs.push(r.to_lowercase());
    }
    let shown = readable.clone().unwrap_or_else(|| clean_ident(name));
    let core = if is_method {
        let (args, ret) = method_sig(desc);
        format!("{oname}.{shown}({}) : {ret}", args.join(", "))
    } else {
        format!("{oname}.{shown} : {}", field_type(desc))
    };
    if readable.is_some() || mc_class_name(owner).is_some() {
        format!("{core}      // {}.{}", simple(owner), name)
    } else {
        core
    }
}

fn code_lines(code: &[u8], cp: &Pool, method: &str, out: &mut Vec<DLine>) {
    let mut r = R {
        d: code,
        p: 0,
        bad: false,
    };
    let n = code.len();
    while r.p < n && !r.bad && out.len() < MAX_LINES {
        let at = r.p;
        let op = r.u1() as usize;
        let mut refs: Vec<String> = Vec::new();
        let mn = OPS.get(op).copied().unwrap_or("?");
        let arg: String = match op {
            16 => (r.u1() as i8).to_string(),
            17 => (r.u2() as i16).to_string(),
            18 => ldc_text(cp, r.u1() as u16, &mut refs),
            19 | 20 => ldc_text(cp, r.u2(), &mut refs),
            21..=25 | 54..=58 | 169 => format!("yerel_{}", r.u1()),
            132 => {
                let l = r.u1();
                let c = r.u1() as i8;
                format!("yerel_{l} += {c}")
            }
            153..=168 | 198 | 199 => format!("-> {}", at as i64 + (r.u2() as i16) as i64),
            200 | 201 => format!("-> {}", at as i64 + (r.u4() as i32) as i64),
            170 => {
                while !r.p.is_multiple_of(4) {
                    r.u1();
                }
                let def = r.u4() as i32;
                let lo = r.u4() as i32;
                let hi = r.u4() as i32;
                let cnt = (hi as i64 - lo as i64 + 1).clamp(0, 100_000) as usize;
                for _ in 0..cnt {
                    r.u4();
                }
                format!("{lo}..{hi}, varsayılan -> {}", at as i64 + def as i64)
            }
            171 => {
                while !r.p.is_multiple_of(4) {
                    r.u1();
                }
                let def = r.u4() as i32;
                let cnt = (r.u4() as usize).min(100_000);
                for _ in 0..cnt {
                    r.u4();
                    r.u4();
                }
                format!("{cnt} durum, varsayılan -> {}", at as i64 + def as i64)
            }
            178..=181 => {
                let (o, nm, d) = cp.member(r.u2());
                member_text(&o, &nm, &d, false, &mut refs)
            }
            182..=184 => {
                let (o, nm, d) = cp.member(r.u2());
                member_text(&o, &nm, &d, true, &mut refs)
            }
            185 => {
                let (o, nm, d) = cp.member(r.u2());
                r.u1();
                r.u1();
                member_text(&o, &nm, &d, true, &mut refs)
            }
            186 => {
                let i = r.u2();
                r.u2();
                match cp.0.get(i as usize) {
                    Some(Cp::Dyn(_, nt)) => {
                        let (nm, d) = cp.nat(*nt);
                        refs.push(nm.to_lowercase());
                        let (args, ret) = method_sig(&d);
                        format!("dinamik {nm}({}) : {ret}", args.join(", "))
                    }
                    _ => format!("#{i}"),
                }
            }
            187 | 189 | 192 | 193 => {
                let c = cp.class(r.u2());
                refs.push(c.to_lowercase());
                refs.push(simple(&c).to_lowercase());
                let t = if c.starts_with('[') {
                    field_type(&c)
                } else {
                    type_name(&c)
                };
                refs.push(t.to_lowercase());
                t
            }
            188 => match r.u1() {
                4 => "boolean[]".into(),
                5 => "char[]".into(),
                6 => "float[]".into(),
                7 => "double[]".into(),
                8 => "byte[]".into(),
                9 => "short[]".into(),
                10 => "int[]".into(),
                11 => "long[]".into(),
                _ => "?[]".into(),
            },
            197 => {
                let c = cp.class(r.u2());
                let d = r.u1();
                format!("{} ({d} boyut)", field_type(&c))
            }
            196 => {
                let op2 = r.u1() as usize;
                let l = r.u2();
                if op2 == 132 {
                    let c = r.u2() as i16;
                    format!("iinc yerel_{l} += {c}")
                } else {
                    format!("{} yerel_{l}", OPS.get(op2).copied().unwrap_or("?"))
                }
            }
            _ => String::new(),
        };
        let text = if arg.is_empty() {
            format!("    {at:>5}: {mn}")
        } else {
            format!("    {at:>5}: {mn:<16}{arg}")
        };
        out.push(DLine {
            text,
            kind: LKind::Code,
            method: method.to_string(),
            refs,
            off: at as i32,
            midx: -1,
        });
    }
}

fn push(out: &mut Vec<DLine>, text: String, kind: LKind, method: &str, refs: Vec<String>) {
    if out.len() < MAX_LINES {
        out.push(DLine {
            text,
            kind,
            method: method.to_string(),
            refs,
            off: -1,
            midx: -1,
        });
    }
}

/// Mixin hedeflerini annotation metninden çıkarır: @Mixin({A.class, B.class}) / targets = {"..."}.
fn mixin_targets_of(a: &str) -> Vec<String> {
    let mut v = Vec::new();
    for part in a.split([',', '{', '}', '(', ')', '=']) {
        let t = part.trim().trim_matches('"');
        if let Some(c) = t.strip_suffix(".class") {
            v.push(c.to_string());
        } else if t.contains('/') || (t.contains('.') && !t.contains(' ') && t.len() > 3 && !t.starts_with('@')) {
            v.push(t.rsplit(['/', '.']).next().unwrap_or(t).to_string());
        }
    }
    v.retain(|s| !s.is_empty() && s != "value" && s != "targets");
    v.dedup();
    v
}

/// Sınıf dosyasını okunur satırlara çevirir.
pub(crate) type Ann = Vec<(String, Vec<String>)>;

pub(crate) struct RawField {
    pub(crate) acc: u16,
    pub(crate) name: String,
    pub(crate) desc: String,
    /// ConstantValue özniteliğinin sabit havuzu sırası (static final sabitler için).
    pub(crate) cval: Option<u16>,
    pub(crate) ann: Ann,
}

pub(crate) struct RawMethod {
    pub(crate) acc: u16,
    pub(crate) name: String,
    pub(crate) desc: String,
    pub(crate) max_locals: u16,
    pub(crate) code: Vec<u8>,
    pub(crate) ann: Ann,
}

pub(crate) struct RawClass {
    pub(crate) cp: Pool,
    pub(crate) major: u16,
    pub(crate) minor: u16,
    pub(crate) acc: u16,
    pub(crate) this: String,
    pub(crate) sup: String,
    pub(crate) ifaces: Vec<String>,
    pub(crate) fields: Vec<RawField>,
    pub(crate) methods: Vec<RawMethod>,
    pub(crate) cann: Ann,
    pub(crate) source: String,
    /// Dosyanın bir kısmı okunamadı.
    pub(crate) bad: bool,
    /// Sınıf dosyasının bayt uzunluğu (gömülü sınıfları kesip çıkarmak için).
    pub(crate) len: usize,
}

/// Bir bayt dizisinin başındaki sınıf dosyasının uzunluğu (geçerli değilse None).
pub(crate) fn class_len(data: &[u8]) -> Option<usize> {
    if !data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        return None;
    }
    let major = u16::from_be_bytes([*data.get(6)?, *data.get(7)?]);
    if !(45..=80).contains(&major) {
        return None;
    }
    let c = parse_raw(data).ok()?;
    (!c.bad && !c.this.is_empty() && c.len >= 32 && c.len <= data.len()).then_some(c.len)
}

/// Sınıf dosyasını ayrıştırır (çözücü ve mini JVM ortak kullanır). Bozuk dosyada okunabildiği kadarını verir.
pub(crate) fn parse_raw(data: &[u8]) -> Result<RawClass, String> {
    let mut r = R {
        d: data,
        p: 0,
        bad: false,
    };
    if r.u4() != 0xCAFEBABE {
        return Err("Bu bir Java sınıf dosyası değil (CAFEBABE imzası yok).".into());
    }
    let minor = r.u2();
    let major = r.u2();
    let cp = parse_pool(&mut r);
    if r.bad {
        return Err("Sabit havuzu (constant pool) bozuk; dosya kasıtlı bozulmuş olabilir.".into());
    }
    let acc = r.u2();
    let this = cp.class(r.u2());
    let sup = cp.class(r.u2());
    let ni = r.u2();
    let mut ifaces = Vec::new();
    for _ in 0..ni {
        ifaces.push(cp.class(r.u2()));
    }
    let mut fields: Vec<RawField> = Vec::new();
    let nf = r.u2();
    for _ in 0..nf {
        if r.bad {
            break;
        }
        let fa = r.u2();
        let fname = cp.utf(r.u2());
        let fdesc = cp.utf(r.u2());
        let na = r.u2();
        let mut ann = Vec::new();
        let mut cval = None;
        for _ in 0..na {
            let an = cp.utf(r.u2());
            let len = r.u4() as usize;
            let body = r.take(len);
            if an == "RuntimeVisibleAnnotations" || an == "RuntimeInvisibleAnnotations" {
                ann.extend(annotations(body, &cp));
            } else if an == "ConstantValue" && body.len() >= 2 {
                cval = Some(((body[0] as u16) << 8) | body[1] as u16);
            }
        }
        fields.push(RawField {
            acc: fa,
            name: fname,
            desc: fdesc,
            cval,
            ann,
        });
    }
    let mut methods: Vec<RawMethod> = Vec::new();
    let nm = r.u2();
    for _ in 0..nm {
        if r.bad {
            break;
        }
        let ma = r.u2();
        let mname = cp.utf(r.u2());
        let mdesc = cp.utf(r.u2());
        let na = r.u2();
        let mut ann = Vec::new();
        let mut code = Vec::new();
        let mut max_locals = 0;
        for _ in 0..na {
            let an = cp.utf(r.u2());
            let len = r.u4() as usize;
            let body = r.take(len);
            if an == "RuntimeVisibleAnnotations" || an == "RuntimeInvisibleAnnotations" {
                ann.extend(annotations(body, &cp));
            } else if an == "Code" && body.len() >= 8 {
                let mut cr = R {
                    d: body,
                    p: 2,
                    bad: false,
                };
                max_locals = cr.u2();
                let clen = cr.u4() as usize;
                code = cr.take(clen).to_vec();
            }
        }
        methods.push(RawMethod {
            acc: ma,
            name: mname,
            desc: mdesc,
            max_locals,
            code,
            ann,
        });
    }
    let mut cann: Ann = Vec::new();
    let nca = r.u2();
    let mut source = String::new();
    for _ in 0..nca {
        if r.bad {
            break;
        }
        let an = cp.utf(r.u2());
        let len = r.u4() as usize;
        let body = r.take(len);
        if an == "RuntimeVisibleAnnotations" || an == "RuntimeInvisibleAnnotations" {
            cann.extend(annotations(body, &cp));
        } else if an == "SourceFile" && body.len() >= 2 {
            source = cp.utf(((body[0] as u16) << 8) | body[1] as u16);
        }
    }
    Ok(RawClass {
        cp,
        major,
        minor,
        acc,
        this,
        sup,
        ifaces,
        fields,
        methods,
        cann,
        source,
        bad: r.bad,
        len: r.p,
    })
}

/// Okunamayan / gizlenmiş adları (görünmez, yön değiştiren, kontrol karakterleri; aşırı uzun adlar)
/// okunur bir takma ada çevirir. Normal adlar olduğu gibi kalır.
pub fn clean_ident(s: &str) -> String {
    let bad = |c: char| {
        c.is_control()
            || matches!(c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF | 0xFFF0..=0xFFFF | 0xE000..=0xF8FF)
            || c == '\u{FFFD}'
    };
    let long = s.chars().count() > 80 && !s.contains(' ');
    if !s.chars().any(bad) && !long {
        return s.to_string();
    }
    // yol ayraçları korunur: yalnızca bozuk parçalar takma ada çevrilir
    if s.contains('/') && !long {
        return s.split('/').map(clean_ident).collect::<Vec<_>>().join("/");
    }
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h = (h ^ b as u32).wrapping_mul(0x01000193);
    }
    format!("obf_{:06x}", h & 0xffffff)
}

pub fn disassemble(data: &[u8]) -> ClassListing {
    let mut cl = ClassListing::default();
    let raw = match parse_raw(data) {
        Ok(r) => r,
        Err(e) => {
            cl.error = e;
            return cl;
        }
    };
    let RawClass {
        cp,
        major,
        minor,
        acc,
        this,
        sup,
        ifaces,
        fields: rfields,
        methods: rmethods,
        cann,
        source,
        bad,
        ..
    } = raw;
    cl.interfaces = ifaces;
    cl.name = this.clone();
    cl.super_ = sup.clone();
    cl.access = acc;
    let mut out: Vec<DLine> = Vec::new();
    let fields: Vec<(u16, String, String, Ann)> = rfields.into_iter().map(|f| (f.acc, f.name, f.desc, f.ann)).collect();
    struct M {
        acc: u16,
        name: String,
        desc: String,
        ann: Ann,
        code: Vec<u8>,
    }
    let methods: Vec<M> = rmethods
        .into_iter()
        .map(|m| M {
            acc: m.acc,
            name: m.name,
            desc: m.desc,
            ann: m.ann,
            code: m.code,
        })
        .collect();
    cl.native_methods = methods.iter().filter(|m| m.acc & 0x0100 != 0).count();
    // ---- çıktı
    let java = if major >= 45 { major - 44 } else { 0 };
    let mut head = format!("// Java sınıf dosyası, sürüm {major}.{minor}");
    if java >= 5 {
        head.push_str(&format!(" (Java {java})"));
    }
    if !source.is_empty() {
        head.push_str(&format!(", kaynak: {source}"));
    }
    push(&mut out, head, LKind::Comment, "", vec![]);
    if bad {
        push(
            &mut out,
            "// UYARI: dosyanın bir kısmı okunamadı (bozuk ya da kasıtlı karıştırılmış).".into(),
            LKind::Comment,
            "",
            vec![],
        );
    }
    let pkg = this
        .rsplit_once('/')
        .map(|(p, _)| clean_ident(p).replace('/', "."))
        .unwrap_or_default();
    if !pkg.is_empty() {
        push(
            &mut out,
            format!("package {pkg};"),
            LKind::Header,
            "",
            vec![pkg.to_lowercase()],
        );
        push(&mut out, String::new(), LKind::Blank, "", vec![]);
    }
    for (a, refs) in &cann {
        if a.starts_with("@Mixin") {
            cl.mixin_targets = mixin_targets_of(a);
        }
        push(&mut out, a.clone(), LKind::Annot, "", refs.clone());
    }
    let kind = if acc & 0x2000 != 0 {
        "@interface"
    } else if acc & 0x0200 != 0 {
        "interface"
    } else if acc & 0x4000 != 0 {
        "enum"
    } else {
        "class"
    };
    let cflags = if acc & 0x0200 != 0 {
        flags(acc & !0x0400, CLASS_FLAGS)
    } else {
        flags(acc, CLASS_FLAGS)
    };
    let mut decl = format!("{cflags}{kind} {}", simple(&this));
    if !sup.is_empty() && sup != "java/lang/Object" && kind == "class" {
        decl.push_str(&format!(" extends {}", type_name(&sup)));
    }
    if !cl.interfaces.is_empty() {
        let names: Vec<String> = cl.interfaces.iter().map(|i| type_name(i)).collect();
        decl.push_str(&format!(
            " {} {}",
            if kind == "interface" { "extends" } else { "implements" },
            names.join(", ")
        ));
    }
    decl.push_str(" {");
    let mut crefs = vec![this.to_lowercase(), simple(&this).to_lowercase(), sup.to_lowercase()];
    crefs.extend(cl.interfaces.iter().map(|i| i.to_lowercase()));
    push(&mut out, decl, LKind::Header, "", crefs);

    if !fields.is_empty() {
        push(&mut out, String::new(), LKind::Blank, "", vec![]);
    }
    for (fa, fname, fdesc, ann) in &fields {
        for (a, refs) in ann {
            push(&mut out, format!("    {a}"), LKind::Annot, "", refs.clone());
        }
        let mut refs = vec![fname.to_lowercase()];
        if let Some(rd) = mc_member_name(fname) {
            refs.push(rd.to_lowercase());
        }
        push(
            &mut out,
            format!(
                "    {}{} {};",
                flags(*fa, FIELD_FLAGS),
                field_type(fdesc),
                clean_ident(fname)
            ),
            LKind::Field,
            "",
            refs,
        );
    }

    for (mi, m) in methods.iter().enumerate() {
        let first = out.len();
        push(&mut out, String::new(), LKind::Blank, &m.name, vec![]);
        for (a, refs) in &m.ann {
            push(&mut out, format!("    {a}"), LKind::Annot, &m.name, refs.clone());
        }
        let (args, ret) = method_sig(&m.desc);
        let shown_args: Vec<String> = args.iter().enumerate().map(|(i, t)| format!("{t} a{i}")).collect();
        let fl = flags(m.acc, METHOD_FLAGS);
        let sig = match m.name.as_str() {
            "<clinit>" => "    static".to_string(),
            "<init>" => format!("    {fl}{}({})", simple(&this), shown_args.join(", ")),
            n => format!("    {fl}{ret} {}({})", clean_ident(n), shown_args.join(", ")),
        };
        let mut refs = vec![m.name.to_lowercase()];
        if let Some(rd) = mc_member_name(&m.name) {
            refs.push(rd.to_lowercase());
        }
        if m.code.is_empty() {
            let note = if m.acc & 0x0100 != 0 {
                ";   // native: gövdesi Java'da değil, yerel kodda (DLL) — içi buradan görülemez"
            } else {
                ";"
            };
            push(&mut out, format!("{sig}{note}"), LKind::Method, &m.name, refs);
            continue;
        }
        push(&mut out, format!("{sig} {{"), LKind::Method, &m.name, refs);
        code_lines(&m.code, &cp, &m.name, &mut out);
        push(&mut out, "    }".into(), LKind::Code, &m.name, vec![]);
        for l in &mut out[first..] {
            l.midx = mi as i32;
        }
    }
    push(&mut out, "}".into(), LKind::Header, "", vec![]);
    if out.len() >= MAX_LINES {
        push(
            &mut out,
            format!("// (çok uzun: ilk {MAX_LINES} satır gösterildi)"),
            LKind::Comment,
            "",
            vec![],
        );
    }
    cl.lines = out;
    cl
}

#[cfg(test)]
mod tests {
    use super::*;

    /// En küçük geçerli sınıf: `public class a/B { public static void m() { "KillAura".length(); return; } }`
    fn tiny_class() -> Vec<u8> {
        let mut v: Vec<u8> = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52];
        // sabit havuzu (sayaç = girdi sayısı + 1)
        let utf = |s: &str| -> Vec<u8> {
            let mut b = vec![1u8, 0, s.len() as u8];
            b.extend_from_slice(s.as_bytes());
            b
        };
        let mut cp: Vec<Vec<u8>> = Vec::new();
        cp.push(utf("a/B")); // 1
        cp.push(vec![7, 0, 1]); // 2 Class a/B
        cp.push(utf("java/lang/Object")); // 3
        cp.push(vec![7, 0, 3]); // 4 Class Object
        cp.push(utf("m")); // 5
        cp.push(utf("()V")); // 6
        cp.push(utf("Code")); // 7
        cp.push(utf("KillAura")); // 8
        cp.push(vec![8, 0, 8]); // 9 String
        cp.push(utf("net/minecraft/class_636")); // 10
        cp.push(vec![7, 0, 10]); // 11 Class
        cp.push(utf("method_2918")); // 12
        cp.push(utf("(Lnet/minecraft/class_1657;Lnet/minecraft/class_1297;)V")); // 13
        cp.push(vec![12, 0, 12, 0, 13]); // 14 NameAndType
        cp.push(vec![10, 0, 11, 0, 14]); // 15 Methodref
        v.extend_from_slice(&[0, (cp.len() + 1) as u8]);
        for e in cp {
            v.extend(e);
        }
        v.extend_from_slice(&[0, 0x21, 0, 2, 0, 4, 0, 0]); // access, this, super, 0 interface
        v.extend_from_slice(&[0, 0]); // alan yok
        v.extend_from_slice(&[0, 1]); // 1 metot
        v.extend_from_slice(&[0, 0x09, 0, 5, 0, 6, 0, 1]); // public static m()V, 1 öznitelik
        let code: Vec<u8> = vec![0x12, 9, 0x57, 0x01, 0x01, 0xB6, 0, 15, 0xB1]; // ldc, pop, aconst_null x2, invokevirtual, return
        let mut attr: Vec<u8> = vec![0, 4, 0, 1]; // max_stack, max_locals
        attr.extend_from_slice(&(code.len() as u32).to_be_bytes());
        attr.extend(&code);
        attr.extend_from_slice(&[0, 0, 0, 0]); // istisna tablosu, öznitelik yok
        v.extend_from_slice(&[0, 7]);
        v.extend_from_slice(&(attr.len() as u32).to_be_bytes());
        v.extend(attr);
        v.extend_from_slice(&[0, 0]); // sınıf öznitelikleri
        v
    }

    #[test]
    fn disassembles_tiny_class() {
        let cl = disassemble(&tiny_class());
        assert!(cl.error.is_empty(), "{}", cl.error);
        let all: Vec<&str> = cl.lines.iter().map(|l| l.text.as_str()).collect();
        let txt = all.join("\n");
        assert!(txt.contains("public class B {"), "{txt}");
        assert!(txt.contains("public static void m() {"), "{txt}");
        assert!(txt.contains("ldc             \"KillAura\""), "{txt}");
        assert!(txt.contains("attackEntity"), "{txt}");
        let ldc = cl.lines.iter().find(|l| l.text.contains("ldc")).unwrap();
        assert!(ldc.refs.contains(&"killaura".to_string()));
        assert_eq!(ldc.method, "m");
        let inv = cl.lines.iter().find(|l| l.text.contains("invokevirtual")).unwrap();
        assert!(inv.refs.contains(&"method_2918".to_string()));
    }

    #[test]
    fn garbage_does_not_panic() {
        assert!(!disassemble(b"").error.is_empty());
        assert!(!disassemble(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0xFF, 0xFF, 9])
            .error
            .is_empty());
        let mut t = tiny_class();
        t.truncate(t.len() - 12);
        let _ = disassemble(&t);
        for cut in 8..t.len() {
            let _ = disassemble(&t[..cut]);
        }
    }

    #[test]
    fn descriptors() {
        let (a, r) = method_sig("(I[Ljava/lang/String;J)Z");
        assert_eq!(a, vec!["int", "String[]", "long"]);
        assert_eq!(r, "boolean");
        assert_eq!(
            mixin_targets_of("@Mixin({MinecraftClient.class, X.class})"),
            vec!["MinecraftClient", "X"]
        );
    }
}
