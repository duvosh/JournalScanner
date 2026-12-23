//! Şifrelenmiş string çözücü: küçük, güvenli x86-64 emülatörü.
//!
//! Hileler stringlerini (JNI adları, Minecraft sınıf adları, menü yazıları) derleme anında
//! şifreler ve çalışırken kod içinde çözer. Şifreleme şeması her hilede farklı olabilir
//! (tek bayt XOR, her bayta farklı anahtar, SSE pxor, ayrı çözücü fonksiyon ...). Burada
//! şemayı tahmin etmeye çalışmıyoruz: stringi kuran kodu SANAL olarak çalıştırıp (dosya asla
//! gerçekten çalıştırılmaz; yalnızca komutların etkisi hesaplanır) belleğe yazılan sonucu
//! okuyoruz. Böylece anahtar kodda sabit olduğu sürece hangi şema kullanılırsa kullanılsın
//! düz metin ortaya çıkar.
//!
//! Güvenlik: Hiçbir komut gerçek işlemcide çalıştırılmaz, dosya / ağ / sistem çağrısı
//! yapılmaz. Dış fonksiyon çağrıları "bilinmeyen sonuç" sayılır. Her deneme adım sınırlıdır.

use crate::pe::PeInfo;
use iced_x86::{ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, HashMap};

const STACK0: u64 = 0x7FF0_0000_0000;
const HEAP0: u64 = 0x6000_0000_0000;

#[derive(Clone, Copy, Default)]
struct Flags {
    zf: bool,
    cf: bool,
    sf: bool,
    of: bool,
}

struct Img<'a> {
    base: u64,
    data: &'a [u8],
}

impl Img<'_> {
    fn byte(&self, va: u64) -> Option<u8> {
        if va < self.base {
            return None;
        }
        let o = (va - self.base) as usize;
        self.data.get(o).copied()
    }
}

#[derive(Clone)]
struct Cpu {
    rv: [u64; 16],
    rk: [u8; 16],
    x: [Option<[u8; 16]>; 16],
    fl: Option<Flags>,
    mem: BTreeMap<u64, u8>,
    unknown: std::collections::HashSet<u64>,
    heap_next: u64,
}

fn gpr(r: Register) -> Option<(usize, u32, bool)> {
    // (indeks, bayt boyutu, yüksek 8 bit mi)
    match r {
        Register::AH => return Some((0, 1, true)),
        Register::CH => return Some((1, 1, true)),
        Register::DH => return Some((2, 1, true)),
        Register::BH => return Some((3, 1, true)),
        _ => {}
    }
    let f = r.full_register();
    let i = (f as u32).wrapping_sub(Register::RAX as u32);
    if i < 16 && r.is_gpr() {
        Some((i as usize, r.size() as u32, false))
    } else {
        None
    }
}

fn xmm(r: Register) -> Option<usize> {
    let i = (r as u32).wrapping_sub(Register::XMM0 as u32);
    if i < 16 {
        Some(i as usize)
    } else {
        None
    }
}

fn mask(sz: u32) -> u64 {
    if sz >= 8 {
        u64::MAX
    } else {
        (1u64 << (sz * 8)) - 1
    }
}

impl Cpu {
    fn new() -> Self {
        let mut c = Cpu {
            rv: [0; 16],
            rk: [0; 16],
            x: [None; 16],
            fl: None,
            mem: BTreeMap::new(),
            unknown: Default::default(),
            heap_next: HEAP0,
        };
        c.setf(4, Some(STACK0)); // rsp
        c.setf(5, Some(STACK0)); // rbp
        c
    }

    /// Tam 64 bit değer (hepsi biliniyorsa).
    fn getf(&self, i: usize) -> Option<u64> {
        if self.rk[i] == 0xFF {
            Some(self.rv[i])
        } else {
            None
        }
    }

    fn setf(&mut self, i: usize, v: Option<u64>) {
        match v {
            Some(n) => {
                self.rv[i] = n;
                self.rk[i] = 0xFF;
            }
            None => self.rk[i] = 0,
        }
    }

    fn get_reg(&self, r: Register) -> Option<u64> {
        let (i, sz, hi) = gpr(r)?;
        if hi {
            return if self.rk[i] & 2 != 0 {
                Some((self.rv[i] >> 8) & 0xFF)
            } else {
                None
            };
        }
        let need: u8 = if sz >= 8 { 0xFF } else { ((1u16 << sz) - 1) as u8 };
        if self.rk[i] & need != need {
            return None;
        }
        Some(self.rv[i] & mask(sz))
    }

    fn set_reg(&mut self, r: Register, v: Option<u64>) {
        let Some((i, sz, hi)) = gpr(r) else {
            if let Some(k) = xmm(r) {
                self.x[k] = None;
            }
            return;
        };
        if hi {
            match v {
                Some(n) => {
                    self.rv[i] = (self.rv[i] & !0xFF00) | ((n & 0xFF) << 8);
                    self.rk[i] |= 2;
                }
                None => self.rk[i] &= !2,
            }
            return;
        }
        match (sz, v) {
            (8, v) => self.setf(i, v),
            (4, Some(n)) => self.setf(i, Some(n & 0xFFFF_FFFF)),
            (4, None) => self.rk[i] = 0,
            (_, Some(n)) => {
                let m = mask(sz);
                self.rv[i] = (self.rv[i] & !m) | (n & m);
                self.rk[i] |= ((1u16 << sz) - 1) as u8;
            }
            (_, None) => self.rk[i] &= !(((1u16 << sz) - 1) as u8),
        }
    }

    fn rd(&self, img: &Img, va: u64, sz: usize) -> Option<u64> {
        let mut v = 0u64;
        for k in 0..sz.min(8) {
            let a = va.wrapping_add(k as u64);
            let b = if let Some(b) = self.mem.get(&a) {
                *b
            } else if self.unknown.contains(&a) {
                return None;
            } else {
                img.byte(a)?
            };
            v |= (b as u64) << (8 * k);
        }
        Some(v)
    }

    fn rd16(&self, img: &Img, va: u64) -> Option<[u8; 16]> {
        let mut o = [0u8; 16];
        for (k, ob) in o.iter_mut().enumerate() {
            let a = va.wrapping_add(k as u64);
            *ob = if let Some(b) = self.mem.get(&a) {
                *b
            } else if self.unknown.contains(&a) {
                return None;
            } else {
                img.byte(a)?
            };
        }
        Some(o)
    }

    fn wr(&mut self, va: u64, sz: usize, v: Option<u64>) {
        for k in 0..sz {
            let a = va.wrapping_add(k as u64);
            match v {
                Some(n) => {
                    let b = if k < 8 { (n >> (8 * k)) as u8 } else { 0 };
                    self.mem.insert(a, b);
                    self.unknown.remove(&a);
                }
                None => {
                    self.mem.remove(&a);
                    self.unknown.insert(a);
                }
            }
        }
    }

    fn wr16(&mut self, va: u64, v: Option<[u8; 16]>, n: usize) {
        for k in 0..n {
            let a = va.wrapping_add(k as u64);
            match v {
                Some(b) => {
                    self.mem.insert(a, b[k]);
                    self.unknown.remove(&a);
                }
                None => {
                    self.mem.remove(&a);
                    self.unknown.insert(a);
                }
            }
        }
    }

    fn addr(&self, ins: &Instruction) -> Option<u64> {
        if ins.is_ip_rel_memory_operand() {
            return Some(ins.ip_rel_memory_address());
        }
        let mut a = ins.memory_displacement64();
        let b = ins.memory_base();
        if b != Register::None {
            a = a.wrapping_add(self.get_reg(b)?);
        }
        let x = ins.memory_index();
        if x != Register::None {
            a = a.wrapping_add(self.get_reg(x)?.wrapping_mul(ins.memory_index_scale() as u64));
        }
        if ins.segment_prefix() == Register::GS || ins.segment_prefix() == Register::FS {
            return None;
        }
        Some(a)
    }

    fn fresh(&mut self) -> u64 {
        let p = self.heap_next;
        self.heap_next += 0x1_0000;
        p
    }

    fn cond(&self, cc: ConditionCode) -> Option<bool> {
        let f = self.fl?;
        Some(match cc {
            ConditionCode::o => f.of,
            ConditionCode::no => !f.of,
            ConditionCode::b => f.cf,
            ConditionCode::ae => !f.cf,
            ConditionCode::e => f.zf,
            ConditionCode::ne => !f.zf,
            ConditionCode::be => f.cf || f.zf,
            ConditionCode::a => !f.cf && !f.zf,
            ConditionCode::s => f.sf,
            ConditionCode::ns => !f.sf,
            ConditionCode::l => f.sf != f.of,
            ConditionCode::ge => f.sf == f.of,
            ConditionCode::le => f.zf || f.sf != f.of,
            ConditionCode::g => !f.zf && f.sf == f.of,
            _ => return None,
        })
    }
}

fn op_size(ins: &Instruction, i: u32) -> u32 {
    match ins.op_kind(i) {
        OpKind::Register => ins.op_register(i).size() as u32,
        OpKind::Memory => ins.memory_size().size() as u32,
        _ => 0,
    }
}

fn read_op(c: &Cpu, img: &Img, ins: &Instruction, i: u32, sz: u32) -> Option<u64> {
    match ins.op_kind(i) {
        OpKind::Register => c.get_reg(ins.op_register(i)),
        OpKind::Memory => {
            let a = c.addr(ins)?;
            c.rd(img, a, sz as usize)
        }
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(ins.immediate(i) & mask(sz.max(1))),
        _ => None,
    }
}

fn write_op(c: &mut Cpu, ins: &Instruction, i: u32, sz: u32, v: Option<u64>) {
    match ins.op_kind(i) {
        OpKind::Register => c.set_reg(ins.op_register(i), v),
        OpKind::Memory => {
            if let Some(a) = c.addr(ins) {
                c.wr(a, sz as usize, v);
            }
        }
        _ => {}
    }
}

fn read_x(c: &Cpu, img: &Img, ins: &Instruction, i: u32) -> Option<[u8; 16]> {
    match ins.op_kind(i) {
        OpKind::Register => {
            let k = xmm(ins.op_register(i))?;
            c.x[k]
        }
        OpKind::Memory => {
            let a = c.addr(ins)?;
            let n = ins.memory_size().size();
            if n >= 16 {
                c.rd16(img, a)
            } else {
                let v = c.rd(img, a, n)?;
                let mut o = [0u8; 16];
                o[..8].copy_from_slice(&v.to_le_bytes());
                Some(o)
            }
        }
        _ => None,
    }
}

fn arith_flags(op: Mnemonic, a: u64, b: u64, res: u64, sz: u32) -> Flags {
    let bits = sz * 8;
    let m = mask(sz);
    let (a, b, res) = (a & m, b & m, res & m);
    let top = |v: u64| (v >> (bits - 1)) & 1 == 1;
    match op {
        Mnemonic::Sub | Mnemonic::Cmp => Flags {
            zf: res == 0,
            cf: a < b,
            sf: top(res),
            of: top((a ^ b) & (a ^ res)),
        },
        Mnemonic::Add => Flags {
            zf: res == 0,
            cf: res < a,
            sf: top(res),
            of: top(!(a ^ b) & (a ^ res)),
        },
        _ => Flags {
            zf: res == 0,
            cf: false,
            sf: top(res),
            of: false,
        },
    }
}

enum Step {
    Next(u64),
    Call(u64, u64),
    Ret,
    Stop,
}

/// Dış / yürütülmeyen çağrının etkisi: geçici yazmaçlar bozulur, rax yeni bir bellek alanı.
fn opaque_call(c: &mut Cpu) {
    for k in [1usize, 2, 8, 9, 10, 11] {
        c.setf(k, None);
    }
    for k in 0..6 {
        c.x[k] = None;
    }
    let p = c.fresh();
    c.setf(0, Some(p));
    c.fl = None;
}

/// Bir komutu sanal olarak yürütür.
fn step(c: &mut Cpu, img: &Img, ins: &Instruction) -> Step {
    let next = ins.next_ip();
    let mn = ins.mnemonic();
    match ins.flow_control() {
        FlowControl::Return => return Step::Ret,
        FlowControl::Call | FlowControl::IndirectCall => {
            if ins.op_kind(0) == OpKind::NearBranch64 {
                return Step::Call(ins.near_branch64(), next);
            }
            opaque_call(c);
            return Step::Next(next);
        }
        FlowControl::UnconditionalBranch => {
            if ins.op_kind(0) == OpKind::NearBranch64 {
                return Step::Next(ins.near_branch64());
            }
            return Step::Stop;
        }
        FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => return Step::Stop,
        FlowControl::ConditionalBranch => {
            if ins.op_kind(0) != OpKind::NearBranch64 {
                return Step::Next(next);
            }
            let taken = match mn {
                Mnemonic::Jrcxz => c.getf(1).map(|v| v == 0),
                Mnemonic::Jecxz => c.getf(1).map(|v| v & 0xFFFF_FFFF == 0),
                Mnemonic::Loop => {
                    let v = c.getf(1).map(|v| v.wrapping_sub(1));
                    c.setf(1, v);
                    v.map(|v| v != 0)
                }
                _ => c.cond(ins.condition_code()),
            };
            return Step::Next(if taken == Some(true) { ins.near_branch64() } else { next });
        }
        _ => {}
    }

    let sz0 = op_size(ins, 0);
    match mn {
        Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Prefetchnta | Mnemonic::Prefetcht0 => {}
        Mnemonic::Mov => {
            let v = read_op(c, img, ins, 1, sz0);
            write_op(c, ins, 0, sz0, v);
        }
        Mnemonic::Movzx => {
            let s1 = op_size(ins, 1);
            let v = read_op(c, img, ins, 1, s1);
            write_op(c, ins, 0, sz0, v);
        }
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            let s1 = op_size(ins, 1);
            let v = read_op(c, img, ins, 1, s1).map(|v| {
                let sh = 64 - s1 * 8;
                (((v << sh) as i64) >> sh) as u64
            });
            write_op(c, ins, 0, sz0, v.map(|v| v & mask(sz0)));
        }
        Mnemonic::Lea => {
            let v = c.addr(ins);
            write_op(c, ins, 0, sz0, v.map(|v| v & mask(sz0)));
        }
        Mnemonic::Xchg => {
            let a = read_op(c, img, ins, 0, sz0);
            let b = read_op(c, img, ins, 1, sz0);
            write_op(c, ins, 0, sz0, b);
            write_op(c, ins, 1, sz0, a);
        }
        Mnemonic::Push => {
            let s = if sz0 == 0 { 8 } else { sz0.max(8) };
            let v = read_op(c, img, ins, 0, s);
            if let Some(rsp) = c.getf(4) {
                let n = rsp.wrapping_sub(8);
                c.setf(4, Some(n));
                c.wr(n, 8, v);
            }
        }
        Mnemonic::Pop => {
            if let Some(rsp) = c.getf(4) {
                let v = c.rd(img, rsp, 8);
                c.setf(4, Some(rsp + 8));
                write_op(c, ins, 0, sz0, v);
            }
        }
        Mnemonic::Xor
        | Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Cmp
        | Mnemonic::Test => {
            // xor r, r -> 0 (bilinmeyen yazmaç olsa da)
            if mn == Mnemonic::Xor
                && ins.op_kind(0) == OpKind::Register
                && ins.op_kind(1) == OpKind::Register
                && ins.op_register(0) == ins.op_register(1)
            {
                write_op(c, ins, 0, sz0, Some(0));
                c.fl = Some(Flags {
                    zf: true,
                    ..Default::default()
                });
                return Step::Next(next);
            }
            let a = read_op(c, img, ins, 0, sz0);
            let b = read_op(c, img, ins, 1, sz0);
            let res = match (a, b) {
                (Some(a), Some(b)) => Some(
                    match mn {
                        Mnemonic::Xor => a ^ b,
                        Mnemonic::Add => a.wrapping_add(b),
                        Mnemonic::Sub | Mnemonic::Cmp => a.wrapping_sub(b),
                        Mnemonic::And | Mnemonic::Test => a & b,
                        _ => a | b,
                    } & mask(sz0),
                ),
                _ => None,
            };
            c.fl = match (a, b, res) {
                (Some(a), Some(b), Some(r)) => Some(arith_flags(mn, a, b, r, sz0)),
                _ => None,
            };
            if mn != Mnemonic::Cmp && mn != Mnemonic::Test {
                write_op(c, ins, 0, sz0, res);
            }
        }
        Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Not | Mnemonic::Neg => {
            let a = read_op(c, img, ins, 0, sz0);
            let res = a.map(|a| {
                (match mn {
                    Mnemonic::Inc => a.wrapping_add(1),
                    Mnemonic::Dec => a.wrapping_sub(1),
                    Mnemonic::Not => !a,
                    _ => a.wrapping_neg(),
                }) & mask(sz0)
            });
            if mn != Mnemonic::Not {
                c.fl = match (a, res) {
                    (Some(a), Some(r)) => {
                        let op = if mn == Mnemonic::Inc {
                            Mnemonic::Add
                        } else {
                            Mnemonic::Sub
                        };
                        let mut f = arith_flags(op, a, 1, r, sz0);
                        if let Some(o) = c.fl {
                            f.cf = o.cf;
                        }
                        Some(f)
                    }
                    _ => None,
                };
            }
            write_op(c, ins, 0, sz0, res);
        }
        Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror => {
            let a = read_op(c, img, ins, 0, sz0);
            let n = if ins.op_count() > 1 {
                read_op(c, img, ins, 1, 1)
            } else {
                Some(1)
            };
            let bits = sz0 * 8;
            let res = match (a, n) {
                (Some(a), Some(n)) => {
                    let n = (n as u32) & if sz0 == 8 { 63 } else { 31 };
                    let m = mask(sz0);
                    Some(
                        (match mn {
                            Mnemonic::Shl => a.checked_shl(n).unwrap_or(0),
                            Mnemonic::Shr => (a & m).checked_shr(n).unwrap_or(0),
                            Mnemonic::Sar => {
                                let sh = 64 - bits;
                                ((((a << sh) as i64) >> sh) >> n.min(63)) as u64
                            }
                            Mnemonic::Rol => {
                                let n = n % bits;
                                if n == 0 {
                                    a
                                } else {
                                    ((a << n) | ((a & m) >> (bits - n))) & m
                                }
                            }
                            _ => {
                                let n = n % bits;
                                if n == 0 {
                                    a
                                } else {
                                    (((a & m) >> n) | (a << (bits - n))) & m
                                }
                            }
                        }) & m,
                    )
                }
                _ => None,
            };
            c.fl = res.map(|r| Flags {
                zf: r == 0,
                sf: (r >> (bits - 1)) & 1 == 1,
                ..Default::default()
            });
            write_op(c, ins, 0, sz0, res);
        }
        Mnemonic::Imul if ins.op_count() >= 2 => {
            let (a, b) = if ins.op_count() == 3 {
                (read_op(c, img, ins, 1, sz0), read_op(c, img, ins, 2, sz0))
            } else {
                (read_op(c, img, ins, 0, sz0), read_op(c, img, ins, 1, sz0))
            };
            let res = match (a, b) {
                (Some(a), Some(b)) => Some(a.wrapping_mul(b) & mask(sz0)),
                _ => None,
            };
            c.fl = None;
            write_op(c, ins, 0, sz0, res);
        }
        Mnemonic::Cmovo
        | Mnemonic::Cmovno
        | Mnemonic::Cmovb
        | Mnemonic::Cmovae
        | Mnemonic::Cmove
        | Mnemonic::Cmovne
        | Mnemonic::Cmovbe
        | Mnemonic::Cmova
        | Mnemonic::Cmovs
        | Mnemonic::Cmovns
        | Mnemonic::Cmovl
        | Mnemonic::Cmovge
        | Mnemonic::Cmovle
        | Mnemonic::Cmovg => match c.cond(ins.condition_code()) {
            Some(true) => {
                let v = read_op(c, img, ins, 1, sz0);
                write_op(c, ins, 0, sz0, v);
            }
            Some(false) => {
                if sz0 == 4 {
                    let v = read_op(c, img, ins, 0, 4);
                    write_op(c, ins, 0, 4, v);
                }
            }
            None => write_op(c, ins, 0, sz0, None),
        },
        Mnemonic::Sete
        | Mnemonic::Setne
        | Mnemonic::Setb
        | Mnemonic::Setae
        | Mnemonic::Seta
        | Mnemonic::Setbe
        | Mnemonic::Setl
        | Mnemonic::Setge
        | Mnemonic::Setg
        | Mnemonic::Setle
        | Mnemonic::Sets
        | Mnemonic::Setns => {
            let v = c.cond(ins.condition_code()).map(|b| b as u64);
            write_op(c, ins, 0, 1, v);
        }
        Mnemonic::Movdqa
        | Mnemonic::Movdqu
        | Mnemonic::Movaps
        | Mnemonic::Movups
        | Mnemonic::Movapd
        | Mnemonic::Movupd
        | Mnemonic::Lddqu
        | Mnemonic::Vmovdqa
        | Mnemonic::Vmovdqu
        | Mnemonic::Vmovaps
        | Mnemonic::Vmovups => {
            let v = if ins.op_kind(1) == OpKind::Register && xmm(ins.op_register(1)).is_none() {
                None
            } else {
                read_x(c, img, ins, 1)
            };
            match ins.op_kind(0) {
                OpKind::Register => {
                    if let Some(k) = xmm(ins.op_register(0)) {
                        c.x[k] = v;
                    }
                }
                OpKind::Memory => {
                    if let Some(a) = c.addr(ins) {
                        let n = ins.memory_size().size().min(16);
                        c.wr16(a, v, n);
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Movq | Mnemonic::Movd | Mnemonic::Movsd | Mnemonic::Movss | Mnemonic::Movlpd | Mnemonic::Movlps => {
            let n = match mn {
                Mnemonic::Movd | Mnemonic::Movss => 4usize,
                _ => 8,
            };
            // kaynak
            let src: Option<u64> = match ins.op_kind(1) {
                OpKind::Register => {
                    let r = ins.op_register(1);
                    if let Some(k) = xmm(r) {
                        c.x[k].map(|x| u64::from_le_bytes(x[..8].try_into().unwrap_or([0; 8])))
                    } else {
                        c.get_reg(r)
                    }
                }
                OpKind::Memory => c.addr(ins).and_then(|a| c.rd(img, a, n)),
                _ => None,
            }
            .map(|v| v & mask(n as u32));
            match ins.op_kind(0) {
                OpKind::Register => {
                    let r = ins.op_register(0);
                    if let Some(k) = xmm(r) {
                        let mem_src = ins.op_kind(1) == OpKind::Memory;
                        let keep_hi = !mem_src && matches!(mn, Mnemonic::Movsd | Mnemonic::Movss);
                        c.x[k] = match (src, keep_hi, c.x[k]) {
                            (Some(v), false, _) => {
                                let mut o = [0u8; 16];
                                o[..8].copy_from_slice(&v.to_le_bytes());
                                Some(o)
                            }
                            (Some(v), true, Some(mut o)) => {
                                o[..n].copy_from_slice(&v.to_le_bytes()[..n]);
                                Some(o)
                            }
                            _ => None,
                        };
                    } else {
                        c.set_reg(r, src);
                    }
                }
                OpKind::Memory => {
                    if let Some(a) = c.addr(ins) {
                        c.wr(a, n, src);
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Pxor
        | Mnemonic::Xorps
        | Mnemonic::Xorpd
        | Mnemonic::Paddb
        | Mnemonic::Psubb
        | Mnemonic::Vpxor
        | Mnemonic::Vxorps => {
            let (d, s1, s2) = if ins.op_count() == 3 { (0, 1, 2) } else { (0, 0, 1) };
            let Some(k) = (if ins.op_kind(d) == OpKind::Register {
                xmm(ins.op_register(d))
            } else {
                None
            }) else {
                return Step::Next(next);
            };
            if ins.op_count() == 2
                && ins.op_kind(1) == OpKind::Register
                && ins.op_register(1) == ins.op_register(0)
                && matches!(mn, Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Psubb)
            {
                c.x[k] = Some([0u8; 16]);
                return Step::Next(next);
            }
            let a = read_x(c, img, ins, s1);
            let b = read_x(c, img, ins, s2);
            c.x[k] = match (a, b) {
                (Some(a), Some(b)) => {
                    let mut o = [0u8; 16];
                    for i in 0..16 {
                        o[i] = match mn {
                            Mnemonic::Paddb => a[i].wrapping_add(b[i]),
                            Mnemonic::Psubb => a[i].wrapping_sub(b[i]),
                            _ => a[i] ^ b[i],
                        };
                    }
                    Some(o)
                }
                _ => None,
            };
        }
        Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwd => {
            let v = c.getf(0).map(|a| {
                let neg = match mn {
                    Mnemonic::Cqo => (a as i64) < 0,
                    Mnemonic::Cdq => (a as u32 as i32) < 0,
                    _ => (a as u16 as i16) < 0,
                };
                if neg {
                    mask(match mn {
                        Mnemonic::Cqo => 8,
                        Mnemonic::Cdq => 4,
                        _ => 2,
                    })
                } else {
                    0
                }
            });
            c.setf(2, v);
        }
        Mnemonic::Cdqe => {
            c.setf(0, c.getf(0).map(|a| a as u32 as i32 as i64 as u64));
        }
        _ => {
            // Bilinmeyen komut: yazdığı hedef ve bayraklar bilinmez olur.
            if ins.op_count() > 0 {
                match ins.op_kind(0) {
                    OpKind::Register => c.set_reg(ins.op_register(0), None),
                    OpKind::Memory => {
                        if let Some(a) = c.addr(ins) {
                            let n = ins.memory_size().size().clamp(1, 64);
                            c.wr(a, n, None);
                        }
                    }
                    _ => {}
                }
            }
            if matches!(
                mn,
                Mnemonic::Mul | Mnemonic::Div | Mnemonic::Idiv | Mnemonic::Imul | Mnemonic::Cpuid | Mnemonic::Rdtsc
            ) {
                c.setf(0, None);
                c.setf(2, None);
                c.setf(1, if mn == Mnemonic::Cpuid { None } else { c.getf(1) });
                c.setf(3, if mn == Mnemonic::Cpuid { None } else { c.getf(3) });
            }
            if matches!(
                mn,
                Mnemonic::Stosb
                    | Mnemonic::Stosw
                    | Mnemonic::Stosd
                    | Mnemonic::Stosq
                    | Mnemonic::Movsb
                    | Mnemonic::Movsw
                    | Mnemonic::Movsq
            ) {
                c.setf(7, None);
                c.setf(6, None);
                c.setf(1, None);
            }
            c.fl = None;
        }
    }
    Step::Next(next)
}

fn printable(b: u8) -> bool {
    (0x20..0x7F).contains(&b)
}

fn plausible(s: &[u8]) -> bool {
    if s.len() < 5 {
        return false;
    }
    let good = s
        .iter()
        .filter(|&&c| c.is_ascii_alphanumeric() || b"/_.;()$-<> :,[]".contains(&c))
        .count();
    let letters = s.iter().filter(|c| c.is_ascii_alphabetic()).count();
    if good * 10 < s.len() * 9 || letters * 2 < s.len() {
        return false;
    }
    // Rastgele bayt değil, kelime / tanımlayıcı gibi görünmeli.
    let structured =
        s.iter().any(|c| b"/_.;(".contains(c)) && s.iter().filter(|c| c.is_ascii_alphanumeric()).count() >= 4;
    let mut run = 0;
    let mut wordy = false;
    for &c in s {
        if c.is_ascii_lowercase() {
            run += 1;
            if run >= 4 {
                wordy = true;
                break;
            }
        } else {
            run = 0;
        }
    }
    structured || wordy
}

/// Bir çalıştırmanın yazdığı bellekten okunabilir stringleri çıkarır.
fn harvest(mem: &BTreeMap<u64, u8>, out: &mut Vec<Vec<u8>>) {
    let mut cur: Vec<u8> = Vec::new();
    let mut last: Option<u64> = None;
    let flush = |cur: &mut Vec<u8>, out: &mut Vec<Vec<u8>>| {
        // ASCII
        let mut run: Vec<u8> = Vec::new();
        for &b in cur.iter().chain(std::iter::once(&0u8)) {
            if printable(b) {
                run.push(b);
            } else {
                if plausible(&run) {
                    out.push(run.clone());
                }
                run.clear();
            }
        }
        // UTF-16LE
        let mut i = 0;
        let mut w: Vec<u8> = Vec::new();
        while i + 1 < cur.len() {
            if printable(cur[i]) && cur[i + 1] == 0 {
                w.push(cur[i]);
                i += 2;
                continue;
            }
            if plausible(&w) {
                out.push(w.clone());
            }
            w.clear();
            i += 1;
        }
        if plausible(&w) {
            out.push(w.clone());
        }
        cur.clear();
    };
    for (&a, &b) in mem {
        if last.is_some_and(|l| a != l + 1) {
            flush(&mut cur, out);
        }
        cur.push(b);
        last = Some(a);
    }
    flush(&mut cur, out);
}

pub struct EmuStats {
    pub seeds: usize,
    pub steps: u64,
}

/// Tohumlar: yığına sabit veri yazan küme ya da bellekte yerinde XOR/ADD/SUB çözme. Komutlar sırayla verilir.
#[derive(Default)]
struct SeedScan {
    seeds: Vec<(usize, usize)>,               // (ilk, son) komut indeksi
    cur: Option<(usize, usize, usize, bool)>, // ilk, son, sabit bayt, xmm/çözme
    prev_imm64: bool,
}

impl SeedScan {
    fn feed(&mut self, k: usize, i: &Instruction) {
        let prev_imm64 = std::mem::replace(&mut self.prev_imm64, i.op_kind(1) == OpKind::Immediate64);
        if i.op_count() < 2 || i.op_kind(0) != OpKind::Memory {
            return;
        }
        let mut bytes = 0usize;
        let mut strong = false;
        let src = i.op_kind(1);
        if matches!(i.memory_base(), Register::RSP | Register::RBP) && i.memory_index() == Register::None {
            match src {
                OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate8to32
                | OpKind::Immediate32to64
                | OpKind::Immediate8to64 => {
                    if i.mnemonic() == Mnemonic::Mov && i.immediate(1) != 0 {
                        bytes = i.memory_size().size();
                    }
                    if matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Add | Mnemonic::Sub) {
                        strong = true;
                        bytes = 1;
                    }
                }
                OpKind::Register => {
                    let r = i.op_register(1);
                    if xmm(r).is_some() && i.memory_size().size() >= 8 {
                        bytes = 8;
                        strong = true;
                    } else if r.size() == 8 && i.mnemonic() == Mnemonic::Mov && prev_imm64 {
                        // movabs reg, imm64 hemen önce
                        bytes = 8;
                    }
                }
                _ => {}
            }
        } else if matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Add | Mnemonic::Sub)
            && i.memory_size().size() == 1
            && (src == OpKind::Immediate8 || src == OpKind::Register)
        {
            // yerinde bayt çözme (döngü)
            bytes = 1;
            strong = true;
        }
        if bytes > 0 {
            self.cur = match self.cur {
                Some((f, l, b, s)) if k <= l + 14 => Some((f, k, b + bytes, s || strong)),
                c => {
                    self.close(c);
                    Some((k, k, bytes, strong))
                }
            };
        }
    }

    fn close(&mut self, c: Option<(usize, usize, usize, bool)>) {
        if let Some((f, l, b, s)) = c {
            if b >= 10 || s {
                self.seeds.push((f, l));
            }
        }
    }

    fn finish(mut self) -> Vec<(usize, usize)> {
        let c = self.cur.take();
        self.close(c);
        self.seeds
    }
}

/// Dosyadaki kodu tarar, string kuran / çözen bölümleri sanal olarak yürütür ve çözülen
/// metinleri `emit`e verir (metin, kodun RVA'sı).
pub fn decrypt_strings(d: &[u8], pe: &PeInfo, budget: u64, emit: &mut dyn FnMut(&[u8], u32)) -> EmuStats {
    let mut st = EmuStats { seeds: 0, steps: 0 };
    if !pe.valid || !pe.is64 || pe.size_of_image == 0 || pe.size_of_image > (96 << 20) {
        return st;
    }
    // Belleğe yerleşmiş görüntü
    let mapped: Vec<u8>;
    let image: &[u8] = if pe.mem_layout {
        d
    } else {
        let mut m = vec![0u8; pe.size_of_image as usize];
        let h = (pe.size_of_headers as usize).min(d.len()).min(m.len());
        m[..h].copy_from_slice(&d[..h]);
        for s in &pe.secs {
            let ro = s.raw_ptr as usize;
            let rs = (s.raw_size as usize).min(s.vsize.max(s.raw_size) as usize);
            let va = s.rva as usize;
            if ro >= d.len() || va >= m.len() {
                continue;
            }
            let n = rs.min(d.len() - ro).min(m.len() - va);
            m[va..va + n].copy_from_slice(&d[ro..ro + n]);
        }
        mapped = m;
        &mapped
    };
    let img = Img {
        base: pe.image_base,
        data: image,
    };
    // Kod bölümlerini çöz
    let mut code_ranges: Vec<(u64, u64)> = Vec::new();
    // Komutların kendisi saklanmaz (büyük programlarda yüzlerce MB tutar): yalnızca başlangıç adresleri (RVA)
    // tutulur, komut gerektiğinde aynı bayttan yeniden çözülür.
    let mut starts: Vec<u32> = Vec::new();
    let mut scan = SeedScan::default();
    for s in &pe.secs {
        if s.chars & 0x2000_0000 == 0 {
            continue;
        }
        let va = s.rva as usize;
        let len = (s.vsize.max(s.raw_size) as usize).min(image.len().saturating_sub(va));
        if len < 16 || len > (40 << 20) {
            continue;
        }
        let ip0 = pe.image_base + va as u64;
        code_ranges.push((ip0, ip0 + len as u64));
        let mut dec = Decoder::with_ip(64, &image[va..va + len], ip0, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        while dec.can_decode() {
            dec.decode_out(&mut ins);
            scan.feed(starts.len(), &ins);
            starts.push((ins.ip() - pe.image_base) as u32);
            if starts.len() > 12_000_000 {
                break;
            }
        }
    }
    if starts.is_empty() {
        return st;
    }
    // Bölümler üst üste binmiyorsa adresler artandır ve ikili arama yeter; bozuk dosyada tabloya düşülür.
    let table: Option<HashMap<u32, u32>> =
        (!starts.is_sorted_by(|a, b| a < b)).then(|| starts.iter().enumerate().map(|(k, &r)| (r, k as u32)).collect());
    // `near`: bir önceki komutun sırası; akış çoğunlukla bir sonrakine geçer.
    let find = |ip: u64, near: usize| -> Option<usize> {
        let r = u32::try_from(ip.checked_sub(pe.image_base)?).ok()?;
        if let Some(t) = &table {
            return t.get(&r).map(|&k| k as usize);
        }
        if starts.get(near + 1) == Some(&r) {
            return Some(near + 1);
        }
        starts.binary_search(&r).ok()
    };
    let decode = |k: usize| -> Instruction {
        let ip = pe.image_base + starts[k] as u64;
        // Üst üste binen bölümlerde komut, sırasının ait olduğu bölümün baytlarıyla çözülmüştü; son bölüm kazanır.
        let end = code_ranges
            .iter()
            .rev()
            .find(|&&(s, e)| ip >= s && ip < e)
            .map_or(ip, |r| r.1);
        let (a, b) = ((ip - pe.image_base) as usize, (end - pe.image_base) as usize);
        Decoder::with_ip(64, &image[a..b], ip, DecoderOptions::NONE).decode()
    };
    let in_code = |a: u64| code_ranges.iter().any(|&(s, e)| a >= s && a < e);

    let seeds = scan.finish();
    st.seeds = seeds.len();

    let mut seen: std::collections::HashSet<Vec<u8>> = Default::default();
    for (f, l) in seeds {
        if st.steps >= budget {
            break;
        }
        // Başlangıç: kümeden en fazla 12 komut geri, fonksiyon sınırını geçmeden.
        let mut s = f;
        let mut back = 0;
        while s > 0 && back < 12 {
            let p = decode(s - 1);
            if matches!(
                p.flow_control(),
                FlowControl::Return | FlowControl::Interrupt | FlowControl::UnconditionalBranch
            ) {
                break;
            }
            s -= 1;
            back += 1;
        }
        let mut c = Cpu::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        let mut ip = pe.image_base + starts[s] as u64;
        let mut near = s;
        // çağrı çerçeveleri: (giriş anındaki durum, dönüş adresi, girişteki adım)
        let mut frames: Vec<(Cpu, u64, u64)> = Vec::new();
        let mut n0 = 0usize; // derinlik-0 komut sayısı
        let limit0 = (l - s) + 90;
        let mut steps = 0u64;
        while steps < 6000 {
            // Çok uzun süren çağrı (bellek ayırıcı, büyük fonksiyon): geri sar, dış çağrı say.
            if let Some((_, _, e)) = frames.last() {
                if steps - *e > 700 {
                    let (snap, ret, _) = frames.pop().unwrap_or_else(|| unreachable!());
                    c = snap;
                    opaque_call(&mut c);
                    ip = ret;
                    continue;
                }
            }
            let Some(k) = find(ip, near) else {
                if let Some((snap, ret, _)) = frames.pop() {
                    c = snap;
                    opaque_call(&mut c);
                    ip = ret;
                    continue;
                }
                break;
            };
            near = k;
            let ins = decode(k);
            steps += 1;
            if frames.is_empty() {
                n0 += 1;
                if n0 > limit0 {
                    break;
                }
            }
            match step(&mut c, &img, &ins) {
                Step::Next(n) => ip = n,
                Step::Call(t, ret) => {
                    if frames.len() < 2 && in_code(t) {
                        frames.push((c.clone(), ret, steps));
                        if let Some(rsp) = c.getf(4) {
                            let n = rsp.wrapping_sub(8);
                            c.setf(4, Some(n));
                            c.wr(n, 8, Some(ret));
                        }
                        ip = t;
                    } else {
                        opaque_call(&mut c);
                        ip = ret;
                    }
                }
                Step::Ret => {
                    let Some((_, ret, _)) = frames.pop() else { break };
                    if let Some(rsp) = c.getf(4) {
                        c.setf(4, Some(rsp.wrapping_add(8)));
                    }
                    ip = ret;
                    // Çözücüden dönüldü: sonuç sonradan silinebilir (string yıkıcısı), şimdi oku.
                    if frames.is_empty() {
                        harvest(&c.mem, &mut got);
                    }
                }
                Step::Stop => {
                    if let Some((snap, ret, _)) = frames.pop() {
                        c = snap;
                        opaque_call(&mut c);
                        ip = ret;
                        continue;
                    }
                    break;
                }
            }
        }
        st.steps += steps;
        harvest(&c.mem, &mut got);
        let rva = starts[f];
        for g in got {
            if seen.insert(g.clone()) {
                emit(&g, rva);
            }
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Elle kurulmuş küçük bir kod parçası: yığına 6 şifreli bayt yazar, sonra her
    /// bayta i'ye göre değişen bir anahtarla XOR uygular (döngü ile).
    #[test]
    fn decrypts_loop_xor_on_stack() {
        // düz metin "jvm.dll\0" anahtar k_i = 0x5A + 3*i
        let pt = b"jvm.dll\0";
        let ct: Vec<u8> = pt
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ (0x5Au8.wrapping_add(3 * i as u8)))
            .collect();
        let mut code: Vec<u8> = Vec::new();
        // mov dword [rsp+0x20], imm32
        code.extend_from_slice(&[0xC7, 0x44, 0x24, 0x20]);
        code.extend_from_slice(&ct[..4]);
        // mov dword [rsp+0x24], imm32
        code.extend_from_slice(&[0xC7, 0x44, 0x24, 0x24]);
        code.extend_from_slice(&ct[4..8]);
        // xor ecx, ecx ; mov dl, 0x5A
        code.extend_from_slice(&[0x31, 0xC9, 0xB2, 0x5A]);
        // loop: xor [rsp+rcx+0x20], dl ; add dl, 3 ; inc ecx ; cmp ecx, 6 ; jb loop
        let lp = code.len();
        code.extend_from_slice(&[0x30, 0x54, 0x0C, 0x20, 0x80, 0xC2, 0x03, 0xFF, 0xC1, 0x83, 0xF9, 0x08]);
        let rel = (lp as i64 - (code.len() as i64 + 2)) as i8;
        code.extend_from_slice(&[0x72, rel as u8, 0xC3]);
        let base = 0x1_8000_0000u64;
        let mut img = vec![0u8; 0x2000];
        img[0x1000..0x1000 + code.len()].copy_from_slice(&code);
        let pe = PeInfo {
            valid: true,
            is64: true,
            mem_layout: true,
            image_base: base,
            size_of_image: 0x2000,
            secs: vec![crate::pe::PeSec {
                rva: 0x1000,
                vsize: 0x1000,
                raw_ptr: 0x1000,
                raw_size: 0x1000,
                chars: 0x6000_0020,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut found: Vec<String> = Vec::new();
        decrypt_strings(&img, &pe, 100_000, &mut |s, _| {
            found.push(String::from_utf8_lossy(s).into_owned())
        });
        assert!(found.iter().any(|s| s == "jvm.dll"), "{:?}", found);
    }
}
