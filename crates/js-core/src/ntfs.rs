//! Ham NTFS okuyucu (yalnızca OKUMA).
//!
//! Birim doğrudan okunur (\\.\C:, yönetici gerekir); dosya sistemi API'si atlanır:
//!   - $MFT kayıtları: silinmiş dosya kayıtları, $STANDARD_INFORMATION / $FILE_NAME zamanları,
//!   - silinmiş dosyanın kümeleri $Bitmap'e göre hâlâ BOŞSA içerik kurtarılır (üzerine yazılmışsa
//!     kurtarılmaz: yanlış içerik riski yok),
//!   - kilitli dosyalar (Amcache.hve, WMI deposu) okunur,
//!   - gizlenmiş dosyalar: MFT'de kullanımda olup Windows API'sinin göstermediği dosyalar.
//!
//! Hiçbir şey yazılmaz; birim yalnızca okuma için açılır.

use crate::util::*;
use std::collections::HashMap;

pub const ROOT_REC: u64 = 5;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Times {
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum Data {
    #[default]
    None,
    Resident(Vec<u8>),
    /// (LCN; -1 = seyrek, küme sayısı), gerçek boyut
    Runs(Vec<(i64, u64)>, u64),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Rec {
    pub num: u64,
    pub seq: u16,
    pub in_use: bool,
    pub is_dir: bool,
    pub base: u64,
    pub parent: u64,
    pub parent_seq: u16,
    pub name: String,
    pub si: Times,
    pub fname: Times,
    pub data: Data,
    pub size: u64,
    pub attr_list: Vec<(u32, u64)>,
    /// Adlandırılmış veri akışları (ADS): `dosya:akış`.
    pub streams: Vec<Stream>,
    /// $REPARSE_POINT etiketi (0 = yok). WOF sıkıştırması: 0x8000_0017.
    pub reparse_tag: u32,
    /// Windows dosya öznitelikleri ($STANDARD_INFORMATION).
    pub attrs: u32,
    /// Dosyanın öteki adları (sabit bağlantılar): (üst kayıt, üst sıra no, ad).
    pub links: Vec<(u64, u16, String)>,
    /// Bu kayıtta yalnızca kısa (8.3) ad var; uzun ad uzantı kaydındadır.
    pub short_name: bool,
}

/// Adlandırılmış $DATA akışı.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stream {
    pub name: String,
    pub data: Data,
    pub size: u64,
}

/// Windows Overlay Filter (CompactOS / "compact /exe") yeniden ayrıştırma etiketi.
pub const REPARSE_WOF: u32 = 0x8000_0017;

fn attr_name(a: &[u8]) -> String {
    let n = a[9] as usize;
    let o = u16::from_le_bytes([a[10], a[11]]) as usize;
    match a.get(o..o + n * 2) {
        Some(b) => {
            let w: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&w)
        }
        None => String::new(),
    }
}

/// Kayıt sonu düzeltmesi (update sequence array).
pub fn apply_fixups(r: &mut [u8], bps: usize) -> bool {
    if r.len() < 48 || &r[0..4] != b"FILE" {
        return false;
    }
    let uo = u16::from_le_bytes([r[4], r[5]]) as usize;
    let uc = u16::from_le_bytes([r[6], r[7]]) as usize;
    if uc < 2 || uo + uc * 2 > r.len() || bps < 512 {
        return false;
    }
    let usn = [r[uo], r[uo + 1]];
    for i in 1..uc {
        let end = i * bps;
        if end > r.len() {
            break;
        }
        if r[end - 2..end] != usn {
            return false;
        }
        r[end - 2] = r[uo + i * 2];
        r[end - 1] = r[uo + i * 2 + 1];
    }
    true
}

/// Çalıştırma listesi (data runs) çözümü.
pub fn decode_runs(b: &[u8]) -> Vec<(i64, u64)> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut lcn: i64 = 0;
    while i < b.len() && b[i] != 0 && out.len() < 100_000 {
        let h = b[i];
        let ln = (h & 0x0F) as usize;
        let on = (h >> 4) as usize;
        i += 1;
        if ln == 0 || ln > 8 || on > 8 || i + ln + on > b.len() {
            break;
        }
        let mut len: u64 = 0;
        for k in 0..ln {
            len |= (b[i + k] as u64) << (8 * k);
        }
        i += ln;
        if on == 0 {
            out.push((-1, len));
            continue;
        }
        let mut off: i64 = 0;
        for k in 0..on {
            off |= (b[i + k] as i64) << (8 * k);
        }
        if b[i + on - 1] & 0x80 != 0 {
            off -= 1i64 << (8 * on);
        }
        i += on;
        lcn += off;
        out.push((lcn, len));
    }
    out
}

fn times_at(v: &[u8], o: usize) -> Times {
    let g = |k: usize| v.get(o + k..o + k + 8).map(rd64).unwrap_or(0);
    Times {
        created: g(0),
        modified: g(8),
        mft_modified: g(16),
        accessed: g(24),
    }
}

/// Düzeltilmiş bir MFT kaydını ayrıştırır.
pub fn parse_record(r: &[u8], num: u64) -> Option<Rec> {
    if r.len() < 48 || &r[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([r[22], r[23]]);
    let mut rec = Rec {
        num,
        seq: u16::from_le_bytes([r[16], r[17]]),
        in_use: flags & 1 != 0,
        is_dir: flags & 2 != 0,
        base: rd64(&r[32..]) & 0xFFFF_FFFF_FFFF,
        ..Default::default()
    };
    let mut off = u16::from_le_bytes([r[20], r[21]]) as usize;
    let used = (rd32(&r[24..]) as usize).min(r.len());
    let mut best_ns = 99u8;
    let mut guard = 0;
    while off + 16 <= used && guard < 64 {
        guard += 1;
        let ty = rd32(&r[off..]);
        if ty == 0xFFFF_FFFF {
            break;
        }
        let len = rd32(&r[off + 4..]) as usize;
        if len < 16 || off + len > used {
            break;
        }
        let a = &r[off..off + len];
        let nonres = a[8] != 0;
        let name_len = a[9];
        if !nonres && a.len() >= 24 {
            let vl = rd32(&a[16..]) as usize;
            let vo = u16::from_le_bytes([a[20], a[21]]) as usize;
            let v = a.get(vo..vo + vl).unwrap_or(&[]);
            match ty {
                0x10 if v.len() >= 32 => {
                    rec.si = times_at(v, 0);
                    rec.attrs = v.get(32..36).map(rd32).unwrap_or(0);
                }
                0x20 => {
                    let mut i = 0;
                    while i + 26 <= v.len() {
                        let el = u16::from_le_bytes([v[i + 4], v[i + 5]]) as usize;
                        if el < 26 {
                            break;
                        }
                        rec.attr_list
                            .push((rd32(&v[i..]), rd64(&v[i + 16..]) & 0xFFFF_FFFF_FFFF));
                        i += el;
                    }
                }
                0x30 if v.len() >= 66 => {
                    let nl = v[64] as usize;
                    let ns = v[65];
                    // ad alanı: 1 Win32, 3 Win32+DOS, 0 POSIX, 2 yalnız DOS (8.3)
                    let pri = match ns {
                        1 | 3 => 0,
                        0 => 1,
                        _ => 2,
                    };
                    let better = pri < best_ns;
                    if (better || pri < 2) && v.len() >= 66 + nl * 2 {
                        let w: Vec<u16> = v[66..66 + nl * 2]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .collect();
                        let name = String::from_utf16_lossy(&w);
                        let pref = rd64(v);
                        if !better {
                            rec.links.push((pref & 0xFFFF_FFFF_FFFF, (pref >> 48) as u16, name));
                            off += len;
                            continue;
                        }
                        if best_ns < 2 {
                            let old = std::mem::take(&mut rec.name);
                            rec.links.push((rec.parent, rec.parent_seq, old));
                        }
                        best_ns = pri;
                        rec.short_name = pri == 2;
                        rec.name = name;
                        rec.parent = pref & 0xFFFF_FFFF_FFFF;
                        rec.parent_seq = (pref >> 48) as u16;
                        rec.fname = times_at(v, 8);
                        if rec.size == 0 {
                            rec.size = rd64(&v[48..]);
                        }
                    }
                }
                0x80 if name_len == 0 => {
                    rec.size = v.len() as u64;
                    rec.data = Data::Resident(v.to_vec());
                }
                0x80 => rec.streams.push(Stream {
                    name: attr_name(a),
                    data: Data::Resident(v.to_vec()),
                    size: v.len() as u64,
                }),
                0xC0 if v.len() >= 4 => rec.reparse_tag = rd32(v),
                _ => {}
            }
        } else if nonres && ty == 0x20 {
            // Öznitelik listesi kayda sığmamış (çok sayıda sabit bağlantı): içeriği okunmaz, varlığı işaretlenir.
            rec.attr_list.push((0x20, 0));
        } else if nonres && ty == 0x80 && name_len == 0 && a.len() >= 64 {
            let start_vcn = rd64(&a[16..]);
            let ro = u16::from_le_bytes([a[32], a[33]]) as usize;
            let runs = decode_runs(a.get(ro..).unwrap_or(&[]));
            if start_vcn == 0 {
                let real = rd64(&a[48..]);
                rec.size = real;
                rec.data = Data::Runs(runs, real);
            } else if let Data::Runs(r0, _) = &mut rec.data {
                r0.extend(runs);
            }
        } else if nonres && ty == 0x80 && a.len() >= 64 {
            let nm = attr_name(a);
            let start_vcn = rd64(&a[16..]);
            let ro = u16::from_le_bytes([a[32], a[33]]) as usize;
            let runs = decode_runs(a.get(ro..).unwrap_or(&[]));
            if start_vcn == 0 {
                let real = rd64(&a[48..]);
                rec.streams.push(Stream {
                    name: nm,
                    data: Data::Runs(runs, real),
                    size: real,
                });
            } else if let Some(Stream {
                data: Data::Runs(r0, _),
                ..
            }) = rec.streams.iter_mut().find(|x| x.name == nm)
            {
                r0.extend(runs);
            }
        } else if nonres && ty == 0xC0 && a.len() >= 64 {
            // yerleşik olmayan reparse verisi nadirdir; etiket okunamaz, yalnızca varlığı işaretlenir
            rec.reparse_tag = rec.reparse_tag.max(1);
        }
        off += len;
    }
    Some(rec)
}

/// Bitmap'te verilen kümelerin hepsi boş mu (0 = boş).
pub fn clusters_free(bitmap: &[u8], runs: &[(i64, u64)]) -> bool {
    for &(lcn, len) in runs {
        if lcn < 0 {
            continue;
        }
        let (s, e) = (lcn as u64, lcn as u64 + len);
        if (e as usize).div_ceil(8) > bitmap.len() {
            return false;
        }
        let mut c = s;
        while c < e {
            if bitmap[(c / 8) as usize] & (1 << (c % 8)) != 0 {
                return false;
            }
            c += 1;
        }
    }
    true
}

/// Yol çözümü için hafif kayıt.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Node {
    pub parent: u64,
    pub parent_seq: u16,
    pub seq: u16,
    pub in_use: bool,
    pub is_dir: bool,
    pub name: String,
}

/// MFT dizini: tüm kayıtların adı / üstü + seçilen kayıtların tamamı.
#[derive(Default)]
pub struct MftIndex {
    pub nodes: HashMap<u64, Node>,
    pub full: HashMap<u64, Rec>,
    pub letter: char,
}

impl MftIndex {
    pub fn add(&mut self, r: Rec, keep: bool) {
        self.nodes.insert(
            r.num,
            Node {
                parent: r.parent,
                parent_seq: r.parent_seq,
                seq: r.seq,
                in_use: r.in_use,
                is_dir: r.is_dir,
                name: r.name.clone(),
            },
        );
        if keep {
            self.full.insert(r.num, r);
        }
    }

    /// Kaydın tam yolu; üst dizin değişmiş / yeniden kullanılmışsa "?" ile başlar.
    pub fn path_of(&self, num: u64) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut cur = num;
        let mut ok = true;
        for _ in 0..64 {
            let Some(r) = self.nodes.get(&cur) else {
                ok = false;
                break;
            };
            if cur == ROOT_REC {
                break;
            }
            parts.push(r.name.clone());
            let Some(p) = self.nodes.get(&r.parent) else {
                ok = false;
                break;
            };
            if r.parent != ROOT_REC && (p.seq != r.parent_seq || !p.is_dir || !p.in_use) {
                ok = false;
                break;
            }
            cur = r.parent;
        }
        parts.reverse();
        let body = parts.join("\\");
        if ok {
            format!("{}:\\{}", self.letter, body)
        } else {
            format!("?\\{}", body)
        }
    }
}

// ---------------------------------------------------------------------------------------
// Birim erişimi (Windows)
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
pub struct Vol {
    f: std::fs::File,
    pub letter: char,
    pub bps: u64,
    pub cluster: u64,
    pub rec_size: u64,
    pub mft_runs: Vec<(i64, u64)>,
    pub mft_bytes: u64,
    pub total_clusters: u64,
}

#[cfg(windows)]
impl Vol {
    pub fn open(letter: char) -> Result<Vol, String> {
        use std::os::windows::fs::FileExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .open(format!("\\\\.\\{}:", letter))
            .map_err(|e| {
                format!(
                    "{}: birim açılamadı (hata {}; yönetici gerekir)",
                    letter,
                    e.raw_os_error().unwrap_or(0)
                )
            })?;
        let mut boot = vec![0u8; 512];
        f.seek_read(&mut boot, 0)
            .map_err(|_| format!("{}: önyükleme kesimi okunamadı", letter))?;
        if &boot[3..11] != b"NTFS    " {
            return Err(format!("{}: NTFS değil", letter));
        }
        let bps = u16::from_le_bytes([boot[11], boot[12]]) as u64;
        let spc_raw = boot[13];
        let spc: u64 = if spc_raw > 0x80 {
            1u64 << (256 - spc_raw as u32)
        } else {
            spc_raw as u64
        };
        let cluster = bps * spc;
        let total_clusters = rd64(&boot[0x28..]) / spc.max(1);
        let mft_lcn = rd64(&boot[0x30..]);
        let cpr = boot[0x40] as i8;
        let rec_size = if cpr < 0 {
            1u64 << (-cpr as u32)
        } else {
            cpr as u64 * cluster
        };
        if !(512..=4096).contains(&bps) || cluster == 0 || !(1024..=4096).contains(&rec_size) {
            return Err(format!("{}: NTFS başlığı tanınmadı", letter));
        }
        let mut v = Vol {
            f,
            letter,
            bps,
            cluster,
            rec_size,
            mft_runs: vec![(mft_lcn as i64, 1)],
            mft_bytes: rec_size * 16,
            total_clusters,
        };
        // Kayıt 0 ($MFT) kendi çalıştırma listesini verir.
        let r0 = v.read_rec(0).ok_or_else(|| format!("{}: $MFT okunamadı", letter))?;
        match &r0.data {
            Data::Runs(runs, real) => {
                v.mft_runs = runs.clone();
                v.mft_bytes = *real;
            }
            _ => return Err(format!("{}: $MFT çalıştırma listesi yok", letter)),
        }
        // Parçalı $MFT: devamı öznitelik listesindeki uzantı kayıtlarında.
        let ext: Vec<u64> = r0
            .attr_list
            .iter()
            .filter(|(t, n)| *t == 0x80 && *n != 0)
            .map(|x| x.1)
            .collect();
        for n in ext {
            if let Some(Rec {
                data: Data::Runs(more, _),
                ..
            }) = v.read_rec(n)
            {
                v.mft_runs.extend(more);
            }
        }
        Ok(v)
    }

    pub fn read_at(&self, off: u64, len: usize) -> Option<Vec<u8>> {
        use std::os::windows::fs::FileExt;
        let st = off - off % self.bps;
        let en = (off + len as u64).div_ceil(self.bps) * self.bps;
        let mut buf = vec![0u8; (en - st) as usize];
        let mut got = 0usize;
        while got < buf.len() {
            match self.f.seek_read(&mut buf[got..], st + got as u64) {
                Ok(0) => return None,
                Ok(n) => got += n,
                Err(_) => return None,
            }
        }
        let a = (off - st) as usize;
        Some(buf[a..a + len].to_vec())
    }

    /// Çalıştırma listesindeki sanal bayt ofsetini birim ofsetine çevirir.
    fn vbyte_to_lbyte(&self, runs: &[(i64, u64)], vb: u64) -> Option<u64> {
        let mut vcn = 0u64;
        let want = vb / self.cluster;
        for &(lcn, len) in runs {
            if want < vcn + len {
                if lcn < 0 {
                    return None;
                }
                return Some((lcn as u64 + (want - vcn)) * self.cluster + vb % self.cluster);
            }
            vcn += len;
        }
        None
    }

    pub fn read_rec(&self, num: u64) -> Option<Rec> {
        let vb = num * self.rec_size;
        let lb = self.vbyte_to_lbyte(&self.mft_runs, vb)?;
        let mut b = self.read_at(lb, self.rec_size as usize)?;
        if !apply_fixups(&mut b, self.bps as usize) {
            return None;
        }
        parse_record(&b, num)
    }

    pub fn rec_count(&self) -> u64 {
        self.mft_bytes / self.rec_size
    }

    /// Tüm kayıtları sırayla okur (ardışık parçalar halinde).
    pub fn for_each_rec(&self, stop: &dyn Fn() -> bool, f: &mut dyn FnMut(Rec)) {
        let rs = self.rec_size;
        let mut vbase = 0u64;
        for &(lcn, len) in &self.mft_runs {
            if stop() {
                return;
            }
            let bytes = len * self.cluster;
            if lcn >= 0 {
                let mut done = 0u64;
                while done < bytes {
                    if stop() {
                        return;
                    }
                    let chunk = (bytes - done).min(8 << 20);
                    let Some(mut buf) = self.read_at(lcn as u64 * self.cluster + done, chunk as usize) else {
                        done += chunk;
                        continue;
                    };
                    let mut o = 0usize;
                    while o + rs as usize <= buf.len() {
                        let num = (vbase + done + o as u64) / rs;
                        if num >= self.rec_count() {
                            return;
                        }
                        let r = &mut buf[o..o + rs as usize];
                        if apply_fixups(r, self.bps as usize) {
                            if let Some(rec) = parse_record(r, num) {
                                f(rec);
                            }
                        }
                        o += rs as usize;
                    }
                    done += chunk;
                }
            }
            vbase += bytes;
        }
    }

    pub fn read_data(&self, d: &Data, cap: u64) -> Option<Vec<u8>> {
        match d {
            Data::Resident(v) => Some(v.clone()),
            Data::Runs(runs, real) => {
                if *real > cap {
                    return None;
                }
                let mut out = Vec::with_capacity(*real as usize);
                for &(lcn, len) in runs {
                    let want = (*real - out.len() as u64).min(len * self.cluster);
                    if want == 0 {
                        break;
                    }
                    if lcn < 0 {
                        out.resize(out.len() + want as usize, 0);
                    } else {
                        out.extend(self.read_at(lcn as u64 * self.cluster, want as usize)?);
                    }
                }
                out.truncate(*real as usize);
                Some(out)
            }
            Data::None => None,
        }
    }

    /// Verinin ilk baytları (tür tespiti için yalnızca ilk küme okunur).
    pub fn read_head(&self, d: &Data, n: usize) -> Option<Vec<u8>> {
        match d {
            Data::Resident(v) => Some(v[..n.min(v.len())].to_vec()),
            Data::Runs(runs, real) => {
                let (lcn, _) = *runs.first()?;
                if lcn < 0 {
                    return None;
                }
                self.read_at(lcn as u64 * self.cluster, n.min(*real as usize))
            }
            Data::None => None,
        }
    }

    pub fn bitmap(&self) -> Option<Vec<u8>> {
        let r = self.read_rec(6)?;
        self.read_data(&r.data, 512 << 20)
    }

    /// MFT dizini. Bellek için yalnızca dizinler (yol çözümü), `node` seçilen dosyalar ve `keep`
    /// seçilen (tam tutulan) kayıtlar saklanır; geri kalan dosyalar atlanır.
    pub fn index(&self, stop: &dyn Fn() -> bool, keep: &dyn Fn(&Rec) -> bool, node: &dyn Fn(&Rec) -> bool) -> MftIndex {
        let mut idx = MftIndex {
            letter: self.letter,
            ..Default::default()
        };
        self.for_each_rec(stop, &mut |mut r| {
            if r.base != 0 {
                return;
            }
            r.attr_list.clear();
            let k = keep(&r);
            if k || r.is_dir || node(&r) {
                idx.add(r, k);
            }
        });
        idx
    }

    /// Yolun MFT kaydı (dizin dizininden çözülür).
    pub fn rec_of_path(&self, path: &str) -> Option<Rec> {
        let rest = path.get(3..)?;
        let mut cur = ROOT_REC;
        for comp in rest.split('\\').filter(|c| !c.is_empty()) {
            cur = self.find_child(cur, comp)?;
        }
        self.read_rec(cur)
    }

    /// Kilitli bir dosyayı yolundan ham okur (ör. Amcache.hve).
    pub fn read_path(&self, path: &str, cap: u64) -> Option<Vec<u8>> {
        let rest = path.get(3..)?;
        let mut cur = ROOT_REC;
        for comp in rest.split('\\').filter(|c| !c.is_empty()) {
            cur = self.find_child(cur, comp)?;
        }
        let r = self.read_rec(cur)?;
        if !r.in_use {
            return None;
        }
        self.read_data(&r.data, cap)
    }

    /// Dizin dizininden (INDEX_ROOT / INDEX_ALLOCATION) ada göre çocuk kaydı bulur.
    fn find_child(&self, dir: u64, name: &str) -> Option<u64> {
        let b = self.raw_rec(dir)?;
        let mut off = u16::from_le_bytes([b[20], b[21]]) as usize;
        let used = (rd32(&b[24..]) as usize).min(b.len());
        let mut alloc_runs: Option<Vec<(i64, u64)>> = None;
        while off + 16 <= used {
            let ty = rd32(&b[off..]);
            let len = rd32(&b[off + 4..]) as usize;
            if ty == 0xFFFF_FFFF || len < 16 || off + len > used {
                break;
            }
            let a = &b[off..off + len];
            if ty == 0x90 && a[8] == 0 && a.len() >= 24 {
                let vo = u16::from_le_bytes([a[20], a[21]]) as usize;
                let v = &a[vo.min(a.len())..];
                if v.len() >= 32 {
                    let eo = 16 + rd32(&v[16..]) as usize;
                    let ee = 16 + rd32(&v[20..]) as usize;
                    if let Some(f) = index_entry_find(v, eo, ee, name) {
                        return Some(f);
                    }
                }
            } else if ty == 0xA0 && a[8] != 0 && a.len() >= 64 {
                let ro = u16::from_le_bytes([a[32], a[33]]) as usize;
                alloc_runs = Some(decode_runs(a.get(ro..).unwrap_or(&[])));
            }
            off += len;
        }
        let runs = alloc_runs?;
        let total: u64 = runs.iter().map(|r| r.1).sum::<u64>() * self.cluster;
        let blk = 4096u64.max(self.cluster);
        let mut vb = 0u64;
        while vb < total {
            if let Some(lb) = self.vbyte_to_lbyte(&runs, vb) {
                if let Some(mut ib) = self.read_at(lb, blk as usize) {
                    if &ib[0..4] == b"INDX" && fixup_any(&mut ib, self.bps as usize) {
                        let eo = 24 + rd32(&ib[24..]) as usize;
                        let ee = 24 + rd32(&ib[28..]) as usize;
                        if let Some(f) = index_entry_find(&ib, eo, ee, name) {
                            return Some(f);
                        }
                    }
                }
            }
            vb += blk;
        }
        None
    }

    fn raw_rec(&self, num: u64) -> Option<Vec<u8>> {
        let lb = self.vbyte_to_lbyte(&self.mft_runs, num * self.rec_size)?;
        let mut b = self.read_at(lb, self.rec_size as usize)?;
        apply_fixups(&mut b, self.bps as usize).then_some(b)
    }
}

/// Dizin girişlerinde ada göre arama (büyük / küçük harf duyarsız, 8.3 adları atlanır).
pub fn index_entry_find(buf: &[u8], start: usize, end: usize, name: &str) -> Option<u64> {
    let want = name.to_lowercase();
    let mut o = start;
    let end = end.min(buf.len());
    while o + 16 <= end {
        let el = u16::from_le_bytes([buf[o + 8], buf[o + 9]]) as usize;
        let kl = u16::from_le_bytes([buf[o + 10], buf[o + 11]]) as usize;
        let fl = u16::from_le_bytes([buf[o + 12], buf[o + 13]]);
        if el < 16 {
            break;
        }
        if kl >= 66 && o + 16 + kl <= buf.len() {
            let k = &buf[o + 16..o + 16 + kl];
            let nl = k[64] as usize;
            if 66 + nl * 2 <= k.len() && k[65] != 2 {
                let w: Vec<u16> = k[66..66 + nl * 2]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                if String::from_utf16_lossy(&w).to_lowercase() == want {
                    return Some(rd64(&buf[o..]) & 0xFFFF_FFFF_FFFF);
                }
            }
        }
        if fl & 2 != 0 {
            break;
        }
        o += el;
    }
    None
}

/// INDX blokları için düzeltme (imza farklı, yapı aynı).
fn fixup_any(r: &mut [u8], bps: usize) -> bool {
    let sig = [r[0], r[1], r[2], r[3]];
    r[0..4].copy_from_slice(b"FILE");
    let ok = apply_fixups(r, bps);
    r[0..4].copy_from_slice(&sig);
    ok
}

/// FILETIME (100 ns) saniye kesirsiz mi (araçla elle ayarlanmış zaman belirtisi).
pub fn whole_second(ft: u64) -> bool {
    ft != 0 && ft.is_multiple_of(10_000_000)
}

/// Zaman damgası oynanmış mı (yalnızca destekleyici kanıt; tek başına karar vermez).
pub fn timestomp_evidence(r: &Rec) -> Option<StrList> {
    let si = &r.si;
    let fname = &r.fname;
    if si.created == 0 || fname.created == 0 {
        return None;
    }
    let older = fname.created > si.created && fname.created - si.created > 600_000_000; // >60 sn
    let whole = whole_second(si.created) && whole_second(si.modified);
    if !(older && whole) {
        return None;
    }
    let f = |t: u64| fmt_dt(filetime_to_epoch(t));
    Some(vec![
        format!("Görünen oluşturma ($SI) : {}  (saniye kesri yok)", f(si.created)),
        format!("NTFS'in gerçek kaydı ($FN): {}", f(fname.created)),
        "Görünen zaman dosyanın diske gerçekten yazıldığı zamandan ESKİ ve kesirsiz: zaman damgası elle değiştirilmiş (timestomp)"
            .to_string(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_record() -> Vec<u8> {
        let mut r = vec![0u8; 1024];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa ofseti
        r[6..8].copy_from_slice(&3u16.to_le_bytes()); // 1 + 2 kesim
        r[16..18].copy_from_slice(&7u16.to_le_bytes()); // sıra
        r[20..22].copy_from_slice(&56u16.to_le_bytes()); // ilk öznitelik
        r[22..24].copy_from_slice(&1u16.to_le_bytes()); // kullanımda
                                                        // usa: değer 0xABCD, orijinal kesim sonları 0x1111 / 0x2222
        r[48..50].copy_from_slice(&[0xCD, 0xAB]);
        r[50..52].copy_from_slice(&[0x11, 0x11]);
        r[52..54].copy_from_slice(&[0x22, 0x22]);
        let mut o = 56;
        // $FILE_NAME (resident)
        let name: Vec<u8> = "hile.jar".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let vlen = 66 + name.len();
        let alen = (24 + vlen).div_ceil(8) * 8;
        r[o..o + 4].copy_from_slice(&0x30u32.to_le_bytes());
        r[o + 4..o + 8].copy_from_slice(&(alen as u32).to_le_bytes());
        r[o + 16..o + 20].copy_from_slice(&(vlen as u32).to_le_bytes());
        r[o + 20..o + 22].copy_from_slice(&24u16.to_le_bytes());
        let v = o + 24;
        r[v..v + 8].copy_from_slice(&(0x0003_0000_0000_0040u64).to_le_bytes()); // üst 0x40, sıra 3
        r[v + 8..v + 16].copy_from_slice(&(133_000_000_000_000_000u64).to_le_bytes());
        r[v + 48..v + 56].copy_from_slice(&5000u64.to_le_bytes());
        r[v + 64] = 8;
        r[v + 65] = 1;
        r[v + 66..v + 66 + name.len()].copy_from_slice(&name);
        o += alen;
        // $DATA (non-resident): 2 küme LCN 0x1000
        r[o..o + 4].copy_from_slice(&0x80u32.to_le_bytes());
        r[o + 4..o + 8].copy_from_slice(&80u32.to_le_bytes());
        r[o + 8] = 1;
        r[o + 32..o + 34].copy_from_slice(&64u16.to_le_bytes());
        r[o + 48..o + 56].copy_from_slice(&5000u64.to_le_bytes());
        r[o + 64..o + 68].copy_from_slice(&[0x21, 0x02, 0x00, 0x10]);
        o += 80;
        r[o..o + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        r[24..28].copy_from_slice(&((o + 8) as u32).to_le_bytes());
        // kesim sonlarına usa değerini yaz (diskteki hali)
        r[510..512].copy_from_slice(&[0xCD, 0xAB]);
        r[1022..1024].copy_from_slice(&[0xCD, 0xAB]);
        r
    }

    #[test]
    fn nonresident_attribute_list_is_marked() {
        let mut r = vec![0u8; 1024];
        r[..4].copy_from_slice(b"FILE");
        r[20] = 56;
        r[22] = 1;
        r[24..28].copy_from_slice(&136u32.to_le_bytes());
        r[56..60].copy_from_slice(&0x20u32.to_le_bytes());
        r[60..64].copy_from_slice(&72u32.to_le_bytes());
        r[64] = 1;
        r[128..132].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(parse_record(&r, 50).unwrap().attr_list, [(0x20, 0)]);
    }

    #[test]
    fn record_parse_and_runs() {
        let mut r = mk_record();
        assert!(apply_fixups(&mut r, 512));
        assert_eq!(&r[510..512], &[0x11, 0x11]);
        let rec = parse_record(&r, 99).unwrap();
        assert!(rec.in_use && !rec.is_dir);
        assert_eq!(rec.name, "hile.jar");
        assert_eq!((rec.parent, rec.parent_seq, rec.seq), (0x40, 3, 7));
        assert_eq!(rec.size, 5000);
        assert_eq!(rec.data, Data::Runs(vec![(0x1000, 2)], 5000));
        // bozuk düzeltme reddedilir
        let mut bad = mk_record();
        bad[510] = 0;
        assert!(!apply_fixups(&mut bad, 512));
    }

    #[test]
    fn named_streams_and_reparse() {
        let mut r = vec![0u8; 1024];
        r[0..4].copy_from_slice(b"FILE");
        r[20..22].copy_from_slice(&56u16.to_le_bytes());
        r[22..24].copy_from_slice(&1u16.to_le_bytes());
        let mut o = 56;
        // yerleşik adlandırılmış $DATA "gizli.jar" içeriği "PK\x03\x04xyz"
        let nm: Vec<u8> = "gizli.jar".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let body = b"PK\x03\x04xyz";
        let name_off = 24usize;
        let val_off = (name_off + nm.len()).div_ceil(8) * 8;
        let alen = (val_off + body.len()).div_ceil(8) * 8;
        r[o..o + 4].copy_from_slice(&0x80u32.to_le_bytes());
        r[o + 4..o + 8].copy_from_slice(&(alen as u32).to_le_bytes());
        r[o + 9] = 9;
        r[o + 10..o + 12].copy_from_slice(&(name_off as u16).to_le_bytes());
        r[o + 16..o + 20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        r[o + 20..o + 22].copy_from_slice(&(val_off as u16).to_le_bytes());
        r[o + name_off..o + name_off + nm.len()].copy_from_slice(&nm);
        r[o + val_off..o + val_off + body.len()].copy_from_slice(body);
        o += alen;
        // yerleşik olmayan adlandırılmış $DATA "b" (2 küme @ 0x2000, 7000 bayt)
        let nb: Vec<u8> = "b".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        r[o..o + 4].copy_from_slice(&0x80u32.to_le_bytes());
        r[o + 4..o + 8].copy_from_slice(&88u32.to_le_bytes());
        r[o + 8] = 1;
        r[o + 9] = 1;
        r[o + 10..o + 12].copy_from_slice(&64u16.to_le_bytes());
        r[o + 32..o + 34].copy_from_slice(&72u16.to_le_bytes());
        r[o + 48..o + 56].copy_from_slice(&7000u64.to_le_bytes());
        r[o + 64..o + 66].copy_from_slice(&nb);
        r[o + 72..o + 76].copy_from_slice(&[0x21, 0x02, 0x00, 0x20]);
        o += 88;
        // $REPARSE_POINT (yerleşik): WOF etiketi
        r[o..o + 4].copy_from_slice(&0xC0u32.to_le_bytes());
        r[o + 4..o + 8].copy_from_slice(&32u32.to_le_bytes());
        r[o + 16..o + 20].copy_from_slice(&8u32.to_le_bytes());
        r[o + 20..o + 22].copy_from_slice(&24u16.to_le_bytes());
        r[o + 24..o + 28].copy_from_slice(&REPARSE_WOF.to_le_bytes());
        o += 32;
        r[o..o + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        r[24..28].copy_from_slice(&((o + 8) as u32).to_le_bytes());
        let rec = parse_record(&r, 5).unwrap();
        assert_eq!(rec.data, Data::None);
        assert_eq!(rec.streams.len(), 2);
        assert_eq!(rec.streams[0].name, "gizli.jar");
        assert_eq!(rec.streams[0].data, Data::Resident(body.to_vec()));
        assert_eq!(rec.streams[1].name, "b");
        assert_eq!(rec.streams[1].data, Data::Runs(vec![(0x2000, 2)], 7000));
        assert_eq!(rec.reparse_tag, REPARSE_WOF);
    }

    #[test]
    fn runs_bitmap_and_times() {
        // +0x10 küme @ 0x100, sonra -0x80 göreli @ 0x80, sonra seyrek 4
        assert_eq!(
            decode_runs(&[0x21, 0x10, 0x00, 0x01, 0x11, 0x08, 0x80, 0x01, 0x04, 0x00]),
            vec![(0x100, 0x10), (0x80, 8), (-1, 4)]
        );
        let mut bm = vec![0u8; 64];
        assert!(clusters_free(&bm, &[(8, 8), (-1, 5)]));
        bm[1] = 0b0000_0100; // küme 10 dolu
        assert!(!clusters_free(&bm, &[(8, 8)]));
        assert!(!clusters_free(&bm, &[(600, 1)])); // bitmap dışı
        let mut rec = Rec::default();
        rec.si.created = 132_000_000_000_000_000;
        rec.si.modified = 132_000_000_000_000_000;
        rec.fname.created = 133_000_000_000_123_456;
        assert!(timestomp_evidence(&rec).is_some());
        rec.si.created += 1234;
        assert!(timestomp_evidence(&rec).is_none());
    }

    #[test]
    fn index_paths() {
        let mut idx = MftIndex {
            letter: 'C',
            ..Default::default()
        };
        let d = |num, parent, ps, seq, name: &str, dir| Rec {
            num,
            parent,
            parent_seq: ps,
            seq,
            name: name.into(),
            is_dir: dir,
            in_use: true,
            ..Default::default()
        };
        idx.add(d(5, 5, 5, 5, ".", true), false);
        idx.add(d(40, 5, 5, 2, "Users", true), false);
        idx.add(d(41, 40, 2, 9, "a.jar", false), false);
        idx.add(d(42, 40, 1, 9, "b.jar", false), false); // üst sıra uymuyor
        assert_eq!(idx.path_of(41), "C:\\Users\\a.jar");
        assert!(idx.path_of(42).starts_with("?\\"));
    }
}
