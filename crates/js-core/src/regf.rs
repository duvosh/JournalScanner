//! Windows kayıt dosyası (regf / hive) okuyucu - yalnızca OKUMA.
//! Amcache.hve gibi kilitli dosyalar ham NTFS okumasıyla alınıp burada çözülür.

use crate::util::*;

pub struct Hive<'a> {
    d: &'a [u8],
    pub root: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Key {
    pub off: u32,
    pub name: String,
    pub last_write: u64,
    subkeys_off: u32,
    nsub: u32,
    values_off: u32,
    nval: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    U32(u32),
    U64(u64),
    Bin(Vec<u8>),
}

impl Val {
    pub fn text(&self) -> String {
        match self {
            Val::Str(s) => s.clone(),
            Val::U32(v) => v.to_string(),
            Val::U64(v) => v.to_string(),
            Val::Bin(b) => b.iter().take(32).map(|x| format!("{:02x}", x)).collect(),
        }
    }
}

const HBIN: usize = 0x1000;

impl<'a> Hive<'a> {
    pub fn open(d: &'a [u8]) -> Option<Hive<'a>> {
        if d.len() < HBIN + 32 || &d[0..4] != b"regf" {
            return None;
        }
        Some(Hive {
            d,
            root: rd32(&d[0x24..]),
        })
    }

    /// Hücre verisi (boyut alanından sonrası).
    fn cell(&self, off: u32) -> Option<&'a [u8]> {
        let p = HBIN + off as usize;
        if p + 4 > self.d.len() {
            return None;
        }
        let sz = i32::from_le_bytes([self.d[p], self.d[p + 1], self.d[p + 2], self.d[p + 3]]);
        let n = sz.unsigned_abs() as usize;
        if n < 8 || p + n > self.d.len() {
            return None;
        }
        Some(&self.d[p + 4..p + n])
    }

    pub fn key(&self, off: u32) -> Option<Key> {
        let c = self.cell(off)?;
        if c.len() < 76 || &c[0..2] != b"nk" {
            return None;
        }
        let flags = u16::from_le_bytes([c[2], c[3]]);
        let nl = u16::from_le_bytes([c[72], c[73]]) as usize;
        let raw = c.get(76..76 + nl)?;
        let name = if flags & 0x20 != 0 {
            raw.iter().map(|&b| b as char).collect()
        } else {
            let w: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|x| u16::from_le_bytes(*x)).collect();
            String::from_utf16_lossy(&w)
        };
        Some(Key {
            off,
            name,
            last_write: rd64(&c[4..]),
            nsub: rd32(&c[20..]),
            subkeys_off: rd32(&c[28..]),
            nval: rd32(&c[36..]),
            values_off: rd32(&c[40..]),
        })
    }

    pub fn root_key(&self) -> Option<Key> {
        self.key(self.root)
    }

    fn list_offsets(&self, off: u32, out: &mut Vec<u32>, depth: u32) {
        if depth > 4 || out.len() > 2_000_000 {
            return;
        }
        let Some(c) = self.cell(off) else { return };
        if c.len() < 4 {
            return;
        }
        let n = u16::from_le_bytes([c[2], c[3]]) as usize;
        match &c[0..2] {
            b"lf" | b"lh" => {
                for i in 0..n {
                    if let Some(x) = c.get(4 + i * 8..8 + i * 8) {
                        out.push(rd32(x));
                    }
                }
            }
            b"li" => {
                for i in 0..n {
                    if let Some(x) = c.get(4 + i * 4..8 + i * 4) {
                        out.push(rd32(x));
                    }
                }
            }
            b"ri" => {
                for i in 0..n {
                    if let Some(x) = c.get(4 + i * 4..8 + i * 4) {
                        self.list_offsets(rd32(x), out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn subkeys(&self, k: &Key) -> Vec<Key> {
        if k.nsub == 0 || k.subkeys_off == 0xFFFF_FFFF {
            return Vec::new();
        }
        let mut offs = Vec::new();
        self.list_offsets(k.subkeys_off, &mut offs, 0);
        offs.into_iter().filter_map(|o| self.key(o)).collect()
    }

    pub fn subkey(&self, k: &Key, name: &str) -> Option<Key> {
        self.subkeys(k).into_iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn path(&self, p: &str) -> Option<Key> {
        let mut k = self.root_key()?;
        for comp in p.split('\\').filter(|c| !c.is_empty()) {
            k = self.subkey(&k, comp)?;
        }
        Some(k)
    }

    pub fn values(&self, k: &Key) -> Vec<(String, Val)> {
        let mut out = Vec::new();
        if k.nval == 0 || k.values_off == 0xFFFF_FFFF {
            return out;
        }
        let Some(list) = self.cell(k.values_off) else {
            return out;
        };
        for i in 0..(k.nval as usize).min(list.len() / 4) {
            let Some(vk) = self.cell(rd32(&list[i * 4..])) else {
                continue;
            };
            if vk.len() < 20 || &vk[0..2] != b"vk" {
                continue;
            }
            let nl = u16::from_le_bytes([vk[2], vk[3]]) as usize;
            let dsz = rd32(&vk[4..]);
            let doff = rd32(&vk[8..]);
            let ty = rd32(&vk[12..]);
            let flags = u16::from_le_bytes([vk[16], vk[17]]);
            let Some(nraw) = vk.get(20..20 + nl) else { continue };
            let name = if flags & 1 != 0 {
                nraw.iter().map(|&b| b as char).collect()
            } else {
                let w: Vec<u16> = nraw.as_chunks::<2>().0.iter().map(|x| u16::from_le_bytes(*x)).collect();
                String::from_utf16_lossy(&w)
            };
            let data: Vec<u8> = if dsz & 0x8000_0000 != 0 {
                let n = (dsz & 0x7FFF_FFFF).min(4) as usize;
                doff.to_le_bytes()[..n].to_vec()
            } else {
                self.data(doff, dsz as usize).unwrap_or_default()
            };
            let v = match ty {
                1 | 2 => {
                    let w: Vec<u16> = data.as_chunks::<2>().0.iter().map(|x| u16::from_le_bytes(*x)).collect();
                    Val::Str(String::from_utf16_lossy(&w).trim_end_matches('\0').to_string())
                }
                4 if data.len() >= 4 => Val::U32(rd32(&data)),
                11 if data.len() >= 8 => Val::U64(rd64(&data)),
                _ => Val::Bin(data),
            };
            out.push((name, v));
        }
        out
    }

    /// Değer verisi (16344 baytı aşan veriler "db" parçalarındadır).
    fn data(&self, off: u32, size: usize) -> Option<Vec<u8>> {
        let c = self.cell(off)?;
        if size > 16344 && c.len() >= 8 && &c[0..2] == b"db" {
            let n = u16::from_le_bytes([c[2], c[3]]) as usize;
            let list = self.cell(rd32(&c[4..]))?;
            let mut out = Vec::with_capacity(size);
            for i in 0..n.min(list.len() / 4) {
                let seg = self.cell(rd32(&list[i * 4..]))?;
                let take = (size - out.len()).min(16344).min(seg.len());
                out.extend_from_slice(&seg[..take]);
                if out.len() >= size {
                    break;
                }
            }
            return Some(out);
        }
        Some(c[..size.min(c.len())].to_vec())
    }
}

/// AmCache kaydı (InventoryApplicationFile / File).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AmEntry {
    pub path: String,
    pub sha1: String,
    pub name: String,
    pub original_name: String,
    pub publisher: String,
    pub product: String,
    pub version: String,
    pub size: u64,
    pub link_date: String,
    pub key_time: f64,
    pub source: String,
}

fn get(vals: &[(String, Val)], k: &str) -> String {
    vals.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(k))
        .map(|(_, v)| v.text())
        .unwrap_or_default()
}

fn sha_of(fileid: &str) -> String {
    let f = fileid.trim().to_ascii_lowercase();
    let f = f.strip_prefix("0000").unwrap_or(&f);
    if f.len() == 40 && f.bytes().all(|c| c.is_ascii_hexdigit()) {
        f.to_string()
    } else {
        String::new()
    }
}

/// Amcache.hve içindeki program dosyası kayıtları.
pub fn amcache_entries(h: &Hive) -> Vec<AmEntry> {
    let mut out = Vec::new();
    if let Some(k) = h.path("Root\\InventoryApplicationFile") {
        for s in h.subkeys(&k) {
            let v = h.values(&s);
            let size = match v.iter().find(|(n, _)| n.eq_ignore_ascii_case("Size")) {
                Some((_, Val::U64(x))) => *x,
                Some((_, Val::U32(x))) => *x as u64,
                Some((_, Val::Str(x))) => x.trim_start_matches("0x").parse().unwrap_or(0),
                _ => 0,
            };
            out.push(AmEntry {
                path: get(&v, "LowerCaseLongPath"),
                sha1: sha_of(&get(&v, "FileId")),
                name: get(&v, "Name"),
                original_name: get(&v, "OriginalFileName"),
                publisher: get(&v, "Publisher"),
                product: get(&v, "ProductName"),
                version: get(&v, "Version"),
                size,
                link_date: get(&v, "LinkDate"),
                key_time: filetime_to_epoch(s.last_write).unwrap_or(0.0),
                source: "AmCache InventoryApplicationFile".into(),
            });
        }
    }
    // Eski biçim (Windows 8 / erken 10): Root\File\{birim}\{kimlik}
    if let Some(k) = h.path("Root\\File") {
        for vol in h.subkeys(&k) {
            for s in h.subkeys(&vol) {
                let v = h.values(&s);
                out.push(AmEntry {
                    path: get(&v, "15"),
                    sha1: sha_of(&get(&v, "101")),
                    product: get(&v, "0"),
                    publisher: get(&v, "1"),
                    version: get(&v, "5"),
                    key_time: filetime_to_epoch(s.last_write).unwrap_or(0.0),
                    source: "AmCache File".into(),
                    ..Default::default()
                });
            }
        }
    }
    out
}

/// Amcache.hve içindeki kurulu program kayıtları: (ad, yayıncı, kurulum klasörü, anahtar zamanı).
pub fn amcache_programs(h: &Hive) -> Vec<(String, String, String, f64)> {
    let mut out = Vec::new();
    if let Some(k) = h.path("Root\\InventoryApplication") {
        for s in h.subkeys(&k) {
            let v = h.values(&s);
            out.push((
                get(&v, "Name"),
                get(&v, "Publisher"),
                get(&v, "RootDirPath"),
                filetime_to_epoch(s.last_write).unwrap_or(0.0),
            ));
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Test için küçük bir hive kurar: Root\InventoryApplicationFile\a (değerlerle).
    pub fn build_hive() -> Vec<u8> {
        let mut d = vec![0u8; HBIN];
        d[0..4].copy_from_slice(b"regf");
        let mut cells: Vec<u8> = Vec::new();
        let alloc = |data: &[u8], cells: &mut Vec<u8>| -> u32 {
            let off = cells.len() as u32;
            let n = (data.len() + 4).div_ceil(8) * 8;
            cells.extend_from_slice(&(-(n as i32)).to_le_bytes());
            cells.extend_from_slice(data);
            cells.resize(off as usize + n, 0);
            off
        };
        let nk = |name: &str, nsub: u32, sub: u32, nval: u32, vals: u32| {
            let mut c = vec![0u8; 76];
            c[0..2].copy_from_slice(b"nk");
            c[2..4].copy_from_slice(&0x20u16.to_le_bytes());
            c[4..12].copy_from_slice(&133_000_000_000_000_000u64.to_le_bytes());
            c[20..24].copy_from_slice(&nsub.to_le_bytes());
            c[28..32].copy_from_slice(&sub.to_le_bytes());
            c[36..40].copy_from_slice(&nval.to_le_bytes());
            c[40..44].copy_from_slice(&vals.to_le_bytes());
            c[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            c.extend_from_slice(name.as_bytes());
            c
        };
        let vk = |name: &str, ty: u32, data_off: u32, dsz: u32| {
            let mut c = vec![0u8; 20];
            c[0..2].copy_from_slice(b"vk");
            c[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
            c[4..8].copy_from_slice(&dsz.to_le_bytes());
            c[8..12].copy_from_slice(&data_off.to_le_bytes());
            c[12..16].copy_from_slice(&ty.to_le_bytes());
            c[16..18].copy_from_slice(&1u16.to_le_bytes());
            c.extend_from_slice(name.as_bytes());
            c
        };
        let w = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(|c| c.to_le_bytes()).collect() };
        let mut vals = Vec::new();
        for (n, s) in [
            ("LowerCaseLongPath", "c:\\users\\a\\exloader\\exloader.exe"),
            ("FileId", "00007bd7975159abdf84d0d7823d07543890890c5602"),
            ("Publisher", "swiftsoft llc"),
            ("ProductName", "exloader"),
        ] {
            let data = w(s);
            let doff = alloc(&data, &mut cells);
            vals.push(alloc(&vk(n, 1, doff, data.len() as u32), &mut cells));
        }
        vals.push(alloc(
            &vk("Size", 11, alloc(&1234u64.to_le_bytes(), &mut cells), 8),
            &mut cells,
        ));
        let vlist: Vec<u8> = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
        let vl = alloc(&vlist, &mut cells);
        let a = alloc(&nk("a", 0, 0xFFFF_FFFF, vals.len() as u32, vl), &mut cells);
        let mk_lf = |off: u32| {
            let mut c = b"lf".to_vec();
            c.extend_from_slice(&1u16.to_le_bytes());
            c.extend_from_slice(&off.to_le_bytes());
            c.extend_from_slice(b"xxxx");
            c
        };
        let l1 = alloc(&mk_lf(a), &mut cells);
        let iaf = alloc(&nk("InventoryApplicationFile", 1, l1, 0, 0xFFFF_FFFF), &mut cells);
        let l2 = alloc(&mk_lf(iaf), &mut cells);
        let root = alloc(&nk("Root", 1, l2, 0, 0xFFFF_FFFF), &mut cells);
        let l3 = alloc(&mk_lf(root), &mut cells);
        let top = alloc(&nk("{x}", 1, l3, 0, 0xFFFF_FFFF), &mut cells);
        d[0x24..0x28].copy_from_slice(&top.to_le_bytes());
        d.extend_from_slice(&cells);
        d
    }

    #[test]
    fn hive_amcache() {
        let d = build_hive();
        let h = Hive::open(&d).unwrap();
        let e = amcache_entries(&h);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].path, "c:\\users\\a\\exloader\\exloader.exe");
        assert_eq!(e[0].sha1, "7bd7975159abdf84d0d7823d07543890890c5602");
        assert_eq!(e[0].publisher, "swiftsoft llc");
        assert_eq!(e[0].size, 1234);
        assert!(e[0].key_time > 1.6e9);
        assert!(Hive::open(b"nope").is_none());
    }
}
