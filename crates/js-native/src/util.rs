#[inline]
pub fn rd16(p: &[u8], o: usize) -> u16 {
    match p.get(o..o + 2) {
        Some(b) => u16::from_le_bytes([b[0], b[1]]),
        None => 0,
    }
}
#[inline]
pub fn rd32(p: &[u8], o: usize) -> u32 {
    match p.get(o..o + 4) {
        Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        None => 0,
    }
}
#[inline]
pub fn rd64(p: &[u8], o: usize) -> u64 {
    rd32(p, o) as u64 | ((rd32(p, o + 4) as u64) << 32)
}
#[inline]
pub fn rd16be(p: &[u8], o: usize) -> u16 {
    match p.get(o..o + 2) {
        Some(b) => u16::from_be_bytes([b[0], b[1]]),
        None => 0,
    }
}
#[inline]
pub fn rd32be(p: &[u8], o: usize) -> u32 {
    match p.get(o..o + 4) {
        Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        None => 0,
    }
}

#[inline]
pub fn is_al(c: u8) -> bool {
    c.is_ascii_alphabetic()
}
#[inline]
pub fn is_dig(c: u8) -> bool {
    c.is_ascii_digit()
}
#[inline]
pub fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}
#[inline]
pub fn is_lower(c: u8) -> bool {
    c.is_ascii_lowercase()
}
#[inline]
pub fn is_upper(c: u8) -> bool {
    c.is_ascii_uppercase()
}
#[inline]
pub fn is_print_a(c: u8) -> bool {
    (0x20..=0x7E).contains(&c) || c == b'\t'
}
#[inline]
pub fn low_c(c: u8) -> u8 {
    c.to_ascii_lowercase()
}

pub fn lower_str(s: &str) -> String {
    s.chars().map(|c| c.to_ascii_lowercase()).collect()
}

pub fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

pub fn hex_bytes(p: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(p.len() * 2);
    for &b in p {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

pub fn fmt_size(n: u64) -> String {
    if n < 1024 {
        format!("{} B", n)
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", n as f64 / 1048576.0)
    } else {
        format!("{:.2} GB", n as f64 / 1073741824.0)
    }
}

pub fn trunc(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}...", String::from_utf8_lossy(&s.as_bytes()[..n]))
    }
}

pub fn printable(s: &str) -> String {
    s.bytes()
        .map(|c| if !(0x20..=0x7E).contains(&c) { '.' } else { c as char })
        .collect()
}

pub fn fmt_time(t: u32) -> String {
    if t == 0 {
        return "-".to_string();
    }
    let secs = t as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn hex(v: u64) -> String {
    format!("0x{:X}", v)
}

pub fn sha256_hex(d: &[u8]) -> String {
    use sha2::Digest;
    hex_bytes(&sha2::Sha256::digest(d))
}

pub fn katla(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ç' => 'c',
            'ğ' => 'g',
            'ı' => 'i',
            'ö' => 'o',
            'ş' => 's',
            'ü' => 'u',
            'Ç' => 'C',
            'Ğ' => 'G',
            'İ' => 'I',
            'Ö' => 'O',
            'Ş' => 'S',
            'Ü' => 'U',
            _ => c,
        })
        .collect()
}

pub fn entropy_of(p: &[u8]) -> f64 {
    if p.is_empty() {
        return 0.0;
    }
    let mut cnt = [0u64; 256];
    for &b in p {
        cnt[b as usize] += 1;
    }
    let n = p.len() as f64;
    let mut e = 0.0;
    for &c in cnt.iter() {
        if c != 0 {
            let q = c as f64 / n;
            e -= q * q.log2();
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
    #[test]
    fn time_fmt() {
        assert_eq!(fmt_time(0), "-");
        assert_eq!(fmt_time(86400), "1970-01-02 00:00:00 UTC");
        assert_eq!(fmt_time(1700000000), "2023-11-14 22:13:20 UTC");
    }
    #[test]
    fn sizes() {
        assert_eq!(fmt_size(10), "10 B");
        assert_eq!(fmt_size(2048), "2.0 KB");
    }
}
