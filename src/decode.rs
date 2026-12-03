use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl Proto {
    pub fn name(&self) -> String {
        match self {
            Proto::Tcp => "TCP".into(),
            Proto::Udp => "UDP".into(),
            Proto::Icmp => "ICMP".into(),
            Proto::Other(n) => format!("IP/{n}"),
        }
    }
}

pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Proto,
    pub sport: u16,
    pub dport: u16,
    pub tcp_flags: u8,
    pub payload: &'a [u8],
}

pub const SYN: u8 = 0x02;
pub const ACK: u8 = 0x10;

pub fn decode(linktype: u32, frame: &[u8]) -> Option<Packet<'_>> {
    let (ethertype, l3) = match linktype {
        1 => ethernet(frame)?,
        101 | 228 | 229 => match frame.first()? >> 4 {
            4 => (0x0800, frame),
            6 => (0x86dd, frame),
            _ => return None,
        },
        113 => {
            if frame.len() < 16 {
                return None;
            }
            (u16::from_be_bytes([frame[14], frame[15]]), &frame[16..])
        }
        _ => return None,
    };
    let (src, dst, proto_num, l4) = match ethertype {
        0x0800 => ipv4(l3)?,
        0x86dd => ipv6(l3)?,
        _ => return None,
    };
    let proto = match proto_num {
        6 => Proto::Tcp,
        17 => Proto::Udp,
        1 | 58 => Proto::Icmp,
        n => Proto::Other(n),
    };
    let mut p = Packet { src, dst, proto, sport: 0, dport: 0, tcp_flags: 0, payload: &[] };
    match proto {
        Proto::Tcp if l4.len() >= 20 => {
            let off = ((l4[12] >> 4) as usize) * 4;
            p.sport = u16::from_be_bytes([l4[0], l4[1]]);
            p.dport = u16::from_be_bytes([l4[2], l4[3]]);
            p.tcp_flags = l4[13];
            p.payload = l4.get(off..).unwrap_or(&[]);
        }
        Proto::Udp if l4.len() >= 8 => {
            p.sport = u16::from_be_bytes([l4[0], l4[1]]);
            p.dport = u16::from_be_bytes([l4[2], l4[3]]);
            p.payload = &l4[8..];
        }
        _ => {}
    }
    Some(p)
}

fn ethernet(f: &[u8]) -> Option<(u16, &[u8])> {
    if f.len() < 14 {
        return None;
    }
    let mut et = u16::from_be_bytes([f[12], f[13]]);
    let mut off = 14;
    while et == 0x8100 || et == 0x88a8 {
        if f.len() < off + 4 {
            return None;
        }
        et = u16::from_be_bytes([f[off + 2], f[off + 3]]);
        off += 4;
    }
    Some((et, &f[off..]))
}

fn ipv4(b: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    if b.len() < 20 {
        return None;
    }
    let ihl = ((b[0] & 0x0f) as usize) * 4;
    let total = (u16::from_be_bytes([b[2], b[3]]) as usize).clamp(ihl, b.len());
    let src = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    let dst = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
    Some((IpAddr::V4(src), IpAddr::V4(dst), b[9], b.get(ihl..total)?))
}

fn ipv6(b: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    if b.len() < 40 {
        return None;
    }
    let src: [u8; 16] = b[8..24].try_into().ok()?;
    let dst: [u8; 16] = b[24..40].try_into().ok()?;
    Some((IpAddr::V6(Ipv6Addr::from(src)), IpAddr::V6(Ipv6Addr::from(dst)), b[6], &b[40..]))
}

pub fn dns_query(p: &[u8]) -> Option<(String, u16)> {
    if p.len() < 17 || p[2] & 0x80 != 0 || u16::from_be_bytes([p[4], p[5]]) == 0 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *p.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(p.get(i + 1..i + 1 + len)?).into_owned());
        i += 1 + len;
    }
    let qtype = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]);
    Some((labels.join("."), qtype))
}

pub fn qtype_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        n => format!("TYPE{n}"),
    }
}

pub fn http_request(p: &[u8]) -> Option<(String, String, Option<String>)> {
    const METHODS: [&str; 7] = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "];
    let text = std::str::from_utf8(p.get(..p.len().min(2048))?).ok()?;
    let m = METHODS.iter().find(|m| text.starts_with(*m))?;
    let first = text.lines().next()?;
    let path = first.split_whitespace().nth(1)?.to_string();
    let mut host = String::new();
    let mut auth = None;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(h) = lower.strip_prefix("host:") {
            host = h.trim().to_string();
        }
        if lower.starts_with("authorization:") {
            auth = Some(line.splitn(2, ':').nth(1).unwrap_or("").trim().split_whitespace().next().unwrap_or("?").to_string());
        }
    }
    Some((m.trim().to_string(), format!("{host}{path}"), auth))
}

pub fn tls_sni(p: &[u8]) -> Option<String> {
    if p.len() < 43 || p[0] != 0x16 || p[5] != 0x01 {
        return None;
    }
    let mut i = 43;
    i += 1 + *p.get(i)? as usize;
    i += 2 + u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize;
    i += 1 + *p.get(i)? as usize;
    let ext_end = i + 2 + u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize;
    i += 2;
    while i + 4 <= ext_end.min(p.len()) {
        let kind = u16::from_be_bytes([p[i], p[i + 1]]);
        let len = u16::from_be_bytes([p[i + 2], p[i + 3]]) as usize;
        if kind == 0 {
            let name_len = u16::from_be_bytes([*p.get(i + 7)?, *p.get(i + 8)?]) as usize;
            return Some(String::from_utf8_lossy(p.get(i + 9..i + 9 + name_len)?).into_owned());
        }
        i += 4 + len;
    }
    None
}

pub fn cleartext_login(sport: u16, dport: u16, p: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(p.get(..p.len().min(256))?).ok()?;
    let up = text.to_ascii_uppercase();
    match (sport.min(dport), dport) {
        (_, 21) if up.starts_with("PASS ") => Some("FTP"),
        (_, 110) if up.starts_with("PASS ") => Some("POP3"),
        (_, 143) if up.contains(" LOGIN ") => Some("IMAP"),
        (_, 23) if up.contains("PASSWORD") => Some("Telnet"),
        _ => None,
    }
}
