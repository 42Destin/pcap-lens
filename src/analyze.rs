use crate::decode::{self, Packet, Proto, ACK, SYN};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

pub enum Severity {
    High,
    Medium,
}

pub struct Alert {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

#[derive(Default)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub undecoded: u64,
    pub first_ts: Option<f64>,
    pub last_ts: f64,
    pub protocols: BTreeMap<String, u64>,
    pub talkers: HashMap<IpAddr, u64>,
    pub conversations: HashMap<(IpAddr, IpAddr, u16, Proto), (u64, u64)>,
    pub dns: BTreeMap<(String, String), u64>,
    pub http: Vec<(String, String)>,
    pub sni: BTreeMap<String, u64>,
    syn_probes: HashMap<(IpAddr, IpAddr), HashSet<u16>>,
    creds: BTreeMap<String, u64>,
    tunnel: BTreeMap<String, usize>,
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| -(c as f64 / n) * (c as f64 / n).log2()).sum()
}

impl Stats {
    pub fn feed(&mut self, ts: f64, wire_len: u32, pkt: Option<Packet>) {
        self.packets += 1;
        self.bytes += wire_len as u64;
        self.first_ts.get_or_insert(ts);
        self.last_ts = ts;
        let Some(p) = pkt else {
            self.undecoded += 1;
            *self.protocols.entry("non-IP".into()).or_default() += 1;
            return;
        };
        *self.protocols.entry(p.proto.name()).or_default() += 1;
        *self.talkers.entry(p.src).or_default() += wire_len as u64;
        let key = if p.sport >= p.dport || p.proto != Proto::Tcp && p.proto != Proto::Udp {
            (p.src, p.dst, p.dport, p.proto)
        } else {
            (p.dst, p.src, p.sport, p.proto)
        };
        let conv = self.conversations.entry(key).or_default();
        conv.0 += 1;
        conv.1 += wire_len as u64;

        if p.proto == Proto::Tcp && p.tcp_flags & SYN != 0 && p.tcp_flags & ACK == 0 {
            self.syn_probes.entry((p.src, p.dst)).or_default().insert(p.dport);
        }
        if p.proto == Proto::Udp && p.dport == 53 {
            if let Some((name, qtype)) = decode::dns_query(p.payload) {
                let longest = name.split('.').map(str::len).max().unwrap_or(0);
                let first = name.split('.').next().unwrap_or("");
                if longest > 30 && entropy(first) > 3.5 {
                    let parent: Vec<&str> = name.rsplitn(3, '.').take(2).collect();
                    *self.tunnel.entry(format!("{}.{}", parent.get(1).unwrap_or(&""), parent[0])).or_default() += 1;
                }
                *self.dns.entry((name, decode::qtype_name(qtype))).or_default() += 1;
            }
        }
        if p.proto == Proto::Tcp && !p.payload.is_empty() {
            if let Some((method, url, auth)) = decode::http_request(p.payload) {
                if let Some(scheme) = auth {
                    *self.creds.entry(format!("HTTP {scheme} auth to {url}")).or_default() += 1;
                }
                self.http.push((method, url));
            } else if let Some(name) = decode::tls_sni(p.payload) {
                *self.sni.entry(name).or_default() += 1;
            } else if let Some(svc) = decode::cleartext_login(p.sport, p.dport, p.payload) {
                *self.creds.entry(format!("{svc} login {} → {}:{}", p.src, p.dst, p.dport)).or_default() += 1;
            }
        }
    }

    pub fn duration(&self) -> f64 {
        self.first_ts.map_or(0.0, |f| (self.last_ts - f).max(0.0))
    }

    pub fn alerts(&self) -> Vec<Alert> {
        let mut out = Vec::new();
        let mut scans: Vec<_> = self.syn_probes.iter().filter(|(_, ports)| ports.len() >= 15).collect();
        scans.sort_by_key(|(_, ports)| std::cmp::Reverse(ports.len()));
        for ((src, dst), ports) in scans {
            let mut sample: Vec<_> = ports.iter().copied().collect();
            sample.sort_unstable();
            let preview: Vec<String> = sample.iter().take(5).map(u16::to_string).collect();
            out.push(Alert {
                severity: Severity::High,
                title: "port scan".into(),
                detail: format!("{src} → {dst} · SYN to {} ports ({}…)", ports.len(), preview.join(",")),
            });
        }
        for (domain, n) in &self.tunnel {
            out.push(Alert {
                severity: Severity::High,
                title: "possible DNS tunneling".into(),
                detail: format!("{n} high-entropy long subdomains under {domain}"),
            });
        }
        for (what, n) in &self.creds {
            out.push(Alert {
                severity: Severity::Medium,
                title: "cleartext credentials".into(),
                detail: format!("{what} (×{n}, values not shown)"),
            });
        }
        out
    }
}
