mod analyze;
mod decode;
mod pcap;

use analyze::{Severity, Stats};
use std::env;
use std::fs;
use std::process::exit;

const C: &str = "\x1b[36m";
const G: &str = "\x1b[1;32m";
const Y: &str = "\x1b[1;33m";
const R: &str = "\x1b[1;31m";
const M: &str = "\x1b[1;35m";
const D: &str = "\x1b[2m";
const Z: &str = "\x1b[0m";

fn human(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", units[u]) }
}

fn bar(frac: f64, width: usize) -> String {
    let full = (frac * width as f64).round() as usize;
    format!("{}{}", "█".repeat(full), "░".repeat(width - full.min(width)))
}

fn section(title: &str) {
    println!("\n{C}▌{Z} {M}{title}{Z}");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut path = None;
    let mut top = 6usize;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-n" | "--top" => top = it.next().and_then(|v| v.parse().ok()).unwrap_or(top),
            "-h" | "--help" => {
                println!("usage: pcap-lens <capture.pcap> [-n top]");
                return;
            }
            _ => path = Some(a.clone()),
        }
    }
    let Some(path) = path else {
        eprintln!("usage: pcap-lens <capture.pcap> [-n top]");
        exit(1)
    };
    let buf = fs::read(&path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        exit(1)
    });
    let mut cap = pcap::Capture::open(&buf).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        exit(1)
    });

    let mut stats = Stats::default();
    let mut truncated = false;
    while let Some(rec) = cap.next_record() {
        match rec {
            Ok(r) => stats.feed(r.ts, r.orig_len, decode::decode(cap.linktype, r.data)),
            Err(_) => {
                truncated = true;
                break;
            }
        }
    }

    let dur = stats.duration();
    println!("{C}[*]{Z} {path}");
    println!(
        "{D}    {} packets · {} · {:.2}s · {:.0} pkt/s{}{Z}",
        stats.packets,
        human(stats.bytes),
        dur,
        if dur > 0.0 { stats.packets as f64 / dur } else { 0.0 },
        if truncated { " · truncated capture" } else { "" }
    );

    section("PROTOCOLS");
    let mut protos: Vec<_> = stats.protocols.iter().collect();
    protos.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
    for (name, n) in protos {
        let frac = *n as f64 / stats.packets.max(1) as f64;
        println!("    {name:<8}{G}{}{Z} {:>5.1}%  {D}{n}{Z}", bar(frac, 28), frac * 100.0);
    }

    section("TOP TALKERS (bytes sent)");
    let mut talkers: Vec<_> = stats.talkers.iter().collect();
    talkers.sort_by_key(|(_, b)| std::cmp::Reverse(**b));
    for (ip, b) in talkers.into_iter().take(top) {
        println!("    {:<40}{Y}{:>10}{Z}", ip.to_string(), human(*b));
    }

    section("CONVERSATIONS");
    let mut convs: Vec<_> = stats.conversations.iter().collect();
    convs.sort_by_key(|(_, (_, b))| std::cmp::Reverse(*b));
    for ((a, b, port, proto), (pk, by)) in convs.into_iter().take(top) {
        let svc = format!("{}/{port}", proto.name().to_lowercase());
        println!("    {:<16} ⇄ {:<16} {C}{svc:<10}{Z} {D}{pk:>5} pkts{Z} {:>10}", a.to_string(), b.to_string(), human(*by));
    }

    if !stats.dns.is_empty() {
        section("DNS QUERIES");
        let mut q: Vec<_> = stats.dns.iter().collect();
        q.sort_by_key(|((name, _), n)| (std::cmp::Reverse(**n), name.len()));
        for ((name, t), n) in q.into_iter().take(top) {
            let shown = if name.len() > 52 { format!("{}…", &name[..51]) } else { name.clone() };
            println!("    {C}{t:<6}{Z}{shown:<54}{D}×{n}{Z}");
        }
    }
    if !stats.http.is_empty() {
        section("HTTP REQUESTS");
        for (m, url) in stats.http.iter().take(top) {
            println!("    {G}{m:<7}{Z}{url}");
        }
    }
    if !stats.sni.is_empty() {
        section("TLS SERVER NAMES");
        for (name, n) in stats.sni.iter().take(top) {
            println!("    {G}tls{Z}  {name:<50}{D}×{n}{Z}");
        }
    }

    let alerts = stats.alerts();
    section("DETECTIONS");
    if alerts.is_empty() {
        println!("    {G}✓{Z} nothing suspicious");
    }
    for a in alerts {
        let (tag, col) = match a.severity {
            Severity::High => ("HIGH", R),
            Severity::Medium => ("MED ", Y),
        };
        println!("    {col}[{tag}]{Z} {}{Z} {D}·{Z} {}", a.title, a.detail);
    }
}
