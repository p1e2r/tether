//! IP whitelists: a list of addresses and ranges (`192.168.1.20`,
//! `10.0.0.0/8`, `2001:db8::/32`). An empty list lets everyone in.

use std::net::IpAddr;

/// One entry of a whitelist, checked when it's saved.
pub fn parse_entry(s: &str) -> Result<(IpAddr, u8), String> {
    let s = s.trim();
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: IpAddr = addr.trim().parse().map_err(|_| format!("\"{s}\" isn't an IP address or range"))?;
    let ip = canonical(ip);
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= max).ok_or_else(|| format!("\"{s}\" has a bad range size"))?,
        None => max,
    };
    Ok((ip, bits))
}

/// Check a whole list; returns the entries cleaned up, or the first bad one.
pub fn parse_list<I: IntoIterator<Item = S>, S: AsRef<str>>(items: I) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for s in items {
        let s = s.as_ref().trim();
        if s.is_empty() {
            continue;
        }
        parse_entry(s)?;
        if !out.iter().any(|o: &String| o == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

/// `ip` (as text, maybe with a port) is on the list, or the list is empty.
/// Entries that don't parse match nothing.
pub fn allowed(list: &[String], ip: &str) -> bool {
    if list.iter().all(|s| s.trim().is_empty()) {
        return true;
    }
    let Some(ip) = parse_ip(ip) else { return false };
    list.iter().filter_map(|e| parse_entry(e).ok()).any(|(net, bits)| contains(net, bits, ip))
}

/// An address as text (maybe with a port), IPv4-mapped IPv6 turned into IPv4.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(canonical(ip));
    }
    s.parse::<std::net::SocketAddr>().ok().map(|a| canonical(a.ip()))
}

/// `::ffff:1.2.3.4` (from a dual-stack socket) is the IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// `ip` is in the range `net/bits` (both from `parse_entry` / `parse_ip`).
pub fn contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits as u32) };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn matching() {
        assert!(allowed(&[], "1.2.3.4"));
        let w = l(&["192.168.1.0/24", "10.1.2.3", "2001:db8::/32"]);
        assert!(allowed(&w, "192.168.1.77"));
        assert!(allowed(&w, "192.168.1.77:5555"));
        assert!(allowed(&w, "::ffff:192.168.1.5"));
        assert!(allowed(&w, "10.1.2.3"));
        assert!(!allowed(&w, "10.1.2.4"));
        assert!(allowed(&w, "2001:db8:1::9"));
        assert!(!allowed(&w, "2001:db9::1"));
        assert!(!allowed(&w, "not an ip"));
        assert!(allowed(&l(&["0.0.0.0/0"]), "8.8.8.8"));
    }

    #[test]
    fn parsing() {
        assert_eq!(parse_list(["  10.0.0.0/8 ", "", "10.0.0.0/8", "::1"]).unwrap(), l(&["10.0.0.0/8", "::1"]));
        assert!(parse_list(["10.0.0.0/33"]).is_err());
        assert!(parse_list(["example.com"]).is_err());
    }
}
