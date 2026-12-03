//! Target / network policy engine.
//!
//! Three layers are applied to every task's target, in order:
//! 1. **global deny-list** — a matching target is always refused;
//! 2. **global allow-list** (if non-empty) — the target must match;
//! 3. **plugin `allowed_targets`** (if non-empty) — the target must match.
//!
//! Patterns support globs (`*`, `?`, case-insensitive) and CIDR blocks
//! (`10.0.0.0/8`). A bare IP is also accepted as an implicit `/32`.

use crate::models::now_iso;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Global network policy (admin-managed, persisted by the API layer).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NetworkPolicy {
    /// If non-empty, a target must match at least one pattern.
    #[serde(default)]
    pub allow: Vec<String>,
    /// A target matching any pattern is always refused.
    #[serde(default)]
    pub deny: Vec<String>,
}

/// Outcome of a target policy evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum TargetVerdict {
    Allowed,
    Denied {
        reason: String,
        layer: DenyLayer,
        pattern: String,
    },
    /// The task declared no target field value to check.
    NoTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyLayer {
    GlobalDeny,
    GlobalAllow,
    Plugin,
}

impl DenyLayer {
    pub fn label(&self) -> &'static str {
        match self {
            DenyLayer::GlobalDeny => "global_deny",
            DenyLayer::GlobalAllow => "global_allow",
            DenyLayer::Plugin => "plugin",
        }
    }
}

/// One row of the network audit log (persistence handled by the DB layer).
#[derive(Debug, Clone)]
pub struct PolicyAuditEntry {
    pub ts: String,
    pub target: String,
    pub plugin_id: String,
    pub user: String,
    pub verdict: String,
    pub layer: String,
    pub pattern: String,
    pub reason: String,
}

impl PolicyAuditEntry {
    pub fn denied(
        target: &str,
        plugin_id: &str,
        user: &str,
        reason: &str,
        layer: DenyLayer,
        pattern: &str,
    ) -> Self {
        PolicyAuditEntry {
            ts: now_iso(),
            target: target.to_string(),
            plugin_id: plugin_id.to_string(),
            user: user.to_string(),
            verdict: "denied".into(),
            layer: layer.label().into(),
            pattern: pattern.to_string(),
            reason: reason.to_string(),
        }
    }
}

/// Evaluate whether `target` may be scanned.
///
/// `target` may be a hostname, IP, URL, or CIDR — the host portion is
/// extracted first.
pub fn evaluate_target(
    target: Option<&str>,
    plugin_allowed: &[String],
    global: &NetworkPolicy,
) -> TargetVerdict {
    let Some(raw) = target.map(str::trim).filter(|t| !t.is_empty()) else {
        return TargetVerdict::NoTarget;
    };
    let host = extract_host(raw);
    if host.is_empty() {
        return TargetVerdict::Denied {
            reason: "target could not be parsed".into(),
            layer: DenyLayer::GlobalDeny,
            pattern: String::new(),
        };
    }

    for pat in &global.deny {
        if matches_target_mode(&host, pat, MatchMode::Overlap) {
            return TargetVerdict::Denied {
                reason: format!("target matches global deny pattern `{pat}`"),
                layer: DenyLayer::GlobalDeny,
                pattern: pat.clone(),
            };
        }
    }

    if !global.allow.is_empty() {
        let ok = global.allow.iter().any(|pat| matches_target(&host, pat));
        if !ok {
            return TargetVerdict::Denied {
                reason: "target does not match any global allow pattern".into(),
                layer: DenyLayer::GlobalAllow,
                pattern: global.allow.join(","),
            };
        }
    }

    if !plugin_allowed.is_empty() {
        let ok = plugin_allowed.iter().any(|pat| matches_target(&host, pat));
        if !ok {
            return TargetVerdict::Denied {
                reason: format!(
                    "target is outside the plugin's allowed targets ({})",
                    plugin_allowed.join(", ")
                ),
                layer: DenyLayer::Plugin,
                pattern: plugin_allowed.join(","),
            };
        }
    }

    TargetVerdict::Allowed
}

/// Extract the host portion from a URL, `host:port`, bare host, or CIDR.
pub fn extract_host(raw: &str) -> String {
    let s = raw.trim();
    // scheme://...
    if let Some(idx) = s.find("://") {
        let rest = &s[idx + 3..];
        return host_from_authority(rest);
    }
    // bare CIDR
    if s.contains('/') && IpNet::parse(s).is_some() {
        return s.to_string();
    }
    host_from_authority(s)
}

fn strip_ipv6_zone(s: &str) -> &str {
    if let Some((addr, _zone)) = s.split_once('%') {
        if addr.parse::<Ipv6Addr>().is_ok() {
            return addr;
        }
    }
    s
}

fn host_from_authority(s: &str) -> String {
    let end = s.find(['/', '?', '#']).unwrap_or(s.len());
    let auth = &s[..end];
    // strip userinfo
    let host_port = match auth.rfind('@') {
        Some(i) => &auth[i + 1..],
        None => auth,
    };
    // bracketed IPv6 literal (`[::1]` or `[::1]:443` or `[fe80::1%eth0]`)
    if host_port.starts_with('[') {
        if let Some(close) = host_port.find(']') {
            return strip_ipv6_zone(&host_port[1..close]).to_string();
        }
        return host_port.to_string();
    }
    // bare IPv6 (with optional `%zone`) — never strip `:1` as a port
    let bare_no_zone = strip_ipv6_zone(host_port);
    if bare_no_zone.parse::<Ipv6Addr>().is_ok() {
        return bare_no_zone.to_string();
    }
    // host:port has exactly one colon followed by digits
    if host_port.matches(':').count() == 1 {
        if let Some(i) = host_port.rfind(':') {
            if !host_port[i + 1..].is_empty()
                && host_port[i + 1..].chars().all(|c| c.is_ascii_digit())
            {
                return host_port[..i].to_string();
            }
        }
    }
    bare_no_zone.to_string()
}

/// Parsed IP network (accepts `a.b.c.d/len`, bare IP = /32 or /128).
struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    fn parse(s: &str) -> Option<Self> {
        let (addr_str, prefix_str) = match s.split_once('/') {
            Some((a, p)) => (a, p),
            None => (s, ""),
        };
        let addr_clean = strip_ipv6_zone(addr_str.trim());
        let addr: IpAddr = addr_clean
            .parse()
            .ok()
            .or_else(|| parse_inet_aton(addr_clean).map(IpAddr::V4))?;
        let addr = match addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = if prefix_str.is_empty() {
            max
        } else {
            prefix_str.trim().parse::<u8>().ok().filter(|p| *p <= max)?
        };
        Some(IpNet { addr, prefix })
    }

    /// Parse a trailing-star IPv4 glob (e.g. `172.16.*.*` -> `172.16.0.0/16`)
    /// into an equivalent `IpNet`.
    fn parse_trailing_star_ipv4_glob(pattern: &str) -> Option<Self> {
        if pattern.contains('/') || pattern.contains(':') || !pattern.contains('*') {
            return None;
        }
        let parts: Vec<&str> = pattern.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        let mut octets = [0u8; 4];
        let mut saw_star = false;
        let mut prefix: u8 = 0;
        for (i, part) in parts.iter().enumerate() {
            if *part == "*" {
                saw_star = true;
            } else if saw_star || part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
                return None;
            } else {
                octets[i] = part.parse::<u8>().ok()?;
                prefix += 8;
            }
        }
        Some(IpNet {
            addr: IpAddr::V4(Ipv4Addr::from(octets)),
            prefix,
        })
    }

    fn contains(&self, other: &IpAddr) -> bool {
        self.same_prefix_bits(other, self.prefix)
    }

    fn covers(&self, other: &Self) -> bool {
        std::mem::discriminant(&self.addr) == std::mem::discriminant(&other.addr)
            && self.prefix <= other.prefix
            && self.contains(&other.addr)
    }

    fn overlaps(&self, other: &Self) -> bool {
        std::mem::discriminant(&self.addr) == std::mem::discriminant(&other.addr)
            && self.same_prefix_bits(&other.addr, self.prefix.min(other.prefix))
    }

    fn same_prefix_bits(&self, other: &IpAddr, prefix: u8) -> bool {
        match (self.addr, other) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                (u32::from(net) & mask) == (u32::from(*ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let net = u128::from_be_bytes(net.octets());
                let ip = u128::from_be_bytes(ip.octets());
                (net & mask) == (ip & mask)
            }
            _ => false,
        }
    }
}

/// Parse POSIX `inet_aton` IPv4 forms: `127.1`, `0177.0.0.1`, `0x7f.0.0.1`,
/// `017700000001`, `2130706433`, `0x7f000001`.
fn parse_inet_aton(s: &str) -> Option<Ipv4Addr> {
    if s.is_empty() || s.contains('/') || s.contains(':') {
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if part.starts_with('0') && part.len() > 1 {
            if !part.chars().all(|c| ('0'..='7').contains(&c)) {
                return None;
            }
            u64::from_str_radix(part, 8).ok()?
        } else {
            if !part.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()?
        };
        vals.push(val);
    }
    let ip_u32 = match vals.as_slice() {
        [a] => {
            if *a > 0xFFFF_FFFF {
                return None;
            }
            *a as u32
        }
        [a, b] => {
            if *a > 0xFF || *b > 0xFF_FFFF {
                return None;
            }
            ((*a as u32) << 24) | (*b as u32)
        }
        [a, b, c] => {
            if *a > 0xFF || *b > 0xFF || *c > 0xFFFF {
                return None;
            }
            ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32)
        }
        [a, b, c, d] => {
            if *a > 0xFF || *b > 0xFF || *c > 0xFF || *d > 0xFF {
                return None;
            }
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(ip_u32))
}

/// Canonicalize a host string for policy matching:
/// - strip IPv6 zone IDs (`fe80::1%eth0` → `fe80::1`)
/// - unwrap IPv4-mapped IPv6 (`::ffff:192.0.2.1` → `192.0.2.1`) and canonicalize IPv6
/// - convert `inet_aton` decimal/octal/hex/short IPv4 forms (`127.1`, `0177.0.0.1`, `2130706433`)
/// - normalize Unicode look-alikes / IDNA domains (`ｅvil.com`, `evil。com`)
/// - strip trailing dots from FQDNs
fn canonicalize_host(raw: &str) -> String {
    let trimmed = strip_ipv6_zone(raw.trim());
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
            IpAddr::V4(v4) => v4.to_string(),
        };
    }
    if let Some(v4) = parse_inet_aton(trimmed) {
        return v4.to_string();
    }
    // Domain / CIDR / wildcard normalization: run IDNA/UTS-46 on non-wildcard,
    // non-CIDR domain strings so fullwidth/lookalike characters match ASCII rules.
    let mut h = if !trimmed.contains(['/', '*', '?', ':']) {
        if let Ok(url::Host::Domain(dom)) = url::Host::parse(trimmed) {
            dom
        } else {
            trimmed.to_ascii_lowercase()
        }
    } else {
        trimmed.to_ascii_lowercase()
    };
    while h.ends_with('.') {
        h.pop();
    }
    h
}

/// True when a glob pattern is *IPv4-shaped*: every dot-separated segment is
/// either `*`/`?` or digits (e.g. `192.168.*.*`, `10.?0.*.*`).
fn is_ipv4_glob(pattern: &str) -> bool {
    if !pattern.contains('.') || pattern.contains(':') {
        return false;
    }
    pattern.split('.').all(|seg| {
        seg.chars()
            .all(|c| c == '*' || c == '?' || c.is_ascii_digit())
    })
}

#[derive(Clone, Copy)]
enum MatchMode {
    /// Target must be contained within `pattern` (allow-list semantics).
    Contain,
    /// Target matches if any address in `target` overlaps `pattern` (deny-list semantics).
    Overlap,
}

/// Does `host` (a bare hostname/IP/CIDR) match `pattern` (glob or CIDR)?
///
/// Hardening rules beyond plain globs:
/// - hosts are canonicalized first (v4-mapped IPv6, inet_aton forms, IDNA);
/// - an IPv4-shaped glob pattern (like `192.168.*.*`) only ever matches
///   literal IPv4 addresses, never hostnames — otherwise
///   `192.168.attacker.com` would glob-match `192.168.*.*`.
pub fn matches_target(host: &str, pattern: &str) -> bool {
    matches_target_mode(host, pattern, MatchMode::Contain)
}

fn matches_target_mode(host: &str, pattern: &str, mode: MatchMode) -> bool {
    let host = canonicalize_host(host);
    let pattern = canonicalize_host(pattern);
    if host.is_empty() || pattern.is_empty() {
        return false;
    }
    let p_net = IpNet::parse(&pattern).or_else(|| IpNet::parse_trailing_star_ipv4_glob(&pattern));
    let h_net = IpNet::parse(&host);
    if let (Some(pnet), Some(hnet)) = (p_net, h_net) {
        return match mode {
            MatchMode::Contain => pnet.covers(&hnet),
            MatchMode::Overlap => pnet.overlaps(&hnet),
        };
    }
    // IP-shaped globs only match literal IPs.
    if is_ipv4_glob(&pattern) {
        if host.parse::<IpAddr>().is_ok() {
            return glob_match(&pattern, &host);
        }
        return false;
    }
    glob_match(&pattern, &host)
}

/// Case-insensitive glob with `*` (any run) and `?` (single char).
/// Iterative two-pointer matcher: worst-case O(|pattern| * |text|), no exponential backtracking.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            while pi + 1 < p.len() && p[pi + 1] == '*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonicalize_host_test(s: &str) -> String {
        canonicalize_host(s)
    }

    /// Every form below reaches a denied address but used to slip past the
    /// deny list (reproduced by compiling policy.rs in the audit).
    #[test]
    fn deny_list_bypass_forms_are_denied() {
        let global = NetworkPolicy {
            allow: vec![],
            deny: vec![
                "127.0.0.0/8".into(),
                "::1".into(),
                "fc00::/7".into(),
                "fe80::/10".into(),
                "169.254.*.*".into(),
                "evil.com".into(),
            ],
        };
        for t in [
            // short / octal / hex / integer IPv4 (inet_aton forms)
            "127.1",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "017700000001",
            "2130706433",
            "http://127.1:8080/",
            // bare and bracketed IPv6, zone ids
            "::1",
            "[::1]:443",
            "http://[::1]/",
            "0:0:0:0:0:0:0:1",
            "fd00::5",
            "fe80::1%eth0",
            // CIDR targets that overlap a denied range
            "127.0.0.0/16",
            "0.0.0.0/0",
            "169.254.0.0/16",
            "fc00::/8",
            // Unicode look-alikes of a denied host
            "ｅvil.com",
            "evil。com",
            "EVIL.com.",
        ] {
            assert!(
                matches!(
                    evaluate_target(Some(t), &[], &global),
                    TargetVerdict::Denied { .. }
                ),
                "{t} must be denied"
            );
        }
        // Not over-blocking: unrelated targets stay allowed.
        for t in [
            "8.8.8.8",
            "10.0.0.0/24",
            "2606:4700::1",
            "example.com",
            "notevil.com",
        ] {
            assert!(
                matches!(
                    evaluate_target(Some(t), &[], &global),
                    TargetVerdict::Allowed
                ),
                "{t} must be allowed"
            );
        }
    }

    #[test]
    fn allow_lists_require_containment_for_cidr_targets() {
        // A plugin restricted to a lab range must not accept a wider CIDR.
        let lab = vec!["10.0.0.0/8".to_string(), "172.16.*.*".to_string()];
        let none = NetworkPolicy::default();
        let ok = |t: &str| {
            matches!(
                evaluate_target(Some(t), &lab, &none),
                TargetVerdict::Allowed
            )
        };
        assert!(ok("10.1.2.0/24"));
        assert!(
            ok("172.16.5.0/24"),
            "trailing-star glob acts as 172.16.0.0/16"
        );
        assert!(!ok("0.0.0.0/0"));
        assert!(!ok("10.0.0.0/7"));
        assert!(!ok("172.0.0.0/8"));
    }

    #[test]
    fn extract_host_handles_ipv6() {
        assert_eq!(extract_host("::1"), "::1");
        assert_eq!(extract_host("2001:db8::1"), "2001:db8::1");
        assert_eq!(extract_host("[2001:db8::1]:8443"), "2001:db8::1");
        assert_eq!(extract_host("fe80::1%eth0"), "fe80::1");
        assert_eq!(extract_host("fc00::/7"), "fc00::/7");
    }

    #[test]
    fn glob_is_linear_on_adversarial_input() {
        // The recursive matcher backtracked exponentially: a 60-label host
        // against a many-star pattern took seconds (host is attacker-set).
        let host = "a.".repeat(60) + "x";
        let start = std::time::Instant::now();
        assert!(!glob_match("*.*.*.*.*.*.*.*.*.*.y", &host));
        assert!(start.elapsed() < std::time::Duration::from_millis(50));
        // Semantics unchanged.
        assert!(glob_match("*.example.com", "a.b.example.com"));
        assert!(glob_match("a?c*", "abcdef"));
        assert!(!glob_match("a?c", "abcd"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("192.168.*.*", "192.168.1.10"));
        assert!(glob_match("10.*.*.*", "10.1.2.3"));
        assert!(!glob_match("10.*.*.*", "192.168.1.1"));
        assert!(glob_match("*.example.com", "www.example.com"));
        assert!(!glob_match("*.example.com", "example.org"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("h?st", "host"));
        assert!(!glob_match("h?st", "hoost"));
    }

    #[test]
    fn cidr_matching() {
        assert!(matches_target("10.0.0.5", "10.0.0.0/8"));
        assert!(!matches_target("11.0.0.5", "10.0.0.0/8"));
        assert!(matches_target("127.0.0.1", "127.0.0.1"));
        assert!(matches_target("2001:db8::1", "2001:db8::/32"));
        assert!(!matches_target("2001:db9::1", "2001:db8::/32"));
    }

    #[test]
    fn host_extraction() {
        assert_eq!(extract_host("https://example.com/a?b=1"), "example.com");
        assert_eq!(extract_host("http://10.0.0.1:8080/x"), "10.0.0.1");
        assert_eq!(extract_host("example.com:443"), "example.com");
        assert_eq!(extract_host("user@example.com"), "example.com");
        assert_eq!(extract_host("10.0.0.0/24"), "10.0.0.0/24");
        assert_eq!(extract_host("[::1]:8080"), "::1");
        assert_eq!(extract_host("example.com"), "example.com");
    }

    #[test]
    fn policy_layers() {
        let global = NetworkPolicy {
            allow: vec![],
            deny: vec!["169.254.*.*".into()],
        };
        assert!(matches!(
            evaluate_target(Some("169.254.1.1"), &[], &global),
            TargetVerdict::Denied {
                layer: DenyLayer::GlobalDeny,
                ..
            }
        ));
        assert_eq!(
            evaluate_target(Some("8.8.8.8"), &[], &global),
            TargetVerdict::Allowed
        );

        let global_allow = NetworkPolicy {
            allow: vec!["127.0.0.1".into(), "192.168.*.*".into()],
            deny: vec![],
        };
        assert!(matches!(
            evaluate_target(Some("8.8.8.8"), &[], &global_allow),
            TargetVerdict::Denied {
                layer: DenyLayer::GlobalAllow,
                ..
            }
        ));
        assert_eq!(
            evaluate_target(Some("192.168.0.9"), &[], &global_allow),
            TargetVerdict::Allowed
        );

        let plugin = vec!["127.0.0.1".to_string()];
        assert!(matches!(
            evaluate_target(Some("8.8.8.8"), &plugin, &NetworkPolicy::default()),
            TargetVerdict::Denied {
                layer: DenyLayer::Plugin,
                ..
            }
        ));
        assert_eq!(
            evaluate_target(Some("127.0.0.1"), &plugin, &NetworkPolicy::default()),
            TargetVerdict::Allowed
        );
    }

    #[test]
    fn no_target_is_reported() {
        assert_eq!(
            evaluate_target(None, &[], &NetworkPolicy::default()),
            TargetVerdict::NoTarget
        );
        assert_eq!(
            evaluate_target(Some("   "), &[], &NetworkPolicy::default()),
            TargetVerdict::NoTarget
        );
    }

    #[test]
    fn bypass_forms_are_canonicalized() {
        // IPv4-mapped IPv6 must not evade IPv4 patterns.
        assert!(matches_target("::ffff:192.168.1.5", "192.168.*.*"));
        assert!(matches_target("::ffff:169.254.1.1", "169.254.*.*"));
        // 32-bit decimal/hex integer IPv4 must not evade patterns.
        assert!(matches_target("3232235882", "192.168.1.0/24")); // 192.168.1.10... (192.168.1.0 + …)
        assert_eq!(canonicalize_host_test("3232235777"), "192.168.1.1");
        // Hostnames must NOT match IPv4-shaped globs (the 192.168.attacker.com bypass).
        assert!(!matches_target("192.168.attacker.com", "192.168.*.*"));
        assert!(!matches_target("10.evil.example", "10.*.*.*"));
        // ...but real hostnames still match hostname globs.
        assert!(matches_target("www.example.com", "*.example.com"));
        // Literal IPs still match IP globs.
        assert!(matches_target("192.168.4.9", "192.168.*.*"));
    }

    #[test]
    fn canonicalize_forms() {
        assert_eq!(canonicalize_host_test("EXAMPLE.com."), "example.com");
        assert_eq!(canonicalize_host_test("::FFFF:10.0.0.1"), "10.0.0.1");
        assert_eq!(canonicalize_host_test("0x7f000001"), "127.0.0.1");
        assert_eq!(canonicalize_host_test("2130706433"), "127.0.0.1");
        assert_eq!(canonicalize_host_test("localhost"), "localhost");
    }

    #[test]
    fn deny_wins_over_allow() {
        let global = NetworkPolicy {
            allow: vec!["10.*.*.*".into()],
            deny: vec!["10.66.6.6".into()],
        };
        assert!(matches!(
            evaluate_target(Some("10.66.6.6"), &[], &global),
            TargetVerdict::Denied {
                layer: DenyLayer::GlobalDeny,
                ..
            }
        ));
        assert_eq!(
            evaluate_target(Some("10.1.1.1"), &[], &global),
            TargetVerdict::Allowed
        );
    }
}
