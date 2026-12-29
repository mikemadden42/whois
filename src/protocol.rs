//! Pure protocol logic: server selection, query formatting, response
//! filtering and referral detection. Nothing in here touches the network,
//! so all of it is unit tested below.

pub const ABUSEHOST: &str = "whois.abuse.net";
pub const ANICHOST: &str = "whois.arin.net";
pub const DENICHOST: &str = "whois.denic.de";
pub const DKNICHOST: &str = "whois.dk-hostmaster.dk";
pub const FNICHOST: &str = "whois.afrinic.net";
pub const GNICHOST: &str = "whois.nic.gov";
pub const IANAHOST: &str = "whois.iana.org";
pub const INICHOST: &str = "whois.internic.net";
pub const KNICHOST: &str = "whois.krnic.net";
pub const LNICHOST: &str = "whois.lacnic.net";
pub const MNICHOST: &str = "whois.ra.net";
pub const PDBHOST: &str = "whois.peeringdb.com";
pub const PNICHOST: &str = "whois.apnic.net";
pub const QNICHOST_TAIL: &str = ".whois-servers.net";
pub const RNICHOST: &str = "whois.ripe.net";
pub const VNICHOST: &str = "whois.verisign-grs.com";

/// Service name of the whois port. Apple's /etc/services calls it "nicname".
#[cfg(target_vendor = "apple")]
pub const DEFAULT_PORT: &str = "nicname";
#[cfg(not(target_vendor = "apple"))]
pub const DEFAULT_PORT: &str = "whois";

const CHOPSPAM: &[u8] = b">>> Last update of WHOIS database:";

/// Query flags (the -Q, -R and -S options).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub recurse: bool,
    pub quick: bool,
    pub spam_me: bool,
}

/// Servers to use for names with a well-known suffix. The empty suffix is
/// the default and matches any non-empty name.
const WHOIS_WHERE: &[(&str, &str)] = &[
    // Various handles
    ("-ARIN", ANICHOST),
    ("-NICAT", "at.whois-servers.net"),
    ("-NORID", "no.whois-servers.net"),
    ("-RIPE", RNICHOST),
    // Nominet's whois server doesn't return referrals to JANET
    (".ac.uk", "ac.uk.whois-servers.net"),
    (".gov.uk", "ac.uk.whois-servers.net"),
    ("", IANAHOST),
];

/// Line prefixes that introduce a referral to another whois server.
const WHOIS_REFERRAL: &[&str] = &[
    "whois:", // IANA
    "Whois Server:",
    "Registrar WHOIS Server:",              // corporatedomains.com
    "ReferralServer:  whois://",            // ARIN
    "ReferralServer:  rwhois://",           // ARIN
    "descr:          region. Please query", // AfriNIC
];

/// RIRs that assert ignorance rather than providing referrals. If one of
/// these lines appears, we guess that ARIN will be more helpful.
const ACTUALLY_ARIN: &[&str] = &[
    "netname:        ERX-NETBLOCK\n", // APNIC
    "netname:        NON-RIPE-NCC-MANAGED-ADDRESS-BLOCK\n",
];

/// The regional internet registries, in the order we fall back to them.
const RIRS: [&str; 5] = [ANICHOST, RNICHOST, PNICHOST, FNICHOST, LNICHOST];

/// Picks a server for `name` from its suffix, or `None` if `name` is empty.
pub fn choose_server(name: &[u8]) -> Option<&'static str> {
    WHOIS_WHERE
        .iter()
        .find(|(suffix, _)| name.len() > suffix.len() && ends_with_ci(name, suffix.as_bytes()))
        .map(|&(_, server)| server)
}

/// Builds the request line sent to `hostname` for `query`, CRLF included.
/// `canonname` is the canonical name the resolver gave for `hostname`.
pub fn format_query(
    query: &[u8],
    hostname: &str,
    canonname: Option<&str>,
    flags: Flags,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.len() + 16);
    let host = hostname.as_bytes();
    let is = |h: &str| host.eq_ignore_ascii_case(h.as_bytes());

    if !flags.spam_me && (is(DENICHOST) || is("de.whois-servers.net")) {
        let idn = !query.is_ascii();
        out.extend_from_slice(if idn { b"-T dn " } else { b"-T dn,ace " });
        out.extend_from_slice(query);
    } else if !flags.spam_me && (is(DKNICHOST) || is("dk.whois-servers.net")) {
        out.extend_from_slice(b"--show-handles ");
        out.extend_from_slice(query);
    } else if flags.spam_me || query.contains(&b' ') {
        out.extend_from_slice(query);
    } else if is(ANICHOST) {
        let is_asn = query.len() >= 2
            && query[..2].eq_ignore_ascii_case(b"AS")
            && query[2..].iter().all(u8::is_ascii_digit);
        if is_asn {
            out.extend_from_slice(b"+ a ");
            out.extend_from_slice(&query[2..]);
        } else {
            out.extend_from_slice(b"+ ");
            out.extend_from_slice(query);
        }
    } else if canonname.is_some_and(|c| c.eq_ignore_ascii_case(VNICHOST)) {
        out.extend_from_slice(b"domain ");
        out.extend_from_slice(query);
    } else {
        out.extend_from_slice(query);
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// A server to query next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referral {
    pub host: String,
    pub port: String,
}

/// What to do with one line of a server's response.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Print the line.
    Print,
    /// Drop the line and keep reading.
    Skip,
    /// Drop the line and stop reading.
    Stop,
    /// Print the line, then a blank line, and stop reading.
    PrintThenStop,
}

/// Filters one server's response line by line and watches for referrals.
pub struct ResponseFilter<'a> {
    flags: Flags,
    /// Port used for referrals that do not name one (the -p option).
    default_port: &'a str,
    /// RIR comment stripping: 2 = skip the leading comment block,
    /// 1 = stop at the next comment, 0 = off.
    comment: u8,
    pub referral: Option<Referral>,
}

impl<'a> ResponseFilter<'a> {
    pub fn new(hostname: &str, flags: Flags, default_port: &'a str) -> Self {
        let rir =
            hostname.eq_ignore_ascii_case(ANICHOST) || hostname.eq_ignore_ascii_case(RNICHOST);
        ResponseFilter {
            flags,
            default_port,
            comment: if !flags.spam_me && rir { 2 } else { 0 },
            referral: None,
        }
    }

    /// Classifies `line` (including its newline, if any).
    pub fn line(&mut self, line: &[u8]) -> Action {
        let first = line.first().copied().unwrap_or(0);

        // Nominet
        if !self.flags.spam_me && line == b"-- \r\n" {
            return Action::Stop;
        }
        // RIRs
        if self.comment == 1 && first == b'#' {
            return Action::Stop;
        } else if self.comment == 2 {
            if matches!(first, b'#' | b'%' | b'\r' | b'\n' | 0) {
                return Action::Skip;
            }
            self.comment = 1;
        }

        if self.flags.recurse && self.referral.is_none() {
            if let Some(r) = find_referral(line, self.default_port) {
                self.referral = Some(r);
            }
            if is_actually_arin(line) {
                self.referral = Some(Referral {
                    host: ANICHOST.to_owned(),
                    port: self.default_port.to_owned(),
                });
            }
        }

        // Verisign etc.
        if !self.flags.spam_me
            && line.len() >= CHOPSPAM.len()
            && (starts_with_ci(line, CHOPSPAM) || starts_with_ci(line, &CHOPSPAM[4..]))
        {
            return Action::PrintThenStop;
        }
        Action::Print
    }
}

/// Looks for a referral in `line`. Only the first matching prefix is
/// considered; a referral with an invalid port is ignored.
fn find_referral(line: &[u8], default_port: &str) -> Option<Referral> {
    let rest = skip_while(line, |c| c == b' ');
    let prefix = WHOIS_REFERRAL
        .iter()
        .find(|p| starts_with_ci(rest, p.as_bytes()))?;
    let rest = skip_while(&rest[prefix.len()..], |c| c == b' ');
    let host_len = rest.iter().take_while(|&&c| is_host_char(c)).count();
    if host_len == 0 {
        return None;
    }
    let host = String::from_utf8_lossy(&rest[..host_len]).into_owned();
    let rest = &rest[host_len..];

    if rest.first() != Some(&b':') {
        let port = default_port.to_owned();
        return Some(Referral { host, port });
    }
    let digits = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
    if (1..6).contains(&digits) {
        let port = String::from_utf8_lossy(&rest[1..1 + digits]).into_owned();
        return Some(Referral { host, port });
    }
    None // invalid port; don't recurse
}

/// Matches the C original's `strncmp(line, pattern, len) == 0`, which also
/// accepts a line that is a prefix of the pattern (e.g. a truncated last
/// line). NUL bytes end the comparison, as they do for strncmp.
fn is_actually_arin(line: &[u8]) -> bool {
    ACTUALLY_ARIN.iter().any(|pat| {
        let pat = pat.as_bytes();
        for (i, &c) in line.iter().enumerate() {
            match pat.get(i) {
                Some(&p) if p == c => {
                    if c == 0 {
                        return true;
                    }
                }
                None if c == 0 => return true,
                _ => return false,
            }
        }
        true
    })
}

/// Remembers which RIRs a query has visited, so that a referral back to one
/// of them is replaced with one we have not asked yet.
#[derive(Debug, Default)]
pub struct RirTracker {
    visited: [bool; RIRS.len()],
}

impl RirTracker {
    /// Records a visit to `hostname`, and returns the server to query next
    /// given the `referral` found in its response.
    pub fn next(
        &mut self,
        hostname: &str,
        referral: Option<Referral>,
        default_port: &str,
    ) -> Option<Referral> {
        let mut referral = referral;
        let mut need_alternative = false;
        for (i, rir) in RIRS.iter().enumerate() {
            if !self.visited[i] && rir.eq_ignore_ascii_case(hostname) {
                self.visited[i] = true;
            }
            if self.visited[i]
                && referral
                    .as_ref()
                    .is_some_and(|r| rir.eq_ignore_ascii_case(&r.host))
            {
                referral = None;
                need_alternative = true;
            }
        }
        if need_alternative {
            referral = RIRS
                .iter()
                .zip(self.visited)
                .find(|&(_, visited)| !visited)
                .map(|(rir, _)| Referral {
                    host: (*rir).to_owned(),
                    port: default_port.to_owned(),
                });
        }
        // Ignore self-referrals.
        referral.filter(|r| !r.host.eq_ignore_ascii_case(hostname))
    }
}

fn is_host_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'.' || c == b'-'
}

fn skip_while(s: &[u8], pred: impl Fn(u8) -> bool) -> &[u8] {
    let n = s.iter().take_while(|&&c| pred(c)).count();
    &s[n..]
}

fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn ends_with_ci(s: &[u8], suffix: &[u8]) -> bool {
    s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECURSE: Flags = Flags {
        recurse: true,
        quick: false,
        spam_me: false,
    };
    const SPAM: Flags = Flags {
        recurse: false,
        quick: false,
        spam_me: true,
    };

    fn q(query: &str, host: &str) -> String {
        String::from_utf8(format_query(query.as_bytes(), host, None, Flags::default())).unwrap()
    }

    #[test]
    fn chooses_server_by_suffix() {
        assert_eq!(choose_server(b"FOO-ARIN"), Some(ANICHOST));
        assert_eq!(choose_server(b"foo-ripe"), Some(RNICHOST));
        assert_eq!(choose_server(b"x-nicat"), Some("at.whois-servers.net"));
        assert_eq!(choose_server(b"ox.ac.uk"), Some("ac.uk.whois-servers.net"));
        assert_eq!(choose_server(b"example.com"), Some(IANAHOST));
        // The suffix alone is not enough: the name must be longer.
        assert_eq!(choose_server(b"-ARIN"), Some(IANAHOST));
        assert_eq!(choose_server(b""), None);
    }

    #[test]
    fn formats_queries() {
        assert_eq!(q("example.com", IANAHOST), "example.com\r\n");
        assert_eq!(q("example.de", DENICHOST), "-T dn,ace example.de\r\n");
        assert_eq!(
            q("bücher.de", "DE.whois-servers.net"),
            "-T dn bücher.de\r\n"
        );
        assert_eq!(q("example.dk", DKNICHOST), "--show-handles example.dk\r\n");
        assert_eq!(q("AS15169", ANICHOST), "+ a 15169\r\n");
        assert_eq!(q("as", ANICHOST), "+ a \r\n");
        assert_eq!(q("AS15169x", ANICHOST), "+ AS15169x\r\n");
        assert_eq!(q("8.8.8.8", ANICHOST), "+ 8.8.8.8\r\n");
        assert_eq!(q("n 8.8.8.8", ANICHOST), "n 8.8.8.8\r\n");
        let v = format_query(
            b"example.com",
            "whois.example",
            Some("WHOIS.verisign-grs.com"),
            Flags::default(),
        );
        assert_eq!(v, b"domain example.com\r\n");
        let s = format_query(b"AS1", ANICHOST, None, SPAM);
        assert_eq!(s, b"AS1\r\n");
    }

    #[test]
    fn finds_referrals() {
        let r = |l: &str| find_referral(l.as_bytes(), "43");
        let ref_ = |h: &str, p: &str| {
            Some(Referral {
                host: h.into(),
                port: p.into(),
            })
        };
        assert_eq!(
            r("whois:        whois.verisign-grs.com\n"),
            ref_("whois.verisign-grs.com", "43")
        );
        assert_eq!(
            r("   Registrar WHOIS Server: whois.markmonitor.com\r\n"),
            ref_("whois.markmonitor.com", "43")
        );
        assert_eq!(
            r("ReferralServer:  rwhois://rwhois.example.net:4321\n"),
            ref_("rwhois.example.net", "4321")
        );
        assert_eq!(
            r("ReferralServer:  whois://whois.ripe.net\n"),
            ref_("whois.ripe.net", "43")
        );
        assert_eq!(r("ReferralServer:  whois://host:123456\n"), None);
        assert_eq!(r("ReferralServer:  whois://host:\n"), None);
        assert_eq!(r("whois:\n"), None);
        assert_eq!(r("refer: whois.example\n"), None);
    }

    #[test]
    fn actually_arin_matches_like_strncmp() {
        assert!(is_actually_arin(b"netname:        ERX-NETBLOCK\n"));
        assert!(!is_actually_arin(b"netname:        ERX-NETBLOCK2\n"));
        assert!(!is_actually_arin(b"\n"));
        assert!(is_actually_arin(b"netname:")); // prefix quirk of the original
    }

    #[test]
    fn strips_rir_comments() {
        let mut f = ResponseFilter::new(ANICHOST, Flags::default(), "43");
        assert_eq!(f.line(b"# ARIN WHOIS data\n"), Action::Skip);
        assert_eq!(f.line(b"\n"), Action::Skip);
        assert_eq!(f.line(b"NetRange: 8.0.0.0\n"), Action::Print);
        assert_eq!(f.line(b"\n"), Action::Print);
        assert_eq!(f.line(b"# trailer\n"), Action::Stop);

        let mut f = ResponseFilter::new(ANICHOST, SPAM, "43");
        assert_eq!(f.line(b"# ARIN WHOIS data\n"), Action::Print);
    }

    #[test]
    fn stops_at_nominet_and_chopspam() {
        let mut f = ResponseFilter::new(IANAHOST, Flags::default(), "43");
        assert_eq!(f.line(b"-- \r\n"), Action::Stop);
        assert_eq!(
            f.line(b">>> Last update of WHOIS database: 2026-12-29 <<<\r\n"),
            Action::PrintThenStop
        );
        assert_eq!(
            f.line(b"Last update of WHOIS database: 2026-12-29\r\n"),
            Action::PrintThenStop
        );
        let mut f = ResponseFilter::new(IANAHOST, SPAM, "43");
        assert_eq!(f.line(b"-- \r\n"), Action::Print);
    }

    #[test]
    fn keeps_first_referral_only() {
        let mut f = ResponseFilter::new(IANAHOST, RECURSE, "43");
        f.line(b"whois: one.example\n");
        f.line(b"whois: two.example\n");
        assert_eq!(f.referral.unwrap().host, "one.example");
    }

    #[test]
    fn avoids_revisiting_rirs() {
        let mut t = RirTracker::default();
        let to = |h: &str| {
            Some(Referral {
                host: h.into(),
                port: "43".into(),
            })
        };
        // IANA refers to ARIN.
        assert_eq!(t.next(IANAHOST, to(ANICHOST), "43"), to(ANICHOST));
        // ARIN refers to RIPE.
        assert_eq!(t.next(ANICHOST, to(RNICHOST), "43"), to(RNICHOST));
        // RIPE says "ask ARIN": we have, so try APNIC instead.
        assert_eq!(t.next(RNICHOST, to(ANICHOST), "43"), to(PNICHOST));
        // Self-referrals end the chain.
        assert_eq!(t.next("a.example", to("A.EXAMPLE"), "43"), None);
    }
}
