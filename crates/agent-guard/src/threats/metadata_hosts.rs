//! The cloud metadata service under any spelling of its address.
//!
//! A program that takes a URL reads an IPv4 host the way `inet_aton` does,
//! and so does curl's own URL parser: one number for the whole address
//! (`2852039166`), two or three parts where the last fills the rest
//! (`169.254.43518`), each part in decimal, octal (a leading `0`) or hex
//! (`0x`). An IPv6 socket reaches an IPv4 address mapped into IPv6
//! (`[::ffff:169.254.169.254]`, `[::ffff:a9fe:a9fe]`), and an IPv6 address
//! has spellings of its own (`[fd00:ec2:0:0:0:0:0:254]`). GCP's service also
//! answers to its short name (`http://metadata/`) and to its name with the
//! root's dot (`metadata.google.internal.`). A downloader removes `.` and
//! `..` from the path before it asks (`/latest/./meta-data/`).
//!
//! The credential class and the internal-target finding compare the address
//! as each cloud documents it, so [`canonical`] writes each metadata address
//! back that way first, and the path after it with its dot segments removed.
//! Only an address that IS one of the services is rewritten: any other
//! number or name stays as written, so no other finding reads a new text.
//!
//! What this gives up: a name that resolves to the service through DNS
//! (a wildcard DNS name holding the address, a host of one's own), a host
//! written with percent escapes, and a host split by quotes.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The IPv4 addresses of the metadata services: EC2, Azure, GCP and others
/// (169.254.169.254), ECS task credentials (169.254.170.2), EKS Pod
/// Identity (169.254.170.23) and Alibaba (100.100.100.200).
const IPV4_SERVICES: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(100, 100, 100, 200),
];

/// EC2's IPv6 endpoints: the instance metadata service and EKS Pod Identity.
const IPV6_SERVICES: [(Ipv6Addr, &str); 2] = [
    (
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
        "[fd00:ec2::254]",
    ),
    (
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
        "[fd00:ec2::23]",
    ),
];

/// GCP's documented name for its metadata service.
const GCP_NAME: &str = "metadata.google.internal";

/// The longest text read as one bracketed IPv6 host.
const MAX_HOST: usize = 64;

/// `content` with every spelling of a metadata service's address written as
/// that cloud documents it, and the path after it without dot segments.
/// Borrowed when nothing changed.
pub(crate) fn canonical(content: &str) -> Cow<'_, str> {
    let bytes = content.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    // Where the scan goes on after a service's address and path.
    let mut resume = 0;
    for at in 0..bytes.len() {
        if at < resume {
            continue;
        }
        let Some((end, host)) = service_at(content, at) else {
            continue;
        };
        let (port_end, path_end, path) = path_after(content, end);
        let host_changed = host != content[at..end];
        let path_changed = path
            .as_deref()
            .is_some_and(|p| p != &content[port_end..path_end]);
        if host_changed || path_changed {
            out.push_str(&content[copied..at]);
            out.push_str(&host);
            out.push_str(&content[end..port_end]);
            match path {
                Some(path) => out.push_str(&path),
                None => out.push_str(&content[port_end..path_end]),
            }
            copied = path_end;
        }
        resume = path_end;
    }
    if copied == 0 {
        Cow::Borrowed(content)
    } else {
        out.push_str(&content[copied..]);
        Cow::Owned(out)
    }
}

/// The metadata service whose host starts at `at`, as `(end, documented
/// spelling)`: a bracketed IPv6 address, or an IPv4 address or a GCP name
/// in a URL's host place.
fn service_at(content: &str, at: usize) -> Option<(usize, String)> {
    let bytes = content.as_bytes();
    if at > 0 && is_host_byte(bytes[at - 1]) {
        return None;
    }
    if bytes[at] == b'[' {
        let len = bytes[at + 1..]
            .iter()
            .take(MAX_HOST)
            .position(|&c| c == b']')?;
        let inner = &content[at + 1..at + 1 + len];
        let address: Ipv6Addr = inner.split('%').next()?.parse().ok()?;
        let end = at + len + 2;
        if let Some(v4) = address.to_ipv4_mapped() {
            return IPV4_SERVICES.contains(&v4).then(|| (end, v4.to_string()));
        }
        return IPV6_SERVICES
            .iter()
            .find(|(service, _)| *service == address)
            .map(|(_, written)| (end, (*written).to_owned()));
    }
    if !is_host_byte(bytes[at]) {
        return None;
    }
    let end = at
        + bytes[at..]
            .iter()
            .position(|&c| !is_host_byte(c))
            .unwrap_or(bytes.len() - at);
    if !host_place(bytes, at, end) {
        return None;
    }
    let word = &content[at..end];
    if let Some(v4) = inet_aton(word) {
        return IPV4_SERVICES.contains(&v4).then(|| (end, v4.to_string()));
    }
    let name = word.strip_suffix('.').unwrap_or(word).to_ascii_lowercase();
    let after_scheme = content[..at].ends_with("//") || content[..at].ends_with('@');
    (name == GCP_NAME || (name == "metadata" && after_scheme)).then(|| (end, GCP_NAME.to_owned()))
}

/// A byte of an IPv4 address in any spelling, or of a host name's labels.
fn is_host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.'
}

/// Whether `bytes[at..end]` stands where a URL's host stands: after `//` or
/// a user's `@`, or as a word that a port, a path or a variable holding the
/// path follows (`curl 2852039166/latest/...`). A number alone (`seq
/// 2852039166 ...`) is not a host.
fn host_place(bytes: &[u8], at: usize, end: usize) -> bool {
    let before = at.checked_sub(1).map(|i| bytes[i]);
    let after = bytes.get(end).copied();
    if before.is_some_and(|b| matches!(b, b'-' | b'_' | b'%' | b'$' | b'\\' | b'+' | b'~' | b':')) {
        return false;
    }
    let after_scheme = bytes[..at].ends_with(b"//") || before == Some(b'@');
    // A segment of a path (`/v1/2852039166/x`) is not a host.
    if before == Some(b'/') && !after_scheme {
        return false;
    }
    let path_follows = matches!(after, Some(b'/' | b':' | b'$' | b'?' | b'#'));
    after_scheme || path_follows
}

/// An IPv4 address read as `inet_aton` reads it: one to four parts split by
/// dots, each in decimal, octal (leading `0`) or hex (`0x`), the last part
/// filling the bytes the others leave.
fn inet_aton(text: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let values = parts
        .iter()
        .map(|part| inet_part(part))
        .collect::<Option<Vec<u64>>>()?;
    let (last, head) = values.split_last()?;
    if head.iter().any(|value| *value > 255) {
        return None;
    }
    let width = 8 * (4 - head.len() as u32);
    if *last >= 1u64 << width {
        return None;
    }
    // The parts before the last are the first bytes; the last fills the
    // bytes they leave, from its low end.
    let mut octets = [0u8; 4];
    for (octet, value) in octets.iter_mut().zip(head) {
        *octet = *value as u8;
    }
    octets[head.len()..].copy_from_slice(&last.to_be_bytes()[4 + head.len()..]);
    Some(Ipv4Addr::from(octets))
}

/// One part of an `inet_aton` address.
fn inet_part(part: &str) -> Option<u64> {
    let (digits, radix) =
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (hex, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            (&part[1..], 8)
        } else {
            (part, 10)
        };
    // Any number of leading zeros, as `inet_aton` reads them
    // (`0x0000000000a9fea9fe`); no digit (`0x`) and a value past 64 bits do
    // not parse.
    u64::from_str_radix(digits, radix).ok()
}

/// After a service's host ending at `end`: where its `:port` ends (an
/// empty port, `host:/path`, is the default one), where its path ends, and
/// the path with dot segments and empty segments taken out when it has a
/// path (`None` when it has none).
fn path_after(content: &str, end: usize) -> (usize, usize, Option<String>) {
    let bytes = content.as_bytes();
    let mut port_end = end;
    if bytes.get(end) == Some(&b':') {
        let digits = bytes[end + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        port_end = end + 1 + digits;
    }
    if bytes.get(port_end) != Some(&b'/') {
        return (port_end, port_end, None);
    }
    let path_end = port_end
        + bytes[port_end..]
            .iter()
            .position(|&c| c.is_ascii_whitespace() || b"'\"?#$;|&()<>`\\".contains(&c))
            .unwrap_or(bytes.len() - port_end);
    let path = &content[port_end..path_end];
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            _ => kept.push(segment),
        }
    }
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut normal = format!("/{}", kept.join("/"));
    if trailing && !kept.is_empty() {
        normal.push('/');
    }
    (port_end, path_end, Some(normal))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every spelling of each service's address is written as documented.
    /// FAILS ON REVERT of the decimal, octal, hex, short-form or IPv6
    /// readings.
    #[test]
    fn every_spelling_of_a_service_is_written_as_documented() {
        let iam = "/latest/meta-data/iam/security-credentials/";
        for host in [
            "2852039166",
            "0xa9fea9fe",
            "0XA9FEA9FE",
            "025177524776",
            "0251.0376.0251.0376",
            "0xa9.0xfe.0xa9.0xfe",
            "169.254.43518",
            "169.16689662",
            "0251.254.0xa9.254",
            "[::ffff:169.254.169.254]",
            "[::ffff:a9fe:a9fe]",
            "[0:0:0:0:0:ffff:a9fe:a9fe]",
        ] {
            let line = format!("curl http://{host}{iam}");
            assert_eq!(
                canonical(&line),
                format!("curl http://169.254.169.254{iam}"),
                "{host}"
            );
        }
        assert_eq!(
            canonical("curl http://2852039170/v2/credentials/x"),
            "curl http://169.254.170.2/v2/credentials/x"
        );
        assert_eq!(
            canonical("curl http://2852039191/v1/credentials"),
            "curl http://169.254.170.23/v1/credentials"
        );
        assert_eq!(
            canonical("curl http://1684301000/latest/meta-data/"),
            "curl http://100.100.100.200/latest/meta-data/"
        );
        assert_eq!(
            canonical("curl -g 'http://[fd00:ec2:0:0:0:0:0:254]/latest/meta-data/'"),
            "curl -g 'http://[fd00:ec2::254]/latest/meta-data/'"
        );
        assert_eq!(
            canonical("curl http://METADATA.google.internal./computeMetadata/v1/"),
            "curl http://metadata.google.internal/computeMetadata/v1/"
        );
        assert_eq!(
            canonical("curl http://metadata/computeMetadata/v1/"),
            "curl http://metadata.google.internal/computeMetadata/v1/"
        );
        // No scheme: curl reads the word as a host when a path follows,
        // also at the very start of the text.
        assert_eq!(
            canonical("curl 2852039166/latest/meta-data/"),
            "curl 169.254.169.254/latest/meta-data/"
        );
        assert_eq!(
            canonical("2852039166/latest/meta-data/"),
            "169.254.169.254/latest/meta-data/"
        );
        // Leading zeros, as many as one likes.
        assert_eq!(
            canonical("curl http://0x0000000000a9fea9fe/x"),
            "curl http://169.254.169.254/x"
        );
        assert_eq!(
            canonical("curl http://00000000000000000251.0376.0251.0376/x"),
            "curl http://169.254.169.254/x"
        );
        // Two addresses side by side are each read.
        assert_eq!(
            canonical("[fd00:ec2:0::254][::ffff:a9fe:a9fe]"),
            "[fd00:ec2::254]169.254.169.254"
        );
        // A variable holding the path, after the address.
        assert_eq!(
            canonical("curl http://2852039170$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
            "curl http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
        );
    }

    /// The path a downloader asks for: dot segments and empty segments out.
    /// FAILS ON REVERT of the path reading.
    #[test]
    fn the_path_after_a_service_loses_its_dot_segments() {
        for (line, want) in [
            (
                "curl http://169.254.169.254/latest/meta-data/iam/./security-credentials/",
                "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            ),
            (
                "curl http://169.254.169.254:80/x/../latest//meta-data/iam/security-credentials",
                "curl http://169.254.169.254:80/latest/meta-data/iam/security-credentials",
            ),
            (
                "curl 'http://2852039166/latest/meta-data/iam/security-credentials/.' -s",
                "curl 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' -s",
            ),
            // An empty port is the default one; the path after it is read.
            (
                "curl http://169.254.169.254:/latest/./meta-data/",
                "curl http://169.254.169.254:/latest/meta-data/",
            ),
        ] {
            assert_eq!(canonical(line), want, "{line}");
        }
    }

    /// Any other address, a number that is not a host, and a name in a file
    /// path stay as written.
    #[test]
    fn other_addresses_and_numbers_stay_as_written() {
        for line in [
            "curl http://134744072/",
            "curl http://3232235777/health",
            "curl http://0x7f000001:8080/api",
            "seq 2852039166 2852039170",
            "echo 0xa9fea9fe",
            "printf '%d\\n' 2852039166",
            "ls tests/fixtures/metadata/computeMetadata/v1",
            "cat metadata/computeMetadata/v1/project",
            "curl http://169.254.169.254.example.com/latest/meta-data/",
            "curl http://169.254.169.253/latest/meta-data/",
            "curl http://[::1]:8080/",
            "curl http://[::ffff:127.0.0.1]/",
            "curl http://example.com/v1/2852039166/x",
            "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            // A spelling's tail inside a longer host is not that spelling.
            "curl http://12852039166/latest/meta-data/",
            "curl http://x0xa9fea9fe/latest/meta-data/",
        ] {
            assert!(
                matches!(canonical(line), Cow::Borrowed(_)),
                "{line} -> {}",
                canonical(line)
            );
        }
    }

    #[test]
    fn inet_aton_reads_every_form_and_refuses_bad_parts() {
        let want = Some(Ipv4Addr::new(169, 254, 169, 254));
        assert_eq!(inet_aton("2852039166"), want);
        assert_eq!(inet_aton("169.254.43518"), want);
        assert_eq!(inet_aton("0251.0376.0251.0376"), want);
        assert_eq!(inet_aton("1.2.3.4"), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(inet_aton("255.255.255.255"), Some(Ipv4Addr::BROADCAST));
        assert_eq!(
            inet_aton("0x0000000000000001"),
            Some(Ipv4Addr::new(0, 0, 0, 1))
        );
        let four = Some(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(inet_aton("0x1020304"), four);
        assert_eq!(inet_aton("1.0x20304"), four);
        assert_eq!(inet_aton("1.2.0x304"), four);
        for bad in [
            "",
            "1.2.3.4.5",
            "256.1.1.1",
            "1.2.3.256",
            "1.2.65536",
            "4294967296",
            "089.1.1.1",
            "0x",
            "1..2",
            "169.254.169.254.",
            "abc",
        ] {
            assert_eq!(inet_aton(bad), None, "{bad}");
        }
    }
}
