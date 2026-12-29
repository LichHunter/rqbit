use std::{
    net::{IpAddr, SocketAddr},
    str::{FromStr, from_utf8},
};

use anyhow::{Context, ensure};
use librqbit_core::Id20;

use crate::{LSD_IPV4, LSD_IPV6};

pub(crate) const MAX_PACKET_BYTES: usize = 1400;
const MAX_HEADERS: usize = 64;

#[derive(Debug)]
pub(crate) struct AnnounceMessage<'a> {
    pub hashes: Vec<Id20>,
    pub cookie: Option<&'a [u8]>,
    pub host: SocketAddr,
    pub port: u16,
}

pub(crate) fn encode_announce(hashes: &[Id20], port: u16, is_v6: bool, cookie: &str) -> String {
    let host: SocketAddr = if is_v6 {
        LSD_IPV6.into()
    } else {
        LSD_IPV4.into()
    };
    let mut message = format!("BT-SEARCH * HTTP/1.1\r\nHost: {host}\r\nPort: {port}\r\n");
    for hash in hashes {
        message.push_str(&format!("Infohash: {}\r\n", hash.as_string()));
    }
    message.push_str(&format!("cookie: {cookie}\r\n\r\n\r\n"));
    return message;
}

pub(crate) fn parse_announce(buffer: &[u8]) -> anyhow::Result<AnnounceMessage<'_>> {
    ensure!(
        buffer.len() <= MAX_PACKET_BYTES,
        "LSD announce exceeds packet limit"
    );
    const REQUEST_LINE: &[u8] = b"BT-SEARCH * HTTP/1.1";
    // Real senders are not uniform about line endings: accept CRLF, bare LF and mixes.
    // httparse tolerates bare LF; stray CRs inside lines are rejected by it as invalid.
    ensure!(
        buffer.starts_with(REQUEST_LINE)
            && matches!(
                &buffer[REQUEST_LINE.len()..],
                [b'\n', ..] | [b'\r', b'\n', ..]
            ),
        "invalid LSD request line"
    );
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    // Anything after the blank line terminating the header block is ignored.
    match request.parse(buffer).context("invalid LSD request")? {
        httparse::Status::Complete(_) => {}
        httparse::Status::Partial => anyhow::bail!("incomplete LSD announce"),
    };
    let mut host = None;
    let mut port = None;
    let mut hashes = Vec::new();
    let mut cookie = None;
    let mut hashes_finished = false;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("infohash") {
            ensure!(!hashes_finished, "LSD Infohash headers must be consecutive");
            ensure!(
                header.value.len() == 40 && header.value.iter().all(u8::is_ascii_hexdigit),
                "invalid LSD infohash"
            );
            hashes.push(Id20::from_str(from_utf8(header.value)?)?);
            continue;
        }
        if !hashes.is_empty() {
            hashes_finished = true;
        }
        if header.name.eq_ignore_ascii_case("host") {
            ensure!(host.is_none(), "duplicate LSD Host");
            host = Some(parse_host(from_utf8(header.value)?)?);
        } else if header.name.eq_ignore_ascii_case("port") {
            ensure!(port.is_none(), "duplicate LSD Port");
            ensure!(
                !header.value.is_empty() && header.value.iter().all(u8::is_ascii_digit),
                "invalid LSD Port"
            );
            let parsed = from_utf8(header.value)?
                .parse::<u16>()
                .context("invalid LSD Port")?;
            ensure!(parsed != 0, "zero LSD Port");
            port = Some(parsed);
        } else if header.name.eq_ignore_ascii_case("cookie") {
            ensure!(cookie.is_none(), "duplicate LSD cookie");
            cookie = Some(header.value);
        }
    }
    ensure!(!hashes.is_empty(), "missing LSD Infohash");
    return Ok(AnnounceMessage {
        hashes,
        cookie,
        host: host.context("missing LSD Host")?,
        port: port.context("missing LSD Port")?,
    });
}

/// Parses a Host header value naming the LSD multicast group, with or without the port.
/// The address is compared as a parsed IP (so equivalent IPv6 spellings match); a different
/// group or an explicit port other than 6771 is rejected. Returns the canonical group address.
fn parse_host(value: &str) -> anyhow::Result<SocketAddr> {
    let value = value.trim();
    let (ip, port) = if let Some(rest) = value.strip_prefix('[') {
        let (ip, rest) = rest.split_once(']').context("invalid LSD Host")?;
        let port = match rest {
            "" => None,
            _ => Some(rest.strip_prefix(':').context("invalid LSD Host")?),
        };
        (ip, port)
    } else if value.bytes().filter(|byte| *byte == b':').count() == 1 {
        let (ip, port) = value.split_once(':').context("invalid LSD Host")?;
        (ip, Some(port))
    } else {
        (value, None)
    };
    let ip: IpAddr = ip.parse().context("invalid LSD Host")?;
    if let Some(port) = port {
        ensure!(
            !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()),
            "invalid LSD Host port"
        );
        ensure!(
            port.parse::<u16>().ok() == Some(LSD_IPV4.port()),
            "incorrect LSD Host port"
        );
    }
    return match ip {
        IpAddr::V4(ip) if ip == *LSD_IPV4.ip() => Ok(LSD_IPV4.into()),
        IpAddr::V6(ip) if ip == *LSD_IPV6.ip() => Ok(LSD_IPV6.into()),
        _ => anyhow::bail!("incorrect LSD multicast Host"),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(headers: &[u8]) -> Vec<u8> {
        let mut packet = b"BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: 12345\r\nInfohash: 0123456789abcdef0123456789ABCDEF01234567\r\n".to_vec();
        packet.extend_from_slice(headers);
        packet.extend_from_slice(b"\r\n\r\n");
        return packet;
    }

    #[test]
    fn opaque_cookie_unknown_headers_and_consecutive_hashes() {
        let packet = message(b"iNfOhAsH: 1123456789abcdef0123456789abcdef01234567\r\ncookie: client-\x80/non-numeric\r\nFuture: ignored\r\n");
        let parsed = parse_announce(&packet).unwrap();
        assert_eq!(parsed.hashes.len(), 2);
        assert_eq!(parsed.cookie, Some(&b"client-\x80/non-numeric"[..]));
        assert_eq!(parsed.port, 12345);
    }

    #[test]
    fn roundtrip_ipv4_ipv6_and_optional_cookie() {
        for is_v6 in [false, true] {
            let hashes = [Id20::new([0; 20]), Id20::new([255; 20])];
            let packet = encode_announce(&hashes, 65535, is_v6, "opaque-cookie");
            let parsed = parse_announce(packet.as_bytes()).unwrap();
            assert_eq!(parsed.hashes, hashes);
            assert_eq!(parsed.host.is_ipv6(), is_v6);
            assert_eq!(parsed.port, 65535);
            assert_eq!(parsed.cookie, Some(&b"opaque-cookie"[..]));
        }
        assert!(parse_announce(&message(b"")).unwrap().cookie.is_none());
        let packet = message(b"cookie: \r\n");
        assert_eq!(parse_announce(&packet).unwrap().cookie, Some(&b""[..]));
    }

    #[test]
    fn rejects_incomplete_requests_and_ignores_trailing_bytes() {
        let packet = message(b"");
        let header_end = packet.len() - 2;
        for length in 0..header_end {
            assert!(
                parse_announce(&packet[..length]).is_err(),
                "length={length}"
            );
        }
        assert!(parse_announce(&packet[..header_end]).is_ok());
        for suffix in [
            &b"body"[..],
            &b"\r\n"[..],
            &b"BT-SEARCH * HTTP/1.1\r\n"[..],
            &b"\x00\xff\r\n\r\n"[..],
        ] {
            let mut valid = packet.clone();
            valid.extend_from_slice(suffix);
            let parsed = parse_announce(&valid).unwrap();
            assert_eq!(parsed.hashes.len(), 1);
            assert_eq!(parsed.port, 12345);
        }
    }

    #[test]
    fn rejects_wrong_request_line_and_stray_cr() {
        let packet = String::from_utf8(message(b"")).unwrap();
        for line in [
            "GET * HTTP/1.1",
            "BT-SEARCH / HTTP/1.1",
            "BT-SEARCH * HTTP/1.0",
            "BT-SEARCH  * HTTP/1.1",
            "bt-search * HTTP/1.1",
        ] {
            assert!(
                parse_announce(packet.replace("BT-SEARCH * HTTP/1.1", line).as_bytes()).is_err(),
                "{line}"
            );
        }
        assert!(parse_announce(packet.replace("\r\n", "\r").as_bytes()).is_err());
        assert!(parse_announce(packet.replace("12345", "12\r345").as_bytes()).is_err());
    }

    #[test]
    fn accepts_lf_only_and_mixed_line_endings() {
        let packet = String::from_utf8(message(b"cookie: abc\r\n")).unwrap();
        let lf = packet.replace("\r\n", "\n");
        let parsed = parse_announce(lf.as_bytes()).unwrap();
        assert_eq!(parsed.hashes.len(), 1);
        assert_eq!(parsed.port, 12345);
        assert_eq!(parsed.cookie, Some(&b"abc"[..]));
        // Mixed: LF on the request line and Port, CRLF elsewhere, LF terminator.
        let mixed = packet
            .replacen("HTTP/1.1\r\n", "HTTP/1.1\n", 1)
            .replacen("Port: 12345\r\n", "Port: 12345\n", 1)
            .replace("\r\n\r\n\r\n", "\r\n\n");
        let parsed = parse_announce(mixed.as_bytes()).unwrap();
        assert_eq!(parsed.port, 12345);
        assert_eq!(parsed.cookie, Some(&b"abc"[..]));
        // LF-only with no trailing extra line.
        let short = lf.trim_end_matches('\n').to_owned() + "\n\n";
        assert!(parse_announce(short.as_bytes()).is_ok());
        // Missing terminating blank line is still incomplete.
        let open = lf.trim_end_matches('\n').to_owned() + "\n";
        assert!(parse_announce(open.as_bytes()).is_err());
    }

    #[test]
    fn accepts_host_with_or_without_port_and_equivalent_ipv6_spellings() {
        let packet = String::from_utf8(message(b"")).unwrap();
        for host in [
            "239.192.152.143",
            "239.192.152.143:6771",
            "239.192.152.143:06771",
        ] {
            let replaced = packet.replace("239.192.152.143:6771", host);
            let parsed = parse_announce(replaced.as_bytes())
                .unwrap_or_else(|error| panic!("{host}: {error:#}"));
            assert_eq!(parsed.host, SocketAddr::V4(LSD_IPV4));
        }
        for host in [
            "[ff15::efc0:988f]:6771",
            "[ff15::efc0:988f]",
            "ff15::efc0:988f",
            "[FF15::EFC0:988F]:6771",
            "[ff15:0:0:0:0:0:efc0:988f]:6771",
            "[ff15:0000:0000:0000:0000:0000:efc0:988f]",
            "[ff15::0:efc0:988f]:6771",
        ] {
            let replaced = packet.replace("239.192.152.143:6771", host);
            let parsed = parse_announce(replaced.as_bytes())
                .unwrap_or_else(|error| panic!("{host}: {error:#}"));
            assert_eq!(parsed.host, SocketAddr::V6(LSD_IPV6));
        }
    }

    #[test]
    fn rejects_inexact_zero_and_overflow_ports() {
        let packet = String::from_utf8(message(b"")).unwrap();
        for port in [
            "",
            "0",
            "00000",
            "65536",
            "-1",
            "+1",
            "123junk",
            "1 2",
            "1.0",
            "999999999999999999999999",
        ] {
            assert!(
                parse_announce(
                    packet
                        .replace("Port: 12345", &format!("Port: {port}"))
                        .as_bytes()
                )
                .is_err(),
                "{port}"
            );
        }
        for port in ["1", "00080", "65535"] {
            assert!(
                parse_announce(
                    packet
                        .replace("Port: 12345", &format!("Port: {port}"))
                        .as_bytes()
                )
                .is_ok(),
                "{port}"
            );
        }
    }

    #[test]
    fn rejects_wrong_hosts_duplicates_and_missing_headers() {
        let packet = String::from_utf8(message(b"")).unwrap();
        for host in [
            "127.0.0.1:6771",
            "239.192.152.143:6772",
            "239.192.152.143:",
            "239.192.152.143:67x1",
            "239.192.152.143:76771",
            "239.192.152.144",
            "[ff02::1]:6771",
            "[ff02::1]",
            "[ff15::efc0:988f]:1",
            "[ff15::efc0:988f]:",
            "[ff15::efc0:988f]6771",
            "[ff15::efc0:988f:6771",
            "ff15::efc0:988f:6771",
            "",
        ] {
            assert!(
                parse_announce(packet.replace("239.192.152.143:6771", host).as_bytes()).is_err(),
                "{host}"
            );
        }
        for header in [
            &b"Host: 239.192.152.143:6771\r\n"[..],
            &b"Port: 1\r\n"[..],
            &b"cookie: a\r\nCookie: b\r\n"[..],
        ] {
            assert!(parse_announce(&message(header)).is_err());
        }
        for header in [
            "Host: 239.192.152.143:6771\r\n",
            "Port: 12345\r\n",
            "Infohash: 0123456789abcdef0123456789ABCDEF01234567\r\n",
        ] {
            assert!(parse_announce(packet.replace(header, "").as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_nonhex_wrong_length_and_separated_hashes() {
        let packet = String::from_utf8(message(b"")).unwrap();
        for hash in [
            "0123456789abcdef0123456789abcdef0123456",
            "0123456789abcdef0123456789abcdef012345678",
            "z123456789abcdef0123456789abcdef01234567",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        ] {
            assert!(
                parse_announce(
                    packet
                        .replace("0123456789abcdef0123456789ABCDEF01234567", hash)
                        .as_bytes()
                )
                .is_err()
            );
        }
        assert!(
            parse_announce(&message(
                b"Future: ignored\r\nInfohash: 0123456789abcdef0123456789abcdef01234567\r\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn enforces_packet_size_bound() {
        let mut packet = message(b"Future: \r\n");
        let insertion = packet.len() - 6;
        packet.splice(
            insertion..insertion,
            vec![b'x'; MAX_PACKET_BYTES - packet.len()],
        );
        assert_eq!(packet.len(), MAX_PACKET_BYTES);
        assert!(parse_announce(&packet).is_ok());
        packet.insert(insertion, b'x');
        assert!(parse_announce(&packet).is_err());
    }
}
