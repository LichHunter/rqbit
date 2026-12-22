use std::{
    net::SocketAddr,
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
    ensure!(
        buffer.starts_with(b"BT-SEARCH * HTTP/1.1\r\n"),
        "invalid LSD request line"
    );
    for (index, byte) in buffer.iter().enumerate() {
        if *byte == b'\n' {
            ensure!(index > 0 && buffer[index - 1] == b'\r', "LSD requires CRLF");
        }
        if *byte == b'\r' {
            ensure!(buffer.get(index + 1) == Some(&b'\n'), "LSD requires CRLF");
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let end = match request.parse(buffer).context("invalid LSD request")? {
        httparse::Status::Complete(end) => end,
        httparse::Status::Partial => anyhow::bail!("incomplete LSD announce"),
    };
    ensure!(
        buffer[end..].is_empty() || &buffer[end..] == b"\r\n",
        "unexpected LSD body"
    );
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
            let parsed: SocketAddr = from_utf8(header.value)?
                .parse()
                .context("invalid LSD Host")?;
            ensure!(
                parsed == SocketAddr::V4(LSD_IPV4) || parsed == SocketAddr::V6(LSD_IPV6),
                "incorrect LSD multicast Host"
            );
            host = Some(parsed);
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
    fn rejects_incomplete_requests_and_bodies() {
        let packet = message(b"");
        let header_end = packet.len() - 2;
        for length in 0..header_end {
            assert!(
                parse_announce(&packet[..length]).is_err(),
                "length={length}"
            );
        }
        assert!(parse_announce(&packet[..header_end]).is_ok());
        for suffix in [&b"body"[..], &b"\r\n"[..], &b"BT-SEARCH * HTTP/1.1\r\n"[..]] {
            let mut invalid = packet.clone();
            invalid.extend_from_slice(suffix);
            assert!(parse_announce(&invalid).is_err());
        }
    }

    #[test]
    fn rejects_wrong_request_line_and_line_endings() {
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
        assert!(parse_announce(packet.replace("\r\n", "\n").as_bytes()).is_err());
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
            "239.192.152.143",
            "[ff02::1]:6771",
            "[ff15::efc0:988f]:1",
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
