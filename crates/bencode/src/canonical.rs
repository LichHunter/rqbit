//! Strict ("canonical") bencoding checks on raw bytes.
//!
//! The deserializer in this crate is lenient on purpose (it reads what real-world torrents
//! contain). BEP 52 wants metadata that is rejected, not repaired, when it isn't canonical,
//! so this module offers an opt-in strict check that works on the raw bytes. It never
//! changes how anything is deserialized.
//!
//! The scan is iterative, with an explicit depth limit, so hostile input can't overflow the
//! stack. A value is canonical when:
//! - integers have no leading zeros, no `-0` and no `+`;
//! - string lengths have no leading zeros;
//! - dictionary keys are strings, in strictly increasing byte order (so no duplicates);
//! - nothing follows the value.

#![allow(clippy::needless_return)]

#[derive(thiserror::Error, Debug, PartialEq, Eq, Clone, Copy)]
pub enum CanonicalError {
    #[error("unexpected end of data")]
    Eof,
    #[error("invalid bencode at offset {0}")]
    Invalid(usize),
    #[error("non-canonical integer at offset {0} (leading zero or negative zero)")]
    NonCanonicalInteger(usize),
    #[error("non-canonical string length at offset {0} (leading zero)")]
    NonCanonicalLength(usize),
    #[error("dictionary key at offset {0} is not a string")]
    KeyNotString(usize),
    #[error("dictionary keys are not sorted, at offset {0}")]
    UnsortedKeys(usize),
    #[error("duplicate dictionary key at offset {0}")]
    DuplicateKey(usize),
    #[error("nesting deeper than {0} levels")]
    DepthExceeded(usize),
    #[error("{0} trailing bytes after the value")]
    TrailingBytes(usize),
}

struct Frame<'a> {
    is_dict: bool,
    expecting_key: bool,
    last_key: Option<&'a [u8]>,
}

/// Check that `buf` is exactly one canonical bencoded value, nested at most `max_depth` deep.
pub fn check_canonical(buf: &[u8], max_depth: usize) -> Result<(), CanonicalError> {
    let consumed = scan(buf, max_depth, true)?;
    if consumed != buf.len() {
        return Err(CanonicalError::TrailingBytes(buf.len() - consumed));
    }
    return Ok(());
}

/// Check that `buf` starts with one well-formed bencoded value nested at most `max_depth`
/// deep, without insisting on canonical form (key order, leading zeros). Returns the number
/// of bytes the value takes; trailing bytes are not an error here.
pub fn check_well_formed(buf: &[u8], max_depth: usize) -> Result<usize, CanonicalError> {
    return scan(buf, max_depth, false);
}

fn scan(buf: &[u8], max_depth: usize, strict: bool) -> Result<usize, CanonicalError> {
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut pos = 0usize;
    loop {
        let top_is_key_position = stack.last().is_some_and(|f| f.is_dict && f.expecting_key);
        let byte = *buf.get(pos).ok_or(CanonicalError::Eof)?;

        if top_is_key_position {
            if byte == b'e' {
                pos += 1;
                stack.pop();
                if complete_value(&mut stack) {
                    return Ok(pos);
                }
                continue;
            }
            if !byte.is_ascii_digit() {
                return Err(CanonicalError::KeyNotString(pos));
            }
            let key_pos = pos;
            let (key, next) = parse_string(buf, pos, strict)?;
            pos = next;
            let frame = stack.last_mut().expect("checked above");
            if strict && let Some(last) = frame.last_key {
                match last.cmp(key) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => return Err(CanonicalError::DuplicateKey(key_pos)),
                    std::cmp::Ordering::Greater => {
                        return Err(CanonicalError::UnsortedKeys(key_pos));
                    }
                }
            }
            frame.last_key = Some(key);
            frame.expecting_key = false;
            continue;
        }

        match byte {
            b'd' | b'l' => {
                if stack.len() >= max_depth {
                    return Err(CanonicalError::DepthExceeded(max_depth));
                }
                stack.push(Frame {
                    is_dict: byte == b'd',
                    expecting_key: byte == b'd',
                    last_key: None,
                });
                pos += 1;
            }
            b'e' if stack.last().is_some_and(|f| !f.is_dict) => {
                pos += 1;
                stack.pop();
                if complete_value(&mut stack) {
                    return Ok(pos);
                }
            }
            b'i' => {
                pos = parse_integer(buf, pos, strict)?;
                if complete_value(&mut stack) {
                    return Ok(pos);
                }
            }
            b'0'..=b'9' => {
                let (_, next) = parse_string(buf, pos, strict)?;
                pos = next;
                if complete_value(&mut stack) {
                    return Ok(pos);
                }
            }
            _ => return Err(CanonicalError::Invalid(pos)),
        }
    }
}

/// A value was completed. Returns true when it was the top-level one.
fn complete_value(stack: &mut [Frame<'_>]) -> bool {
    match stack.last_mut() {
        None => return true,
        Some(frame) => {
            if frame.is_dict {
                frame.expecting_key = true;
            }
            return false;
        }
    }
}

fn parse_integer(buf: &[u8], start: usize, strict: bool) -> Result<usize, CanonicalError> {
    let mut pos = start + 1;
    let negative = buf.get(pos) == Some(&b'-');
    if negative {
        pos += 1;
    }
    let digits_start = pos;
    while buf.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
    }
    let digits = &buf[digits_start..pos];
    if digits.is_empty() {
        return match buf.get(pos) {
            None => Err(CanonicalError::Eof),
            Some(_) => Err(CanonicalError::Invalid(start)),
        };
    }
    match buf.get(pos) {
        Some(b'e') => {}
        Some(_) => return Err(CanonicalError::Invalid(start)),
        None => return Err(CanonicalError::Eof),
    }
    if strict && ((digits.len() > 1 && digits[0] == b'0') || (negative && digits == b"0")) {
        return Err(CanonicalError::NonCanonicalInteger(start));
    }
    return Ok(pos + 1);
}

fn parse_string(buf: &[u8], start: usize, strict: bool) -> Result<(&[u8], usize), CanonicalError> {
    let mut pos = start;
    while buf.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
    }
    let digits = &buf[start..pos];
    match buf.get(pos) {
        Some(b':') => {}
        Some(_) => return Err(CanonicalError::Invalid(start)),
        None => return Err(CanonicalError::Eof),
    }
    if strict && digits.len() > 1 && digits[0] == b'0' {
        return Err(CanonicalError::NonCanonicalLength(start));
    }
    let len = std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or(CanonicalError::Invalid(start))?;
    let body_start = pos + 1;
    let body_end = body_start
        .checked_add(len)
        .filter(|end| *end <= buf.len())
        .ok_or(CanonicalError::Eof)?;
    return Ok((&buf[body_start..body_end], body_end));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical() {
        for good in [
            &b"i0e"[..],
            b"i-5e",
            b"i123e",
            b"0:",
            b"4:spam",
            b"le",
            b"de",
            b"d3:bar4:spam3:fooi42ee",
            b"d1:ad1:bi1eee",
            b"ld1:ai1eeli2eee",
        ] {
            assert_eq!(check_canonical(good, 8), Ok(()), "{:?}", good);
        }
    }

    #[test]
    fn rejects_non_canonical_integers() {
        assert_eq!(
            check_canonical(b"i07e", 8),
            Err(CanonicalError::NonCanonicalInteger(0))
        );
        assert_eq!(
            check_canonical(b"i00e", 8),
            Err(CanonicalError::NonCanonicalInteger(0))
        );
        assert_eq!(
            check_canonical(b"i-0e", 8),
            Err(CanonicalError::NonCanonicalInteger(0))
        );
        assert_eq!(
            check_canonical(b"i-01e", 8),
            Err(CanonicalError::NonCanonicalInteger(0))
        );
        assert_eq!(check_canonical(b"i+1e", 8), Err(CanonicalError::Invalid(0)));
        assert_eq!(check_canonical(b"ie", 8), Err(CanonicalError::Invalid(0)));
        assert_eq!(check_canonical(b"i-e", 8), Err(CanonicalError::Invalid(0)));
        assert_eq!(check_canonical(b"i12", 8), Err(CanonicalError::Eof));
    }

    #[test]
    fn rejects_non_canonical_lengths() {
        assert_eq!(
            check_canonical(b"01:a", 8),
            Err(CanonicalError::NonCanonicalLength(0))
        );
        assert_eq!(check_canonical(b"5:abc", 8), Err(CanonicalError::Eof));
    }

    #[test]
    fn rejects_unsorted_and_duplicate_keys() {
        assert_eq!(
            check_canonical(b"d1:bi1e1:ai2ee", 8),
            Err(CanonicalError::UnsortedKeys(7))
        );
        assert_eq!(
            check_canonical(b"d1:ai1e1:ai2ee", 8),
            Err(CanonicalError::DuplicateKey(7))
        );
        // Keys are compared as bytes, not by length first.
        assert_eq!(
            check_canonical(b"d2:aai1e1:bi2ee", 8),
            Ok(()),
            "aa < b bytewise"
        );
        assert_eq!(
            check_canonical(b"d1:bi1e2:aai2ee", 8),
            Err(CanonicalError::UnsortedKeys(7))
        );
    }

    #[test]
    fn rejects_non_string_keys() {
        assert_eq!(
            check_canonical(b"di1ei2ee", 8),
            Err(CanonicalError::KeyNotString(1))
        );
    }

    #[test]
    fn rejects_trailing_bytes_and_garbage() {
        assert_eq!(
            check_canonical(b"i1e\n", 8),
            Err(CanonicalError::TrailingBytes(1))
        );
        assert_eq!(check_canonical(b"", 8), Err(CanonicalError::Eof));
        assert_eq!(check_canonical(b"x", 8), Err(CanonicalError::Invalid(0)));
        assert_eq!(check_canonical(b"d1:a", 8), Err(CanonicalError::Eof));
        assert_eq!(
            check_canonical(b"d1:ae", 8),
            Err(CanonicalError::Invalid(4))
        );
    }

    #[test]
    fn depth_is_limited_without_recursion() {
        let mut deep = vec![b'l'; 100_000];
        deep.extend(std::iter::repeat_n(b'e', 100_000));
        assert_eq!(
            check_canonical(&deep, 64),
            Err(CanonicalError::DepthExceeded(64))
        );
        let mut ok = vec![b'l'; 64];
        ok.extend(std::iter::repeat_n(b'e', 64));
        assert_eq!(check_canonical(&ok, 64), Ok(()));
    }

    #[test]
    fn well_formed_is_lenient() {
        // Unsorted keys and leading zeros are fine, and the length of the value is returned.
        assert_eq!(check_well_formed(b"d1:bi01e1:ai2eeXYZ", 8), Ok(15));
        assert_eq!(
            check_well_formed(b"ld1:ai1eeee", 1),
            Err(CanonicalError::DepthExceeded(1))
        );
    }
}
