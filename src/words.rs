use crate::parse::{decode, position};

// In these a byte below 128 is always the ASCII character. In ISO-2022-JP, Big5, GBK and Shift_JIS it can be half of another.
const PLAIN: [&str; 25] = [
    "us-ascii", "utf-8", "iso-8859-1", "iso-8859-2", "iso-8859-3", "iso-8859-4", "iso-8859-5", "iso-8859-6",
    "iso-8859-7", "iso-8859-8", "iso-8859-9", "iso-8859-13", "iso-8859-15", "windows-1250", "windows-1251",
    "windows-1252", "windows-1253", "windows-1254", "windows-1255", "windows-1256", "windows-1257", "koi8-r",
    "koi8-u", "gb2312", "euc-kr",
];

/// Whether no encoded word (RFC 2047) in a From value hides an address. Some mail programs decode the
/// words first and look for the address afterwards.
pub fn harmless(mut value: &[u8]) -> bool {
    while let Some(start) = find(value, b"=?") {
        let Some(rest) = harmless_word(&value[start + 2..]) else {
            return false;
        };
        if find(&value[..start], b"?=").is_some() {
            return false;
        }
        value = rest;
    }
    find(value, b"?=").is_none()
}

fn find(bytes: &[u8], pair: &[u8; 2]) -> Option<usize> {
    bytes.windows(2).position(|two| two == pair)
}

/// What stands behind the word, if the word is whole and its text has nothing of an address.
fn harmless_word(bytes: &[u8]) -> Option<&[u8]> {
    let (charset, rest) = until_mark(bytes)?;
    let (encoding, rest) = until_mark(rest)?;
    let (text, rest) = until_mark(rest)?;
    let rest = rest.strip_prefix(b"=")?;
    if !PLAIN.iter().any(|name| name.as_bytes().eq_ignore_ascii_case(charset)) {
        return None;
    }
    let shown = match encoding {
        b"B" | b"b" => decode(text).ok()?,
        b"Q" | b"q" => unescape(text)?,
        _ => return None,
    };
    let hidden = shown.iter().any(|&b| b < 32 || matches!(b, b'<' | b'>' | b'@' | 127));
    if hidden { None } else { Some(rest) }
}

fn until_mark(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = position(bytes, b'?')?;
    Some((&bytes[..end], &bytes[end + 1..]))
}

fn unescape(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut bytes = text.iter();
    while let Some(&b) = bytes.next() {
        if b == b'=' {
            let high = (*bytes.next()? as char).to_digit(16)?;
            let low = (*bytes.next()? as char).to_digit(16)?;
            out.push((high * 16 + low) as u8);
        } else {
            out.push(b);
        }
    }
    Some(out)
}
