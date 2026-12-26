use crate::{Checked, Reason, MOST_TAGS};

fn wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn whitespace(b: u8) -> bool {
    wsp(b) || b == 13 || b == 10
}

pub fn trim(mut bytes: &[u8]) -> &[u8] {
    while !bytes.is_empty() && whitespace(bytes[0]) {
        bytes = &bytes[1..];
    }
    while !bytes.is_empty() && whitespace(bytes[bytes.len() - 1]) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

pub fn position(bytes: &[u8], needle: u8) -> Option<usize> {
    bytes.iter().position(|&b| b == needle)
}

pub struct Tags {
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Tags {
    pub fn parse(raw: &[u8]) -> Checked<Self> {
        if raw.iter().filter(|&&b| b == b';').count() >= MOST_TAGS {
            return Err(Reason::TooMuch);
        }
        let (pairs, _) = syntax::tags(raw).ok_or(Reason::Malformed("tag-list"))?;
        Ok(Self { pairs })
    }

    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.pairs.iter().find(|pair| pair.0 == name).map(|pair| pair.1.as_slice())
    }

    pub fn require(&self, name: &[u8]) -> Checked<&[u8]> {
        self.get(name).ok_or(Reason::Malformed("missing-tag"))
    }

    pub fn begins_with(&self, name: &[u8]) -> bool {
        self.pairs[0].0 == name
    }
}

pub fn decode(bytes: &[u8]) -> Checked<Vec<u8>> {
    syntax::decode(bytes).ok_or(Reason::Malformed("base64"))
}

pub fn word(value: &[u8]) -> bool {
    !value.is_empty()
        && value[0].is_ascii_alphabetic()
        && value[value.len() - 1] != b'-'
        && value.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

// RFC 6376 section 2.11. Whitespace may split a hex escape.
fn quoted(raw: &[u8]) -> Checked<Vec<u8>> {
    let mut bytes = raw.iter().copied().filter(|&b| !whitespace(b));
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'=' {
            let high = nibble(bytes.next())?;
            let low = nibble(bytes.next())?;
            out.push(high * 16 + low);
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

fn nibble(b: Option<u8>) -> Checked<u8> {
    match b {
        Some(c @ b'0'..=b'9') => Ok(c - 48),
        Some(c @ b'A'..=b'F') => Ok(c - 65 + 10),
        _ => Err(Reason::Malformed("quoted-printable")),
    }
}

pub fn identity(value: &[u8]) -> Checked<Vec<u8>> {
    let address = quoted(value)?;
    let at = address.iter().rposition(|&b| b == b'@').ok_or(Reason::Malformed("identity"))?;
    let local = &address[..at];
    if local.starts_with(b"\"") {
        if local.len() < 2 || !local.ends_with(b"\"") {
            return Err(Reason::Malformed("quoted-local"));
        }
        let mut escaped = false;
        for &b in &local[1..local.len() - 1] {
            if !(32..=126).contains(&b) || (!escaped && b == b'"') {
                return Err(Reason::Malformed("quoted-local"));
            }
            escaped = !escaped && b == b'\\';
        }
        if escaped {
            return Err(Reason::Malformed("quoted-local"));
        }
    } else if !local.is_empty() {
        for atom in local.split(|&b| b == b'.') {
            if atom.is_empty()
                || atom
                    .iter()
                    .any(|b| !b.is_ascii_alphanumeric() && !b"!#$%&'*+-/=?^_`{|}~".contains(b))
            {
                return Err(Reason::Malformed("local-part"));
            }
        }
    }
    Ok(address[at + 1..].to_vec())
}

pub fn optional(tags: &Tags) -> Checked<()> {
    if let Some(query) = tags.get(b"q") {
        let mut found = false;
        for method in query.split(|&b| b == b':') {
            let method = trim(method);
            if method == b"dns/txt" {
                found = true;
            } else if let Some(slash) = position(method, b'/') {
                if !word(&method[..slash]) || method[slash + 1..].contains(&b'|') {
                    return Err(Reason::Malformed("query-method"));
                }
                quoted(&method[slash + 1..])?;
            } else if !word(method) {
                return Err(Reason::Malformed("query-method"));
            }
        }
        if !found {
            return Err(Reason::Malformed("query"));
        }
    }
    // Diagnostic copies never participate in h selection.
    if let Some(copies) = tags.get(b"z") {
        for copy in copies.split(|&b| b == b'|') {
            let colon = position(copy, b':').ok_or(Reason::Malformed("copy-colon"))?;
            let name = trim(&copy[..colon]);
            if name.is_empty() || name.iter().any(|&b| b < 33 || b > 126) {
                return Err(Reason::Malformed("copy-name"));
            }
            quoted(&copy[colon + 1..])?;
        }
    }
    Ok(())
}
