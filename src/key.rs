use crate::parse::{decode, trim, word, Tags};
use crate::{Checked, Reason};

pub enum Key {
    Rsa(Vec<u8>, Vec<u8>),
    Ed([u8; 32]),
}

pub fn record(txt: &[u8], algorithm: &[u8], subdomain: bool) -> Checked<(Key, bool)> {
    if txt.iter().any(|&b| b == 13 || b == 10) {
        return Err(Reason::Key("txt-line"));
    }
    let tags = Tags::parse(txt).map_err(own)?;
    if let Some(version) = tags.get(b"v") {
        if !tags.begins_with(b"v") || version != b"DKIM1" {
            return Err(Reason::Key("key-version"));
        }
    }
    if !listed(tags.get(b"h").unwrap_or(b"sha256"), b"sha256")? {
        return Err(Reason::Key("key-hash"));
    }
    let service = tags.get(b"s").unwrap_or(b"*");
    if !listed(service, b"email")? && !listed(service, b"*")? {
        return Err(Reason::Key("key-service"));
    }
    let mut testing = false;
    if let Some(flags) = tags.get(b"t") {
        if listed(flags, b"s")? && subdomain {
            return Err(Reason::Key("strict-identity"));
        }
        testing = listed(flags, b"y")?;
    }

    let public = decode(tags.require(b"p").map_err(own)?).map_err(own)?;
    if public.is_empty() {
        return Err(Reason::Revoked);
    }
    let kind = tags.get(b"k").unwrap_or(b"rsa");
    if algorithm == b"ed25519-sha256" && kind == b"ed25519" {
        let key = public.as_slice().try_into().map_err(|_| Reason::Key("ed25519-key"))?;
        return Ok((Key::Ed(key), testing));
    }
    if algorithm != b"rsa-sha256" || kind != b"rsa" {
        return Err(Reason::Key("key-algorithm"));
    }
    let (n, e) = rsa_key(&public)?;
    Ok((Key::Rsa(n.to_vec(), e.to_vec()), testing))
}

// The shared readers speak of the signature. Here the record is what they read.
fn own(reason: Reason) -> Reason {
    match reason {
        Reason::Malformed(word) => Reason::Key(word),
        other => other,
    }
}

fn listed(list: &[u8], wanted: &[u8]) -> Checked<bool> {
    let mut found = false;
    for part in list.split(|&b| b == b':') {
        let item = trim(part);
        let service_star = item == b"*" && (wanted == b"email" || wanted == b"*");
        if !service_star && !word(item) {
            return Err(Reason::Key("key-list"));
        }
        if item == wanted {
            found = true;
        }
    }
    Ok(found)
}

// RFC 6376 section 3.6.1 names RSAPublicKey. Appendix C uses SubjectPublicKeyInfo.
fn rsa_key(bytes: &[u8]) -> Checked<(&[u8], &[u8])> {
    let mut sequence = exact(bytes, 48)?;
    if sequence.starts_with(&[48]) {
        let (identifier, rest) = element(sequence, 48)?;
        if identifier != [6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0] {
            return Err(Reason::Key("rsa-identifier"));
        }
        let bits = exact(rest, 3)?;
        if !bits.starts_with(&[0]) {
            return Err(Reason::Key("rsa-bits"));
        }
        sequence = exact(&bits[1..], 48)?;
    }

    let (modulus, rest) = element(sequence, 2)?;
    let n = positive(modulus)?;
    let e = positive(exact(rest, 2)?)?;
    if !rsa::allowed(n, e) {
        return Err(Reason::KeySize);
    }
    Ok((n, e))
}

fn positive(bytes: &[u8]) -> Checked<&[u8]> {
    if bytes.is_empty() || bytes[0] >= 128 {
        return Err(Reason::Key("der-integer"));
    }
    if bytes[0] != 0 {
        return Ok(bytes);
    }
    if bytes.len() < 2 || bytes[1] < 128 {
        return Err(Reason::Key("der-integer"));
    }
    Ok(&bytes[1..])
}

fn exact(bytes: &[u8], tag: u8) -> Checked<&[u8]> {
    let (value, tail) = element(bytes, tag)?;
    if !tail.is_empty() {
        return Err(Reason::Key("der-trailing"));
    }
    Ok(value)
}

fn element(bytes: &[u8], tag: u8) -> Checked<(&[u8], &[u8])> {
    if bytes.len() < 2 || bytes[0] != tag {
        return Err(Reason::Key("der-tag"));
    }
    let (start, size) = match bytes[1] {
        n if n < 128 => (2, n as usize),
        129 if bytes.len() >= 3 && bytes[2] >= 128 => (3, bytes[2] as usize),
        130 if bytes.len() >= 4 && bytes[2] != 0 => {
            (4, bytes[2] as usize * 256 + bytes[3] as usize)
        }
        _ => return Err(Reason::Key("der-length")),
    };
    let end = start + size;
    if end > bytes.len() {
        return Err(Reason::Key("der-short"));
    }
    Ok((&bytes[start..end], &bytes[end..]))
}
