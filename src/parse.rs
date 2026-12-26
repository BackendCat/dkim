use crate::Checked;

pub struct Field<'a> {
    pub key: &'a [u8],
    pub name: Vec<u8>,
    pub value: &'a [u8],
}

pub fn message(raw: &[u8]) -> Checked<(Vec<Field<'_>>, &[u8])> {
    if !wire::lines(raw) {
        return Err("line-ending");
    }
    let mut fields = Vec::new();
    let mut start = 0;
    while start < raw.len() {
        if raw[start] == 13 {
            return Ok((fields, &raw[start + 2..]));
        }
        if wsp(raw[start]) {
            return Err("orphan-fold");
        }

        let mut end = start;
        while end < raw.len() {
            if raw[end] == 13 {
                if end + 2 == raw.len() || !wsp(raw[end + 2]) {
                    break;
                }
                end += 2;
            } else {
                end += 1;
            }
        }
        if end == raw.len() {
            return Err("unfinished-field");
        }
        let field = &raw[start..end];
        let colon = position(field, b':').ok_or("field-colon")?;
        let key = &field[..colon];
        if key.contains(&13) || field.contains(&0) {
            return Err("field-syntax");
        }
        let name = field_name(trim(key))?;
        fields.push(Field { key, name, value: &field[colon + 1..] });
        start = end + 2;
    }
    Ok((fields, &[]))
}

pub fn field_name(bytes: &[u8]) -> Checked<Vec<u8>> {
    if bytes.is_empty() || bytes.iter().any(|&b| b < 33 || b > 126 || b == b':') {
        return Err("field-name");
    }
    Ok(wire::name(bytes))
}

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

struct Tag<'a> {
    name: &'a [u8],
    value: &'a [u8],
    begin: usize,
    end: usize,
}

pub struct Tags<'a> {
    raw: &'a [u8],
    pairs: Vec<Tag<'a>>,
}

impl<'a> Tags<'a> {
    pub fn parse(raw: &'a [u8]) -> Checked<Self> {
        let mut pairs: Vec<Tag<'a>> = Vec::new();
        let mut offset = 0;
        while offset < raw.len() {
            let rest = &raw[offset..];
            let end = offset + position(rest, b';').unwrap_or(rest.len());
            let pair = &raw[offset..end];
            if end == raw.len() && trim(pair).is_empty() {
                break;
            }
            let equal = position(pair, b'=').ok_or("tag-equals")?;
            let name = trim(&pair[..equal]);
            if !wire::tag_name(name) || pairs.iter().any(|pair| pair.name == name) {
                return Err("tag-name");
            }
            let begin = offset + equal + 1;
            let value = trim(&raw[begin..end]);
            if value.iter().any(|&b| !whitespace(b) && (b < 33 || b > 126)) {
                return Err("tag-character");
            }
            pairs.push(Tag { name, value, begin, end });
            offset = end + 1;
        }
        if pairs.is_empty() {
            return Err("empty-tags");
        }
        Ok(Self { raw, pairs })
    }

    pub fn get(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.pairs.iter().find(|pair| pair.name == name).map(|pair| pair.value)
    }

    pub fn require(&self, name: &[u8]) -> Checked<&'a [u8]> {
        self.get(name).ok_or("missing-tag")
    }

    pub fn begins_with(&self, name: &[u8]) -> bool {
        self.pairs[0].name == name
    }

    pub fn blank_signature(&self) -> Checked<Vec<u8>> {
        let b = self.pairs.iter().find(|pair| pair.name == b"b").ok_or("missing-b")?;
        let mut value = self.raw[..b.begin].to_vec();
        value.extend_from_slice(&self.raw[b.end..]);
        Ok(value)
    }
}

pub fn number(bytes: &[u8], digits: usize) -> Checked<u64> {
    if bytes.is_empty() || bytes.len() > digits {
        return Err("decimal-length");
    }
    let mut value = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err("decimal-digit");
        }
        value = value.checked_mul(10).and_then(|v| v.checked_add((b - 48) as u64)).ok_or("decimal-range")?;
    }
    Ok(value)
}

pub fn decode(bytes: &[u8]) -> Checked<Vec<u8>> {
    let mut out = Vec::new();
    let mut bits = 0;
    let mut pending = 0u32;
    let mut pad = 0;
    for &b in bytes {
        if whitespace(b) {
            continue;
        }
        if b == b'=' {
            pad += 1;
            if pad > 2 {
                return Err("base64-padding");
            }
            continue;
        }
        if pad != 0 {
            return Err("base64-trailing");
        }
        let digit = match b {
            b'A'..=b'Z' => b - 65,
            b'a'..=b'z' => b - 97 + 26,
            b'0'..=b'9' => b - 48 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("base64-digit"),
        };
        pending = pending * 64 + digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((pending >> bits) as u8);
            pending &= (1 << bits) - 1;
        }
    }
    if bits == 6 || pending != 0 || (pad != 0 && bits != 2 * pad) {
        return Err("base64-end");
    }
    Ok(out)
}
