use crate::Checked;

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
        let (pairs, _) = syntax::tags(raw).ok_or("tag-list")?;
        Ok(Self { pairs })
    }

    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.pairs.iter().find(|pair| pair.0 == name).map(|pair| pair.1.as_slice())
    }

    pub fn require(&self, name: &[u8]) -> Checked<&[u8]> {
        self.get(name).ok_or("missing-tag")
    }

    pub fn begins_with(&self, name: &[u8]) -> bool {
        self.pairs[0].0 == name
    }
}

pub fn number(bytes: &[u8], digits: usize) -> Checked<u64> {
    syntax::decimal(bytes, digits).map(|n| n as u64).ok_or("decimal")
}

pub fn decode(bytes: &[u8]) -> Checked<Vec<u8>> {
    syntax::decode(bytes).ok_or("base64")
}
