//! DKIM evidence for a single signature at a time.

mod key;
mod parse;

use key::Key;
use parse::{decode, number, position, trim, Field, Tags};

type Checked<T> = Result<T, &'static str>;

pub enum Verdict {
    Pass(View),
    Fail(usize, &'static str),
}

/// Positions count whole fields in wire order, starting at zero.
/// Bytes in the view have already been canonicalized.
pub struct View {
    index: usize,
    domain: String,
    selector: String,
    algorithm: String,
    testing: bool,
    names: Vec<Vec<u8>>,
    fields: Vec<(usize, Vec<u8>)>,
    body: Vec<u8>,
    total: usize,
}

impl View {
    pub fn signature(&self) -> usize { self.index }
    pub fn domain(&self) -> &str { &self.domain }
    pub fn selector(&self) -> &str { &self.selector }
    pub fn algorithm(&self) -> &str { &self.algorithm }
    pub fn testing(&self) -> bool { self.testing }
    pub fn names(&self) -> &[Vec<u8>] { &self.names }
    pub fn fields(&self) -> &[(usize, Vec<u8>)] { &self.fields }
    pub fn unsigned(&self, i: usize) -> bool {
        i < self.names.len() && i != self.index && !evidence::selected(&self.fields, i)
    }
    pub fn body(&self) -> &[u8] { &self.body }
    pub fn canonical_length(&self) -> usize { self.total }
}

/// Records are (full DNS owner, joined TXT). Time is in Unix seconds.
/// Deliver each result immediately so that views need not accumulate.
pub fn verify(raw: &[u8], records: &[(String, String)], now: u64,
              mut emit: impl FnMut(Verdict)) -> Checked<usize> {
    let (fields, body) = parse::message(raw)?;
    let mut count = 0;
    for (i, field) in fields.iter().enumerate() {
        if field.name == b"dkim-signature" {
            count += 1;
            match check(&fields, i, body, records, now) {
                Ok(view) => emit(Verdict::Pass(view)),
                Err(reason) => emit(Verdict::Fail(i, reason)),
            }
        }
    }
    Ok(count)
}

fn check(fields: &[Field], index: usize, raw: &[u8], records: &[(String, String)],
         now: u64) -> Checked<View> {
    let active = &fields[index];
    let tags = Tags::parse(active.value)?;
    if tags.require(b"v")? != b"1" {
        return Err("version");
    }
    let algorithm = tags.require(b"a")?;
    if algorithm != b"rsa-sha256" && algorithm != b"ed25519-sha256" {
        return Err("algorithm");
    }
    let (header_relaxed, body_relaxed) = match tags.get(b"c").unwrap_or(b"simple") {
        b"simple" | b"simple/simple" => (false, false),
        b"relaxed" | b"relaxed/simple" => (true, false),
        b"simple/relaxed" => (false, true),
        b"relaxed/relaxed" => (true, true),
        _ => return Err("canonicalization"),
    };
    check_time(&tags, now)?;
    let domain = dns_name(tags.require(b"d")?)?;
    let selector = dns_name(tags.require(b"s")?)?;
    if !domain.contains('.') {
        return Err("domain");
    }
    let owner = format!("{}._domainkey.{}", selector, domain);
    if owner.len() > 253 {
        return Err("owner-length");
    }
    if let Some(query) = tags.get(b"q") {
        if !query.split(|&b| b == b':').any(|q| trim(q) == b"dns/txt") {
            return Err("query");
        }
    }
    let child = subdomain(tags.get(b"i"), &domain)?;
    let (key, testing) = key::record(lookup(records, &owner)?, algorithm, child)?;
    let digest = decode(tags.require(b"bh")?)?;
    let signature = decode(tags.require(b"b")?)?;
    let mut body = wire::body(raw, body_relaxed);
    let total = body.len();
    let count = match tags.get(b"l") {
        Some(bytes) => usize::try_from(number(bytes, 76)?).map_err(|_| "length")?,
        None => total,
    };

    let selected = select(fields, index, tags.require(b"h")?, header_relaxed)?;
    let tag = wire::field(active.key, &tags.blank_signature()?, header_relaxed);
    let valid = match key {
        Key::Rsa(n, e) => evidence::rsa_signed(&selected, &tag, &body, count, &digest, &n, &e, &signature),
        Key::Ed(k) => {
            let sig = signature.as_slice().try_into().map_err(|_| "ed25519-length")?;
            evidence::ed_signed(&selected, &tag, &body, count, &digest, &k, sig)
        }
    };
    if !valid {
        return Err("signature-or-body");
    }
    body.truncate(count);
    let names = fields.iter().map(|f| f.name.clone()).collect();
    Ok(View { index, domain, selector, algorithm: ascii(algorithm)?, testing,
              fields: selected, names, body, total })
}

fn select(fields: &[Field], index: usize, list: &[u8], relaxed: bool)
          -> Checked<Vec<(usize, Vec<u8>)>> {
    let mut available: Vec<Vec<u8>> = fields.iter().map(|f| f.name.clone()).collect();
    available[index].clear();
    let mut selected = Vec::new();
    let mut from = false;
    for item in list.split(|&b| b == b':') {
        let wanted = parse::field_name(trim(item))?;
        if let Some(i) = wire::bottom(&available, &wanted) {
            available[i].clear();
            from |= wanted == b"from";
            let field = &fields[i];
            selected.push((i, wire::field(field.key, field.value, relaxed)));
        }
    }
    if !from {
        return Err("unsigned-from");
    }
    Ok(selected)
}

fn check_time(tags: &Tags, now: u64) -> Checked<()> {
    let t = tags.get(b"t").map(|s| number(s, 12)).transpose()?;
    let x = tags.get(b"x").map(|s| number(s, 12)).transpose()?;
    if t.map_or(false, |n| n > now) || x.map_or(false, |n| n < now) {
        return Err("outside-time");
    }
    if let (Some(start), Some(end)) = (t, x) {
        if start >= end {
            return Err("invalid-time");
        }
    }
    Ok(())
}

fn ascii(bytes: &[u8]) -> Checked<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| "ascii")
}

fn dns_name(bytes: &[u8]) -> Checked<String> {
    for label in bytes.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 || label[0] == b'-' || label[label.len()-1] == b'-'
            || label.iter().any(|&b| !b.is_ascii_alphanumeric() && b != b'-') {
            return Err("dns-name");
        }
    }
    Ok(ascii(bytes)?.to_ascii_lowercase())
}

fn subdomain(identity: Option<&[u8]>, domain: &str) -> Checked<bool> {
    if let Some(value) = identity {
        let at = position(value, b'@').ok_or("identity")?;
        let host = dns_name(&value[at + 1..])?;
        if host != domain {
            if !host.ends_with(&format!(".{}", domain)) {
                return Err("identity-domain");
            }
            return Ok(true);
        }
    }
    Ok(false)
}

fn lookup<'a>(records: &'a [(String, String)], owner: &str) -> Checked<&'a [u8]> {
    let mut answer = None;
    for (name, txt) in records {
        if name.strip_suffix('.').unwrap_or(name).eq_ignore_ascii_case(owner) {
            if answer.is_some() {
                return Err("multiple-keys");
            }
            answer = Some(txt.as_bytes());
        }
    }
    answer.ok_or("no-key")
}
