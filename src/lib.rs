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
    tag: Vec<u8>,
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
        evidence::unsigned(&self.fields, self.index, self.names.len(), i)
    }
    pub fn signed_signature(&self) -> &[u8] { &self.tag }
    pub fn body(&self) -> &[u8] { &self.body }
    pub fn canonical_length(&self) -> usize { self.total }
}

/// Records are (full DNS owner, joined TXT). Time is in Unix seconds.
/// Deliver each result immediately so that views need not accumulate.
pub fn verify(raw: &[u8], records: &[(String, String)], now: u64,
              mut emit: impl FnMut(Verdict)) -> Checked<usize> {
    let (fields, body) = parse::message(raw)?;
    let mut count = 0;
    let names = wire::names(&fields);
    for (i, name) in names.iter().enumerate() {
        if name == b"dkim-signature" {
            count += 1;
            match check(&fields, &names, i, body, records, now) {
                Ok(view) => emit(Verdict::Pass(view)),
                Err(reason) => emit(Verdict::Fail(i, reason)),
            }
        }
    }
    Ok(count)
}

fn check(fields: &[Field], names: &[Vec<u8>], index: usize, raw: &[u8], records: &[(String, String)],
         now: u64) -> Checked<View> {
    let active = &fields[index];
    let tags = Tags::parse(&active.1)?;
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
    let limit = match tags.get(b"l") {
        Some(bytes) => Some(usize::try_from(number(bytes, 76)?).map_err(|_| "length")?),
        None => None,
    };
    let mut wanted = Vec::new();
    for item in tags.require(b"h")?.split(|&b| b == b':') {
        wanted.push(parse::field_name(trim(item))?);
    }
    let (begin, end) = tags.signature_span()?;
    let (selected, tag, body, total) = match key {
        Key::Rsa(n, e) => evidence::rsa_view(fields, index, &wanted, header_relaxed,
            body_relaxed, begin, end, raw, limit, &digest, &n, &e, &signature),
        Key::Ed(k) => {
            let sig = signature.as_slice().try_into().map_err(|_| "ed25519-length")?;
            evidence::ed_view(fields, index, &wanted, header_relaxed, body_relaxed,
                begin, end, raw, limit, &digest, &k, sig)
        }
    }.ok_or("signature-or-body")?;
    if !selected.iter().any(|(i, _)| names[*i] == b"from") {
        return Err("unsigned-from");
    }
    Ok(View { index, domain, selector, algorithm: ascii(algorithm)?, testing,
              fields: selected, names: names.to_vec(), tag, body, total })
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
