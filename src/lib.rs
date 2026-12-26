//! DKIM evidence for a single signature at a time.

mod key;
mod parse;

use key::Key;
use parse::{number, position, trim, Tags};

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
    pub fn signature(&self) -> usize {
        self.index
    }
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn selector(&self) -> &str {
        &self.selector
    }
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }
    pub fn testing(&self) -> bool {
        self.testing
    }
    pub fn names(&self) -> &[Vec<u8>] {
        &self.names
    }
    pub fn fields(&self) -> &[(usize, Vec<u8>)] {
        &self.fields
    }
    pub fn unsigned(&self, i: usize) -> bool {
        evidence::unsigned(&self.fields, self.index, self.names.len(), i)
    }
    pub fn signed_signature(&self) -> &[u8] {
        &self.tag
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    pub fn canonical_length(&self) -> usize {
        self.total
    }
}

/// Records are (full DNS owner, joined TXT). Time is in Unix seconds.
/// Deliver each result immediately so that views need not accumulate.
pub fn verify(
    raw: &[u8],
    records: &[(String, String)],
    now: u64,
    mut emit: impl FnMut(Verdict),
) -> Checked<usize> {
    let (fields, _) = syntax::message(raw).ok_or("message-syntax")?;
    let mut count = 0;
    let names = wire::names(&fields);
    for (i, name) in names.iter().enumerate() {
        if name == b"dkim-signature" {
            count += 1;
            match check(raw, i, &fields[i].1, records, now) {
                Ok(view) => emit(Verdict::Pass(view)),
                Err(reason) => emit(Verdict::Fail(i, reason)),
            }
        }
    }
    Ok(count)
}

fn check(
    raw: &[u8],
    index: usize,
    value: &[u8],
    records: &[(String, String)],
    now: u64,
) -> Checked<View> {
    let tags = Tags::parse(value)?;
    let algorithm = tags.require(b"a")?;
    if algorithm != b"rsa-sha256" && algorithm != b"ed25519-sha256" {
        return Err("algorithm");
    }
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
    let (selected, tag, body, total, names) = match key {
        Key::Rsa(n, e) => evidence::rsa_view(raw, index, &n, &e),
        Key::Ed(k) => evidence::ed_view(raw, index, &k),
    }
    .ok_or("signature-or-body")?;
    if !selected.iter().any(|(i, _)| names[*i] == b"from") {
        return Err("unsigned-from");
    }
    Ok(View {
        index,
        domain,
        selector,
        algorithm: ascii(algorithm)?,
        testing,
        fields: selected,
        names,
        tag,
        body,
        total,
    })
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
        if label.is_empty()
            || label.len() > 63
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
            || label.iter().any(|&b| !b.is_ascii_alphanumeric() && b != b'-')
        {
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
