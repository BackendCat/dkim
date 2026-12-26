//! What a DKIM signature covers, one signature at a time.
//!
//! `owners` names the DNS records that a mail needs, `records` reads them as `dig` prints them,
//! and `verify` gives a `Verdict` for each signature. Nothing here asks the network or a clock.

mod key;
mod parse;
mod records;
mod words;

use key::Key;
use parse::Tags;
pub use records::records;

type Checked<T> = Result<T, Reason>;

/// Signatures whose key is there and that are checked in full, counted from the top of the mail.
pub const MOST_SIGNATURES: usize = 20;
/// Lines of the header.
pub const MOST_LINES: usize = 200_000;
/// Tags in a signature or in a key record.
pub const MOST_TAGS: usize = 100;
/// Names in `h=` times fields of the mail, for one signature.
pub const MOST_SEARCH: usize = 10_000_000;

/// Why a mail can't be read at all. Later versions can have more.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreadable {
    /// A line end is not CRLF. `from_lf` helps if the whole file has LF.
    LineEnds,
    /// The first line is the `From ` line of a mailbox file.
    Mailbox,
    /// A line of the header is no field.
    Header,
    /// More than `MOST_LINES`.
    TooLong,
}

/// Why a signature doesn't count. Later versions can have more.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The signature field breaks RFC 6376. The word says where.
    Malformed(&'static str),
    /// Signed with SHA-1, which RFC 8301 forbids verifiers to accept.
    Sha1,
    /// Neither rsa-sha256 nor ed25519-sha256.
    Algorithm,
    /// The records have none for this signature, so nothing is known.
    NoKey,
    /// The records have two different ones for the same name.
    TwoKeys,
    /// The record has an empty key: the domain took it back.
    Revoked,
    /// The record can't be used for this signature. The word says why.
    Key(&'static str),
    /// An RSA key below 1024 or above 4096 bits, or with an exponent that isn't allowed.
    KeySize,
    /// Signed more than 300 seconds after the given time.
    Future,
    /// Expired more than 300 seconds before the given time.
    Expired,
    /// The signature doesn't cover a From field, which RFC 6376 demands.
    NoFrom,
    /// `l=` is more than the body has, so a part of the body is missing.
    BodyCut,
    /// The signed part of the body is not what was signed.
    BodyChanged,
    /// The body is as signed, but a signed field was changed, or the key is another one.
    HeaderChanged,
    /// It holds, but the key says `t=y`: the domain is testing DKIM. RFC 6376 section 3.6.1: treat
    /// the mail as unsigned.
    Testing,
    /// Over `MOST_SIGNATURES`, `MOST_TAGS` or `MOST_SEARCH`. Nothing is known.
    TooMuch,
}

/// A fixed word, a colon, and what it means.
impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reason::Malformed(place) => {
                return write!(f, "malformed: the field breaks RFC 6376 ({})", place);
            }
            Reason::Key(place) => {
                return write!(f, "key-unusable: the key record doesn't fit ({})", place);
            }
            Reason::Sha1 => "sha1: signed with SHA-1, which RFC 8301 forbids to accept",
            Reason::Algorithm => "algorithm: neither rsa-sha256 nor ed25519-sha256",
            Reason::NoKey => "no-key: there is no record for it, so nothing is known",
            Reason::TwoKeys => "two-keys: there are different records for its name",
            Reason::Revoked => "revoked: the domain took this key back. An old mail can still be real",
            Reason::KeySize => "key-size: an RSA key below 1024 or above 4096 bits, or a bad exponent",
            Reason::Future => "future: signed after the given time",
            Reason::Expired => "expired: it ended before the given time, which is when the mail arrived",
            Reason::NoFrom => "no-from: it doesn't cover the From field",
            Reason::BodyCut => "body-cut: it covers more than the body has",
            Reason::BodyChanged => "body-changed: the body is not what was signed",
            Reason::HeaderChanged => {
                "header-changed: the body is as signed, but a signed field or the key is not"
            }
            Reason::Testing => "testing: it holds, but the domain is testing DKIM. Treat it as unsigned",
            Reason::TooMuch => "too-much: over the limits, so nothing is known",
        })
    }
}

/// A fixed word, a colon, and what it means.
impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unreadable::LineEnds => "line-ends: some lines end in CRLF and some don't",
            Unreadable::Mailbox => "mailbox: the opening line is not a field. Delete the line 'From ...'",
            Unreadable::Header => "header: a header line is not a field",
            Unreadable::TooLong => "too-long: more than 200,000 lines of header",
        })
    }
}

/// A signature that doesn't count, with what it says of itself. Nobody has confirmed `domain`.
pub struct Failure {
    pub signature: usize,
    pub domain: Option<String>,
    pub selector: Option<String>,
    pub reason: Reason,
}

pub enum Verdict {
    Holds(View),
    Fails(Failure),
}

/// How the domain that signed stands to the domain in From. Two names above each other often have one
/// owner. That isn't certain: some hosts let anybody have a name below theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// The same domain.
    Same,
    /// `shop.example` signed for `mail.shop.example`.
    Above,
    /// `mail.shop.example` signed for `shop.example`.
    Below,
    /// Any other domain, also `a.shop.example` for `b.shop.example`.
    Other,
}

/// One mailbox in the signed From. The domain is in lower case ASCII.
pub struct Author {
    pub field: usize,
    pub local: String,
    pub domain: String,
    pub signer: Signer,
}

/// What one signature covers. Positions count whole fields from the top of the mail, from zero.
/// All text in here is in the canonical form that was signed.
pub struct View {
    index: usize,
    domain: String,
    selector: String,
    algorithm: &'static str,
    bits: usize,
    weak: bool,
    author: Option<Author>,
    names: Vec<Vec<u8>>,
    fields: Vec<(usize, Vec<u8>)>,
    tag: Vec<u8>,
    body: Vec<u8>,
    total: usize,
}

impl View {
    /// The position of the signature field.
    pub fn signature(&self) -> usize {
        self.index
    }
    /// Absent for duplicate or unsupported From fields. Independent of coverage and key size.
    pub fn author(&self) -> Option<&Author> {
        self.author.as_ref()
    }
    /// Who signed. See author() for the comparison with From.
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn selector(&self) -> &str {
        &self.selector
    }
    pub fn algorithm(&self) -> &str {
        self.algorithm
    }
    pub fn key_bits(&self) -> usize {
        self.bits
    }
    /// An RSA key below 2048 bits. RFC 8301 wants it verified, and signers to stop using it.
    pub fn weak(&self) -> bool {
        self.weak
    }
    /// Whether the signature covers the whole canonical body and each From, Sender, Reply-To,
    /// To, Cc, Subject and Date of the mail.
    pub fn whole(&self) -> bool {
        evidence::whole(&self.names, &self.fields, self.body.len(), self.total)
    }
    /// The names of all fields of the mail, in small letters.
    pub fn names(&self) -> &[Vec<u8>] {
        &self.names
    }
    /// The signed fields with their positions, in the order of the signature.
    pub fn fields(&self) -> &[(usize, Vec<u8>)] {
        &self.fields
    }
    /// Whether the field at `i` is there, is not signed, and is not this signature.
    pub fn unsigned(&self, i: usize) -> bool {
        evidence::unsigned(&self.fields, self.index, self.names.len(), i)
    }
    /// Whether readers see a field with the name at `i`: one of those that `whole` asks for.
    pub fn shown(&self, i: usize) -> bool {
        i < self.names.len() && evidence::shown(&self.names[i])
    }
    /// The signature field itself, as it was signed: with an empty `b=`.
    pub fn signed_signature(&self) -> &[u8] {
        &self.tag
    }
    /// The signed beginning of the canonical body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    /// The length of the whole canonical body. What is behind `body()` is not signed.
    pub fn canonical_length(&self) -> usize {
        self.total
    }
}

/// Puts CRLF for each LF of a mail that was saved with the line ends of Unix. A mail that has a
/// CR anywhere comes back as it is.
pub fn from_lf(mail: &[u8]) -> Vec<u8> {
    if mail.contains(&13) {
        return mail.to_vec();
    }
    let mut out = Vec::with_capacity(mail.len() + mail.len() / 32);
    for &b in mail {
        if b == 10 {
            out.push(13);
        }
        out.push(b);
    }
    out
}

type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// Split a CRLF message into raw fields and body, with the same limits as verification.
/// These bytes have no authentication of their own.
pub fn split(mail: &[u8]) -> Result<(Fields, Vec<u8>), Unreadable> {
    let mut lines = 0;
    let mut start = true;
    for &b in mail {
        if b == 10 {
            if start {
                break;
            }
            lines += 1;
            start = true;
        } else if b != 13 {
            start = false;
        }
    }
    if lines > MOST_LINES {
        return Err(Unreadable::TooLong);
    }
    match syntax::message(mail) {
        Some(parts) => Ok(parts),
        None if mail.starts_with(b"From ") => Err(Unreadable::Mailbox),
        None if !wire::lines(mail) => Err(Unreadable::LineEnds),
        None => Err(Unreadable::Header),
    }
}

/// The DNS names whose TXT records `verify` needs, each once, at most `MOST_SIGNATURES`. They
/// have letters, digits, `-`, `_` and `.` only, so they can go to another program.
pub fn owners(mail: &[u8]) -> Result<Vec<String>, Unreadable> {
    let mut out: Vec<String> = Vec::new();
    for (name, value) in &split(mail)?.0 {
        if out.len() < MOST_SIGNATURES && wire::name(name) == b"dkim-signature" {
            if let Ok(claim) = Claim::read(value) {
                if !out.contains(&claim.owner) {
                    out.push(claim.owner);
                }
            }
        }
    }
    Ok(out)
}

/// Checks each signature, from the top, and hands its verdict to `emit` at once. Gives how many
/// there are. `records` are pairs of DNS name and TXT, `now` is the Unix time of arrival.
pub fn verify(
    mail: &[u8],
    records: &[(String, String)],
    now: u64,
    mut emit: impl FnMut(Verdict),
) -> Result<usize, Unreadable> {
    let fields = split(mail)?.0;
    let mut count = 0;
    let mut budget = MOST_SIGNATURES;
    for (i, (name, value)) in fields.iter().enumerate() {
        if wire::name(name) != b"dkim-signature" {
            continue;
        }
        count += 1;
        let (domain, selector, result) = match Claim::read(value) {
            Err(reason) => (None, None, Err(reason)),
            Ok(claim) => {
                let result = check(mail, i, &fields, &claim, records, now, &mut budget);
                (Some(claim.domain), Some(claim.selector), result)
            }
        };
        emit(match result {
            Ok(view) => Verdict::Holds(view),
            Err(reason) => Verdict::Fails(Failure { signature: i, domain, selector, reason }),
        });
    }
    Ok(count)
}

/// What a signature says of itself before anything is checked.
struct Claim {
    tags: Tags,
    domain: String,
    selector: String,
    owner: String,
}

impl Claim {
    fn read(value: &[u8]) -> Checked<Self> {
        let tags = Tags::parse(value)?;
        let domain = dns_name(tags.require(b"d")?)?;
        let selector = dns_name(tags.require(b"s")?)?;
        if !domain.contains('.') {
            return Err(Reason::Malformed("domain"));
        }
        let owner = format!("{}._domainkey.{}", selector, domain);
        if owner.len() > 253 {
            return Err(Reason::Malformed("owner-length"));
        }
        Ok(Self { tags, domain, selector, owner })
    }
}

fn check(
    mail: &[u8],
    index: usize,
    fields: &Fields,
    claim: &Claim,
    records: &[(String, String)],
    now: u64,
    budget: &mut usize,
) -> Checked<View> {
    let tags = &claim.tags;
    if tags.require(b"v")? != b"1" {
        return Err(Reason::Malformed("version"));
    }
    let algorithm = match tags.require(b"a")? {
        b"rsa-sha256" => "rsa-sha256",
        b"ed25519-sha256" => "ed25519-sha256",
        b"rsa-sha1" => return Err(Reason::Sha1),
        _ => return Err(Reason::Algorithm),
    };
    parse::optional(tags)?;
    let child = subdomain(tags.get(b"i"), &claim.domain)?;
    let txt = lookup(records, &claim.owner)?;
    let (key, testing) = key::record(txt, algorithm.as_bytes(), child)?;

    let wanted = tags.require(b"h")?.iter().filter(|&&b| b == b':').count() + 1;
    if *budget == 0 || wanted.saturating_mul(fields.len()) > MOST_SEARCH {
        return Err(Reason::TooMuch);
    }
    *budget -= 1;
    let now = usize::try_from(now).map_err(|_| Reason::Future)?;
    let (result, bits, weak) = match &key {
        Key::Rsa(n, e) => {
            let bits = n.len() * 8 - n[0].leading_zeros() as usize;
            (evidence::rsa_view(mail, index, now, txt, n, e), bits, rsa::weak(n))
        }
        Key::Ed(k) => (evidence::ed_view(mail, index, now, txt, k), 256, false),
    };
    let view = match result {
        Ok(view) => view,
        Err(refusal) => {
            return Err(match refusal {
                evidence::Refusal::Key => Reason::Key("encoding"),
                evidence::Refusal::Form => Reason::Malformed("tag-value"),
                evidence::Refusal::Early => Reason::Future,
                evidence::Refusal::Late => Reason::Expired,
                evidence::Refusal::NoFrom => Reason::NoFrom,
                evidence::Refusal::Length => Reason::BodyCut,
                evidence::Refusal::Body => Reason::BodyChanged,
                evidence::Refusal::Signature => Reason::HeaderChanged,
            })
        }
    };
    let author = view.4.iter().position(|name| name.as_slice() == b"from").and_then(|field| {
        let slot = view.0.iter().position(|(i, _)| *i == field)?;
        let (addr, aligned) = evidence::from_address(&view, fields, field, slot)?;
        if !clear_headers(fields) || !words::harmless(&fields[field].1) {
            return None;
        }
        let signer = if aligned {
            Signer::Same
        } else if evidence::below(&addr.1, claim.domain.as_bytes()) {
            Signer::Above
        } else if evidence::below(claim.domain.as_bytes(), &addr.1) {
            Signer::Below
        } else {
            Signer::Other
        };
        Some(Author {
            field,
            local: String::from_utf8(addr.0).ok()?,
            domain: String::from_utf8(addr.1).ok()?,
            signer,
        })
    });
    let (selected, tag, body, total, names, signed_domain, signed_selector) = view;

    // The names behind the proof are those that chose the record.
    if dns_name(&signed_domain)? != claim.domain || dns_name(&signed_selector)? != claim.selector {
        return Err(Reason::Malformed("owner"));
    }
    if testing {
        return Err(Reason::Testing);
    }
    Ok(View {
        index,
        domain: claim.domain.clone(),
        selector: claim.selector.clone(),
        algorithm,
        bits,
        weak,
        author,
        fields: selected,
        names,
        tag,
        body,
        total,
    })
}

// A continuation that looks like another From with an address can stand in any field, and some mail
// programs take it for a field. The list of names in h= can go on with `from:` too, but has no address.
fn clear_headers(raw: &Fields) -> bool {
    for (key, value) in raw {
        if key.iter().any(|&b| b == 32 || b == 9) {
            return false;
        }
        if value.iter().any(|&b| (b < 32 && !matches!(b, 9 | 10 | 13)) || b == 127) {
            return false;
        }
        let lines: Vec<&[u8]> = value.split(|&b| b == 10).collect();
        // From the end, so that a long field is read once. An address counts up to the next `;`.
        let mut address = false;
        for line in lines[1..].iter().rev() {
            let text = line.trim_ascii_start();
            if text.is_empty() {
                return false;
            }
            if let Some(mark) = text.iter().find(|b| matches!(b, b';' | b'@')) {
                address = *mark == b'@';
            }
            if address && text.len() >= 4 && text[..4].eq_ignore_ascii_case(b"from")
                && text[4..].trim_ascii_start().starts_with(b":")
            {
                return false;
            }
        }
    }
    true
}

/// A name of letters, digits and `-`, and `_`, which some domains use though RFC 6376 has none.
fn dns_name(bytes: &[u8]) -> Checked<String> {
    let mut out = String::new();
    for label in bytes.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
        {
            return Err(Reason::Malformed("dns-name"));
        }
        if !out.is_empty() {
            out.push('.');
        }
        for &b in label {
            if !b.is_ascii_alphanumeric() && b != b'-' && b != b'_' {
                return Err(Reason::Malformed("dns-name"));
            }
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    Ok(out)
}

fn subdomain(identity: Option<&[u8]>, domain: &str) -> Checked<bool> {
    if let Some(value) = identity {
        let host = dns_name(&parse::identity(value)?)?;
        if host != domain {
            if !host.ends_with(&format!(".{}", domain)) {
                return Err(Reason::Malformed("identity-domain"));
            }
            return Ok(true);
        }
    }
    Ok(false)
}

fn lookup<'a>(records: &'a [(String, String)], owner: &str) -> Checked<&'a [u8]> {
    let mut answer: Option<&'a [u8]> = None;
    for (name, txt) in records {
        if name.strip_suffix('.').unwrap_or(name).eq_ignore_ascii_case(owner) {
            // The same record twice is one record.
            if answer.is_some_and(|other| other != txt.as_bytes()) {
                return Err(Reason::TwoKeys);
            }
            answer = Some(txt.as_bytes());
        }
    }
    answer.ok_or(Reason::NoKey)
}
