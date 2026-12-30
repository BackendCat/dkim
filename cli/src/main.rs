use decision::{Alignment, Finding, consider};
use dkim::{Failure, Reason, Signer, Verdict, View};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{Read, Write as _};

const USAGE: &str = "\
Says what the DKIM signatures of a mail cover, and what they don't.

  dkim-check --names MAIL | dig +noall +answer -f -
  dkim-check KEYS MAIL [--by DOMAIN] [--show] [--time SECONDS] [--compare FIRST]

--names MAIL    the DNS names of the keys that the mail needs
KEYS            saved output of dig (see README), or lines of NAME, a space, and the TXT record
MAIL            the mail with all its fields, as a file, or - for the input
--by DOMAIN     require this signing domain too. It must still match From.
                Other signatures are still printed, but don't count for the status
--show          prints the signed text too. + stands before a line of the body
                that the signature covers in part. Also shows unsigned endings
                of up to 256 bytes after normalization
--compare FIRST compare with an earlier copy on standard error. Only MAIL is checked
--time SECONDS  when the mail arrived, in Unix time. Without it: now

Conflicting --by or --time values give status 2 before any file is read.
Repeats must name the same domain (ignore ASCII case and one final dot)
or the same Unix second. If a script used the last value, pass only that one.
--names only lists names. Using it with --by, --time or --show gives status 2.

Each signature gets a verdict. From must have one clear ASCII mailbox.
  WHOLE     it covers the whole body and each From, Sender, Reply-To, To, Cc,
            Subject and Date. Its domain matches the signed From exactly
  WEAK      the same, but with an RSA key below 2048 bits
  NEAR      complete coverage, by a domain above or below the one in From, as
            mail.shop.example for shop.example. Often one owner, not always
  OTHER     complete coverage, but another domain signed
  UNCLEAR   complete coverage, but no single supported From address
  PART      it holds, but a part that readers see is NOT SIGNED
  FAILS     it doesn't count
  NONE      no signature is by the DOMAIN of --by
  UNSIGNED  the mail has no signature
  UNREADABLE  the mail breaks the format, so nothing was checked

Status, for the best signature that counts:
  0 WHOLE   3 PART   4 WEAK or NEAR   5 nothing holds, and a key is missing
  6 OTHER or UNCLEAR
  1 nothing holds   2 the call is wrong, or a file can't be read or written
";

const LARGEST: usize = 100_000_000;

/// ASCII as it is, and all else so that it can't change what the terminal shows.
fn escaped(bytes: &[u8]) -> String {
    let mut text = String::new();
    for &b in bytes {
        match b {
            b'\\' => text.push_str("\\\\"),
            32..=126 => text.push(b as char),
            _ => {
                let _ = write!(text, "\\x{:02x}", b);
            }
        }
    }
    text
}

// Keep at most a block of escaped text, even for an unbroken line.
// A CRLF completes a whole line. Only the last fragment gets the other mark.
fn shown_line(out: &mut String, bytes: &[u8], mark: char) -> bool {
    let _ = write!(out, "  {} ", mark);
    for part in bytes.chunks(8192) {
        out.push_str(&escaped(part));
        if out.len() >= 65536 && !print(out) {
            return false;
        }
    }
    out.push('\n');
    true
}

/// Signed text, a line for each of its lines. `last` stands before a last one without CRLF.
fn lines(out: &mut String, bytes: &[u8], last: char) -> bool {
    let mut start = 0;
    for i in 1..bytes.len() {
        if bytes[i] == 10 && bytes[i - 1] == 13 && i > start {
            if !shown_line(out, &bytes[start..i - 1], '|') {
                return false;
            }
            start = i + 1;
        }
    }
    start == bytes.len() || shown_line(out, &bytes[start..], last)
}

fn finding(view: &View) -> Finding {
    let alignment = match view.author().map(|author| author.signer) {
        None => Alignment::Unclear,
        Some(Signer::Other) => Alignment::Other,
        Some(Signer::Above | Signer::Below) => Alignment::Near,
        Some(Signer::Same) => Alignment::Same,
    };
    Finding::Holds(view.whole(), alignment, view.weak())
}

// Give names for common look-alikes and formatting marks. These labels have
// no part in the comparison. The code point always identifies the character.
fn character_name(ch: char) -> &'static str {
    match ch as u32 {
        0x00fc => " LATIN SMALL LETTER U WITH DIAERESIS",
        0x0131 => " LATIN SMALL LETTER DOTLESS I",
        0x03b1 => " GREEK SMALL LETTER ALPHA",
        0x03bf => " GREEK SMALL LETTER OMICRON",
        0x03c1 => " GREEK SMALL LETTER RHO",
        0x0430 => " CYRILLIC SMALL LETTER A",
        0x0435 => " CYRILLIC SMALL LETTER IE",
        0x043e => " CYRILLIC SMALL LETTER O",
        0x0440 => " CYRILLIC SMALL LETTER ER",
        0x0441 => " CYRILLIC SMALL LETTER ES",
        0x0443 => " CYRILLIC SMALL LETTER U",
        0x0445 => " CYRILLIC SMALL LETTER HA",
        0x0456 => " CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I",
        0x0458 => " CYRILLIC SMALL LETTER JE",
        0x04cf => " CYRILLIC SMALL LETTER PALOCHKA",
        0x200b => " ZERO WIDTH SPACE",
        0x200c => " ZERO WIDTH NON-JOINER",
        0x200d => " ZERO WIDTH JOINER",
        0x202e => " RIGHT-TO-LEFT OVERRIDE",
        0x3002 => " IDEOGRAPHIC FULL STOP",
        0xff0e => " FULLWIDTH FULL STOP",
        0xff20 => " FULLWIDTH COMMERCIAL AT",
        _ => "",
    }
}

fn from_line(out: &mut String, view: &View) {
    if let Some(author) = view.author() {
        let relation = match author.signer {
            Signer::Same => "same domain",
            Signer::Above => "signed by a domain above it",
            Signer::Below => "signed by a domain below it",
            Signer::Other => "another domain",
        };
        let _ = writeln!(out, "  From ({}): {}@{} - {}", author.field, author.local, author.domain, relation);
        if author.domain.split('.').any(|part| part.starts_with("xn--")) {
            out.push_str("  xn-- label compared as ASCII. No check for similar letters.\n");
        }
        return;
    }

    if view.names().iter().filter(|name| name.as_slice() == b"from").count() != 1 {
        out.push_str("  From: multiple fields. No address chosen.\n");
        return;
    }
    out.push_str("  From: unsupported or ambiguous address. No domain match.\n");
    for (i, bytes) in view.fields() {
        if view.names()[*i].as_slice() == b"from" && bytes.len() <= 998 {
            if let Ok(text) = std::str::from_utf8(bytes) {
                for ch in text.chars().filter(|c| !c.is_ascii()).take(16) {
                    let _ = writeln!(out, "  From ({}) contains U+{:04X}{}", i, ch as u32, character_name(ch));
                }
            }
        }
    }
}

fn holds(out: &mut String, view: &View, show: bool, word: &str, mail: &[u8], now: u64) -> bool {
    let kind = if view.algorithm() == "ed25519-sha256" { "Ed25519" } else { "RSA" };
    let _ = writeln!(
        out,
        "{} field {}: signed by {} (key {}, {} {} bits)",
        word,
        view.signature(),
        view.domain(),
        view.selector(),
        kind,
        view.key_bits()
    );
    from_line(out, view);
    let mut others = Vec::new();
    let mut form = Vec::new();
    for (i, name) in view.names().iter().enumerate() {
        if view.unsigned(i) {
            let entry = format!("{} ({})", escaped(name), i);
            if view.shown(i) {
                let twice = view.fields().iter().any(|(j, _)| &view.names()[*j] == name);
                let more = if twice { ", added beside a signed one" } else { "" };
                let _ = writeln!(out, "  NOT SIGNED: {}{}", entry, more);
            } else if matches!(
                name.as_slice(),
                b"content-type" | b"content-transfer-encoding" | b"mime-version"
            ) {
                form.push(entry);
            } else {
                others.push(entry);
            }
        }
    }
    let count = view.body().len();
    let total = view.canonical_length();
    if count < total {
        let _ = writeln!(
            out,
            "  NOT SIGNED: the last {} of {} bytes of the body. Anybody can have added them",
            total - count,
            total
        );
    } else {
        let _ = writeln!(out, "  signed: the whole body, {} bytes", total);
    }
    let signed: Vec<String> =
        view.fields().iter().map(|(i, _)| format!("{} ({})", escaped(&view.names()[*i]), i)).collect();
    let _ = writeln!(out, "  signed: {}", signed.join(", "));
    if !form.is_empty() {
        let _ = writeln!(
            out,
            "  not signed: {}. Changing it can make the same body look different",
            form.join(", ")
        );
    }
    if !others.is_empty() {
        let _ = writeln!(out, "  not signed, and seldom shown: {}", others.join(", "));
    }
    if view.weak() {
        out.push_str("  weak key: below 2048 bits. RFC 8301 tells signers not to use it\n");
    }
    if show {
        out.push_str("  text of the signature field:\n");
        if !lines(out, view.signed_signature(), '|') { return false; }
        for (i, bytes) in view.fields() {
            let _ = writeln!(out, "  text of field {}:", i);
            if !lines(out, bytes, '|') { return false; }
        }
        out.push_str("  signed text of the body:\n");
        if !lines(out, view.body(), '+') { return false; }
        // A view contains only signed bytes. Use this signature's body rules again.
        if count < total && total - count <= 256 {
            let ed = view.algorithm() == "ed25519-sha256";
            if let Ok((fields, raw)) = dkim::split(mail) {
                if let Some(params) = syntax::parameters(&fields[view.signature()].1, ed, now as usize) {
                    let body = wire::body(raw, params.2);
                    if body.len() == total && body.starts_with(view.body()) {
                        let _ = writeln!(out, "  NOT SIGNED: {}", escaped(&body[count..]));
                    }
                }
            }
        }
    }
    true
}

// Compare the two forms of a body, including bytes beyond any l=.
// Never try to recover the sender's message or use the first copy as evidence.
fn compare(first: &[u8], received: &[u8]) -> Result<(), String> {
    use std::collections::HashMap;
    let (left, before) = dkim::split(first).map_err(|why| format!("can't compare the first copy ({})", why))?;
    let Ok((right, after)) = dkim::split(received) else {
        // The verifier reports an unreadable received copy.
        return Ok(());
    };
    let mut out = String::from("Comparing copies only. The verdict checks the received copy alone.\n");
    let mut fields = HashMap::new();
    for (side, group) in [&left, &right].iter().enumerate() {
        for (index, (name, value)) in group.iter().enumerate() {
            let (entry, _, _) = fields.entry(wire::name(name))
                .or_insert_with(|| ([Vec::new(), Vec::new()], side, index));
            entry[side].push((name, value));
        }
    }
    let mut changed: Vec<_> = fields.into_iter().filter(|(_, (pair, _, _))| pair[0] != pair[1]).collect();
    changed.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, (pair, side, index)) in changed.iter().take(20) {
        let what = if pair[0].is_empty() { "added" } else if pair[1].is_empty() { "removed" } else { "changed" };
        let label = escaped(&name[..name.len().min(64)]);
        if name.len() > 64 {
            let copy = if *side == 0 { "first" } else { "received" };
            let _ = writeln!(out, "  {} {}... ({} field {})", what, label, copy, index);
        } else {
            let _ = writeln!(out, "  {} {}", what, label);
        }
    }
    if changed.len() > 20 {
        let _ = writeln!(out, "  {} more field names differ", changed.len() - 20);
    }
    for (kind, relaxed) in [("simple", false), ("relaxed", true)] {
        let old = wire::body(before, relaxed);
        let new = wire::body(after, relaxed);
        if old == new {
            let _ = writeln!(out, "  {} body unchanged", kind);
        } else {
            let offset = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
            let _ = writeln!(out, "  {} body first differs at byte {} ({} to {} bytes)", kind, offset, old.len(), new.len());
        }
    }
    std::io::stderr().write_all(out.as_bytes()).map_err(|_| "can't write the comparison".to_string())
}

fn fails(out: &mut String, failure: &Failure, word: &str) {
    let _ = write!(out, "{} field {}: ", word, failure.signature);
    if let (Some(domain), Some(selector)) = (&failure.domain, &failure.selector) {
        let _ = write!(out, "says {} (key {}): ", domain, selector);
    }
    let _ = writeln!(out, "{}", failure.reason);
}

// Leave ordinary names as typed. A diagnostic must stay on one line.
fn argument(name: &[u8]) -> String {
    match std::str::from_utf8(name) {
        Ok(text) if !text.chars().any(|c| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) => {
            text.to_string()
        }
        _ => escaped(name),
    }
}

/// `-` stands for the input.
fn is_input(name: &OsString) -> bool {
    name.as_os_str().as_encoded_bytes() == b"-"
}

fn read(name: &OsString) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let done = if is_input(name) {
        std::io::stdin().take(LARGEST as u64 + 1).read_to_end(&mut bytes)
    } else {
        match std::fs::File::open(name) {
            Ok(file) => file.take(LARGEST as u64 + 1).read_to_end(&mut bytes),
            Err(error) => Err(error),
        }
    };
    let shown = argument(name.as_os_str().as_encoded_bytes());
    match done {
        Err(_) => Err(format!("can't read {}", shown)),
        Ok(_) if bytes.len() > LARGEST => Err(format!("{} is larger than 100 MB", shown)),
        Ok(_) => Ok(bytes),
    }
}

/// The mail with the line ends of the network.
fn mail(name: &OsString) -> Result<Vec<u8>, String> {
    let bytes = read(name)?;
    if bytes.is_empty() {
        return Err(format!("{} is empty", argument(name.as_os_str().as_encoded_bytes())));
    }
    if bytes.contains(&13) { Ok(bytes) } else { Ok(dkim::from_lf(&bytes)) }
}

/// Prints what is there, so that the texts of several signatures don't pile up. False if it can't.
fn print(out: &mut String) -> bool {
    let mut to = std::io::stdout();
    let done = match to.write_all(out.as_bytes()).and_then(|_| to.flush()) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(2),
        Err(_) => false,
    };
    out.clear();
    done
}

/// Text for the output that isn't printed yet, and the status.
fn run(args: &[OsString]) -> Result<(String, i32), String> {
    let mut names = false;
    let mut show = false;
    let mut first = None;
    let mut now = None;
    let mut by: Option<String> = None;
    let mut files: Vec<&OsString> = Vec::new();
    let mut at = 0;
    while at < args.len() {
        match args[at].as_os_str().to_str() {
            Some("--help" | "-h") => return Ok((USAGE.to_string(), 0)),
            Some("--version") => return Ok((format!("dkim-check {}\n", VERSION), 0)),
            Some("--names") => names = true,
            Some("--show") => show = true,
            Some("--compare") => {
                at += 1;
                if first.is_some() {
                    return Err("give only one earlier copy".to_string());
                }
                first = Some(args.get(at).ok_or("--compare needs the earlier copy")?);
            }
            Some("--time") => {
                at += 1;
                let text = args.get(at).and_then(|value| value.as_os_str().to_str()).ok_or("--time needs a number of seconds")?;
                let seconds = text.parse::<u64>().map_err(|_| "--time needs a number of seconds")?;
                if now.is_some_and(|old| old != seconds) {
                    return Err("conflicting --time values".to_string());
                }
                now = Some(seconds);
            }
            Some("--by") => {
                at += 1;
                let text = args.get(at).and_then(|value| value.as_os_str().to_str()).ok_or("--by needs a domain")?;
                let domain = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
                if !domain.contains('.') || domain.contains('@') {
                    return Err("--by needs a domain, such as example.org".to_string());
                }
                if by.as_ref().is_some_and(|old| old != &domain) {
                    return Err("conflicting --by values".to_string());
                }
                by = Some(domain);
            }
            Some(other) if other.starts_with("--") => return Err(format!("no option {}", argument(other.as_bytes()))),
            _ => files.push(&args[at]),
        }
        at += 1;
    }

    if names {
        if by.is_some() || now.is_some() || show {
            return Err("--names cannot be used with --by, --time or --show".to_string());
        }
        if files.len() != 1 || first.is_some() {
            return Err("--names needs one MAIL".to_string());
        }
        let owners = dkim::owners(&mail(files[0])?).map_err(|why| why.to_string())?;
        let status = if owners.is_empty() { 1 } else { 0 };
        let text: String = owners.iter().map(|owner| format!("{} TXT\n", owner)).collect();
        return Ok((text, status));
    }
    if files.len() != 2 || is_input(files[0]) && is_input(files[1]) {
        return Err("needs KEYS and MAIL. --help says more".to_string());
    }

    if first.is_some_and(is_input) && (is_input(files[0]) || is_input(files[1])) {
        return Err("only one file can come from standard input".to_string());
    }
    let keys = String::from_utf8(read(files[0])?).map_err(|_| "KEYS is not text")?;
    let records = dkim::records(&keys)
        .map_err(|line| format!("line {} of KEYS is not a key record", line))?;
    let now = match now {
        Some(seconds) => seconds,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "the clock is before 1970. Use --time")?
            .as_secs(),
    };
    let received = mail(files[1])?;
    if let Some(name) = first {
        compare(&mail(name)?, &received)?;
    }

    let mut out = String::new();
    let pin = by.as_deref().unwrap_or("").as_bytes();
    let mut status = 1u8;
    let mut counted = false;
    let mut written = true;
    let result = dkim::verify(&received, &records, now, |verdict| match verdict {
        Verdict::Holds(view) => {
            let (next, word, counts) = consider(status, pin, view.domain().as_bytes(), finding(&view));
            status = next;
            counted |= counts;
            written = written && holds(&mut out, &view, show, word, &received, now) && print(&mut out);
        }
        Verdict::Fails(failure) => {
            let domain = failure.domain.as_deref().unwrap_or("").as_bytes();
            let (next, word, counts) = consider(status, pin, domain, Finding::Fails(failure.reason == Reason::NoKey));
            status = next;
            counted |= counts;
            fails(&mut out, &failure, word);
        }
    });
    match result {
        Err(why) => {
            let _ = writeln!(out, "UNREADABLE {}", why);
        }
        Ok(0) => out.push_str("UNSIGNED the mail has no DKIM signature\n"),
        Ok(_) => match &by {
            Some(domain) if !counted => {
                let _ = writeln!(out, "NONE of the signatures says {}", argument(domain.as_bytes()));
            }
            _ => {}
        },
    }
    if !written {
        return Err(UNWRITTEN.to_string());
    }
    Ok((out, status as i32))
}

const UNWRITTEN: &str = "can't write the verdict";
const VERSION: &str = "0.4.1";

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let status = match run(&args) {
        Ok((mut text, status)) => {
            if print(&mut text) {
                status
            } else {
                let _ = writeln!(std::io::stderr(), "dkim-check: {}", UNWRITTEN);
                2
            }
        }
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "dkim-check: {}", why);
            2
        }
    };
    std::process::exit(status);
}
