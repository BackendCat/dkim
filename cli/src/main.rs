use dkim::{Failure, Reason, Verdict, View};
use std::fmt::Write as _;
use std::io::{Read, Write as _};

const USAGE: &str = "\
Says what the DKIM signatures of a mail cover, and what they don't.

  dkim-check --names MAIL | dig +noall +answer -f - > KEYS
  dkim-check KEYS MAIL [--by DOMAIN] [--show] [--time SECONDS]

--names MAIL    the DNS names of the keys that the mail needs
KEYS            what dig printed, or lines of NAME, a space, and the TXT record
MAIL            the mail with all its fields, as a file, or - for the input
--by DOMAIN     only signatures by this domain count for the status. Scripts need
                it: anybody can sign any mail with a domain of their own
--show          prints the signed text too. + stands before a line of the body
                that the signature covers only in part
--time SECONDS  when the mail arrived, in Unix time. Without it: now

The first word of a line is the verdict on one signature:
  WHOLE     it covers the whole body and each From, Sender, Reply-To, To, Cc,
            Subject and Date
  WEAK      the same, but with an RSA key below 2048 bits
  PART      it holds, but a part that readers see is NOT SIGNED
  TEST      the domain only tries DKIM: treat the mail as unsigned
  FAILS     it doesn't count
  NONE      no signature is by the DOMAIN of --by
  UNSIGNED  the mail has no signature
  UNREADABLE  the mail breaks the format, so nothing was checked

Status, for the best signature that counts:
  0 WHOLE   3 PART   4 WEAK   5 nothing holds, and a key is missing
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

/// Signed text, a line for each of its lines. `last` stands before a last one without CRLF.
fn lines(out: &mut String, bytes: &[u8], last: char) {
    let mut start = 0;
    for i in 1..bytes.len() {
        if bytes[i] == 10 && bytes[i - 1] == 13 && i > start {
            let _ = writeln!(out, "  | {}", escaped(&bytes[start..i - 1]));
            start = i + 1;
        }
    }
    if start < bytes.len() {
        let _ = writeln!(out, "  {} {}", last, escaped(&bytes[start..]));
    }
}

fn word(view: &View) -> &'static str {
    if view.testing() {
        "TEST"
    } else if !view.whole() {
        "PART"
    } else if view.weak() {
        "WEAK"
    } else {
        "WHOLE"
    }
}

fn holds(out: &mut String, view: &View, show: bool) {
    let kind = if view.algorithm() == "ed25519-sha256" { "Ed25519" } else { "RSA" };
    let _ = writeln!(
        out,
        "{} field {}: signed by {} (key {}, {} {} bits)",
        word(view),
        view.signature(),
        view.domain(),
        view.selector(),
        kind,
        view.key_bits()
    );
    let mut others = Vec::new();
    let mut form = Vec::new();
    for (i, name) in view.names().iter().enumerate() {
        if view.unsigned(i) {
            let entry = format!("{} ({})", escaped(name), i);
            if view.shown(i) {
                let _ = writeln!(out, "  NOT SIGNED: {}", entry);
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
    if view.testing() {
        out.push_str("  the key says t=y, only a test: treat the mail as unsigned\n");
    }
    if show {
        out.push_str("  text of the signature field:\n");
        lines(out, view.signed_signature(), '|');
        for (i, bytes) in view.fields() {
            let _ = writeln!(out, "  text of field {}:", i);
            lines(out, bytes, '|');
        }
        out.push_str("  signed text of the body:\n");
        lines(out, view.body(), '+');
    }
}

fn fails(out: &mut String, failure: &Failure) {
    let _ = write!(out, "FAILS field {}: ", failure.signature);
    if let (Some(domain), Some(selector)) = (&failure.domain, &failure.selector) {
        let _ = write!(out, "says {} (key {}): ", domain, selector);
    }
    let _ = writeln!(out, "{}", failure.reason);
}

fn read(name: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let done = if name == "-" {
        std::io::stdin().take(LARGEST as u64 + 1).read_to_end(&mut bytes)
    } else {
        match std::fs::File::open(name) {
            Ok(file) => file.take(LARGEST as u64 + 1).read_to_end(&mut bytes),
            Err(error) => Err(error),
        }
    };
    match done {
        Err(_) => Err(format!("can't read {}", name)),
        Ok(_) if bytes.len() > LARGEST => Err(format!("{} is larger than 100 MB", name)),
        Ok(_) => Ok(bytes),
    }
}

/// The mail with the line ends of the network.
fn mail(name: &str) -> Result<Vec<u8>, String> {
    let bytes = read(name)?;
    if bytes.is_empty() {
        return Err(format!("{} is empty", name));
    }
    if bytes.contains(&13) { Ok(bytes) } else { Ok(dkim::from_lf(&bytes)) }
}

/// Prints what is there, so that the texts of several signatures don't pile up. False if it can't.
fn print(out: &mut String) -> bool {
    let mut to = std::io::stdout();
    let done = to.write_all(out.as_bytes()).and_then(|_| to.flush()).is_ok();
    out.clear();
    done
}

/// Text for the output that isn't printed yet, and the status.
fn run(args: &[String]) -> Result<(String, i32), String> {
    let mut names = false;
    let mut show = false;
    let mut now = None;
    let mut by: Option<String> = None;
    let mut files: Vec<&str> = Vec::new();
    let mut at = 0;
    while at < args.len() {
        match args[at].as_str() {
            "--help" | "-h" => return Ok((USAGE.to_string(), 0)),
            "--version" => return Ok((format!("dkim-check {}\n", VERSION), 0)),
            "--names" => names = true,
            "--show" => show = true,
            "--time" => {
                at += 1;
                let text = args.get(at).ok_or("--time needs a number of seconds")?;
                now = Some(text.parse::<u64>().map_err(|_| "--time needs a number of seconds")?);
            }
            "--by" => {
                at += 1;
                let text = args.get(at).ok_or("--by needs a domain")?;
                let domain = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
                if !domain.contains('.') || domain.contains('@') {
                    return Err("--by needs a domain, such as example.org".to_string());
                }
                by = Some(domain);
            }
            other if other.starts_with("--") => return Err(format!("no option {}", other)),
            other => files.push(other),
        }
        at += 1;
    }

    if names {
        if files.len() != 1 {
            return Err("--names needs one MAIL".to_string());
        }
        let owners = dkim::owners(&mail(files[0])?).map_err(|why| why.to_string())?;
        let status = if owners.is_empty() { 1 } else { 0 };
        let text: String = owners.iter().map(|owner| format!("{} TXT\n", owner)).collect();
        return Ok((text, status));
    }
    if files.len() != 2 || files == ["-", "-"] {
        return Err("needs KEYS and MAIL. --help says more".to_string());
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
    let mail = mail(files[1])?;

    let mut out = String::new();
    let mut whole = false;
    let mut weak = false;
    let mut part = false;
    let mut missing = false;
    let mut counted = false;
    let mut held = false;
    let mut written = true;
    let result = dkim::verify(&mail, &records, now, |verdict| match verdict {
        Verdict::Holds(view) => {
            held = true;
            if by.as_ref().is_none_or(|domain| domain == view.domain()) {
                counted = true;
                match word(&view) {
                    "WHOLE" => whole = true,
                    "WEAK" => weak = true,
                    "PART" => part = true,
                    _ => {}
                }
            }
            holds(&mut out, &view, show);
            written = print(&mut out) && written;
        }
        Verdict::Fails(failure) => {
            if by.is_none() || by == failure.domain {
                counted = true;
                missing = missing || failure.reason == Reason::NoKey;
            }
            fails(&mut out, &failure);
        }
    });
    match result {
        Err(why) => {
            let _ = writeln!(out, "UNREADABLE {}", why);
        }
        Ok(0) => out.push_str("UNSIGNED the mail has no DKIM signature\n"),
        Ok(_) => match &by {
            Some(domain) if !counted => {
                let _ = writeln!(out, "NONE of the signatures says {}", domain);
            }
            None if held => out.push_str(
                "Compare 'signed by' with the address in From: anybody can sign with their own domain\n",
            ),
            _ => {}
        },
    }
    if !written {
        return Err(UNWRITTEN.to_string());
    }
    let status = if whole {
        0
    } else if weak {
        4
    } else if part {
        3
    } else if missing {
        5
    } else {
        1
    };
    Ok((out, status))
}

const UNWRITTEN: &str = "can't write the verdict";
const VERSION: &str = "0.1.0";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let status = match run(&args) {
        Ok((mut text, status)) => {
            if print(&mut text) {
                status
            } else {
                eprintln!("dkim-check: {}", UNWRITTEN);
                2
            }
        }
        Err(why) => {
            eprintln!("dkim-check: {}", why);
            2
        }
    };
    std::process::exit(status);
}
