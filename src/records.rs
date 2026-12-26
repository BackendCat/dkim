/// Reads key records, one per line: what `dig +noall +answer` prints, or a DNS name, a space or
/// tab, and the text of its TXT record. A CNAME leads to the record it names. Lines that are empty
/// or begin with `;` don't count. An error is the number of the line that is neither.
pub fn records(text: &str) -> Result<Vec<(String, String)>, usize> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let (owner, rest) = word(line).ok_or(i + 1)?;
        let owner = plain(owner);
        match zone(rest) {
            Some(("TXT", data)) => out.push((owner, strings(data).ok_or(i + 1)?)),
            Some(("CNAME", data)) => aliases.push((owner, plain(data))),
            Some(_) => {}
            None if rest.starts_with('"') => out.push((owner, strings(rest).ok_or(i + 1)?)),
            None => out.push((owner, rest.to_string())),
        }
    }

    // A chain has at most as many steps as there are aliases, and longer ones than 8 are errors.
    let direct = out.len();
    for (owner, target) in &aliases {
        let mut at = target;
        for _ in 0..8 {
            match aliases.iter().find(|alias| &alias.0 == at) {
                Some(next) => at = &next.1,
                None => break,
            }
        }
        for i in 0..direct {
            if &out[i].0 == at {
                let txt = out[i].1.clone();
                out.push((owner.clone(), txt));
            }
        }
    }
    Ok(out)
}

fn plain(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// The first word and what follows it.
fn word(line: &str) -> Option<(&str, &str)> {
    let (first, rest) = line.split_once([' ', '\t'])?;
    Some((first, rest.trim_start()))
}

/// Type and data of `[TTL] IN TYPE DATA`.
fn zone(rest: &str) -> Option<(&str, &str)> {
    let (mut first, mut rest) = word(rest)?;
    if first.bytes().all(|b| b.is_ascii_digit()) {
        (first, rest) = word(rest)?;
    }
    if first != "IN" {
        return None;
    }
    word(rest)
}

/// Joins the quoted strings of a TXT record. `\` stands before a character or three digits.
fn strings(data: &str) -> Option<String> {
    let mut out = String::new();
    let mut inside = false;
    let mut chars = data.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            inside = !inside;
        } else if !inside {
            if c != ' ' && c != '\t' {
                return None;
            }
        } else if c == '\\' {
            let next = chars.next()?;
            if let Some(high) = next.to_digit(10) {
                let middle = chars.next()?.to_digit(10)?;
                let low = chars.next()?.to_digit(10)?;
                // A key record is ASCII. Other bytes make it unusable later on.
                out.push(char::from_u32(high * 100 + middle * 10 + low)?);
            } else {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    if inside { None } else { Some(out) }
}
