//! Prints the covered body for an aligned signing domain. Usage is signed_text KEYS MAIL DOMAIN.

use dkim::{Signer, Verdict};
use std::io::Write;

/// Require full coverage, a strong key and the expected From domain.
fn signed_text(mail: &[u8], keys: &str, domain: &str, now: u64) -> Result<Vec<u8>, String> {
    let records = dkim::records(keys).map_err(|line| format!("line {} is no key record", line))?;
    let mut text = Err(format!("no signature by {}", domain));
    dkim::verify(&dkim::from_lf(mail), &records, now, |verdict| match verdict {
        Verdict::Holds(view) if view.domain() == domain && text.is_err() => {
            text = if !view.whole() {
                Err("a part that readers see is not signed".to_string())
            } else if !view.author().is_some_and(|author| author.signer == Signer::Same) {
                Err("no clear match with From".to_string())
            } else if view.weak() {
                Err("the key is weak".to_string())
            } else {
                Ok(view.body().to_vec())
            };
        }
        Verdict::Fails(failure) if failure.domain.as_deref() == Some(domain) && text.is_err() => {
            text = Err(failure.reason.to_string());
        }
        _ => {}
    })
    .map_err(|why| why.to_string())?;
    text
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        return Err("signed_text KEYS MAIL DOMAIN".to_string());
    }
    let keys = std::fs::read_to_string(&args[1]).map_err(|error| error.to_string())?;
    let mail = std::fs::read(&args[2]).map_err(|error| error.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let text = signed_text(&mail, &keys, &args[3], now)?;
    std::io::stdout().write_all(&text).map_err(|error| error.to_string())
}

fn main() {
    if let Err(why) = run() {
        eprintln!("{}", why);
        std::process::exit(1);
    }
}
