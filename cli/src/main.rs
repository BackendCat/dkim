use dkim::{Verdict, View};
use std::io::Read;

fn escaped(bytes: &[u8]) -> String {
    let mut text = String::new();
    for &b in bytes {
        match b {
            b'\\' => text.push_str("\\\\"),
            32..=126 => text.push(b as char),
            _ => text.push_str(&format!("\\x{:02x}", b)),
        }
    }
    text
}

fn display(view: &View, show: bool) {
    let count = view.body().len();
    let total = view.canonical_length();
    println!(
        "pass #{} d={} s={} a={} body={}/{} unsigned-body=[{},{}) testing={}",
        view.signature(),
        view.domain(),
        view.selector(),
        view.algorithm(),
        count,
        total,
        count,
        total,
        view.testing()
    );
    println!("signature #{} b=excluded", view.signature());
    if show {
        println!("  signature-field {}", escaped(view.signed_signature()));
    }
    for (i, bytes) in view.fields() {
        println!("signed #{} {}", i, escaped(&view.names()[*i]));
        if show {
            println!("  field {}", escaped(bytes));
        }
    }
    for (i, name) in view.names().iter().enumerate() {
        if view.unsigned(i) {
            println!("unsigned #{} {}", i, escaped(name));
        }
    }
    if show {
        println!("  body {}", escaped(view.body()));
    }
}

fn run() -> Result<i32, &'static str> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 && !(args.len() == 4 && args[3] == "--show") {
        return Err("usage: dkim-check KEYS UNIX_SECONDS [--show]");
    }
    let now = args[2].parse().map_err(|_| "invalid receipt time")?;
    let text = std::fs::read_to_string(&args[1]).map_err(|_| "cannot read key file")?;
    let mut records = Vec::new();
    for line in text.lines() {
        if !line.is_empty() {
            let (owner, txt) = line.split_once('\t').ok_or("expected OWNER<TAB>TXT")?;
            records.push((owner.to_string(), txt.to_string()));
        }
    }
    let mut raw = Vec::new();
    std::io::stdin().read_to_end(&mut raw).map_err(|_| "cannot read mail")?;
    let mut accepted = false;
    let result = dkim::verify(&raw, &records, now, |verdict| match verdict {
        Verdict::Pass(view) => {
            accepted = true;
            display(&view, args.len() == 4);
        }
        Verdict::Fail(i, reason) => println!("fail #{} {}", i, reason),
    });
    match result {
        Err(reason) => println!("fail message {}", reason),
        Ok(0) => println!("unsigned message"),
        _ => {}
    }
    Ok(if accepted { 0 } else { 1 })
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(reason) => {
            eprintln!("{}", reason);
            2
        }
    };
    std::process::exit(code);
}
