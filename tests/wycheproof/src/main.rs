// The corpus is trusted test input. A broken fixture must stop the test.
fn hex(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if text == "-" {
        return bytes;
    }
    let mut offset = 0;
    while offset < text.len() {
        bytes.push(u8::from_str_radix(&text[offset..offset + 2], 16).unwrap());
        offset += 2;
    }
    bytes
}

fn main() {
    let mut modulus = Vec::new();
    let mut exponent = Vec::new();
    let mut total = 0;
    let mut profile = 0;
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let name = words.next().unwrap();
        if name == "key" {
            modulus = hex(words.next().unwrap());
            exponent = hex(words.next().unwrap());
            continue;
        }
        let valid = words.next().unwrap() == "1";
        let info = hex(words.next().unwrap());
        let signature = hex(words.next().unwrap());
        let message = words.next().unwrap();
        let accepted = crypto::rsa::pkcs1_verify(&modulus, &exponent, &signature, &info);
        assert_eq!(accepted, valid, "encoded message {}", name);
        total += 1;

        if message != "skip" {
            let ok = rsa::verify(&modulus, &exponent, &signature, &hex(message));
            assert_eq!(ok, valid, "SHA-256 {}", name);
            profile += 1;
        }
    }
    assert_eq!(total, 6202);
    assert_eq!(profile, 776);
    println!("{} encoded messages, {} SHA-256 cases", total, profile);
}
