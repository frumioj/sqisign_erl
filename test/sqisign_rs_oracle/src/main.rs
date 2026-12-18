//! Line protocol on stdin/stdout, one request per line. Byte strings are
//! hex with an `x` prefix (so an empty string is `x`). Levels are 1, 3, 5.
//!
//!   keypair L                 -> ok xPK xSK
//!   sign L xSK xMSG           -> ok xSIG | error REASON
//!   verify L xPK xMSG xSIG    -> true | false
//!   public_key L xSK          -> ok xPK | error REASON
//!
//! Malformed keys and signatures are answered, never fatal: a panic here
//! closes the port, which the Erlang test reports as a failure.
use rand_core::OsRng;
use sqisign_rs::{generate, Level1, Level3, Level5, PublicKey, Signature, SigningKey, SigningLevel};
use std::io::{BufRead, Write};

fn keypair<L: SigningLevel>(_: &[Vec<u8>]) -> String {
    let (pk, sk) = generate::<L>(&mut OsRng);
    format!("ok {} {}", hex(&pk.to_bytes()), hex(&sk.to_bytes()))
}

fn sign<L: SigningLevel>(a: &[Vec<u8>]) -> String {
    match SigningKey::<L>::from_bytes(&a[0]) {
        Err(e) => format!("error {e:?}"),
        Ok(sk) => match sk.sign(&a[1], &mut OsRng) {
            Ok(sig) => format!("ok {}", hex(&sig.to_bytes())),
            Err(e) => format!("error {e:?}"),
        },
    }
}

fn verify<L: SigningLevel>(a: &[Vec<u8>]) -> String {
    let ok = PublicKey::<L>::from_bytes(&a[0])
        .and_then(|pk| Signature::<L>::from_bytes(&a[2]).and_then(|sig| pk.verify(&a[1], &sig)))
        .is_ok();
    ok.to_string()
}

fn public_key<L: SigningLevel>(a: &[Vec<u8>]) -> String {
    match SigningKey::<L>::from_bytes(&a[0]) {
        Ok(sk) => format!("ok {}", hex(&sk.public_key().to_bytes())),
        Err(e) => format!("error {e:?}"),
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(1 + 2 * b.len());
    s.push('x');
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix('x').expect("byte strings start with x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn dispatch<L: SigningLevel>(cmd: &str, args: &[Vec<u8>]) -> String {
    match cmd {
        "keypair" => keypair::<L>(args),
        "sign" => sign::<L>(args),
        "verify" => verify::<L>(args),
        "public_key" => public_key::<L>(args),
        _ => panic!("unknown command {cmd}"),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let mut words = line.split_whitespace();
        let cmd = words.next().expect("command");
        let level = words.next().expect("level");
        let args: Vec<Vec<u8>> = words.map(unhex).collect();
        let reply = match level {
            "1" => dispatch::<Level1>(cmd, &args),
            "3" => dispatch::<Level3>(cmd, &args),
            "5" => dispatch::<Level5>(cmd, &args),
            _ => panic!("unknown level {level}"),
        };
        writeln!(out, "{reply}").expect("stdout");
        out.flush().expect("stdout");
    }
}
