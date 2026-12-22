//! Line protocol on stdin/stdout, one request per line. Byte strings are
//! hex with an `x` prefix (so an empty string is `x`). Levels are 1, 3, 5.
//!
//!   keypair L                 -> ok xPK xSK
//!   sign L xSK xMSG           -> ok xSIG | error REASON
//!   sign_hedged L xSK xMSG xRND -> ok xSIG | error REASON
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

/// The hedged signature for the 32 bytes `rnd`: the seed derived here, as
/// the NIF's hedge.h specifies, and handed to sqisign-rs's plain `sign` as
/// its one draw of randomness. Written independently of the C code and of
/// sqisign-rs's own `sign_hedged`, so the differential tests compare two
/// implementations of the derivation.
fn sign_hedged<L: SigningLevel>(a: &[Vec<u8>]) -> String {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let sk = match SigningKey::<L>::from_bytes(&a[0]) {
        Ok(sk) => sk,
        Err(e) => return format!("error {e:?}"),
    };
    let (msg, rnd) = (&a[1], &a[2]);
    assert_eq!(rnd.len(), 32, "rnd is 32 bytes");
    let skb = sk.to_bytes();
    let pkb = sk.public_key().to_bytes();
    let mut h = sha3::Shake256::default();
    h.update(b"SQIsign-hedged-v1");
    h.update(&(skb.len() as u16).to_be_bytes());
    h.update(&skb);
    h.update(&(pkb.len() as u16).to_be_bytes());
    h.update(&pkb);
    h.update(&(msg.len() as u64).to_be_bytes());
    h.update(msg);
    h.update(rnd);
    let mut seed = vec![0u8; 48];
    h.finalize_xof().read(&mut seed);
    match sk.sign(msg, &mut OneDraw(Some(seed))) {
        Ok(sig) => format!("ok {}", hex(&sig.to_bytes())),
        Err(e) => format!("error {e:?}"),
    }
}

/// Gives its bytes in exactly one draw of exactly their size.
struct OneDraw(Option<Vec<u8>>);
impl rand_core::RngCore for OneDraw {
    fn next_u32(&mut self) -> u32 {
        panic!("one draw only")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("one draw only")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("one draw of the seed's size")
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        match self.0.take() {
            Some(seed) if seed.len() == dest.len() => {
                dest.copy_from_slice(&seed);
                Ok(())
            }
            _ => Err(rand_core::Error::from(std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).expect("nonzero"))),
        }
    }
}
impl rand_core::CryptoRng for OneDraw {}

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
        "sign_hedged" => sign_hedged::<L>(args),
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
