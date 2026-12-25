use ml_dsa::{ExpandedSigningKey, MlDsa44};
use std::env;
use stellar_strkey::{MuxedContract, Strkey};

const PQ_CONTEXT: &[u8] = b"BellGuard-P30-MLDSA44-v1";

fn parse_seed(hex_seed: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_seed).expect("seed must be valid 64-char hex (32 bytes)");
    assert_eq!(bytes.len(), 32, "seed must be exactly 32 bytes");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    arr
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage:");
        eprintln!("  pq-helper pubkey <64-hex-seed>");
        eprintln!("  pq-helper sign <64-hex-seed> <hex-payload>");
        eprintln!("  pq-helper muxed <C-contract-id> <u64-sub-id>");
        std::process::exit(1);
    }
    let cmd = args[1].as_str();
    if cmd == "muxed" {
        if args.len() < 4 {
            eprintln!("missing <u64-sub-id>");
            std::process::exit(1);
        }
        let parsed = Strkey::from_string(&args[2]).expect("invalid C... contract id");
        let contract_id = match parsed {
            Strkey::Contract(c) => c.0,
            _ => panic!("expected C... contract strkey"),
        };
        let sub_id: u64 = args[3].parse().expect("invalid u64 sub_id");
        let mux = Strkey::MuxedContract(MuxedContract {
            contract_id,
            id: sub_id,
        });
        println!("{}", mux.to_string());
        return;
    }

    let seed = parse_seed(&args[2]);
    let sk = ExpandedSigningKey::<MlDsa44>::from_seed(&seed.into());

    match cmd {
        "pubkey" => {
            let pk = sk.verifying_key().encode();
            println!("{}", hex::encode(pk.as_slice()));
        }
        "sign" => {
            if args.len() < 4 {
                eprintln!("missing <hex-payload>");
                std::process::exit(1);
            }
            let payload = hex::decode(&args[3]).expect("payload must be valid hex");
            let sig = sk
                .sign_deterministic(&payload, PQ_CONTEXT)
                .expect("ML-DSA-44 sign failed");
            println!("{}", hex::encode(sig.encode().as_slice()));
        }
        _ => {
            eprintln!("Unknown command: {}", cmd);
            std::process::exit(1);
        }
    }
}
