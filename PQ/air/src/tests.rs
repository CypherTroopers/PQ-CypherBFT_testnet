use super::*;
use ml_dsa::{Keypair, MlDsa44, SigningKey};
use p3_air::check_all_constraints;
use serde_json::Value;

const MEMBERS: usize = 7;
const QUORUM: usize = 5;
fn statement(n: usize, signers: usize) -> Vec<u8> {
    let mut public = vec![0; public_len(n).unwrap()];
    public[..4].copy_from_slice(&(n as u32).to_be_bytes());
    public[4..68].fill(7);
    for i in n - signers..n {
        public[100 + i / 8] |= 1 << (i % 8);
    }
    for (i, key) in public[100 + n.div_ceil(8)..]
        .chunks_exact_mut(PK)
        .enumerate()
    {
        key[..4].copy_from_slice(&((i + 1) as u32).to_be_bytes());
    }
    public
}

#[test]
fn dynamic_committee_lengths() {
    for members in [2, 3, 4, 7, 8, 10, 16, 21, 32, 33, 40] {
        let q = (members + 1) * 2 / 3;
        let public = statement(members, q);
        // Encode z=0 with an empty hint for shape checks only.
        let mut sig = [0u8; SIG];
        for i in 0..V {
            let at = i * 18 + 17;
            sig[32 + at / 8] |= 1 << (at % 8);
        }
        let air = QcAir::new(&public, &sig.repeat(q)).unwrap();
        assert_eq!(air.signers.len(), q);
        assert_eq!(air.rows(), (q * STRIDE).next_power_of_two());
        assert!(QcAir::new(&statement(members, q - 1), &sig.repeat(q - 1)).is_err());
        assert_eq!(
            QcAir::new(&statement(members, members), &sig.repeat(members))
                .unwrap()
                .signers
                .len(),
            members
        );
    }
    assert!(QcAir::new(&[], &[]).is_err());
    assert!(public_len(1).is_err());
    assert!(public_len(u32::MAX as usize).is_err());
}

fn fixture() -> (Vec<u8>, Vec<u8>) {
    let mut public = statement(MEMBERS, QUORUM);
    let mut sigs = vec![];
    for i in 0..MEMBERS {
        let seed = [42 + i as u8; 32];
        let key = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let off = 101 + i * PK;
        public[off..off + PK].copy_from_slice(&key.verifying_key().encode());
        if public[100] & (1 << i) != 0 {
            let sig = key
                .expanded_key()
                .sign_deterministic(&public[4..68], CONTEXT)
                .unwrap();
            sigs.extend_from_slice(&sig.encode());
        }
    }
    (public, sigs)
}

#[test]
fn rejects_malformed_inputs() {
    let (mut public, mut sigs) = fixture();
    let canonical = sigs.clone();
    assert!(QcAir::new(&public, &sigs[1..]).is_err());
    sigs[0] ^= 1;
    assert!(QcAir::new(&public, &sigs)
        .and_then(|air| witness::build(&air))
        .is_err());
    sigs[0] ^= 1;
    sigs[2336..].fill(0);
    sigs[2336 + 79] = 1;
    assert!(QcAir::new(&public, &sigs)
        .and_then(|air| witness::build(&air))
        .is_err());
    sigs[2336 + 79] = 0;
    sigs[2336 + 80..SIG].fill(2);
    assert!(QcAir::new(&public, &sigs)
        .and_then(|air| witness::build(&air))
        .is_err());
    sigs = canonical;
    let original = public[100];
    public[100] |= 0x80;
    assert!(QcAir::new(&public, &sigs).is_err());
    public[100] = original;
    public.copy_within(101..101 + PK, 101 + PK);
    assert!(QcAir::new(&public, &sigs).is_err());
    public[101..101 + 2 * PK].fill(0);
    assert!(QcAir::new(&public, &sigs).is_ok());
    public[101 + 2 * PK..101 + 3 * PK].fill(0);
    assert!(QcAir::new(&public, &sigs).is_err());
}

#[test]
fn trace_mutations() {
    let (public, sigs) = fixture();
    let mut air = QcAir::new(&public, &sigs).unwrap();
    let mut trace = witness::build(&air).unwrap();
    let report = check_all_constraints(&air, &trace, &air.binding, Some(1));
    assert!(report.is_ok(), "{:?}", report.failures);
    println!(
        "height={} width={WIDTH} constraints/row={}",
        air.rows(),
        report.total_constraints_per_row
    );
    // Change only the expected signature in the verifier's preprocessed
    // columns, leaving the valid trace and transcript binding untouched.
    air.signatures[0].z[19] += 1;
    assert!(!check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok());
    air.signatures[0].z[19] -= 1;
    air.signatures[0].hints[1] ^= true;
    assert!(!check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok());
    air.signatures[0].hints[1] ^= true;
    air.signatures[0].challenge[31] ^= 1;
    assert!(!check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok());
    air.signatures[0].challenge[31] ^= 1;
    // Mutate the already-constructed trace, bypassing native witness checks.
    macro_rules! fault {
        ($t:expr, $($field:tt)+) => {{
            let start=($t)*WIDTH;
            Row::get_mut(&mut trace.values[start..start+WIDTH]).$($field)+ += F::ONE;
            assert!(!check_all_constraints(&air,&trace,&air.binding,Some(1)).is_ok(),stringify!($($field)+));
            Row::get_mut(&mut trace.values[start..start+WIDTH]).$($field)+ -= F::ONE;
        }}
    }
    fault!(0, choice[0]);
    fault!(3, ball[17]);
    fault!(23, message[HALO + 7]);
    fault!(48, message[5]);
    fault!(143, coeff[0].lower[1]);
    fault!(157, coeff[3].quotient[8]);
    fault!(160, coeff[1].hint);
    for i in [0, 7, 8, 255] {
        fault!(FIRST_COEFF + i, pending[1]);
    }
    fault!(FIRST_COEFF, ring[V + 247]);
    fault!(DRAWS, ring[V + 8]);
    fault!(STRIDE + FIRST_COEFF, pending[3]);
    fault!(191, bytes[31]);
    fault!(215, bytes[192]);
    fault!(256, ring[V + 120]);
    fault!(STRIDE - 1, weight);
    fault!(4 * STRIDE + 3, words[75]);
}

// Exercise the signature relation using the official vectors' messages
// and contexts. Internal-mode mu overrides are confined to this test.
// Production QcAir::new always derives mu from the CypherBFT statement.
#[test]
#[ignore = "set ACVP_DIR to the local NIST ML-DSA-sigVer-FIPS204 vectors"]
fn nist_sigver() {
    let dir = std::path::PathBuf::from(std::env::var_os("ACVP_DIR").unwrap());
    let read = |name: &str| -> Value {
        serde_json::from_slice(
            &std::fs::read(dir.join(format!("nist-sigVer-{name}.json"))).unwrap(),
        )
        .unwrap()
    };
    let bytes = |x: &Value| hex::decode(x.as_str().unwrap()).unwrap();
    let prompts = read("prompt");
    let answers = read("expectedResults");
    let mut total = 0;
    let mut valid = 0;
    for g in prompts["testGroups"].as_array().unwrap() {
        if g["parameterSet"] != "ML-DSA-44" || g["preHash"] == "preHash" {
            continue;
        }
        let results = answers["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tgId"] == g["tgId"])
            .unwrap();
        for case in g["tests"].as_array().unwrap() {
            let id = &case["tcId"];
            let expected = results["tests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["tcId"] == *id)
                .unwrap()["testPassed"]
                .as_bool()
                .unwrap();
            let pk = bytes(&case["pk"]);
            let sig = bytes(&case["signature"]);
            let make_key = || {
                if g["signatureInterface"] == "external" {
                    Signer::new(&pk, &bytes(&case["message"]), &bytes(&case["context"]))
                } else {
                    let mut key = Signer::new(&pk, &[], &[]);
                    if g["externalMu"] == true {
                        key.mu.copy_from_slice(&bytes(&case["mu"]));
                    } else {
                        let mut tr = [0u8; 64];
                        shake256(&[&pk], &mut tr);
                        shake256(&[&tr, &bytes(&case["message"])], &mut key.mu);
                    }
                    key
                }
            };
            // A vector describes a single signature. Replicate the same
            // operation across the five lanes only in this unit test.
            let accepted = Signature::decode(&sig).is_ok_and(|signature| {
                let air = QcAir {
                    signers: std::iter::repeat_with(make_key).take(QUORUM).collect(),
                    signatures: vec![signature; QUORUM],
                    binding: [F::ZERO; 32],
                };
                witness::build(&air).is_ok_and(|trace| {
                    check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok()
                })
            });
            assert_eq!(accepted, expected, "tcId={id}");
            total += 1;
            valid += accepted as usize;
        }
    }
    assert_eq!((total, valid), (45, 9));
    println!(
        "NIST ML-DSA-44 sigVer: {valid} valid, {} invalid",
        total - valid
    );
}

// Release mode skips the library's debug preflight. Pass an inconsistent
// witness straight to the polynomial prover, and exercise the real verifier.
#[cfg(not(debug_assertions))]
#[test]
#[ignore = "generates a real proof and requires several GiB of RAM"]
fn invalid_trace_proof_is_rejected() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public, &sigs).unwrap();
    let mut trace = witness::build(&air).unwrap();
    // Change the same packed register throughout a lane. The copy
    // constraints still hold but its hash and ring anchors must fail.
    for row in trace
        .values
        .chunks_exact_mut(WIDTH)
        .skip(2 * STRIDE)
        .take(STRIDE)
    {
        Row::get_mut(row).words[34] += F::ONE;
    }
    let (pp, vk) =
        setup_preprocessed::<Config, _>(&config(StdRng::from_seed([0; 32])), &air, air.log_rows())
            .unwrap()
            .unwrap();
    let cfg = config(rand::make_rng());
    let proof = prove_with_preprocessed(&cfg, &air, trace, &air.binding, Some(&pp)).unwrap();
    assert!(verify_with_preprocessed(&cfg, &air, &proof, &air.binding, Some(&vk)).is_err());
}

#[test]
fn alignment_and_sizes() {
    assert_eq!(WIDTH, 6597);
    assert_eq!((STRIDE, FIRST_COEFF, OVERLAP), (264, 8, 248));
    for (count, rows) in [
        (3, 1024),
        (4, 2048),
        (5, 2048),
        (14, 4096),
        (15, 4096),
        (21, 8192),
    ] {
        assert_eq!((STRIDE * count).next_power_of_two(), rows);
    }
    for t in 0..N {
        let mut ring: Vec<i32> = (1..=N as i32).collect();
        for _ in 0..OVERLAP {
            ring.rotate_left(1);
            ring[N - 1] *= -1;
        }
        let v = ring[(t + N - OVERLAP) % N];
        assert_eq!(if t < OVERLAP { -v } else { v }, (t + 1) as i32);
    }
}

#[test]
fn rate_boundaries_are_bound_on_both_sides() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public, &sigs).unwrap();
    let mut trace = witness::build(&air).unwrap();
    let mut boundaries = vec![];
    for g in 0..GROUPS {
        let bit = 512 + g * PACK_BITS;
        let s = bit / BITS;
        if s == (bit + PACK_BITS - 1) / BITS {
            continue;
        }
        boundaries.push(g);
        // Flip a boolean outside each rate block. Only the binding of
        // the complete packed word can detect these changes.
        for (row, pos) in [
            ((s * 24usize).saturating_sub(1), HALO + BITS),
            ((s + 1) * 24 - 1, HALO - 1),
        ] {
            let a = row * WIDTH;
            let flip = |data: &mut [F]| {
                let x = &mut Row::get_mut(&mut data[a..a + WIDTH]).message[pos];
                *x = F::ONE - *x;
            };
            flip(&mut trace.values);
            assert!(
                !check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok(),
                "group {g}, row {row}"
            );
            flip(&mut trace.values);
        }
    }
    assert_eq!(boundaries, [34, 57, 102, 125]);
    assert!(check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok());
}

#[test]
fn parallel_trace_is_deterministic() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public, &sigs).unwrap();
    let one = witness::build(&air).unwrap();
    let two = witness::build(&air).unwrap();
    assert!(one.values == two.values);
}

#[test]
fn relocated_rate_bits_are_bound() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public, &sigs).unwrap();
    let mut trace = witness::build(&air).unwrap();
    for block in 1..7 {
        let start = block * 24 * WIDTH;
        for pos in [0, BITS - 1] {
            let flip = |data: &mut [F]| {
                let x = &mut Row::get_mut(&mut data[start..start + WIDTH]).message[pos];
                *x = F::ONE - *x;
            };
            flip(&mut trace.values);
            assert!(
                !check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok(),
                "unbound bit {pos} at block {block}"
            );
            flip(&mut trace.values);
        }
    }
}
