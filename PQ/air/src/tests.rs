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
    public[100..104].copy_from_slice(&(((n + 1) * 2 / 3) as u32).to_be_bytes());
    for i in n - signers..n {
        public[HEADER + i / 8] |= 1 << (i % 8);
    }
    for (i, key) in public[HEADER + n.div_ceil(8)..]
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
        let air = QcAir::new(&public).unwrap();
        assert_eq!(air.signers.len(), q);
        assert_eq!(air.rows(), (q * STRIDE).next_power_of_two());
        assert!(QcAir::new(&statement(members, q - 1)).is_err());
        assert_eq!(
            QcAir::new(&statement(members, members))
                .unwrap()
                .signers
                .len(),
            members
        );
    }
    // A strict recovery quorum can exceed the normal Prepare threshold.
    let mut public = statement(21, 14);
    for bad in [0u32, 13, 15, 22] {
        public[100..104].copy_from_slice(&bad.to_be_bytes());
        assert!(QcAir::new(&public).is_err());
    }
    let mut public = statement(21, 15);
    public[100..104].copy_from_slice(&15u32.to_be_bytes());
    assert_eq!(QcAir::new(&public).unwrap().signers.len(), 15);
    assert!(QcAir::new(&[]).is_err());
    assert!(public_len(1).is_err());
    assert!(public_len(u32::MAX as usize).is_err());
}

fn fixture() -> (Vec<u8>, Vec<u8>) {
    let mut public = statement(MEMBERS, QUORUM);
    let mut sigs = Vec::new();
    for i in 0..MEMBERS {
        let seed = [42 + i as u8; 32];
        let key = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let off = HEADER + 1 + i * PK;
        public[off..off + PK].copy_from_slice(&key.verifying_key().encode());
        if public[HEADER] & (1 << i) != 0 {
            let sig = key
                .expanded_key()
                .sign_deterministic(&public[4..68], CONTEXT)
                .unwrap();
            sigs.extend_from_slice(&sig.encode());
        }
    }
    public[68..100].copy_from_slice(&certificate::hash(&sigs));
    public.copy_within(68..100, 104);
    (public, sigs)
}

#[test]
fn rejects_malformed_inputs() {
    let (mut public, mut sigs) = fixture();
    let canonical = sigs.clone();
    assert!(witness::build(&QcAir::new(&public).unwrap(), &sigs[1..]).is_err());
    sigs[0] ^= 1;
    assert!(QcAir::new(&public)
        .and_then(|air| witness::build(&air, &sigs))
        .is_err());
    sigs[0] ^= 1;
    sigs[2336..].fill(0);
    sigs[2336 + 79] = 1;
    assert!(QcAir::new(&public)
        .and_then(|air| witness::build(&air, &sigs))
        .is_err());
    sigs[2336 + 79] = 0;
    sigs[2336 + 80..SIG].fill(2);
    assert!(QcAir::new(&public)
        .and_then(|air| witness::build(&air, &sigs))
        .is_err());
    assert!(witness::build(&QcAir::new(&public).unwrap(), &canonical).is_ok());
    let original = public[HEADER];
    public[HEADER] |= 0x80;
    assert!(QcAir::new(&public).is_err());
    public[HEADER] = original;
    public.copy_within(HEADER + 1..HEADER + 1 + PK, HEADER + 1 + PK);
    assert!(QcAir::new(&public).is_err());
    public[HEADER + 1..HEADER + 1 + 2 * PK].fill(0);
    assert!(QcAir::new(&public).is_ok());
    public[HEADER + 1 + 2 * PK..HEADER + 1 + 3 * PK].fill(0);
    assert!(QcAir::new(&public).is_err());
}

#[test]
fn trace_mutations() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public).unwrap();
    let mut trace = witness::build(&air, &sigs).unwrap();
    let report = check_all_constraints(&air, &trace, &air.binding, Some(1));
    assert!(report.is_ok(), "{:?}", report.failures);
    println!(
        "height={} width={WIDTH} constraints/row={}",
        air.rows(),
        report.total_constraints_per_row
    );
    // Supply a different commitment with the same keys, digest and mask.
    let mut other = public.clone();
    other[99] ^= 1;
    let wrong = QcAir::new(&other).unwrap();
    assert!(!check_all_constraints(&wrong, &trace, &wrong.binding, Some(1)).is_ok());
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
    fault!(STRIDE - 1, state[0][65]);
    fault!(STRIDE - 1, state[1][79]);
    fault!(STRIDE, tail[33]);
    fault!(STRIDE + 2, message[1]);
    fault!(STRIDE + 3, message[998]);
    fault!(STRIDE + 5, message[81]);
    fault!(STRIDE + 6, message[88]);
    fault!(STRIDE + 10, midway[94]);
    fault!(FIRST_COEFF, hint_cursor[0][0]);
    fault!(FIRST_COEFF + 125, hint_cursor[1][72]);
    fault!(Z_PHASE, message[0]);
    fault!(Z_PHASE + 240, message[1151]);
    fault!(QUORUM * STRIDE - 1, state[1][15]);
    fault!(STRIDE * 2 - 1, hint_bytes[83]);
    fault!(STRIDE * 2 - 1, encoded[604]);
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
            let accepted = Signature::decode(&sig).is_ok_and(|_| {
                let sigs = sig.repeat(QUORUM);
                let mut public = statement(MEMBERS, QUORUM);
                public[68..100].copy_from_slice(&certificate::hash(&sigs));
                let air = QcAir {
                    signers: std::iter::repeat_with(make_key).take(QUORUM).collect(),
                    binding: public_binding(&public),
                };
                witness::build(&air, &sigs).is_ok_and(|trace| {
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
    let air = QcAir::new(&public).unwrap();
    let mut trace = witness::build(&air, &sigs).unwrap();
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
    require_bad_proof_rejected(&air, trace);
}

#[test]
fn alignment_and_sizes() {
    assert_eq!(WIDTH, 13210);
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
    let air = QcAir::new(&public).unwrap();
    let mut trace = witness::build(&air, &sigs).unwrap();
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
    let air = QcAir::new(&public).unwrap();
    let one = witness::build(&air, &sigs).unwrap();
    let two = witness::build(&air, &sigs).unwrap();
    assert!(one.values == two.values);
}

#[test]
fn relocated_rate_bits_are_bound() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public).unwrap();
    let mut trace = witness::build(&air, &sigs).unwrap();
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

// Consume real prover work on a trace built outside the usual validation path.
// Recompute the public binding first, so a transcript mismatch alone cannot
// cause rejection. A native decoder refusing bad bytes is insufficient.
#[cfg(not(debug_assertions))]
fn require_bad_proof_rejected(air: &QcAir, trace: p3_matrix::dense::RowMajorMatrix<F>) {
    let (pp, vk) =
        setup_preprocessed::<Config, _>(&config(StdRng::from_seed([0; 32])), air, air.log_rows())
            .unwrap()
            .unwrap();
    let cfg = config(rand::make_rng());
    let proof = prove_with_preprocessed(&cfg, air, trace, &air.binding, Some(&pp)).unwrap();
    assert!(verify_with_preprocessed(&cfg, air, &proof, &air.binding, Some(&vk)).is_err());
}

#[test]
#[cfg(not(debug_assertions))]
#[ignore = "generates a real proof and requires several GiB of RAM"]
fn reject_wrong_commitment_even_with_rebound_transcript() {
    let (mut public, sigs) = fixture();
    let air = QcAir::new(&public).unwrap();
    let trace = witness::build(&air, &sigs).unwrap();
    public[68 + 14] ^= 4;
    let wrong = QcAir::new(&public).unwrap();
    assert!(!check_all_constraints(&wrong, &trace, &wrong.binding, Some(1)).is_ok());
    require_bad_proof_rejected(&wrong, trace);
}

#[test]
#[cfg(not(debug_assertions))]
#[ignore = "generates a real proof and requires several GiB of RAM"]
fn reject_rehashed_noncanonical_hint() {
    let (mut public, mut sigs) = fixture();
    let air = QcAir::new(&public).unwrap();
    let mut trace = witness::build(&air, &sigs).unwrap();
    let decoded: Vec<_> = sigs
        .chunks_exact(SIG)
        .map(|s| Signature::decode(s).unwrap())
        .collect();
    let i = sigs.chunks_exact(SIG).position(|s| s[2419] < 80).unwrap();
    sigs[i * SIG + 2336 + 79] = 0x7f;
    public[68..100].copy_from_slice(&certificate::hash(&sigs));
    let wrong = QcAir::new(&public).unwrap();
    assert!(Signature::decode(&sigs[i * SIG..(i + 1) * SIG]).is_err());
    // Prove with deliberately malformed wire padding, fully recomputed
    // SHA3-256 rows and an otherwise valid ML-DSA verification trace.
    certificate::populate(&wrong, &sigs, &decoded, &mut trace.values).unwrap();
    assert!(!check_all_constraints(&wrong, &trace, &wrong.binding, Some(1)).is_ok());
    require_bad_proof_rejected(&wrong, trace);
}

#[test]
fn check_reencoded_witness_regions() {
    let (public, sigs) = fixture();
    let air = QcAir::new(&public).unwrap();
    let mut trace = witness::build(&air, &sigs).unwrap();
    let decoded: Vec<_> = sigs
        .chunks_exact(SIG)
        .map(|s| Signature::decode(s).unwrap())
        .collect();
    let mut changed = 0;
    for pos in [
        0,
        31,
        32,
        33,
        135,
        136,
        607,
        608,
        1184,
        1760,
        2335,
        2336,
        2415,
        2416,
        SIG - 1,
        SIG,
        SIG + 32,
        QUORUM * SIG - 85,
        QUORUM * SIG - 5,
    ] {
        let mut bad = sigs.clone();
        bad[pos] ^= 1;
        let mut modified = public.clone();
        modified[68..100].copy_from_slice(&certificate::hash(&bad));
        let other = QcAir::new(&modified).unwrap();
        // Keep the valid ring and its hints, but update the serialization
        // and every downstream hash. Use the original cursor trajectory.
        if (pos % SIG) >= 2416 {
            // Endpoints are tested against the original counters below.
            for row in trace.values.chunks_exact_mut(WIDTH) {
                Row::get_mut(row).hint_cursor = [[F::ZERO; 81]; 4];
            }
        }
        certificate::populate(&other, &bad, &decoded, &mut trace.values).unwrap();
        assert!(
            !check_all_constraints(&other, &trace, &other.binding, Some(1)).is_ok(),
            "position {pos}"
        );
        changed += 1;
        if (pos % SIG) >= 2416 {
            for row in trace.values.chunks_exact_mut(WIDTH) {
                Row::get_mut(row).hint_cursor = [[F::ZERO; 81]; 4];
            }
            certificate::populate(&air, &sigs, &decoded, &mut trace.values).unwrap();
        }
    }
    certificate::populate(&air, &sigs, &decoded, &mut trace.values).unwrap();
    assert!(check_all_constraints(&air, &trace, &air.binding, Some(1)).is_ok());
    eprintln!("recomputed SHA3-256 for {changed} altered encodings, all rejected");
}

#[test]
fn public_schedule_covers_all_offsets_and_padding() {
    let mut offsets = std::collections::BTreeSet::new();
    for count in 1..=68 {
        // Independent, position-labelled words. Check every position exactly
        // once, including tail carry, 19th slot and the extra padding block.
        let mut all = vec![];
        for s in 0..count {
            let mut selected = 0;
            let mut advances = [0; 2];
            for t in 0..STRIDE {
                let mut row = vec![F::ZERO; Constants::<F>::WIDTH];
                let p = Constants::get_mut(&mut row);
                certificate::schedule(p, s, t, count);
                for k in 0..2 {
                    if p.advance[k] == F::ONE {
                        advances[k] += 1;
                    }
                }
                let Some(slot) = p.slot.iter().position(|&x| x == F::ONE) else {
                    continue;
                };
                let d = p.shift.iter().position(|&x| x == F::ONE).unwrap();
                offsets.insert(d);
                let mut chunk = [F::ZERO; RATE_WORDS];
                for k in 0..RATE_WORDS {
                    let rel = slot * RATE_WORDS + k;
                    let rel = if k + d >= RATE_WORDS {
                        rel as isize - RATE_WORDS as isize
                    } else {
                        rel as isize
                    };
                    let value = if rel >= SIG_WORDS as isize {
                        F::ZERO
                    } else {
                        F::from_usize((s as isize * SIG_WORDS as isize + rel + 1) as usize)
                    };
                    chunk[(d + k) % RATE_WORDS] = value + p.padding[k];
                }
                let dest = (s * SIG_WORDS / RATE_WORDS + slot) * RATE_WORDS;
                all.resize(all.len().max(dest + RATE_WORDS), F::ZERO);
                all[dest..dest + RATE_WORDS].copy_from_slice(&chunk);
                selected += 1;
            }
            assert_eq!(selected, advances[0] + advances[1]);
            assert_eq!(advances[0], BANK_SPLIT);
            assert!(advances[1] < PERMUTATIONS);
        }
        let mut target: Vec<_> = (1..=count * SIG_WORDS).map(F::from_usize).collect();
        target.push(F::from_u32(6));
        target.resize(target.len().div_ceil(RATE_WORDS) * RATE_WORDS, F::ZERO);
        *target.last_mut().unwrap() += F::from_u32(1 << 31);
        assert!(all == target, "bad framing for {count} signatures");
    }
    assert_eq!(offsets.len(), 34);
}

#[test]
fn symbolic_bound() {
    use p3_air::symbolic::{get_max_constraint_degree, AirLayout};
    let (public, _sigs) = fixture();
    let air = QcAir::new(&public).unwrap();
    let layout = AirLayout::from_air(&air);
    let bound = get_max_constraint_degree::<F, _>(&air, layout, air.rows());
    println!(
        "symbolic max degree={bound}, public inputs={}, preprocessed columns={}, main columns={}",
        layout.num_public_values, layout.preprocessed_width, layout.main_width
    );
    assert!(bound <= 8);
}
