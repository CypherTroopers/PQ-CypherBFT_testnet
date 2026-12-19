mod certificate;
mod constraints;
mod layout;
mod statement;
#[cfg(test)]
mod tests;
mod witness;
use layout::*;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks as F;
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, Proof, StarkConfig,
};
use rand::{rngs::StdRng, SeedableRng};
use statement::*;
use std::io::{Read, Write};
use std::time::Instant;

type Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type Compressor = CompressionFunctionFromHasher<Hash, 2, 4>;
type Mmcs = MerkleTreeHidingMmcs<
    [F; VECTOR_LEN],
    [u64; VECTOR_LEN],
    SerializingHasher<Hash>,
    Compressor,
    StdRng,
    2,
    4,
    4,
>;
type Extension = BinomialExtensionField<F, 2>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Pcs = HidingFriPcs<F, Radix2DitParallel<F>, Mmcs, ExtensionMmcs<F, Extension, Mmcs>, StdRng>;
type Config = StarkConfig<Pcs, Extension, Challenger>;
const VERIFIED: &[u8] = b"CypherBFT/Plonky3/v3/verified\n";

fn config(salts: StdRng) -> Config {
    let h = Hash::new(KeccakF);
    let mmcs = Mmcs::new(SerializingHasher::new(h), Compressor::new(h), 0, salts);
    let fri = FriParameters {
        log_blowup: 3,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 50,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    let pcs = Pcs::new(Default::default(), mmcs, fri, 4, rand::make_rng());
    Config::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
}
fn run() -> Result<(), String> {
    let mode = std::env::args().nth(1).ok_or("expected prove or verify")?;
    if !matches!(mode.as_str(), "prove" | "verify") || std::env::args().len() != 2 {
        return Err("unknown operation".into());
    }
    // The caller supplies an authenticated public statement.
    // The worker has no signing, wallet, network or file access interface.
    let mut input = vec![];
    std::io::stdin()
        .lock()
        .take((public_len(MAX_PROOF / PK)? + MAX_PROOF + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let members = member_count(&input)?;
    let size = public_len(members)?;
    let (public, rest) = input.split_at_checked(size).ok_or("short QC statement")?;
    // The ML-DSA signature stream is accepted only by the prover. The verifier parses
    // public data followed immediately by one canonical proof.
    if rest.is_empty() || rest.len() > MAX_PROOF {
        return Err("invalid length".into());
    }
    let start = Instant::now();
    let air = QcAir::new(public)?;
    if mode == "prove" && rest.len() != air.signers.len() * SIG {
        return Err("wrong signature count".into());
    }
    // Only the verifier-reconstructed public schedule uses reproducible
    // Merkle salts. Never pass this configuration to the private prover.
    let (pp, vk) =
        setup_preprocessed::<Config, _>(&config(StdRng::from_seed([0; 32])), &air, air.log_rows())
            .map_err(|e| format!("setup failed: {e:?}"))?
            .ok_or("no schedule")?;
    let cfg = config(rand::make_rng());
    match mode.as_str() {
        "prove" => {
            let trace = witness::build(&air, rest)?;
            let prepared = start.elapsed();
            let proof = prove_with_preprocessed(&cfg, &air, trace, &air.binding, Some(&pp))
                .map_err(|e| format!("prover failed: {e:?}"))?;
            let elapsed = start.elapsed();
            let bytes = postcard::to_allocvec(&proof).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_PROOF {
                return Err("oversized AIR proof".into());
            }
            std::io::stdout()
                .write_all(&bytes)
                .map_err(|e| e.to_string())?;
            eprintln!(
                "prepare={prepared:?} prove={:?} total={:?} bytes={}",
                elapsed - prepared,
                start.elapsed(),
                bytes.len()
            );
        }
        "verify" => {
            let body = rest;
            let (proof, remaining) =
                postcard::take_from_bytes::<Proof<Config>>(body).map_err(|e| e.to_string())?;
            let fri = &proof.opening_proof.1;
            if proof.ood_pow_witness != F::ZERO
                || fri.batch_pow_witness != F::ZERO
                || fri.query_pow_witness != F::ZERO
                || fri.commit_pow_witnesses.iter().any(|&x| x != F::ZERO)
            {
                return Err("unused proof-of-work fields must be zero".into());
            }
            if !remaining.is_empty()
                || proof.degree_bits != air.log_rows() + 1
                || postcard::to_allocvec(&proof).map_err(|e| e.to_string())? != body
            {
                return Err("invalid proof encoding or degree".into());
            }
            verify_with_preprocessed(&cfg, &air, &proof, &air.binding, Some(&vk))
                .map_err(|_| "invalid QC proof")?;
            std::io::stdout()
                .write_all(VERIFIED)
                .map_err(|e| e.to_string())?;
            eprintln!("verified in {:?}", start.elapsed());
        }
        _ => return Err("unknown operation".into()),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
