//! Verifier-side specialization of the linear map and message representative.
//! Inputs come from local history. No peer-supplied key, signature or external mu enters here.
use super::*;
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

pub const Q: i64 = 8380417;
pub const ALPHA: i64 = 190464;
pub const ZMAX: i64 = (1 << 17) - 78 - 1;
pub const N: usize = 256;
pub const V: usize = 4 * N;
// Public input, in order (see PQ/audit.go): committee size, Prepare digest,
// SHA3-256 of the ML-DSA signatures, quorum, SHA3-256 of the entire Prepare
// certificate, little-endian signer bitmap, and all ML-DSA-44 public keys.
// The full hash also pins the directly checked BLS components in dual mode.
// Inactive seats have a zero key and still count in the denominator.
pub const PK: usize = 1312;
pub const SIG: usize = 2420;
pub const MAX_PROOF: usize = 10 << 20;
pub const HEADER: usize = 4 + 64 + 32 + 4 + 32;
pub const CONTEXT: &[u8] = b"Cypherium/CypherBFT/ML-DSA-44/vote/v1";

pub fn member_count(input: &[u8]) -> Result<usize, String> {
    let count = input.get(..4).ok_or("missing committee size")?;
    Ok(u32::from_be_bytes(count.try_into().unwrap()) as usize)
}

pub fn public_len(members: usize) -> Result<usize, String> {
    if !(2..=MAX_PROOF / PK).contains(&members) {
        return Err("invalid committee size".into());
    }
    Ok(HEADER + members.div_ceil(8) + members * PK)
}

pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::default();
    for p in parts {
        x.update(p);
    }
    x.finalize_xof().read(out);
}

pub fn unpack(bytes: &[u8], i: usize, bits: usize) -> i64 {
    let offset = i * bits;
    (0..bits)
        .map(|k| (((bytes[(offset + k) / 8] >> ((offset + k) % 8)) & 1) as i64) << k)
        .sum()
}

// The inverse NTT uses the same public twiddle factors for every key.
const fn inverse_twiddles() -> [i64; N] {
    let mut table = [1; N];
    let mut i = 1;
    while i < N {
        let mut j = (i as u8).reverse_bits();
        while j != 0 {
            table[i] = table[i] * 1753 % Q;
            j -= 1;
        }
        i += 1;
    }
    table
}
const INV_TWIDDLES: [i64; N] = inverse_twiddles();

fn inverse_ntt(a: &mut [i64; N]) {
    let mut m = 256u16;
    for s in 0..8 {
        let n = 1 << s;
        for start in (0..N).step_by(2 * n) {
            m -= 1;
            let zeta = INV_TWIDDLES[m as usize];
            for j in start..start + n {
                let (x, y) = (a[j], a[j + n]);
                a[j] = (x + y) % Q;
                a[j + n] = ((y - x) * zeta).rem_euclid(Q);
            }
        }
    }
    for x in a {
        *x = (*x * 8347681) % Q;
    }
}

fn expand(rho: &[u8], k: usize, j: usize) -> [i64; N] {
    let mut reader = Shake128::default()
        .chain(rho)
        .chain([j as u8, k as u8])
        .finalize_xof();
    let mut a = std::array::from_fn(|_| loop {
        let mut b = [0u8; 4];
        reader.read(&mut b[..3]);
        let x = (u32::from_le_bytes(b) & 0x7fffff) as i64;
        if x < Q {
            break x;
        }
    });
    inverse_ntt(&mut a);
    a
}

pub struct Signer {
    pub mu: [u8; 64],
    // Four polynomials of A and -2^d t1 per output. The entries are
    // negacyclically reversed for the coefficient-zero dot product.
    pub kernel: Vec<i64>,
    pub scalars: Vec<F>,
}
impl Signer {
    pub fn new(pk: &[u8], msg: &[u8], context: &[u8]) -> Self {
        let mut tr = [0; 64];
        let mut mu = [0; 64];
        shake256(&[pk], &mut tr);
        shake256(&[&tr, &[0, context.len() as u8], context, msg], &mut mu);
        let mut kernel = Vec::with_capacity(4 * (V + N));
        for k in 0..4 {
            for j in 0..5 {
                let a = if j < 4 {
                    expand(&pk[..32], k, j)
                } else {
                    std::array::from_fn(|i| -(unpack(&pk[32..], k * N + i, 10) << 13))
                };
                kernel.push(a[0]);
                kernel.extend(a[1..].iter().rev().map(|x| -*x));
            }
        }
        let scalars = kernel.iter().copied().map(F::from_i64).collect();
        Self {
            mu,
            kernel,
            scalars,
        }
    }
}
// Native decoding is a witness-construction convenience only. The AIR also
// enforces canonical encoding, ranges and the SHA3-256 certificate digest.
#[derive(Clone)]
pub struct Signature {
    pub challenge: [u8; 32],
    pub z: [i64; V],
    pub hints: [bool; V],
}
impl Signature {
    pub fn decode(sig: &[u8]) -> Result<Self, String> {
        if sig.len() != SIG {
            return Err("wrong signature size".into());
        }
        let challenge = sig[..32].try_into().unwrap();
        let z = std::array::from_fn(|i| (1 << 17) - unpack(&sig[32..2336], i, 18));
        if z.iter().any(|a| a.abs() > ZMAX) {
            return Err("z norm".into());
        }
        let mut hints = [false; V];
        let h = &sig[2336..];
        let mut off = 0;
        for k in 0..4 {
            let end = h[80 + k] as usize;
            if !(off..=80).contains(&end) || h[off..end].windows(2).any(|p| p[0] >= p[1]) {
                return Err("noncanonical hint".into());
            }
            for &i in &h[off..end] {
                hints[k * N + i as usize] = true;
            }
            off = end;
        }
        if h[off..80].iter().any(|&v| v != 0) {
            return Err("nonzero hint padding".into());
        }
        Ok(Self {
            challenge,
            z,
            hints,
        })
    }
}

pub struct QcAir {
    pub signers: Vec<Signer>,
    pub binding: [F; 48],
}
impl QcAir {
    pub fn new(statement: &[u8]) -> Result<Self, String> {
        let members = member_count(statement)?;
        if statement.len() != public_len(members)? {
            return Err("invalid statement length".into());
        }
        let required = u32::from_be_bytes(statement[100..104].try_into().unwrap()) as usize;
        // The authenticated historical roster may require a higher recovery quorum.
        if required < (members + 1) * 2 / 3 || required > members {
            return Err("invalid Prepare quorum".into());
        }
        let (mask, keys) = statement[HEADER..].split_at(members.div_ceil(8));
        if members % 8 != 0 && mask[mask.len() - 1] >> (members % 8) != 0 {
            return Err("invalid signer padding".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut signers = Vec::new();
        for (i, pk) in keys.chunks_exact(PK).enumerate() {
            let active = pk.iter().any(|&b| b != 0);
            if active && !seen.insert(pk) {
                return Err("duplicate key".into());
            }
            if mask[i / 8] & (1 << (i % 8)) != 0 {
                if !active {
                    return Err("inactive signer".into());
                }
                signers.push(Signer::new(pk, &statement[4..68], CONTEXT));
            }
        }
        if signers.len() < required {
            return Err("insufficient signers".into());
        }
        let binding = public_binding(statement);
        Ok(Self { signers, binding })
    }
}

// Bind all public bytes into the transcript, plus 16 explicit u16 limbs
// against the output of the certificate hash computed inside the AIR.
pub fn public_binding(statement: &[u8]) -> [F; 48] {
    let mut digest = [0; 64];
    shake256(
        &[b"Cypherium/CypherBFT/Plonky3/PrepareQC/v3", statement],
        &mut digest,
    );
    std::array::from_fn(|i| {
        let v = if i < 32 {
            &digest[2 * i..]
        } else {
            &statement[68 + 2 * (i - 32)..]
        };
        F::from_u16(u16::from_le_bytes([v[0], v[1]]))
    })
}
