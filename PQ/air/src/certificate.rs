//! Bind the exact ordered ML-DSA-44 Prepare signatures to the public commitment.
//! The verifier uses the public statement and proof, never the serialized signatures.
//! FIPS 204 Algorithms 26/27 and FIPS 202 SHA3-256. All schedule decisions are public.
use super::constraints::{dot, pack};
use super::*;
use p3_air::AirBuilder;
use p3_keccak::KeccakF;
use p3_keccak_air::{generate_trace_rows, KeccakCols};
use p3_symmetric::Permutation;
use std::borrow::Borrow;

fn slots(s: usize, count: usize) -> usize {
    ((s + 1) * SIG / RATE - s * SIG / RATE) + usize::from(s + 1 == count)
}

pub fn schedule(p: &mut Constants<F>, s: usize, t: usize, count: usize) {
    // At 16j + 1 in the coefficient loop, all 16 coefficients of group j are
    // accessible in each negacyclic ring. These rounds (9,1,17 mod 24) are
    // disjoint from SHAKE (0,23), bank A (2,3) and bank B (5,6).
    if t >= Z_PHASE && (t - Z_PHASE) % 16 == 0 {
        p.z_groups[(t - Z_PHASE) / 16] = F::ONE;
    }
    let blocks = slots(s, count);
    let offset = (s * SIG_WORDS) % RATE_WORDS;
    let last = s + 1 == count;
    p.more = F::from_bool(t + 1 == STRIDE && !last);
    p.done = F::from_bool(t + 1 == STRIDE && last);
    for bank in 0..2 {
        let q = t / 24;
        if bank == 0 && q >= BANK_SPLIT {
            continue;
        }
        let j = q + bank * BANK_SPLIT;
        if j >= blocks {
            continue;
        }
        if t % 24 == 23 {
            p.advance[bank] = F::ONE;
        }
        if t % 24 == LOAD_PHASES[bank] {
            p.load[bank] = F::ONE;
            p.shift[offset] = F::ONE;
            p.slot[j] = F::ONE;
            if last && j + 1 == blocks {
                // Both the message and the rate are word-aligned. 0x06
                // occupies the first unused byte, 0x80 the last byte.
                let used = (count * SIG_WORDS) % RATE_WORDS;
                p.padding[(used + RATE_WORDS - offset) % RATE_WORDS] += F::from_u32(6);
                p.padding[(RATE_WORDS - 1 - offset) % RATE_WORDS] += F::from_u32(1 << 31);
            }
        }
    }
}

// Encode the SAME challenge (constraints::hash), z and hint used by the ring.
// No native signature decoder or verifier-supplied hint data is trusted here.
pub(super) fn encoding<B: AirBuilder<F = F>>(
    b: &mut B,
    p: &Schedule<'_, B::Var>,
    r: &Row<B::Var>,
    n: &Row<B::Var>,
) {
    let c = p.constants;
    for (x, y) in [
        (r.encoded.as_slice(), n.encoded.as_slice()),
        (r.hint_bytes.as_slice(), n.hint_bytes.as_slice()),
        (r.tail.as_slice(), n.tail.as_slice()),
        (r.midway.as_slice(), n.midway.as_slice()),
    ] {
        for (&a, &d) in x.iter().zip(y) {
            b.when(p.flags.same).assert_eq(a, d);
        }
    }
    // Four polynomials, each block of 16 coefficients uses 16*18=9*32 bits.
    // r.message is constrained to be boolean on every row in constraints::hash.
    let z_active: B::Expr = c.z_groups.iter().map(|&x| B::Expr::from(x)).sum();
    for k in 0..4 {
        let bit = &r.message[k * 288..(k + 1) * 288];
        for i in 0..16 {
            let z = if i == 0 {
                -B::Expr::from(r.ring[k * N + N - 1])
            } else {
                r.ring[k * N + i - 1].into()
            };
            b.when(z_active.clone()).assert_eq(
                pack::<B>(&bit[18 * i..18 * i + 18]),
                B::Expr::from_u32(1 << 17) - z,
            );
        }
        for j in 0..9 {
            let value: B::Expr = (0..16)
                .map(|g| c.z_groups[g] * r.encoded[8 + 144 * k + 9 * g + j])
                .sum();
            b.assert_eq(
                value,
                z_active.clone() * pack::<B>(&bit[j * 32..j * 32 + 32]),
            );
        }
    }

    // The rank of a hint equals the number of set coefficients in all
    // preceding polynomials and in the current polynomial's prefix.
    // Each cursor starts one-hot and advances iff the corresponding hint is
    // true. This enforces increasing indices, endpoints and no spare entries.
    let index: B::Expr = c
        .index
        .iter()
        .enumerate()
        .map(|(i, &x)| x * F::from_usize(i))
        .sum();
    for k in 0..4 {
        let cursor = &r.hint_cursor[k];
        let hint = r.coeff[k].hint;
        let rank: B::Expr = cursor
            .iter()
            .enumerate()
            .map(|(i, &x)| x * F::from_usize(i))
            .sum();
        let initial: B::Expr = if k == 0 {
            B::Expr::ZERO
        } else {
            r.hint_bytes[80 + k - 1].into()
        };
        b.when(p.flags.start).assert_eq(rank.clone(), initial);
        b.when(p.flags.start)
            .assert_one(cursor.iter().map(|&x| B::Expr::from(x)).sum::<B::Expr>());
        b.when(p.flags.calculate).assert_zero(hint * cursor[80]);
        let value = dot::<B>(&cursor[..80], &r.hint_bytes[..80]);
        b.when(p.flags.calculate)
            .assert_zero(hint * (value - index.clone()));
        for (i, &here) in cursor.iter().enumerate() {
            b.when(p.flags.start).assert_bool(here);
            let before = if i == 0 {
                B::Expr::ZERO
            } else {
                cursor[i - 1].into()
            };
            b.when(p.flags.rotate)
                .assert_eq(n.hint_cursor[k][i], here + hint * (before - here));
        }
        b.when(p.flags.last)
            .assert_eq(rank + hint, r.hint_bytes[80 + k]);
    }
    let mut at_or_below = B::Expr::ZERO;
    let last_hint = r.coeff[3].hint;
    for i in 0..80 {
        let x = r.hint_cursor[3][i];
        at_or_below += x.into();
        let padding = at_or_below.clone() - x * last_hint;
        b.when(p.flags.last).assert_zero(padding * r.hint_bytes[i]);
    }
    // Endpoints are bounded by the 81-state counters. Each used byte
    // equals an index in 0..=255 and every unused byte is constrained zero.
    for (i, word) in r.hint_bytes.chunks_exact(4).enumerate() {
        let value: B::Expr = word
            .iter()
            .enumerate()
            .map(|(j, &x)| x * F::from_u32(1 << (8 * j)))
            .sum();
        b.when(p.flags.first).assert_eq(r.encoded[584 + i], value);
    }
}

// The SHA3-256 rate is 34 little-endian u32 words. Signature i starts at
// offset (605*i) mod 34. A slot therefore combines a suffix of the previous
// chunk and a prefix of the current chunk. All switching is preprocessed.
pub(super) fn sponge<B: AirBuilder<F = F>>(
    b: &mut B,
    p: &Schedule<'_, B::Var>,
    r: &Row<B::Var>,
    n: &Row<B::Var>,
) {
    let c = p.constants;
    let words: [B::Expr; RATE_WORDS] =
        std::array::from_fn(|i| pack::<B>(&r.message[i * 32..i * 32 + 32]));
    for k in 0..RATE_WORDS {
        b.when(c.more)
            .assert_eq(n.tail[k], r.encoded[SIG_WORDS - RATE_WORDS + k]);
        b.when_first_row().assert_zero(r.tail[k]);
        let prev: B::Expr = c
            .slot
            .iter()
            .enumerate()
            .map(|(j, &flag)| {
                let x = if j == 0 {
                    r.tail[k]
                } else {
                    // With a 19th slot only the first 27 words of chunk 17
                    // exist. The remaining positions are public padding.
                    match r.encoded.get((j - 1) * RATE_WORDS + k) {
                        Some(&v) => v,
                        None => return B::Expr::ZERO,
                    }
                };
                flag * x
            })
            .sum();
        let cur: B::Expr = c
            .slot
            .iter()
            .enumerate()
            .filter_map(|(j, &flag)| r.encoded.get(j * RATE_WORDS + k).map(|&x| flag * x))
            .sum();
        let take_prev: B::Expr = c.shift[RATE_WORDS - k..]
            .iter()
            .map(|&x| B::Expr::from(x))
            .sum();
        let actual: B::Expr = c
            .shift
            .iter()
            .enumerate()
            .map(|(d, &flag)| flag * words[(k + d) % RATE_WORDS].clone())
            .sum();
        b.assert_eq(
            actual,
            cur.clone() + take_prev * (prev - cur) + c.padding[k],
        );
    }
    for bank in 0..2 {
        let a: &KeccakCols<B::Var> = r.cert_keccak[bank].as_slice().borrow();
        for limb in 0..100 {
            let (y, x, k) = (limb / 20, limb / 4 % 5, limb % 4);
            let pre = a.preimage[y][x][k];
            let out = a.a_prime_prime_prime(y, x, k);
            let prev = r.state[bank][limb];
            let next = n.state[bank][limb];
            // Register is constant within one permutation. Skip unused
            // slots between the last permutation and the lane boundary.
            b.when(p.flags.same - c.advance[bank]).assert_eq(next, prev);
            b.when(c.advance[bank]).assert_eq(next, out);
            if limb < 68 {
                let pos = limb * 16;
                let old = &n.message[pos..pos + 16];
                let msg = &r.message[pos..pos + 16];
                b.when(c.load[bank]).assert_eq(prev, pack::<B>(old));
                let xor = old
                    .iter()
                    .zip(msg)
                    .rev()
                    .fold(B::Expr::ZERO, |z, (&l, &r)| {
                        z.double() + l + r - (l * r).double()
                    });
                b.when(c.load[bank]).assert_eq(pre, xor);
            } else {
                b.when(c.load[bank]).assert_eq(pre, prev);
            }
        }
    }
    for limb in 0..100 {
        b.when_first_row().assert_zero(r.state[0][limb]);
        b.when(p.flags.last)
            .assert_eq(r.state[0][limb], r.midway[limb]);
        b.when(p.flags.first)
            .assert_eq(r.state[1][limb], r.midway[limb]);
        b.when(c.more).assert_eq(n.state[0][limb], r.state[1][limb]);
        if limb < 16 {
            let expected = b.public_values()[32 + limb];
            b.when(c.done).assert_eq(r.state[1][limb], expected);
        }
    }
}

// Native helpers below construct a candidate witness. The constraints above
// check the complete relation, including the boundary between two signers.
fn limbs(state: &[u64; 25]) -> [F; 100] {
    std::array::from_fn(|i| F::from_u16((state[i / 4] >> (16 * (i % 4))) as u16))
}

fn absorb(state: &mut [u64; 25], block: &[u8]) -> [u64; 25] {
    for (i, &byte) in block.iter().enumerate() {
        state[i / 8] ^= (byte as u64) << (8 * (i % 8));
    }
    let input = *state;
    KeccakF.permute_mut(state);
    input
}
fn padded_bytes(sigs: &[u8]) -> Vec<u8> {
    let mut padded = sigs.to_vec();
    padded.push(6);
    padded.resize(padded.len().div_ceil(RATE) * RATE, 0);
    *padded.last_mut().unwrap() |= 128;
    padded
}

#[cfg(test)]
pub fn hash(sigs: &[u8]) -> [u8; 32] {
    let mut state = [0; 25];
    for block in padded_bytes(sigs).chunks_exact(RATE) {
        absorb(&mut state, block);
    }
    std::array::from_fn(|i| (state[i / 8] >> (8 * (i % 8))) as u8)
}

pub fn populate(
    air: &QcAir,
    sigs: &[u8],
    signatures: &[Signature],
    data: &mut [F],
) -> Result<(), String> {
    let padded = padded_bytes(sigs);
    let mut input: [Vec<[u64; 25]>; 2] =
        std::array::from_fn(|_| Vec::with_capacity(signatures.len() * PERMUTATIONS));
    let mut carry = [F::ZERO; RATE_WORDS];
    let mut state = [0u64; 25];
    let mut consumed = 0;
    for (s, sig) in signatures.iter().enumerate() {
        let start = s * STRIDE * WIDTH;
        let lane = &mut data[start..start + STRIDE * WIDTH];
        let raw = &sigs[s * SIG..(s + 1) * SIG];
        let encoded: [F; SIG_WORDS] = std::array::from_fn(|i| {
            F::from_u32(u32::from_le_bytes(
                raw[i * 4..i * 4 + 4].try_into().unwrap(),
            ))
        });
        let mut rank = [
            0usize,
            raw[2416] as usize,
            raw[2417] as usize,
            raw[2418] as usize,
        ];
        for (t, row) in lane.chunks_exact_mut(WIDTH).enumerate() {
            let r = Row::get_mut(row);
            r.encoded = encoded;
            r.tail = carry;
            for (dst, &v) in r.hint_bytes.iter_mut().zip(&raw[2336..]) {
                *dst = F::from_u8(v);
            }
            if t >= FIRST_COEFF {
                for k in 0..4 {
                    r.hint_cursor[k][rank[k]] = F::ONE;
                    rank[k] += sig.hints[k * N + t - FIRST_COEFF] as usize;
                }
            }
            if t >= Z_PHASE && (t - Z_PHASE) % 16 == 0 {
                let g = (t - Z_PHASE) / 16;
                for k in 0..4 {
                    let bytes = &raw[32 + k * 576 + g * 36..];
                    for j in 0..288 {
                        r.message[k * 288 + j] = F::from_i64(unpack(bytes, j, 1));
                    }
                }
            }
        }
        carry.copy_from_slice(&encoded[SIG_WORDS - RATE_WORDS..]);
        let total = slots(s, signatures.len());
        for bank in 0..2 {
            for q in 0..PERMUTATIONS {
                let j = bank * BANK_SPLIT + q;
                let active = j < total && (bank == 1 || q < BANK_SPLIT);
                let old = limbs(&state);
                let first = q * 24;
                for row in lane[first * WIDTH..(first + 24) * WIDTH].chunks_exact_mut(WIDTH) {
                    let r = Row::get_mut(row);
                    r.state[bank] = old;
                }
                if !active {
                    input[bank].push([0; 25]);
                    continue;
                }
                let block = &padded[consumed..consumed + RATE];
                consumed += RATE;
                let t = first + LOAD_PHASES[bank];
                let r = Row::get_mut(&mut lane[t * WIDTH..(t + 1) * WIDTH]);
                for i in 0..BITS {
                    r.message[i] = F::from_i64(unpack(block, i, 1));
                }
                let next = Row::get_mut(&mut lane[(t + 1) * WIDTH..(t + 2) * WIDTH]);
                for i in 0..BITS {
                    next.message[i] = F::from_u64((state[i / 64] >> (i % 64)) & 1);
                }
                input[bank].push(absorb(&mut state, block));
            }
            if bank == 0 {
                let mid = limbs(&state);
                for row in lane.chunks_exact_mut(WIDTH) {
                    Row::get_mut(row).midway = mid;
                }
            }
        }
    }
    assert_eq!(consumed, padded.len());
    if limbs(&state)[..16] != air.binding[32..] {
        return Err("certificate digest mismatch".into());
    }
    use p3_maybe_rayon::prelude::*;
    for (bank, inputs) in input.into_iter().enumerate() {
        let trace = generate_trace_rows::<F>(inputs, 0);
        assert_eq!(trace.values.len(), air.rows() * trace.width);
        data.par_chunks_exact_mut(WIDTH)
            .zip(trace.values.par_chunks_exact(trace.width))
            .for_each(|(row, k)| Row::get_mut(row).cert_keccak[bank].copy_from_slice(k));
    }
    Ok(())
}
