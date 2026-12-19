//! Honest witness construction. AIR constraints are in constraints.rs.
use super::*;
use p3_keccak::KeccakF;
use p3_keccak_air::generate_trace_rows;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_symmetric::Permutation;

fn bits(target: &mut [F], x: i64) {
    assert!((0..1i64 << target.len()).contains(&x));
    for (i, b) in target.iter_mut().enumerate() {
        *b = F::from_i64(x >> i & 1);
    }
}

fn coefficient(col: &mut Coeff<F>, z: i64, sum: i64, hint: bool) -> u8 {
    bits(&mut col.lower, ZMAX + z);
    bits(&mut col.upper, ZMAX - z);
    let canonical = sum.rem_euclid(Q);
    let h = (canonical + ALPHA / 2 - 1) / ALPHA;
    let (high, low) = if h == 44 {
        (0, canonical - Q)
    } else {
        (h, canonical - h * ALPHA)
    };
    bits(
        &mut col.quotient,
        (1 << 28) + (sum - high * ALPHA - low) / Q,
    );
    bits(&mut col.high, high);
    bits(&mut col.high_slack, 43 - high);
    let pos = low > 0;
    let mag = if pos { low - 1 } else { -low };
    let special = mag == ALPHA / 2;
    col.special = F::from_bool(special);
    col.positive = F::from_bool(pos);
    bits(&mut col.mag, mag);
    bits(&mut col.mag_slack, ALPHA / 2 - 1 + special as i64 - mag);
    col.hint = F::from_bool(hint);
    let raw = high + (hint as i64) * if pos { 1 } else { -1 };
    let w = raw.rem_euclid(44);
    col.wrap = F::from_i64((raw - w) / 44);
    bits(&mut col.w, w);
    bits(&mut col.w_slack, 43 - w);
    w as u8
}

fn trace_signer(
    key: &Signer,
    signature: &Signature,
    data: &mut [F],
    inputs: &mut Vec<[u64; 25]>,
) -> Result<(), String> {
    let Signature {
        challenge: sig,
        z,
        hints,
    } = signature;
    let mut stream = [0u8; 8 + DRAWS];
    shake256(&[&sig[..32]], &mut stream);
    let mut ring = [0i64; V + N];
    ring[..V].copy_from_slice(z);
    let mut cursor = 0;
    for (t, &byte) in stream[8..].iter().enumerate() {
        let r = Row::get_mut(&mut data[t * WIDTH..(t + 1) * WIDTH]);
        r.cursor[cursor] = F::ONE;
        for (dst, &v) in r.ball.iter_mut().zip(&ring[V..]) {
            *dst = F::from_i64(v);
        }
        let j = byte as usize;
        let i = 217 + cursor.min(38);
        r.choice[j] = F::ONE;
        r.above = F::from_bool(j > i);
        bits(&mut r.cmp, ((j + 255 - i) % 256) as i64);
        let sign = if cursor == 39 {
            0
        } else {
            1 - 2 * unpack(&stream, cursor, 1)
        };
        r.sign = F::from_i64(sign);
        r.picked = F::from_i64(ring[V + j]);
        if cursor < 39 && j <= i {
            r.accept = F::ONE;
            ring[V + i] = ring[V + j];
            ring[V + j] = sign;
            cursor += 1;
        }
    }
    if cursor != 39 {
        return Err("SampleInBall limit exceeded".into());
    }
    let done = Row::get_mut(&mut data[DRAWS * WIDTH..(DRAWS + 1) * WIDTH]);
    done.cursor[39] = F::ONE;
    for i in 0..N {
        done.ball[i] = F::from_i64(ring[V + i]);
    }
    let mut words = [0u8; V];
    let mut weight = 0;
    for i in 0..N {
        let t = FIRST_COEFF + i;
        let r = Row::get_mut(&mut data[t * WIDTH..(t + 1) * WIDTH]);

        r.weight = F::from_i64(weight);
        for (c, &a) in r.ring.iter_mut().zip(&ring) {
            *c = F::from_i64(a);
        }
        for (k, coeffs) in key.kernel.chunks_exact(V + N).enumerate() {
            let sum = coeffs.iter().zip(&ring).map(|(a, b)| a * b).sum();
            let at = k * N + i;
            words[at] = coefficient(&mut r.coeff[k], ring[k * N], sum, hints[at]);
            weight += hints[at] as i64;
        }
        if i == N - 1 {
            bits(&mut r.slack, 80 - weight);
        }
        for a in ring.chunks_exact_mut(N) {
            a.rotate_left(1);
            a[N - 1] = -a[N - 1];
        }
    }
    // Build the invariant lane data once and copy it in field form.
    let packed: [u64; GROUPS] = std::array::from_fn(|g| {
        words[g * PACK..(g + 1) * PACK]
            .iter()
            .rev()
            .fold(0u64, |acc, &digit| (acc << 6) | digit as u64)
    });
    let groups = packed.map(F::from_u64);
    let signs = std::array::from_fn(|i| F::from_i64(unpack(&stream, i, 1)));
    let bytes = std::array::from_fn(|i| F::from_u8(stream[8 + i]));
    for (t, slice) in data.chunks_exact_mut(WIDTH).enumerate() {
        let r = Row::get_mut(slice);
        r.words = groups;
        r.signs = signs;
        r.bytes = bytes;
        if t >= FIRST_COEFF {
            let i = t - FIRST_COEFF;
            for k in 0..4 {
                r.pending[k] = F::from_u64(packed[k * (N / PACK) + i / PACK] >> (6 * (i % PACK)));
            }
        }
    }
    let mut padded = [0u8; 7 * RATE];
    padded[..64].copy_from_slice(&key.mu);
    for (i, &w) in words.iter().enumerate() {
        for j in 0..6 {
            let at = 6 * i + j;
            padded[64 + at / 8] |= ((w >> j) & 1) << (at % 8);
        }
    }
    padded[832] = 0x1f;
    padded[7 * RATE - 1] = 0x80;
    let mut state = [0u64; 25];
    for s in 0..7 {
        let t = (s * 24usize).saturating_sub(1);
        let r = Row::get_mut(&mut data[t * WIDTH..(t + 1) * WIDTH]);
        for i in 0..BITS + 2 * HALO {
            if let Some(bit) = (s * BITS + i).checked_sub(HALO).filter(|&b| b < 7 * BITS) {
                r.message[i] = F::from_i64(unpack(&padded, bit, 1));
            }
        }
        if s > 0 {
            let next = Row::get_mut(&mut data[(t + 1) * WIDTH..(t + 2) * WIDTH]);
            for i in 0..BITS {
                next.message[i] = F::from_u64((state[i / 64] >> (i % 64)) & 1);
            }
        }
        for j in 0..RATE {
            state[j / 8] ^= (padded[s * RATE + j] as u64) << (8 * (j % 8));
        }
        inputs.push(state);
        KeccakF.permute_mut(&mut state);
    }
    if (0..32).any(|i| (state[i / 8] >> (8 * (i % 8))) as u8 != sig[i]) {
        return Err("challenge mismatch".into());
    }
    let mut sample = [0u64; 25];
    sample[..4].copy_from_slice(&state[..4]);
    sample[4] = 0x1f;
    sample[16] = 1 << 63;
    inputs.push(sample);
    KeccakF.permute_mut(&mut sample);
    inputs.push(sample);
    debug_assert_eq!(inputs.len(), 9);
    inputs.resize(PERMUTATIONS, [0; 25]);
    Ok(())
}

pub fn build(air: &QcAir, sigs: &[u8]) -> Result<RowMajorMatrix<F>, String> {
    if sigs.len() != air.signers.len() * SIG {
        return Err("wrong signature count".into());
    }
    let signatures = sigs
        .chunks_exact(SIG)
        .map(Signature::decode)
        .collect::<Result<Vec<_>, _>>()?;
    let mut data = F::zero_vec(WIDTH * air.rows());
    // Each signer writes to disjoint rows. Indexed collect keeps Keccak
    // inputs in signer order, including both padding permutations.
    let lanes = data[..air.signers.len() * STRIDE * WIDTH]
        .par_chunks_exact_mut(STRIDE * WIDTH)
        .enumerate()
        .map(|(s, lane)| {
            let mut inputs = Vec::with_capacity(PERMUTATIONS);
            trace_signer(&air.signers[s], &signatures[s], lane, &mut inputs)?;
            Ok::<_, String>(inputs)
        })
        .collect::<Vec<_>>();
    let mut inputs = Vec::with_capacity(air.signers.len() * PERMUTATIONS);
    for lane in lanes {
        inputs.extend(lane?);
    }
    let keccak = generate_trace_rows::<F>(inputs, 0);
    assert_eq!(keccak.values.len(), air.rows() * keccak.width);
    data.par_chunks_exact_mut(WIDTH)
        .zip(keccak.values.par_chunks_exact(keccak.width))
        .for_each(|(dst, src)| Row::get_mut(dst).keccak.copy_from_slice(src));
    certificate::populate(air, sigs, &signatures, &mut data)?;
    Ok(RowMajorMatrix::new(data, WIDTH))
}
