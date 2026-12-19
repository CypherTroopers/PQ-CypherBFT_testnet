use super::*;
use p3_air::{Air, AirBuilder, WindowAccess};
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS};
use std::borrow::Borrow;

// Give the upstream Keccak AIR exactly its own columns, with the same
// transitions and constraint accumulator as the rest of the machine.
#[derive(Clone)]
struct Head<W, const I: usize>(W);
impl<T, W: WindowAccess<T>, const I: usize> WindowAccess<T> for Head<W, I> {
    fn current_slice(&self) -> &[T] {
        &self.0.current_slice()[I * NUM_KECCAK_COLS..(I + 1) * NUM_KECCAK_COLS]
    }
    fn next_slice(&self) -> &[T] {
        &self.0.next_slice()[I * NUM_KECCAK_COLS..(I + 1) * NUM_KECCAK_COLS]
    }
}
struct KeccakBuilder<'a, B, const I: usize>(&'a mut B);
impl<B: AirBuilder, const I: usize> AirBuilder for KeccakBuilder<'_, B, I> {
    type F = B::F;
    type Var = B::Var;
    type Expr = B::Expr;
    type MainWindow = Head<B::MainWindow, I>;
    type PreprocessedWindow = B::PreprocessedWindow;
    type PublicVar = B::PublicVar;
    type PeriodicVar = B::PeriodicVar;
    fn main(&self) -> Self::MainWindow {
        Head(self.0.main())
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.0.preprocessed()
    }
    fn is_first_row(&self) -> Self::Expr {
        self.0.is_first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.0.is_last_row()
    }
    fn is_transition(&self) -> Self::Expr {
        self.0.is_transition()
    }
    fn assert_zero<X: Into<Self::Expr>>(&mut self, x: X) {
        self.0.assert_zero(x)
    }
}

pub(crate) fn pack<B: AirBuilder<F = F>>(x: &[B::Var]) -> B::Expr {
    x.iter().rev().fold(B::Expr::ZERO, |a, &v| a.double() + v)
}
fn binary<B: AirBuilder<F = F>>(b: &mut B, x: &[B::Var]) -> B::Expr {
    for &v in x {
        b.assert_bool(v);
    }
    pack::<B>(x)
}
pub(crate) fn dot<B: AirBuilder<F = F>>(a: &[B::Var], x: &[B::Var]) -> B::Expr {
    a.iter().zip(x).map(|(&l, &r)| l * r).sum()
}

fn hash<B: AirBuilder<F = F>>(
    b: &mut B,
    p: &Schedule<'_, B::Var>,
    r: &Row<B::Var>,
    n: &Row<B::Var>,
) {
    let a: &KeccakCols<B::Var> = r.keccak.as_slice().borrow();
    let next: &KeccakCols<B::Var> = n.keccak.as_slice().borrow();
    for &x in &r.message {
        b.assert_bool(x);
    }
    // Every 48-bit group is smaller than the field modulus. Bind a group
    // crossing a rate boundary in both blocks, including the overlap.
    for i in 0..GROUPS {
        let start = 512 + PACK_BITS * i;
        for s in start / BITS..=(start + PACK_BITS - 1) / BITS {
            let at = start + HALO - s * BITS;
            b.when(p.constants.absorb[s])
                .assert_eq(r.words[i], pack::<B>(&r.message[at..at + PACK_BITS]));
        }
    }
    for limb in 0..100 {
        let (y, x, k) = (limb / 20, limb / 4 % 5, limb % 4);
        let input = a.preimage[y][x][k];
        let out = a.a_prime_prime_prime(y, x, k);
        let after = next.preimage[y][x][k];
        if limb < 68 {
            let from = 16 * limb;
            let block = &r.message[HALO + from..HALO + from + 16];
            // A chain row is always followed by a non-absorb row. Its
            // message bits have the same boolean constraints on every row.
            let prev = &n.message[from..from + 16];
            let word = pack::<B>(block);
            if limb < 32 {
                b.when(p.flags.first).assert_eq(input, p.constants.mu[limb]);
            } else {
                b.when(p.flags.first).assert_eq(input, word.clone());
            }
            if limb >= 8 {
                let pad = match limb {
                    8 => 31,
                    67 => 32768,
                    _ => 0,
                };
                b.when(p.constants.absorb[6])
                    .assert_eq(word, F::from_u32(pad));
            }
            b.when(p.constants.chain).assert_eq(out, pack::<B>(prev));
            let xor = prev
                .iter()
                .zip(block)
                .rev()
                .fold(B::Expr::ZERO, |v, (&l, &r)| {
                    v.double() + l + r - (l * r).double()
                });
            b.when(p.constants.chain).assert_eq(after, xor);
            let value = if limb < 4 {
                pack::<B>(&r.signs[from..from + 16])
            } else {
                let i = 2 * (limb - 4);
                r.bytes[i] + r.bytes[i + 1] * F::from_u32(256)
            };
            b.when(p.constants.sample).assert_eq(out, value);
            let from = RATE - 8 + limb * 2;
            if from < DRAWS {
                b.when(p.flags.second)
                    .assert_eq(out, r.bytes[from] + r.bytes[from + 1] * F::from_u32(256));
            }
        } else {
            b.when(p.flags.first).assert_zero(input);
            b.when(p.constants.chain).assert_eq(after, out);
        }
        // Squeeze a second rate block by applying Keccak-f to the
        // complete previous state, including all capacity lanes.
        b.when(p.constants.sample).assert_eq(after, out);
        // Re-hash exactly the 32 challenge bytes under SHAKE256 to
        // obtain SampleInBall's sign and rejection stream.
        if limb < 16 {
            b.when(p.constants.challenge).assert_eq(after, out);
            if limb % 2 == 0 {
                let hi = a.a_prime_prime_prime(y, x, k + 1);
                b.when(p.constants.challenge)
                    .assert_eq(out + hi * F::from_u32(65536), r.encoded[limb / 2]);
            }
        } else {
            let pad = match limb {
                16 => 31,
                67 => 32768,
                _ => 0,
            };
            b.when(p.constants.challenge)
                .assert_eq(after, F::from_u32(pad));
        }
    }
}

fn sample<B: AirBuilder<F = F>>(
    b: &mut B,
    p: &Schedule<'_, B::Var>,
    r: &Row<B::Var>,
    n: &Row<B::Var>,
) {
    // Algorithm 29. One draw per row. After 39 acceptances the state
    // freezes; unused bytes still have to be in [0,255].
    let c = &r.ball;
    let cn = &n.ball;
    for &v in &r.signs {
        b.assert_bool(v);
    }
    for &v in &r.choice {
        b.assert_bool(v);
    }
    for &v in &r.cursor {
        b.assert_bool(v);
    }
    b.assert_bool(r.above);
    b.assert_bool(r.accept);
    b.when(p.flags.first).assert_one(r.cursor[0]);
    b.when(p.flags.ready).assert_one(r.cursor[39]);
    let progress: B::Expr = r
        .cursor
        .iter()
        .enumerate()
        .map(|(i, &x)| x * F::from_usize(i.min(38)))
        .sum();
    let index: B::Expr = r
        .choice
        .iter()
        .enumerate()
        .map(|(i, &x)| x * F::from_usize(i))
        .sum();
    let sign: B::Expr = (0..39)
        .map(|i| r.cursor[i] * (B::Expr::ONE - r.signs[i] * F::TWO))
        .sum();
    let cmp = binary::<B>(b, &r.cmp);
    let mut draw = b.when(p.flags.draw);
    draw.assert_one(r.choice.iter().map(|&x| x.into()).sum::<B::Expr>());
    draw.assert_one(r.cursor.iter().map(|&x| x.into()).sum::<B::Expr>());
    draw.assert_eq(
        index.clone(),
        (0..DRAWS)
            .map(|i| p.constants.index[(i + N - FIRST_COEFF) % N] * r.bytes[i])
            .sum::<B::Expr>(),
    );
    // index + 255 - (217 + progress) crosses 256 exactly when byte > i.
    draw.assert_eq(
        index + F::from_u32(38) - progress,
        cmp + r.above * F::from_u32(256),
    );
    draw.assert_eq(
        r.accept,
        (B::Expr::ONE - r.cursor[39]) * (B::Expr::ONE - r.above),
    );
    draw.assert_eq(r.picked, dot::<B>(&r.choice, c));
    draw.assert_eq(r.sign, sign);
    for j in 0..40 {
        let previous = if j == 0 {
            B::Expr::ZERO
        } else {
            r.cursor[j - 1].into()
        };
        draw.assert_eq(
            n.cursor[j],
            r.cursor[j] + r.accept * (previous - r.cursor[j]),
        );
    }
    for j in 0..N {
        let mov = if j < 217 {
            B::Expr::ZERO
        } else {
            r.cursor[j - 217] * (r.picked - c[j])
        };
        let set = r.choice[j] * (r.sign - c[j]);
        // For j == i == byte the move adds zero before the sign is set.
        // Sampling overlaps ring evaluation. At this checkpoint the
        // ring register has already undergone OVERLAP signed rotations.
        let rotated = r.ring[V + (j + N - OVERLAP) % N];
        if j < OVERLAP {
            b.when(p.flags.ready).assert_zero(c[j] + rotated);
        } else {
            b.when(p.flags.ready).assert_eq(c[j], rotated);
        }
        b.when(p.flags.first).assert_zero(c[j]);
        b.when(p.flags.draw)
            .assert_eq(cn[j], c[j] + r.accept * (mov + set));
    }
}

impl QcAir {
    fn ring<B: AirBuilder<F = F>>(
        &self,
        b: &mut B,
        p: &Schedule<'_, B::Var>,
        r: &Row<B::Var>,
        n: &Row<B::Var>,
    ) {
        // X^-1 in Z_q[X]/(X^256+1) shifts the next coefficient to
        // position zero. Thus every z coefficient is range checked once.
        for (src, dst) in r.ring.chunks_exact(N).zip(n.ring.chunks_exact(N)) {
            for i in 0..N - 1 {
                b.when(p.flags.rotate).assert_eq(dst[i], src[i + 1]);
            }
            b.when(p.flags.rotate).assert_zero(dst[N - 1] + src[0]);
        }
        // The schedule selects offsets 0 and 7 of each packed group.
        let group_first: B::Expr = p
            .constants
            .index
            .iter()
            .step_by(PACK)
            .map(|&v| B::Expr::from(v))
            .sum();
        let group_last: B::Expr = p
            .constants
            .index
            .iter()
            .skip(PACK - 1)
            .step_by(PACK)
            .map(|&v| B::Expr::from(v))
            .sum();
        let mut weight: B::Expr = r.weight.into();
        for (k, col) in r.coeff.iter().enumerate() {
            let z = r.ring[k * N];
            // certificate::encoding links the checked ring and hint to the exact QC bytes.
            let lo = binary::<B>(b, &col.lower);
            let hi = binary::<B>(b, &col.upper);
            b.when(p.flags.calculate)
                .assert_eq(lo, z + F::from_i64(ZMAX));
            b.when(p.flags.calculate)
                .assert_eq(hi, B::Expr::from_i64(ZMAX) - z);

            // With |z| <= 130993 and c in {-1,0,1}, |Az-c*t| < 2^51.
            // A signed 29-bit quotient times q fits below 2^52. Neither
            // side can alias a different integer modulo Goldilocks.
            let sum: B::Expr = self
                .signers
                .iter()
                .enumerate()
                .map(|(s, key)| {
                    let coeffs = &key.scalars[k * (V + N)..(k + 1) * (V + N)];
                    let product: B::Expr = coeffs
                        .chunks_exact(32)
                        .zip(r.ring.chunks_exact(32))
                        .map(|(cs, vs)| cs.iter().zip(vs).map(|(&a, &x)| x * a).sum::<B::Expr>())
                        .sum();
                    p.owner[s] * product
                })
                .sum();
            let quotient = binary::<B>(b, &col.quotient) - F::from_u32(1 << 28);
            let high = binary::<B>(b, &col.high);
            let high_slack = binary::<B>(b, &col.high_slack);
            b.when(p.flags.calculate)
                .assert_eq(high.clone() + high_slack, F::from_u32(43));
            let mag = binary::<B>(b, &col.mag);
            let slack = binary::<B>(b, &col.mag_slack);
            b.assert_bool(col.positive);
            b.assert_bool(col.special);
            b.assert_bool(col.hint);
            // Decompose allows -gamma2 only for the wrapped high digit zero.
            b.when(p.flags.calculate).assert_eq(
                mag.clone() + slack,
                col.special + F::from_i64(ALPHA / 2 - 1),
            );
            b.when(p.flags.calculate)
                .assert_zero(col.special * (high.clone() + col.positive));
            let dir = col.positive * F::TWO - F::ONE;
            let low = dir.clone() * mag + col.positive;
            b.when(p.flags.calculate).assert_eq(
                sum,
                quotient * F::from_i64(Q) + high.clone() * F::from_i64(ALPHA) + low,
            );
            let w = binary::<B>(b, &col.w);
            let w_slack = binary::<B>(b, &col.w_slack);
            b.when(p.flags.calculate)
                .assert_eq(w.clone() + w_slack, F::from_u32(43));
            b.assert_zero(col.wrap * (col.wrap * col.wrap - F::ONE));
            b.when(p.flags.calculate).assert_eq(
                high + col.hint * dir,
                w.clone() + col.wrap * F::from_u32(44),
            );
            // Anchor the entire group and consume one six-bit digit per
            // row. The last digit is independent of the following group.
            let selected: B::Expr = p
                .constants
                .index
                .iter()
                .step_by(PACK)
                .zip(&r.words[k * (N / PACK)..(k + 1) * (N / PACK)])
                .map(|(&index, &packed)| index * packed)
                .sum();
            b.when(p.flags.calculate)
                .assert_eq(group_first.clone() * r.pending[k], selected);
            b.when(p.flags.calculate).assert_eq(
                r.pending[k],
                w + (B::Expr::ONE - group_last.clone()) * n.pending[k] * F::from_u32(64),
            );
            weight += col.hint;
        }
        let slack = binary::<B>(b, &r.slack);
        b.when(p.flags.start).assert_zero(r.weight);
        b.when(p.flags.rotate).assert_eq(n.weight, weight.clone());
        b.when(p.flags.last)
            .assert_eq(weight + slack, F::from_u32(80));
    }
}

impl<B: AirBuilder<F = F>> Air<B> for QcAir {
    fn eval(&self, b: &mut B) {
        KeccakAir {}.eval(&mut KeccakBuilder::<_, 0>(b));
        KeccakAir {}.eval(&mut KeccakBuilder::<_, 1>(b));
        KeccakAir {}.eval(&mut KeccakBuilder::<_, 2>(b));
        let main = b.main();
        let prep = b.preprocessed().clone();
        let p = &self.schedule(prep.current_slice());
        let r = Row::get(main.current_slice());
        let n = Row::get(main.next_slice());
        for (i, &v) in self.binding.iter().enumerate() {
            let public = b.public_values()[i];
            b.when_first_row().assert_eq(public, v);
        }
        for (x, y) in [
            (r.words.as_slice(), n.words.as_slice()),
            (&r.signs, &n.signs),
            (&r.bytes, &n.bytes),
        ] {
            for (&a, &c) in x.iter().zip(y) {
                b.when(p.flags.same).assert_eq(a, c);
            }
        }
        certificate::encoding(b, p, r, n);
        certificate::sponge(b, p, r, n);
        hash::<B>(b, p, r, n);
        sample::<B>(b, p, r, n);
        self.ring::<B>(b, p, r, n);
    }
}
