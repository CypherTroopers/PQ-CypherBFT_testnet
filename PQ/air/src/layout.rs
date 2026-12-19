use super::*;
use p3_air::BaseAir;
use p3_keccak_air::NUM_KECCAK_COLS;
use p3_matrix::dense::RowMajorMatrix;
use std::mem::size_of;

// Each signer needs seven absorb permutations and two SampleInBall
// permutations. Reserve all draws and their terminal row in whole rounds.
pub const PERMUTATIONS: usize = (DRAWS + 1).div_ceil(p3_keccak_air::NUM_ROUNDS);
pub const STRIDE: usize = PERMUTATIONS * p3_keccak_air::NUM_ROUNDS;
pub const PACK: usize = 8;
pub const PACK_BITS: usize = PACK * 6;
pub const GROUPS: usize = V / PACK;
// A 48-bit group splits at 16 or 32 bits across 1088-bit rate blocks.
pub const HALO: usize = 32;
const _: () = assert!(STRIDE == 264 && STRIDE > DRAWS && STRIDE <= DRAWS + N);
const _: () = assert!(N % PACK == 0 && PACK_BITS == 48 && BITS == 1088);
// The two extra Keccak banks process one continuous SHA3-256 stream,
// including blocks that straddle two signatures. No per-signature padding.
pub const RATE_WORDS: usize = RATE / 4;
pub const SIG_WORDS: usize = SIG / 4;
pub const HASH_SLOTS: usize = 19;
pub const BANK_SPLIT: usize = 9;
pub const Z_PHASE: usize = FIRST_COEFF + 1;
pub const LOAD_PHASES: [usize; 2] = [2, 5];
const _: () = assert!(SIG_WORDS == 605 && RATE_WORDS == 34 && SIG % 4 == 0);
const _: () = assert!(HASH_SLOTS - BANK_SPLIT < PERMUTATIONS && BANK_SPLIT < PERMUTATIONS);
pub const FIRST_COEFF: usize = STRIDE - N;
// Table 3 of FIPS 204 requires an XOF limit of at least 221 bytes.
// Use 8 sign bytes + 256 draws, spanning two SHAKE256 rate blocks.
pub const DRAWS: usize = N;
pub const OVERLAP: usize = DRAWS - FIRST_COEFF;
pub const RATE: usize = 136;
pub const BITS: usize = RATE * 8;

#[repr(C)]
pub struct Flags<T> {
    pub same: T,
    pub first: T,
    pub draw: T,
    pub start: T,
    pub ready: T,
    pub second: T,
    pub calculate: T,
    pub rotate: T,
    pub last: T,
}
#[repr(C)]
pub struct Constants<T> {
    pub index: [T; N],
    pub absorb: [T; 7],
    pub chain: T,
    pub challenge: T,
    pub sample: T,
    pub mu: [T; 32],
    pub z_groups: [T; 16],
    pub load: [T; 2],
    pub advance: [T; 2],
    pub slot: [T; HASH_SLOTS],
    pub shift: [T; RATE_WORDS],
    pub padding: [T; RATE_WORDS],
    pub more: T,
    pub done: T,
}
#[repr(C)]
pub struct Coeff<T> {
    pub lower: [T; 18],
    pub upper: [T; 18],
    pub quotient: [T; 29],
    pub high: [T; 6],
    pub high_slack: [T; 6],
    pub positive: T,
    pub mag: [T; 17],
    pub mag_slack: [T; 17],
    pub special: T,
    pub hint: T,
    pub wrap: T,
    pub w: [T; 6],
    pub w_slack: [T; 6],
}
#[repr(C)]
pub struct Row<T> {
    pub keccak: [T; NUM_KECCAK_COLS],
    pub cert_keccak: [[T; NUM_KECCAK_COLS]; 2],
    pub state: [[T; 100]; 2],
    pub midway: [T; 100],
    pub tail: [T; RATE_WORDS],
    pub encoded: [T; SIG_WORDS],
    pub hint_bytes: [T; 84],
    pub hint_cursor: [[T; 81]; 4],
    // At a chain transition the next row holds the old rate bits.
    pub message: [T; BITS + 2 * HALO],
    pub words: [T; GROUPS],
    // One unconsumed suffix per polynomial at the current coefficient.
    pub pending: [T; 4],
    pub signs: [T; 64],
    pub bytes: [T; DRAWS],
    pub cursor: [T; 40],
    pub choice: [T; N],
    pub cmp: [T; 8],
    pub above: T,
    pub accept: T,
    pub picked: T,
    pub sign: T,
    pub ball: [T; N],
    pub ring: [T; V + N],
    pub coeff: [Coeff<T>; 4],
    pub weight: T,
    pub slack: [T; 7],
}
// Each repr(C) layout consists solely of T and contiguous arrays of T.
// The size and alignment checks also guard all typed window conversions.
macro_rules! layout {
    ($t:ident) => {
        impl<T> $t<T> {
            pub const WIDTH: usize = size_of::<$t<u8>>();
            pub fn get(slice: &[T]) -> &Self {
                assert_eq!(slice.len(), Self::WIDTH);
                assert_ne!(size_of::<T>(), 0);
                assert_eq!(size_of::<Self>(), std::mem::size_of_val(slice));
                assert_eq!(align_of::<Self>(), align_of::<T>());
                // SAFETY: all fields have the same valid representation as the source elements.
                unsafe { &*slice.as_ptr().cast::<Self>() }
            }
            pub fn get_mut(slice: &mut [T]) -> &mut Self {
                Self::get(slice);
                // SAFETY: same layout, and the original slice is exclusively borrowed.
                unsafe { &mut *slice.as_mut_ptr().cast::<Self>() }
            }
        }
    };
}
layout!(Row);
layout!(Flags);
layout!(Constants);
pub const WIDTH: usize = Row::<F>::WIDTH;
// Keep the preprocessed column order stable while sizing only the middle
// slice at runtime. Both fixed windows use the checked conversions above.
pub struct Schedule<'a, T> {
    pub flags: &'a Flags<T>,
    pub owner: &'a [T],
    pub constants: &'a Constants<T>,
}
impl QcAir {
    pub fn rows(&self) -> usize {
        (STRIDE * self.signers.len()).next_power_of_two()
    }
    pub fn log_rows(&self) -> usize {
        self.rows().ilog2() as usize
    }
    pub fn schedule_width(&self) -> usize {
        Flags::<F>::WIDTH + self.signers.len() + Constants::<F>::WIDTH
    }
    pub fn schedule<'a, T>(&self, row: &'a [T]) -> Schedule<'a, T> {
        let (flags, rest) = row.split_at(Flags::<T>::WIDTH);
        let (owner, constants) = rest.split_at(self.signers.len());
        Schedule {
            flags: Flags::get(flags),
            owner,
            constants: Constants::get(constants),
        }
    }
}

impl BaseAir<F> for QcAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        self.binding.len()
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn preprocessed_width(&self) -> usize {
        self.schedule_width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let width = self.schedule_width();
        let mut data = F::zero_vec(self.rows() * width);
        for (s, key) in self.signers.iter().enumerate() {
            for t in 0..STRIDE {
                let base = (s * STRIDE + t) * width;
                let (flags, rest) = data[base..base + width].split_at_mut(Flags::<F>::WIDTH);
                let (owner, constants) = rest.split_at_mut(self.signers.len());
                let p = Flags::get_mut(flags);
                p.first = F::from_bool(t == 0);
                p.same = F::from_bool(t + 1 < STRIDE);
                p.draw = F::from_bool(t < DRAWS);
                p.start = F::from_bool(t == FIRST_COEFF);
                p.ready = F::from_bool(t == DRAWS);
                p.second = F::from_bool(t == 215);
                p.calculate = F::from_bool(t >= FIRST_COEFF);
                p.rotate = F::from_bool(t >= FIRST_COEFF && t + 1 < STRIDE);
                p.last = F::from_bool(t + 1 == STRIDE);
                owner[s] = p.calculate;
                let p = Constants::get_mut(constants);
                p.index[(t + N - FIRST_COEFF) % N] = F::ONE;
                if t == 0 {
                    p.absorb[0] = F::ONE;
                    for (dst, b) in p.mu.iter_mut().zip(key.mu.chunks_exact(2)) {
                        *dst = F::from_u16(u16::from_le_bytes(b.try_into().unwrap()));
                    }
                } else if t % 24 == 23 && t < 144 {
                    p.absorb[t / 24 + 1] = F::ONE;
                    p.chain = F::ONE;
                }
                certificate::schedule(p, s, t, self.signers.len());
                p.challenge = F::from_bool(t == 167);
                p.sample = F::from_bool(t == 191);
            }
        }
        Some(RowMajorMatrix::new(data, width))
    }
}
