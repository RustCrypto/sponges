//! Keccak-p1600 on four states at once, with AVX2 intrinsics.

use crate::backends::soft::LaneSize;
use crate::consts::{F1600_ROUNDS, PI, PLEN, RC, RHO};
use crate::types::State1600;
use core::arch::x86_64::*;
use core::ops::{BitAnd, BitAndAssign, BitXor, BitXorAssign, Not};

/// The same lane of four states.
///
/// Values exist only inside functions that enable AVX2.
#[derive(Clone, Copy)]
#[repr(transparent)]
struct Lanes(__m256i);

impl Default for Lanes {
    #[inline(always)]
    fn default() -> Self {
        // SAFETY: a `Lanes` value is created only where AVX2 is available
        Self(unsafe { _mm256_setzero_si256() })
    }
}

impl PartialEq for Lanes {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: a `Lanes` value exists only where AVX2 is available
        unsafe { _mm256_movemask_epi8(_mm256_cmpeq_epi64(self.0, other.0)) == -1 }
    }
}

impl BitXor for Lanes {
    type Output = Self;

    #[inline(always)]
    fn bitxor(self, rhs: Self) -> Self {
        // SAFETY: a `Lanes` value exists only where AVX2 is available
        Self(unsafe { _mm256_xor_si256(self.0, rhs.0) })
    }
}

impl BitXorAssign for Lanes {
    #[inline(always)]
    fn bitxor_assign(&mut self, rhs: Self) {
        *self = *self ^ rhs;
    }
}

impl BitAnd for Lanes {
    type Output = Self;

    #[inline(always)]
    fn bitand(self, rhs: Self) -> Self {
        // SAFETY: a `Lanes` value exists only where AVX2 is available
        Self(unsafe { _mm256_and_si256(self.0, rhs.0) })
    }
}

impl BitAndAssign for Lanes {
    #[inline(always)]
    fn bitand_assign(&mut self, rhs: Self) {
        *self = *self & rhs;
    }
}

impl Not for Lanes {
    type Output = Self;

    #[inline(always)]
    fn not(self) -> Self {
        // SAFETY: a `Lanes` value exists only where AVX2 is available
        Self(unsafe { _mm256_xor_si256(self.0, _mm256_set1_epi64x(-1)) })
    }
}

impl LaneSize for Lanes {
    const RC: &[Self] = &{
        let mut res = [Self(splat(0)); F1600_ROUNDS];
        let mut i = 0;
        while i < res.len() {
            res[i] = Self(splat(RC[i]));
            i += 1;
        }
        res
    };

    #[inline(always)]
    #[allow(clippy::cast_possible_wrap, reason = "n is below 64")]
    fn rotate_left(self, n: u32) -> Self {
        // SAFETY: a `Lanes` value exists only where AVX2 is available
        Self(unsafe {
            _mm256_or_si256(
                _mm256_sll_epi64(self.0, _mm_cvtsi32_si128(n as i32)),
                _mm256_srl_epi64(self.0, _mm_cvtsi32_si128(64 - n as i32)),
            )
        })
    }
}

const fn splat(x: u64) -> __m256i {
    // SAFETY: both types are 32 bytes of plain data
    unsafe { core::mem::transmute([x; 4]) }
}

/// The lane that step `i` of rho and pi moves to `PI[i]`.
const PI_SOURCE: [usize; 24] = {
    let mut res = [1; 24];
    let mut i = 1;
    while i < 24 {
        res[i] = PI[i - 1];
        i += 1;
    }
    res
};

/// Step `I` of rho and pi.
///
/// A function per step keeps the stack frame of an unoptimized [`round`] small. With AVX2 enabled
/// here, a copy left out of line holds the instructions themselves and no calls to them.
#[inline]
#[target_feature(enable = "avx2")]
fn rho_pi_lane<const I: usize>(a: &[Lanes; PLEN], d: &[Lanes; 5], b: &mut [Lanes; PLEN]) {
    let src = PI_SOURCE[I];
    b[PI[I]] = (a[src] ^ d[src % 5]).rotate_left(RHO[I]);
}

/// One round, written without loop-carried state so that it unrolls into straight-line code.
#[inline(always)]
fn round(a: &[Lanes; PLEN], rc: Lanes) -> [Lanes; PLEN] {
    let mut c = [Lanes::default(); 5];
    for x in 0..5 {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    let mut d = [Lanes::default(); 5];
    for x in 0..5 {
        d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
    }

    let mut b = [Lanes::default(); PLEN];
    b[0] = a[0] ^ d[0];
    macro_rules! rho_pi {
        ($($i:literal)*) => {
            // SAFETY: a `Lanes` value exists only where AVX2 is available
            $(unsafe { rho_pi_lane::<$i>(a, &d, &mut b) };)*
        };
    }
    rho_pi!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23);

    let mut out = [Lanes::default(); PLEN];
    for y in 0..5 {
        for x in 0..5 {
            out[5 * y + x] = b[5 * y + x] ^ (!b[5 * y + (x + 1) % 5] & b[5 * y + (x + 2) % 5]);
        }
    }
    out[0] ^= rc;
    out
}

/// Transposes four rows of four words.
#[cfg(feature = "parallel")]
#[inline(always)]
fn transpose(rows: [__m256i; 4]) -> [__m256i; 4] {
    let [r0, r1, r2, r3] = rows;
    // SAFETY: the callers enable AVX2
    unsafe {
        let t0 = _mm256_unpacklo_epi64(r0, r1);
        let t1 = _mm256_unpackhi_epi64(r0, r1);
        let t2 = _mm256_unpacklo_epi64(r2, r3);
        let t3 = _mm256_unpackhi_epi64(r2, r3);
        [
            _mm256_permute2x128_si256::<0x20>(t0, t2),
            _mm256_permute2x128_si256::<0x20>(t1, t3),
            _mm256_permute2x128_si256::<0x31>(t0, t2),
            _mm256_permute2x128_si256::<0x31>(t1, t3),
        ]
    }
}

#[inline(always)]
fn permute<const ROUNDS: usize>(mut lanes: [Lanes; PLEN]) -> [Lanes; PLEN] {
    const { assert!(ROUNDS <= F1600_ROUNDS) };

    for rc in &Lanes::RC[F1600_ROUNDS - ROUNDS..] {
        lanes = round(&lanes, *rc);
    }
    lanes
}

#[cfg(feature = "parallel")]
#[inline(always)]
fn times4<const ROUNDS: usize>(state: &mut [State1600; 4]) {
    let mut lanes = [Lanes::default(); PLEN];
    for i in [0, 4, 8, 12, 16, 20] {
        // SAFETY: each state has 25 words, so the words `i..i + 4` are in bounds, and the callers
        // enable AVX2
        let rows = core::array::from_fn(|k| unsafe {
            _mm256_loadu_si256(state[k].as_ptr().add(i).cast())
        });
        let columns = transpose(rows);
        for j in 0..4 {
            lanes[i + j] = Lanes(columns[j]);
        }
    }
    #[allow(clippy::cast_possible_wrap, reason = "bit pattern")]
    // SAFETY: the callers enable AVX2
    let last = unsafe {
        _mm256_set_epi64x(
            state[3][24] as i64,
            state[2][24] as i64,
            state[1][24] as i64,
            state[0][24] as i64,
        )
    };
    lanes[24] = Lanes(last);

    let lanes = permute::<ROUNDS>(lanes);

    for i in [0, 4, 8, 12, 16, 20] {
        let rows = transpose(core::array::from_fn(|j| lanes[i + j].0));
        for k in 0..4 {
            // SAFETY: as for the loads
            unsafe { _mm256_storeu_si256(state[k].as_mut_ptr().add(i).cast(), rows[k]) };
        }
    }
    // SAFETY: both types are 32 bytes of plain data
    let last: [u64; 4] = unsafe { core::mem::transmute(lanes[24].0) };
    for k in 0..4 {
        state[k][24] = last[k];
    }
}

/// Keccak-p1600 on one state with AVX-512VL, in the low word of each lane.
///
/// # Safety
/// The CPU must support AVX2, AVX-512F and AVX-512VL.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
pub(super) unsafe fn p1600_avx512_single<const ROUNDS: usize>(state: &mut State1600) {
    #[allow(clippy::cast_possible_wrap, reason = "bit pattern")]
    let lanes = core::array::from_fn(|i| Lanes(_mm256_set_epi64x(0, 0, 0, state[i] as i64)));
    let lanes = permute::<ROUNDS>(lanes);
    for i in 0..PLEN {
        #[allow(clippy::cast_sign_loss, reason = "bit pattern")]
        let word = _mm256_extract_epi64::<0>(lanes[i].0) as u64;
        state[i] = word;
    }
}

/// Keccak-p1600 on four states with AVX2.
///
/// # Safety
/// The CPU must support AVX2.
#[cfg(feature = "parallel")]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn p1600_avx2<const ROUNDS: usize>(state: &mut [State1600; 4]) {
    times4::<ROUNDS>(state);
}

/// Keccak-p1600 on four states with AVX-512VL, which adds rotations and three-input logic.
///
/// # Safety
/// The CPU must support AVX2, AVX-512F and AVX-512VL.
#[cfg(feature = "parallel")]
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
pub(super) unsafe fn p1600_avx512<const ROUNDS: usize>(state: &mut [State1600; 4]) {
    times4::<ROUNDS>(state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::soft::keccak_p;

    fn states() -> [State1600; 4] {
        core::array::from_fn(|k| {
            core::array::from_fn(|i| {
                0x9e37_79b9_7f4a_7c15_u64.wrapping_mul((25 * k + i + 1) as u64)
            })
        })
    }

    #[cfg(feature = "parallel")]
    fn check<const ROUNDS: usize>(permute: unsafe fn(&mut [State1600; 4])) {
        let mut states = states();
        for _ in 0..3 {
            let mut expected = states;
            expected.iter_mut().for_each(keccak_p::<u64, ROUNDS>);
            // SAFETY: the callers check the target features
            unsafe { permute(&mut states) };
            assert_eq!(states, expected);
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn avx2_matches_the_portable_code() {
        if crate::x86_avx2::get() {
            check::<24>(p1600_avx2::<24>);
            check::<12>(p1600_avx2::<12>);
            check::<1>(p1600_avx2::<1>);
            check::<0>(p1600_avx2::<0>);
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn avx512_matches_the_portable_code() {
        if crate::x86_avx512::get() {
            check::<24>(p1600_avx512::<24>);
            check::<12>(p1600_avx512::<12>);
            check::<1>(p1600_avx512::<1>);
            check::<0>(p1600_avx512::<0>);
        }
    }

    fn check_single<const ROUNDS: usize>(permute: unsafe fn(&mut State1600)) {
        for mut state in states() {
            let mut expected = state;
            keccak_p::<u64, ROUNDS>(&mut expected);
            // SAFETY: the callers check the target features
            unsafe { permute(&mut state) };
            assert_eq!(state, expected);
        }
    }

    #[test]
    fn avx512_single_matches_the_portable_code() {
        if crate::x86_avx512::get() {
            check_single::<24>(p1600_avx512_single::<24>);
            check_single::<12>(p1600_avx512_single::<12>);
            check_single::<0>(p1600_avx512_single::<0>);
        }
    }
}
