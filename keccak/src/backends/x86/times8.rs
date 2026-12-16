//! Keccak-p1600 on eight states at once, with AVX-512F intrinsics.

use crate::backends::soft::LaneSize;
use crate::consts::{F1600_ROUNDS, PI, PLEN, RC, RHO};
use crate::types::State1600;
use core::arch::x86_64::*;
use core::ops::{BitAnd, BitAndAssign, BitXor, BitXorAssign, Not};

/// The same lane of eight states.
///
/// Values exist only inside functions that enable AVX-512F.
#[derive(Clone, Copy)]
#[repr(transparent)]
struct Lanes(__m512i);

impl Default for Lanes {
    #[inline(always)]
    fn default() -> Self {
        // SAFETY: a `Lanes` value is created only where AVX-512F is available
        Self(unsafe { _mm512_setzero_si512() })
    }
}

impl PartialEq for Lanes {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: a `Lanes` value exists only where AVX-512F is available
        unsafe { _mm512_cmpeq_epi64_mask(self.0, other.0) == 0xff }
    }
}

impl BitXor for Lanes {
    type Output = Self;

    #[inline(always)]
    fn bitxor(self, rhs: Self) -> Self {
        // SAFETY: a `Lanes` value exists only where AVX-512F is available
        Self(unsafe { _mm512_xor_si512(self.0, rhs.0) })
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
        // SAFETY: a `Lanes` value exists only where AVX-512F is available
        Self(unsafe { _mm512_and_si512(self.0, rhs.0) })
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
        // SAFETY: a `Lanes` value exists only where AVX-512F is available
        Self(unsafe { _mm512_xor_si512(self.0, _mm512_set1_epi64(-1)) })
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
    fn rotate_left(self, n: u32) -> Self {
        // SAFETY: a `Lanes` value exists only where AVX-512F is available
        Self(unsafe { _mm512_rolv_epi64(self.0, _mm512_set1_epi64(i64::from(n))) })
    }
}

const fn splat(x: u64) -> __m512i {
    // SAFETY: both types are 64 bytes of plain data
    unsafe { core::mem::transmute([x; 8]) }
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
/// A function per step keeps the stack frame of an unoptimized [`round`] small. With AVX-512F
/// enabled here, a copy left out of line holds the instructions themselves and no calls to them.
#[inline]
#[target_feature(enable = "avx512f")]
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
            // SAFETY: a `Lanes` value exists only where AVX-512F is available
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

/// Transposes eight rows of eight words.
#[inline(always)]
fn transpose(r: [__m512i; 8]) -> [__m512i; 8] {
    // SAFETY: the callers enable AVX-512F
    unsafe {
        // Words `2j` (`lo`) and `2j + 1` (`hi`) of two rows, interleaved.
        let lo: [__m512i; 4] =
            core::array::from_fn(|i| _mm512_unpacklo_epi64(r[2 * i], r[2 * i + 1]));
        let hi: [__m512i; 4] =
            core::array::from_fn(|i| _mm512_unpackhi_epi64(r[2 * i], r[2 * i + 1]));

        // Gathers the 128-bit lanes `0, 2` (`0x88`) or `1, 3` (`0xdd`) of each of four rows.
        macro_rules! column {
            ($t:ident, $inner:literal, $outer:literal) => {
                _mm512_shuffle_i64x2::<$outer>(
                    _mm512_shuffle_i64x2::<$inner>($t[0], $t[1]),
                    _mm512_shuffle_i64x2::<$inner>($t[2], $t[3]),
                )
            };
        }
        [
            column!(lo, 0x88, 0x88),
            column!(hi, 0x88, 0x88),
            column!(lo, 0xdd, 0x88),
            column!(hi, 0xdd, 0x88),
            column!(lo, 0x88, 0xdd),
            column!(hi, 0x88, 0xdd),
            column!(lo, 0xdd, 0xdd),
            column!(hi, 0xdd, 0xdd),
        ]
    }
}

/// Keccak-p1600 on eight states with AVX-512F.
///
/// # Safety
/// The CPU must support AVX-512F.
#[inline]
#[target_feature(enable = "avx512f")]
pub(super) unsafe fn p1600_avx512<const ROUNDS: usize>(state: &mut [State1600; 8]) {
    const { assert!(ROUNDS <= F1600_ROUNDS) };

    let mut lanes = [Lanes::default(); PLEN];
    for i in [0, 8, 16] {
        // SAFETY: each state has 25 words, so the words `i..i + 8` are in bounds
        let rows = core::array::from_fn(|k| unsafe {
            _mm512_loadu_si512(state[k].as_ptr().add(i).cast())
        });
        let columns = transpose(rows);
        for j in 0..8 {
            lanes[i + j] = Lanes(columns[j]);
        }
    }
    let last: [u64; 8] = core::array::from_fn(|k| state[k][24]);
    // SAFETY: both types are 64 bytes of plain data
    lanes[24] = Lanes(unsafe { core::mem::transmute::<[u64; 8], __m512i>(last) });

    for rc in &Lanes::RC[F1600_ROUNDS - ROUNDS..] {
        lanes = round(&lanes, *rc);
    }

    for i in [0, 8, 16] {
        let rows = transpose(core::array::from_fn(|j| lanes[i + j].0));
        for k in 0..8 {
            // SAFETY: as for the loads
            unsafe { _mm512_storeu_si512(state[k].as_mut_ptr().add(i).cast(), rows[k]) };
        }
    }
    // SAFETY: both types are 64 bytes of plain data
    let last: [u64; 8] = unsafe { core::mem::transmute(lanes[24].0) };
    for k in 0..8 {
        state[k][24] = last[k];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::soft::keccak_p;

    fn check<const ROUNDS: usize>(permute: unsafe fn(&mut [State1600; 8])) {
        let mut states: [State1600; 8] = core::array::from_fn(|k| {
            core::array::from_fn(|i| {
                0x9e37_79b9_7f4a_7c15_u64.wrapping_mul((25 * k + i + 1) as u64)
            })
        });
        for _ in 0..3 {
            let mut expected = states;
            expected.iter_mut().for_each(keccak_p::<u64, ROUNDS>);
            // SAFETY: the caller checks the target features
            unsafe { permute(&mut states) };
            assert_eq!(states, expected);
        }
    }

    #[test]
    fn avx512_matches_the_portable_code() {
        if crate::x86_avx512::get() {
            check::<24>(p1600_avx512::<24>);
            check::<12>(p1600_avx512::<12>);
            check::<1>(p1600_avx512::<1>);
            check::<0>(p1600_avx512::<0>);
        }
    }
}
