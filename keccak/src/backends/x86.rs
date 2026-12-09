//! x86 backends.

use super::soft::keccak_p_inline;
#[cfg(feature = "parallel")]
use crate::types::ParFn1600;
use crate::types::{Fn1600, State1600};
#[cfg(feature = "parallel")]
use hybrid_array::{Array, typenum::U4};

mod times4;

/// The portable code with the instructions of BMI1 and BMI2.
///
/// # Safety
/// The CPU must support BMI1 and BMI2.
#[target_feature(enable = "bmi1,bmi2")]
unsafe fn p1600_bmi<const ROUNDS: usize>(state: &mut State1600) {
    keccak_p_inline::<u64, ROUNDS>(state);
}

/// Backend implemented using AVX2, BMI1 and BMI2.
pub(crate) struct Avx2Backend;

impl super::Backend for Avx2Backend {
    #[cfg(feature = "parallel")]
    type ParSize1600 = U4;

    #[inline]
    fn get_p1600<const ROUNDS: usize>() -> Fn1600 {
        // SAFETY: the backend is used only after required target feature checks
        |state| unsafe { p1600_bmi::<ROUNDS>(state) }
    }

    #[cfg(feature = "parallel")]
    #[inline]
    fn get_par_p1600<const ROUNDS: usize>() -> ParFn1600<Self> {
        // SAFETY: the backend is used only after required target feature checks
        |Array(state)| unsafe { times4::p1600_avx2::<ROUNDS>(state) }
    }
}

/// Backend implemented using AVX-512VL.
pub(crate) struct Avx512Backend;

impl super::Backend for Avx512Backend {
    #[cfg(feature = "parallel")]
    type ParSize1600 = U4;

    #[inline]
    fn get_p1600<const ROUNDS: usize>() -> Fn1600 {
        // SAFETY: the backend is used only after required target feature checks
        |state| unsafe { times4::p1600_avx512_single::<ROUNDS>(state) }
    }

    #[cfg(feature = "parallel")]
    #[inline]
    fn get_par_p1600<const ROUNDS: usize>() -> ParFn1600<Self> {
        // SAFETY: the backend is used only after required target feature checks
        |Array(state)| unsafe { times4::p1600_avx512::<ROUNDS>(state) }
    }
}
