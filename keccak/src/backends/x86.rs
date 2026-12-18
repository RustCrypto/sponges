//! x86 backends.

use super::soft::keccak_p_inline;
#[cfg(feature = "parallel")]
use crate::types::ParFn1600;
use crate::types::{Fn1600, State1600};
#[cfg(feature = "parallel")]
use hybrid_array::{Array, typenum::U4};

mod times4;
#[cfg(feature = "parallel")]
mod times8;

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

/// Permute `states` eight at a time, then four at a time, then one at a time.
///
/// # Safety
/// The CPU must support AVX2, AVX-512F and AVX-512VL.
#[cfg(feature = "parallel")]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
unsafe fn par_p1600_avx512_slice<const ROUNDS: usize>(states: &mut [State1600]) {
    let (chunks8, rest) = if states.len() < 8 {
        (Default::default(), states)
    } else {
        states.as_chunks_mut::<8>()
    };
    for chunk in chunks8 {
        // SAFETY: the caller guarantees the required target features
        unsafe { times8::p1600_avx512::<ROUNDS>(chunk) };
    }
    let (chunks4, tail) = rest.as_chunks_mut::<4>();
    for chunk in chunks4 {
        // SAFETY: the caller guarantees the required target features
        unsafe { times4::p1600_avx512::<ROUNDS>(chunk) };
    }
    for state in tail {
        // SAFETY: the caller guarantees the required target features
        unsafe { times4::p1600_avx512_single::<ROUNDS>(state) };
    }
}

/// Backend implemented using AVX-512VL, and AVX-512F for eight states at a time.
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

    #[cfg(feature = "parallel")]
    #[inline]
    fn get_par_p1600_slice<const ROUNDS: usize>() -> fn(&mut [State1600]) {
        // SAFETY: the backend is used only after required target feature checks
        |states| unsafe { par_p1600_avx512_slice::<ROUNDS>(states) }
    }
}

#[cfg(test)]
mod tests {
    use super::p1600_bmi;
    use crate::backends::soft::keccak_p;
    use crate::types::State1600;
    use crate::{Backend, BackendClosure, Keccak};
    use core::any::type_name;

    fn assert_dispatches_to<Expected: Backend>() {
        struct ExpectBackend(&'static str);

        impl BackendClosure for ExpectBackend {
            fn call_once<B: Backend>(self) {
                assert_eq!(type_name::<B>(), self.0);
            }
        }

        Keccak::new().with_backend(ExpectBackend(type_name::<Expected>()));
    }

    #[test]
    #[cfg_attr(not(keccak_backend = "avx2"), ignore = "requires AVX2 dispatch")]
    fn dispatches_to_avx2() {
        assert_dispatches_to::<super::Avx2Backend>();
    }

    #[test]
    #[cfg_attr(not(keccak_backend = "avx512"), ignore = "requires AVX-512VL dispatch")]
    fn dispatches_to_avx512() {
        assert_dispatches_to::<super::Avx512Backend>();
    }

    fn check<const ROUNDS: usize>() {
        for k in 0..4u64 {
            let mut state: State1600 = core::array::from_fn(|i| {
                0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(25 * k + i as u64 + 1)
            });
            let mut expected = state;
            keccak_p::<u64, ROUNDS>(&mut expected);
            // SAFETY: the caller checks the target features
            unsafe { p1600_bmi::<ROUNDS>(&mut state) };
            assert_eq!(state, expected);
        }
    }

    #[test]
    fn bmi_matches_the_portable_code() {
        if crate::x86_avx2::get() {
            check::<24>();
            check::<12>();
            check::<0>();
        }
    }
}
