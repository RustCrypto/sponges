//! Keccak backend implementations.
use crate::consts::F1600_ROUNDS;
use crate::types::*;
#[cfg(feature = "parallel")]
use hybrid_array::ArraySize;

#[cfg(all(target_arch = "aarch64", not(target_abi = "softfloat")))]
pub(crate) mod aarch64_sha3;
#[cfg(any(
    keccak_backend = "simd128",
    keccak_backend = "simd256",
    keccak_backend = "simd512",
))]
pub(crate) mod simd;
pub(crate) mod soft;
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse2",
    not(keccak_backend = "soft")
))]
pub(crate) mod x86;

/// Trait used to define a closure which operates over Keccak backends.
pub trait BackendClosure {
    /// Execute closure with the provided backend.
    fn call_once<B: Backend>(self);
}

/// Trait implemented by a Keccak backend.
pub trait Backend {
    /// Parallelism width supported by the backend for [`State1600`].
    #[cfg(feature = "parallel")]
    type ParSize1600: ArraySize;

    /// Get scalar `p1600` function with the specified number of rounds.
    ///
    /// # Panics
    /// If `ROUNDS` is bigger than [`F1600_ROUNDS`].
    #[must_use]
    fn get_p1600<const ROUNDS: usize>() -> Fn1600;

    /// Get parallel `p1600` function with the specified number of rounds.
    ///
    /// # Panics
    /// If `ROUNDS` is bigger than [`F1600_ROUNDS`].
    #[cfg(feature = "parallel")]
    #[inline]
    #[must_use]
    fn get_par_p1600<const ROUNDS: usize>() -> ParFn1600<Self> {
        |par_state| par_state.iter_mut().for_each(Self::get_p1600::<ROUNDS>())
    }

    /// Get scalar `f1600` function.
    #[must_use]
    fn get_f1600() -> Fn1600 {
        Self::get_p1600::<F1600_ROUNDS>()
    }

    /// Get parallel `f1600` function.
    #[cfg(feature = "parallel")]
    #[inline]
    #[must_use]
    fn get_par_f1600() -> ParFn1600<Self> {
        Self::get_par_p1600::<F1600_ROUNDS>()
    }

    /// Get parallel `p1600` function operating on an arbitrary slice of states, selecting
    /// the widest supported chunk size at run time before falling back to narrower chunks
    /// and scalar rounds.
    ///
    /// # Panics
    /// If `ROUNDS` is bigger than [`F1600_ROUNDS`].
    #[cfg(feature = "parallel")]
    #[inline]
    #[must_use]
    fn get_par_p1600_slice<const ROUNDS: usize>() -> fn(&mut [State1600]) {
        |states| {
            let par = Self::get_par_p1600::<ROUNDS>();
            let scalar = Self::get_p1600::<ROUNDS>();
            let (chunks, tail) = hybrid_array::Array::slice_as_chunks_mut(states);
            chunks.iter_mut().for_each(par);
            tail.iter_mut().for_each(scalar);
        }
    }

    /// Get parallel `f1600` function operating on an arbitrary slice of states.
    #[cfg(feature = "parallel")]
    #[inline]
    #[must_use]
    fn get_par_f1600_slice() -> fn(&mut [State1600]) {
        Self::get_par_p1600_slice::<F1600_ROUNDS>()
    }
}
