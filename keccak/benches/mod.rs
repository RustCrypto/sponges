//! keccak benchmarks

#![feature(test)]
extern crate test;

use core::hint::black_box;
use keccak::Keccak;

macro_rules! impl_bench {
    ($name:ident, $fn:ident, $type:expr) => {
        #[bench]
        fn $name(b: &mut test::Bencher) {
            let mut data = black_box([0; 25]);
            Keccak::new().$fn(|f| b.iter(|| black_box(f(&mut data))))
        }
    };
}

impl_bench!(keccak_f200, with_f200, 0u8);
impl_bench!(keccak_f400, with_f400, 0u16);
impl_bench!(keccak_f800, with_f800, 0u32);
impl_bench!(keccak_f1600, with_f1600, 0u64);

/// Benchmarks of the `parallel` crate feature.
#[cfg(feature = "parallel")]
mod parallel {
    use core::hint::black_box;
    use hybrid_array::Array;
    use keccak::{Backend, BackendClosure, Keccak, State1600};

    /// Number of states per iteration, a multiple of every backend's parallelism width.
    const STATES: usize = 8;

    struct Bench<'a>(&'a mut test::Bencher);

    impl BackendClosure for Bench<'_> {
        fn call_once<B: Backend>(self) {
            let f1600 = B::get_f1600();
            let par_f1600 = B::get_par_f1600();
            let mut data = black_box([State1600::default(); STATES]);

            self.0.iter(|| {
                let (chunks, tail) = Array::slice_as_chunks_mut(&mut data[..]);
                chunks.iter_mut().for_each(par_f1600);
                tail.iter_mut().for_each(f1600);
                black_box(&mut data);
            });
        }
    }

    /// Permutes eight states with the parallel function of the selected backend.
    #[bench]
    fn keccak_par_f1600_x8(b: &mut test::Bencher) {
        Keccak::new().with_backend(Bench(b));
    }

    /// Permutes eight states one at a time, for comparison with the parallel function.
    #[bench]
    fn keccak_f1600_x8(b: &mut test::Bencher) {
        let mut data = black_box([State1600::default(); STATES]);
        Keccak::new().with_f1600(|f| {
            b.iter(|| {
                data.iter_mut().for_each(f);
                black_box(&mut data);
            });
        });
    }
}
