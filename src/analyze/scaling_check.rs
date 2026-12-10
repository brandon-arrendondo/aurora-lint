//! Timing support for the tests that check a pass's cost grows linearly
//! with its input.
//!
//! A test compares the cost of a small input with the cost of one eight
//! times its size, so the answer does not depend on how fast the machine
//! is. Linear cost gives a ratio near 8 and quadratic cost near 64; the
//! tests assert the ratio stays under [`LINEAR_BOUND`].
//!
//! Load on the machine can still slow one timing and skew the ratio (a
//! shared CI runner does, again and again), so:
//!
//! - the small and large runs alternate, round by round, so a burst of
//!   load lands on both sizes rather than on one;
//! - each size keeps its fastest round, since load only ever adds time;
//! - a ratio over the bound is measured again before it counts as a
//!   failure. Noise rarely repeats, while quadratic cost fails every
//!   attempt.

use std::time::{Duration, Instant};

/// Rounds per attempt; each times one small and one large run.
const ROUNDS: usize = 5;

/// Attempts before a ratio over the bound is reported.
const ATTEMPTS: usize = 3;

/// The ratio a linear pass stays under when its input grows eight times.
pub(crate) const LINEAR_BOUND: u32 = 24;

/// `Ok` when `run(large)` takes less than `bound` times as long as
/// `run(small)` on some attempt, following the procedure in the module
/// documentation; otherwise every attempt's times, for the failure message.
pub(crate) fn costs_under(
    small: &str,
    large: &str,
    bound: u32,
    run: impl Fn(&str),
) -> Result<(), String> {
    let mut seen = Vec::new();
    for _ in 0..ATTEMPTS {
        let (small_time, large_time) = fastest_of_interleaved(small, large, &run);
        if large_time < small_time * bound {
            return Ok(());
        }
        seen.push(format!(
            "{:.1}x ({small_time:?} -> {large_time:?})",
            large_time.as_secs_f64() / small_time.as_secs_f64()
        ));
    }
    Err(format!(
        "the larger input took over {bound}x as long on every attempt: {}",
        seen.join(", ")
    ))
}

/// The fastest time of each of `small` and `large` over [`ROUNDS`]
/// alternating rounds.
fn fastest_of_interleaved(small: &str, large: &str, run: &impl Fn(&str)) -> (Duration, Duration) {
    let time = |source: &str| {
        let started = Instant::now();
        run(source);
        started.elapsed()
    };
    (0..ROUNDS).fold((Duration::MAX, Duration::MAX), |(s, l), _| {
        (s.min(time(small)), l.min(time(large)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cost proportional to the square of the input's length.
    fn quadratic(source: &str) {
        let n = source.len();
        let mut acc = 0u64;
        for i in 0..n {
            for j in 0..n {
                acc = acc.wrapping_add((i ^ j) as u64);
            }
        }
        std::hint::black_box(acc);
    }

    /// Cost proportional to the input's length.
    fn linear(source: &str) {
        let mut acc = 0u64;
        for _ in 0..64 {
            for b in source.bytes() {
                acc = acc.wrapping_add(u64::from(b));
            }
        }
        std::hint::black_box(acc);
    }

    /// Growing the input eight times gives a quadratic pass a ratio near
    /// 64, so even a run slowed by load stays well over the bound.
    #[test]
    fn a_quadratic_pass_is_over_the_linear_bound() {
        let small = "x".repeat(500);
        let large = "x".repeat(4_000);
        assert!(costs_under(&small, &large, LINEAR_BOUND, quadratic).is_err());
    }

    #[test]
    fn a_linear_pass_is_under_the_linear_bound() {
        let small = "x".repeat(125_000);
        let large = "x".repeat(1_000_000);
        costs_under(&small, &large, LINEAR_BOUND, linear).unwrap();
    }
}
