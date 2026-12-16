//! keep-esp32 patch: branch-free carries, comparisons and zero tests on 32-bit words.
//!
//! Xtensa has no set-on-less-than instruction, so LLVM lowers the carry of a
//! `u64` add, an `overflowing_add` flag, and an `a < b` or `a == b` value to a
//! conditional branch on the operands. These helpers compute the same values
//! from the operand and result bits. The comparisons pass through `black_box`
//! twice, before and after the sign-bit shift, because LLVM otherwise folds
//! the bit trick, or the 0/1 result combined with `^`/`&`, back into a compare.
//! `black_box` is only a best-effort hint to the optimizer, not a guarantee;
//! what enforces the result is keep-esp32's disassembly check of the device
//! build (`scripts/check-ct-branches.py`).

use core::hint::black_box;

/// `a + b` and its carry out (0 or 1).
#[cfg_attr(target_pointer_width = "64", allow(dead_code))]
#[inline(always)]
pub(crate) fn add_carry(a: u32, b: u32) -> (u32, u32) {
    let s = a.wrapping_add(b);
    (s, ((a & b) | ((a | b) & !s)) >> 31)
}

/// `a + b` on `u64`, added as 32-bit halves. Callers guarantee that the sum
/// does not overflow, exactly as for the `+` it replaces.
#[cfg_attr(target_pointer_width = "64", allow(dead_code))]
#[inline(always)]
pub(crate) fn add64(a: u64, b: u64) -> u64 {
    debug_assert!(a.checked_add(b).is_some());
    let (lo, carry) = add_carry(a as u32, b as u32);
    let hi = ((a >> 32) as u32)
        .wrapping_add((b >> 32) as u32)
        .wrapping_add(carry);
    ((hi as u64) << 32) | (lo as u64)
}

/// 1 if `x != 0`, otherwise 0.
#[inline(always)]
pub(crate) fn is_nonzero(x: u32) -> u32 {
    black_box(black_box(x | x.wrapping_neg()) >> 31)
}

/// 1 if `a == b`, otherwise 0.
#[inline(always)]
pub(crate) fn eq(a: u32, b: u32) -> u32 {
    is_nonzero(a ^ b) ^ 1
}

/// 1 if `a < b`, otherwise 0.
#[cfg_attr(target_pointer_width = "64", allow(dead_code))]
#[inline(always)]
pub(crate) fn lt(a: u32, b: u32) -> u32 {
    black_box(black_box((!a & b) | ((!a | b) & a.wrapping_sub(b))) >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDGES: [u32; 9] = [
        0,
        1,
        2,
        0x3ff_ffff,
        0x400_0000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fffe,
        0xffff_ffff,
    ];

    /// Fixed-seed LCG (Knuth MMIX constants); deterministic, no rand crate.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 32) as u32
        }

        /// Mixes in edge values so random pairs hit the carry boundaries.
        fn word(&mut self) -> u32 {
            match self.next() % 4 {
                0 => EDGES[(self.next() as usize) % EDGES.len()],
                1 => EDGES[(self.next() as usize) % EDGES.len()] ^ (self.next() & 0xff),
                _ => self.next(),
            }
        }
    }

    fn check(a: u32, b: u32) {
        let wide = a as u64 + b as u64;
        assert_eq!(
            add_carry(a, b),
            (wide as u32, (wide >> 32) as u32),
            "{a:#x}+{b:#x}"
        );
        assert_eq!(is_nonzero(a), (a != 0) as u32);
        assert_eq!(eq(a, b), (a == b) as u32);
        assert_eq!(lt(a, b), (a < b) as u32, "{a:#x}<{b:#x}");
    }

    fn check64(a: u64, b: u64) {
        if let Some(sum) = a.checked_add(b) {
            assert_eq!(add64(a, b), sum, "{a:#x}+{b:#x}");
        }
    }

    #[test]
    fn edges() {
        for &a in &EDGES {
            for &b in &EDGES {
                check(a, b);
                for &c in &EDGES {
                    for &d in &EDGES {
                        check64(((a as u64) << 32) | b as u64, ((c as u64) << 32) | d as u64);
                    }
                }
            }
        }
    }

    #[test]
    fn random() {
        let mut rng = Lcg(0x6b65_6570_2d65_7370);
        for _ in 0..200_000 {
            let (a, b) = (rng.word(), rng.word());
            check(a, b);
            let x = ((rng.word() as u64) << 32) | rng.word() as u64;
            let y = ((rng.word() as u64 >> 1) << 32) | rng.word() as u64;
            check64(x >> (rng.next() % 2), y);
        }
    }
}
