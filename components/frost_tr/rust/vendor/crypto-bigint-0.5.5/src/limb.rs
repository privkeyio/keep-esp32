//! Big integers are represented as an array of smaller CPU word-size integers
//! called "limbs".

mod add;
mod bit_and;
mod bit_not;
mod bit_or;
mod bit_xor;
mod bits;
mod cmp;
mod encoding;
mod from;
mod mul;
mod neg;
mod shl;
mod shr;
mod sub;

#[cfg(feature = "rand_core")]
mod rand;

use crate::{Bounded, Zero};
use core::fmt;
use subtle::{Choice, ConditionallySelectable};

#[cfg(feature = "serde")]
use serdect::serde::{Deserialize, Deserializer, Serialize, Serializer};

#[cfg(not(any(target_pointer_width = "32", target_pointer_width = "64")))]
compile_error!("this crate builds on 32-bit and 64-bit platforms only");

//
// 32-bit definitions
//

/// Inner integer type that the [`Limb`] newtype wraps.
#[cfg(target_pointer_width = "32")]
pub type Word = u32;

/// Unsigned wide integer type: double the width of [`Word`].
#[cfg(target_pointer_width = "32")]
pub type WideWord = u64;

//
// 64-bit definitions
//

/// Unsigned integer type that the [`Limb`] newtype wraps.
#[cfg(target_pointer_width = "64")]
pub type Word = u64;

/// Wide integer type: double the width of [`Word`].
#[cfg(target_pointer_width = "64")]
pub type WideWord = u128;

/// Highest bit in a [`Limb`].
pub(crate) const HI_BIT: usize = Limb::BITS - 1;

// keep-esp32 patch: carries and borrows are computed from the operand and
// result bits instead of from a double-width sum or a comparison. On targets
// without a set-on-less-than instruction (Xtensa), LLVM lowers the carry of a
// double-width add or an `a < b` value to a conditional branch.

/// `a + b`, with the carry out (0 or 1) computed without branches.
#[inline(always)]
pub(crate) const fn add_carry(a: Word, b: Word) -> (Word, Word) {
    let s = a.wrapping_add(b);
    (s, ((a & b) | ((a | b) & !s)) >> HI_BIT)
}

/// `a - b - borrow` for `borrow` in {0, 1}, with the borrow out (0 or 1)
/// computed without branches.
#[inline(always)]
pub(crate) const fn sub_borrow(a: Word, b: Word, borrow: Word) -> (Word, Word) {
    debug_assert!(borrow <= 1);
    let d = a.wrapping_sub(b).wrapping_sub(borrow);
    (d, ((!a & b) | ((!a | b) & d)) >> HI_BIT)
}

/// Big integers are represented as an array of smaller CPU word-size integers
/// called "limbs".
// Our PartialEq impl only differs from the default one by being constant-time, so this is safe
#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Copy, Clone, Default, Hash)]
#[repr(transparent)]
pub struct Limb(pub Word);

impl Limb {
    /// The value `0`.
    pub const ZERO: Self = Limb(0);

    /// The value `1`.
    pub const ONE: Self = Limb(1);

    /// Maximum value this [`Limb`] can express.
    pub const MAX: Self = Limb(Word::MAX);

    // 32-bit

    /// Size of the inner integer in bits.
    #[cfg(target_pointer_width = "32")]
    pub const BITS: usize = 32;
    /// Size of the inner integer in bytes.
    #[cfg(target_pointer_width = "32")]
    pub const BYTES: usize = 4;

    // 64-bit

    /// Size of the inner integer in bits.
    #[cfg(target_pointer_width = "64")]
    pub const BITS: usize = 64;
    /// Size of the inner integer in bytes.
    #[cfg(target_pointer_width = "64")]
    pub const BYTES: usize = 8;
}

impl Bounded for Limb {
    const BITS: usize = Self::BITS;
    const BYTES: usize = Self::BYTES;
}

impl ConditionallySelectable for Limb {
    #[inline]
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(Word::conditional_select(&a.0, &b.0, choice))
    }
}

impl Zero for Limb {
    const ZERO: Self = Self::ZERO;
}

impl fmt::Debug for Limb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Limb(0x{self:X})")
    }
}

impl fmt::Display for Limb {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(self, f)
    }
}

impl fmt::LowerHex for Limb {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:0width$x}", &self.0, width = Self::BYTES * 2)
    }
}

impl fmt::UpperHex for Limb {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:0width$X}", &self.0, width = Self::BYTES * 2)
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Limb {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self(Word::deserialize(deserializer)?))
    }
}

#[cfg(feature = "serde")]
impl Serialize for Limb {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::DefaultIsZeroes for Limb {}

#[cfg(test)]
mod tests {
    #[cfg(feature = "alloc")]
    use {super::Limb, alloc::format};

    #[cfg(feature = "alloc")]
    #[test]
    fn debug() {
        #[cfg(target_pointer_width = "32")]
        assert_eq!(format!("{:?}", Limb(42)), "Limb(0x0000002A)");

        #[cfg(target_pointer_width = "64")]
        assert_eq!(format!("{:?}", Limb(42)), "Limb(0x000000000000002A)");
    }

    /// keep-esp32 patch: `adc`, `sbb` and `mac` against double-width
    /// arithmetic, on edge values and a fixed-seed LCG.
    #[test]
    fn carries_match_wide_arithmetic() {
        use super::{Limb, WideWord, Word};

        const BITS: u32 = Word::BITS;
        let edges: [Word; 8] = [
            0,
            1,
            2,
            Word::MAX >> 1,
            (Word::MAX >> 1) + 1,
            Word::MAX - 1,
            Word::MAX,
            0x5555_5555 as Word,
        ];
        let mut seed: u64 = 0x6b65_6570_2d65_7370;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let w = (seed >> 32) as WideWord;
            ((w << 32) ^ w ^ (seed as WideWord)) as Word
        };
        let mut words = edges.to_vec();
        words.extend((0..40).map(|_| next()));

        for &a in &words {
            for &b in &words {
                for &c in &[0, 1, 2, b, Word::MAX] {
                    let wide = a as WideWord + b as WideWord + c as WideWord;
                    let (s, carry) = Limb(a).adc(Limb(b), Limb(c));
                    assert_eq!((s.0, carry.0), (wide as Word, (wide >> BITS) as Word));

                    let wide = a as WideWord + (b as WideWord) * (c as WideWord) + a as WideWord;
                    let (lo, hi) = Limb(a).mac(Limb(b), Limb(c), Limb(a));
                    assert_eq!((lo.0, hi.0), (wide as Word, (wide >> BITS) as Word));
                }
                for &borrow in &[0, Word::MAX] {
                    let wide = (a as WideWord)
                        .wrapping_sub(b as WideWord + (borrow >> (BITS - 1)) as WideWord);
                    let (d, out) = Limb(a).sbb(Limb(b), Limb(borrow));
                    assert_eq!((d.0, out.0), (wide as Word, (wide >> BITS) as Word));
                }
            }
        }
    }
}
