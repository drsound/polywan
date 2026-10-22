//! Strings with byte bounds (SPEC.md FR-API-6, §14.4): JSON Schema's
//! `maxLength` counts characters, so the bound is annotated in the schema
//! as `x-polywan-max-bytes` and enforced here, cutting at a UTF-8 character
//! boundary with an indication.

use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// The indication that a string was cut.
pub const CUT: &str = "…";

/// Text of at most `N` bytes: a summary, a detail, a message. Longer text
/// is cut at a character boundary and ends with [`CUT`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Bounded{N}", extend("x-polywan-max-bytes" = N)))]
#[serde(transparent)]
pub struct Bounded<const N: usize>(String);

impl<const N: usize> Bounded<N> {
    pub fn new(text: impl Into<String>) -> Bounded<N> {
        const { assert!(N >= 2 * CUT.len(), "a bound must leave room for the indication") };
        let mut s = text.into();
        if s.len() > N {
            s.truncate(boundary(&s, N - CUT.len()));
            s.push_str(CUT);
        }
        Bounded(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const N: usize> fmt::Display for Bounded<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const N: usize> From<&str> for Bounded<N> {
    fn from(s: &str) -> Bounded<N> {
        Bounded::new(s)
    }
}

impl<const N: usize> From<String> for Bounded<N> {
    fn from(s: String) -> Bounded<N> {
        Bounded::new(s)
    }
}

/// The largest character boundary of `s` at or before `at`.
fn boundary(s: &str, mut at: usize) -> usize {
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// An object's name as published (FR-API-7): names distinguish every
/// object observed at the same time, so a name longer than the bound keeps
/// its start and gains `~` and the first 8 hexadecimal digits of the
/// SHA-256 of the whole name; two names cut alike stay distinct. The full
/// name stays with the producer, which identifies objects by it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("x-polywan-max-bytes" = NAME_BYTES)))]
#[serde(transparent)]
pub struct ObjectName(String);

/// The bound of a published object name, in bytes.
pub const NAME_BYTES: usize = 128;

impl ObjectName {
    pub fn new(name: &str) -> ObjectName {
        if name.len() <= NAME_BYTES {
            return ObjectName(name.to_owned());
        }
        let digest = Sha256::digest(name.as_bytes());
        let suffix = format!("~{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3]);
        let keep = boundary(name, NAME_BYTES - suffix.len());
        ObjectName(format!("{}{suffix}", &name[..keep]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_text_is_kept() {
        assert_eq!(Bounded::<16>::new("uplink a is down").as_str(), "uplink a is down");
    }

    fn check<const N: usize>(text: &str) {
        let s = Bounded::<N>::new(text);
        assert!(s.0.len() <= N, "{s:?} over {N} bytes");
        if text.len() <= N {
            assert_eq!(s.0, text);
        } else {
            assert!(
                s.0.ends_with(CUT) && text.starts_with(s.0.trim_end_matches(CUT)),
                "{s:?}"
            );
        }
    }

    /// The bound in bytes, at a character boundary, with multibyte
    /// characters on both sides of it (§14.4).
    #[test]
    fn multibyte_text_is_cut_at_a_character_boundary() {
        // "é" is 2 bytes, "€" 3, "𝄞" 4: lengths around the bounds below.
        for text in [
            "é".repeat(5),
            "€".repeat(4),
            "𝄞".repeat(3),
            format!("a{}", "𝄞".repeat(2)),
        ] {
            check::<6>(&text);
            check::<7>(&text);
            check::<8>(&text);
            check::<9>(&text);
            check::<10>(&text);
            check::<11>(&text);
            check::<12>(&text);
            check::<13>(&text);
        }
        assert_eq!(Bounded::<8>::new("€€€€").as_str(), "€…");
        assert_eq!(Bounded::<9>::new("€€€€").as_str(), "€€…");
        assert_eq!(Bounded::<12>::new("€€€€").as_str(), "€€€€");
    }

    #[test]
    fn long_names_stay_distinct() {
        let a = format!("{}a", "x".repeat(200));
        let b = format!("{}b", "x".repeat(200));
        let (na, nb) = (ObjectName::new(&a), ObjectName::new(&b));
        assert_ne!(na, nb);
        assert!(na.as_str().len() <= NAME_BYTES && nb.as_str().len() <= NAME_BYTES);
        assert_eq!(ObjectName::new("wan1").as_str(), "wan1");
        let multibyte = "€".repeat(60);
        assert!(ObjectName::new(&multibyte).as_str().len() <= NAME_BYTES);
    }
}
