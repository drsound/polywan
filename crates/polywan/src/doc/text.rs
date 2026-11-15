//! Strings with byte bounds (SPEC.md FR-API-6, §14.4): JSON Schema's
//! `maxLength` counts characters, so the bound is annotated in the schema
//! as `x-polywan-max-bytes` and enforced here, cutting at a UTF-8 character
//! boundary with an indication.

use std::fmt;

use serde::Serialize;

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
pub(crate) fn boundary(s: &str, mut at: usize) -> usize {
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// An object's name (FR-API-7): the full name, which identifies the
/// object (equality, order, damping), and its published form, bounded in
/// bytes: a name longer than the bound keeps its start and gains `~` and
/// the first 8 hexadecimal digits of the SHA-256 of the whole name, so
/// that two names cut alike stay distinct.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("x-polywan-max-bytes" = NAME_BYTES)))]
pub struct ObjectName(String);

/// The bound of a published object name, in bytes.
pub const NAME_BYTES: usize = 128;

impl ObjectName {
    pub fn new(name: &str) -> ObjectName {
        ObjectName(name.to_owned())
    }

    /// The full name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name as documents publish it.
    pub fn published(&self) -> std::borrow::Cow<'_, str> {
        let name = &self.0;
        if name.len() <= NAME_BYTES {
            return name.into();
        }
        let suffix = format!("~{}", &crate::config::digest(name.as_bytes())[..8]);
        let keep = boundary(name, NAME_BYTES - suffix.len());
        format!("{}{suffix}", &name[..keep]).into()
    }
}

impl Serialize for ObjectName {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.published())
    }
}

/// A list whose length depends on the running system (FR-API-6): at most
/// `N` entries, in the order given (the producer puts degraded findings
/// first), and the number of entries left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "{T}List{N}"))]
pub struct BoundedList<T, const N: usize> {
    #[cfg_attr(feature = "schema", schemars(extend("maxItems" = N)))]
    entries: Vec<T>,
    omitted: usize,
}

impl<T, const N: usize> BoundedList<T, N> {
    pub fn entries(&self) -> &[T] {
        &self.entries
    }

    pub fn omitted(&self) -> usize {
        self.omitted
    }

    /// The entries shown and those left out.
    pub fn total(&self) -> usize {
        self.entries.len() + self.omitted
    }

    /// The first `N` of `entries`, with `omitted` more already left out
    /// (a list kept bounded, whose evicted entries are only counted).
    pub fn with_omitted(entries: Vec<T>, omitted: usize) -> BoundedList<T, N> {
        let mut list: BoundedList<T, N> = entries.into_iter().collect();
        list.omitted += omitted;
        list
    }
}

/// The entries shown.
impl<T, const N: usize> std::ops::Deref for BoundedList<T, N> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.entries
    }
}

impl<T, const N: usize> Default for BoundedList<T, N> {
    fn default() -> BoundedList<T, N> {
        BoundedList {
            entries: Vec::new(),
            omitted: 0,
        }
    }
}

impl<T, const N: usize> FromIterator<T> for BoundedList<T, N> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> BoundedList<T, N> {
        let mut items = items.into_iter();
        let entries: Vec<T> = items.by_ref().take(N).collect();
        // An exact size counts the rest without building it (a mapped
        // list past the bound: its closure would run for each entry).
        let omitted = match items.size_hint() {
            (low, Some(high)) if low == high => low,
            _ => items.count(),
        };
        BoundedList { entries, omitted }
    }
}

impl fmt::Display for ObjectName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.published())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_text_is_kept() {
        assert_eq!(Bounded::<16>::new("uplink a is down").as_str(), "uplink a is down");
    }

    /// Serialised, decoded, and measured in bytes (§14.4).
    fn check<const N: usize>(text: &str) {
        let s = Bounded::<N>::new(text);
        let decoded: String = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(decoded, s.0);
        assert!(decoded.len() <= N, "{s:?} over {N} bytes");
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
        // The identity is the full name; the published names differ too.
        assert_ne!(na, nb);
        assert_eq!(na.as_str(), a);
        let published =
            |n: &ObjectName| -> String { serde_json::from_str(&serde_json::to_string(n).unwrap()).unwrap() };
        let (pa, pb) = (published(&na), published(&nb));
        assert_ne!(pa, pb);
        assert!(pa.len() <= NAME_BYTES && pb.len() <= NAME_BYTES);
        assert_eq!(published(&ObjectName::new("wan1")), "wan1");
        let multibyte = "€".repeat(60);
        assert!(published(&ObjectName::new(&multibyte)).len() <= NAME_BYTES);
    }

    #[test]
    fn bounded_lists_count_what_they_leave_out() {
        let l: BoundedList<u32, 3> = (1..=5).collect();
        assert_eq!((l.entries(), l.omitted()), (&[1, 2, 3][..], 2));
        assert_eq!(
            serde_json::to_value(&l).unwrap(),
            serde_json::json!({"entries": [1, 2, 3], "omitted": 2})
        );
        let short: BoundedList<u32, 3> = [7].into_iter().collect();
        assert_eq!((short.entries(), short.omitted()), (&[7][..], 0));
        // An exact-size source past the bound is counted, not built; one
        // without an exact size is counted by iterating.
        let built = std::cell::Cell::new(0);
        let mapped: BoundedList<u32, 3> = (1..=100u32).inspect(|_| built.set(built.get() + 1)).collect();
        assert_eq!((mapped.omitted(), built.get()), (97, 3));
        let filtered: BoundedList<u32, 3> = (1..=100u32).filter(|x| x % 2 == 0).collect();
        assert_eq!((filtered.entries(), filtered.omitted()), (&[2, 4, 6][..], 47));
    }
}
