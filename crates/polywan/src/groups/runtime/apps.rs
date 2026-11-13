//! The groups task's `application` attachments (FR-GRP-4, design note 16
//! D4).

use super::*;

impl<K: Kernel> Task<K> {
    /// The units the tree found or saw created (D2), each a path below a
    /// watched slice of the uid's manager.
    pub(super) async fn found_units(&mut self, units: Vec<(u32, String)>) {
        let _ = units;
    }
}
