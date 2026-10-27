//! Operations on conntrack entries (design note 10): the label clear of
//! `forget uplink` (FR-MARK-4). They run in the conntrack lane, or in the
//! command line for an offline `forget`, over [`crate::netlink::conntrack`],
//! and stop between batches when their job is cancelled.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::netlink::conntrack::{Batch, Dump, ENOENT, ENOSPC, Entry, Filter, Mutator};

/// The kernel's conntrack hash size: an enumeration is complete only when
/// it did not change meanwhile (PK10-D1).
const BUCKETS: &str = "/proc/sys/net/netfilter/nf_conntrack_buckets";

/// A job's cancellation, set by the State, read by the lane before each
/// batch (PK10-D7): a batch already sent completes.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// What a clear did: the entries whose bit it cleared, and why it is
/// incomplete when it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleared {
    pub cleared: u64,
    /// `None` when the clear completed: every entry carrying the bit was
    /// enumerated and cleared, or is gone.
    pub incomplete: Option<String>,
}

/// The hash size, `None` without conntrack in the kernel (no entry can
/// exist).
fn buckets() -> Result<Option<String>, String> {
    match std::fs::read_to_string(BUCKETS) {
        Ok(s) => Ok(Some(s.trim().to_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{BUCKETS}: {e}")),
    }
}

/// Why rules still write `bit`, from the whole ruleset (PK10-D16).
fn writers(ruleset: &serde_json::Value, bit: u8) -> Option<String> {
    let w = crate::nftscan::bit_writers(ruleset, bit);
    if !w.chains.is_empty() {
        return Some(format!(
            "rules in {} still set its label bit {bit}; the uplink's rules are removed when a configuration without it is applied (reload, or start PolyWAN), and other software must not write PolyWAN's bits",
            w.chains.join(", ")
        ));
    }
    if !w.unresolved.is_empty() {
        return Some(format!(
            "rules in {} write conntrack labels that PolyWAN cannot read as bit numbers, so it cannot tell whether they set bit {bit}",
            w.unresolved.join(", ")
        ));
    }
    None
}

/// Clears label bit `bit` (64 + the uplink's id) on every entry carrying
/// it (FR-MARK-4): only when no rule of the ruleset can set it, over one
/// complete enumeration of every entry, with masked updates; an entry gone
/// or without labels meanwhile is done.
pub async fn clear(bit: u8, nft: &Path, cancel: &Cancel) -> Cleared {
    let mut out = Cleared::default();
    if let Err(why) = clear_into(bit, nft, cancel, &mut out).await {
        out.incomplete = Some(why);
    }
    out
}

async fn clear_into(bit: u8, nft: &Path, cancel: &Cancel, out: &mut Cleared) -> Result<(), String> {
    let ruleset = crate::nftctl::ruleset(nft)
        .await
        .map_err(|e| format!("the ruleset could not be listed: {e}"))?;
    if let Some(why) = writers(&ruleset, bit) {
        return Err(why);
    }
    let Some(before) = buckets()? else {
        return Ok(());
    };
    let mut m = Mutator::new().map_err(|e| format!("conntrack: {e}"))?;
    let mut dump = Dump::start(Filter::All).map_err(|e| format!("conntrack dump: {e}"))?;
    let mut failed = 0u64;
    let mut unknown = 0u64;
    while let Some(entries) = dump.next().await.map_err(|e| format!("conntrack dump: {e}"))? {
        let carrying: Vec<&Entry> = entries
            .iter()
            .filter(|e| e.labels.is_some_and(|l| l.has(bit)))
            .collect();
        for chunk in carrying.chunks(m.batch()) {
            if cancel.cancelled() {
                return Err("cancelled".into());
            }
            let batch: Batch = m.clear_bit(chunk, bit).await.map_err(|e| format!("conntrack: {e}"))?;
            for o in &batch.outcomes {
                match o {
                    Some(Ok(())) => out.cleared += 1,
                    Some(Err(e)) if e.errno == ENOENT || e.errno == ENOSPC => {}
                    Some(Err(e)) => {
                        failed += 1;
                        tracing::warn!("clearing label bit {bit}: {e}");
                    }
                    None => unknown += 1,
                }
            }
            if let Some(e) = batch.error {
                return Err(format!("conntrack: {e} ({unknown} updates unacknowledged)"));
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} entries could not be updated"));
    }
    if buckets()?.as_ref() != Some(&before) {
        return Err("the conntrack table was resized during the clear".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writers_keep_the_clear_from_starting() {
        let ruleset = |expr: &str| -> serde_json::Value {
            serde_json::from_str(&format!(
                r#"{{"nftables":[{{"rule":{{"family":"inet","table":"polywan","chain":"pre","expr":{expr}}}}}]}}"#
            ))
            .unwrap()
        };
        let own = ruleset(r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":65}}]"#);
        assert!(writers(&own, 65).unwrap().contains("inet polywan pre"));
        assert_eq!(writers(&own, 66), None);
        let named = ruleset(r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":"vpn"}}]"#);
        assert!(writers(&named, 66).unwrap().contains("cannot tell"));
    }

    #[test]
    fn a_cancel_is_seen_by_every_copy() {
        let c = Cancel::default();
        let lane = c.clone();
        assert!(!lane.cancelled());
        c.cancel();
        assert!(lane.cancelled());
    }
}
