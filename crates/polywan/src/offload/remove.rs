//! FR-OFL-9's prepared removal (design note 11 D10): the nftables script
//! that PolyWAN writes at startup in its runtime directory, which `polywan
//! remove-offload` applies after any exit of the daemon (the unit's
//! `ExecStopPost=`), and which a start applies to what a previous run left
//! before any other mutation (IMPL-7).
//!
//! The script names the offload objects by their fixed names only
//! ([`nft::offload_removal`]), so that it is valid whatever the
//! configuration and the interfaces become. Before it is applied it is read
//! once, as a trusted file (root's, not writable by others, bounded, never
//! through a symbolic link), and every line is checked against a closed
//! grammar: comments, and the statements of the fixed list, which an
//! earlier release of this major version also wrote. The bytes checked are
//! the bytes applied. A script that is missing or does not pass is
//! replaced by this binary's own statements.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::{nft, nftctl, state};

/// The prepared script's name in the runtime directory.
pub const SCRIPT: &str = "offload-remove.nft";

/// The largest script read.
const BOUND: u64 = 4096;

/// The comment that names the `nft` binary the daemon used
/// (`firewall.nft_path`), which `remove-offload` uses again once trusted.
const NFT_PATH: &str = "# nft_path ";

/// The `nft` binary when the script names none that is trusted: the
/// default of `firewall.nft_path`.
pub const DEFAULT_NFT: &str = "/usr/sbin/nft";

/// The script for a daemon whose `nft` is `nft_path`.
pub fn script(nft_path: &Path) -> String {
    format!(
        "# PolyWAN: the removal of the offload objects (FR-OFL-9), applied by `polywan remove-offload`\n{NFT_PATH}{}\n{}",
        nft_path.display(),
        nft::offload_removal()
    )
}

/// A script that passed the grammar: its bytes, and the `nft` it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub text: String,
    pub nft_path: Option<PathBuf>,
}

/// Checks a script against the closed grammar: empty lines, comments, one
/// `nft_path` comment with an absolute path, and at least one statement,
/// each one of the fixed list.
pub fn parse(bytes: &[u8]) -> Result<Prepared, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
    let allowed: Vec<String> = nft::offload_removal().lines().map(str::to_owned).collect();
    let mut nft_path = None;
    let mut statements = 0;
    for (n, line) in text.lines().enumerate() {
        if let Some(path) = line.strip_prefix(NFT_PATH) {
            let path = PathBuf::from(path);
            if nft_path.is_some() || !path.is_absolute() {
                return Err(format!("line {}: a second or relative nft_path", n + 1));
            }
            nft_path = Some(path);
        } else if line.is_empty() || line.starts_with('#') {
        } else if allowed.iter().any(|a| a == line) {
            statements += 1;
        } else {
            return Err(format!("line {}: not a statement of the removal: {line:?}", n + 1));
        }
    }
    if statements == 0 {
        return Err("no statement".to_owned());
    }
    Ok(Prepared {
        text: text.to_owned(),
        nft_path,
    })
}

/// The prepared script in `runtime_dir`: `Ok(None)` when there is none, an
/// error when it is not trusted or does not pass the grammar.
pub fn read(runtime_dir: &Path) -> Result<Option<Prepared>, String> {
    let path = runtime_dir.join(SCRIPT);
    match state::file::read_bounded(&path, BOUND) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => parse(&bytes).map(Some).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) => Err(e.to_string()),
    }
}

/// Writes the script for `nft_path` in `runtime_dir`, atomically and with
/// mode 0600.
pub fn write(runtime_dir: &Path, nft_path: &Path) -> Result<(), String> {
    state::write_atomic(&runtime_dir.join(SCRIPT), script(nft_path).as_bytes()).map_err(|e| e.to_string())
}

/// Whether a JSON listing of the flowtables shows PolyWAN's.
pub fn listed(flowtables: &Value) -> bool {
    flowtables
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("flowtable"))
        .any(|f| {
            f.get("family").and_then(Value::as_str) == Some("inet")
                && f.get("table").and_then(Value::as_str) == Some(nft::TABLE)
                && f.get("name").and_then(Value::as_str) == Some(nft::FLOWTABLE)
        })
}

/// What a removal did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removed {
    /// The flowtable was absent: nothing applied.
    Nothing,
    /// The removal was applied.
    Applied,
}

/// Applies `text` (the prepared script's checked bytes, or this binary's
/// statements) with `nft`, unless the listing of the flowtables proves
/// PolyWAN's absent. A failed application is a failure unless a listing
/// then proves the flowtable absent (removed meanwhile).
pub async fn apply(nft: &Path, text: &str) -> Result<Removed, String> {
    if nftctl::flowtables(nft).await.is_ok_and(|v| !listed(&v)) {
        return Ok(Removed::Nothing);
    }
    match nftctl::apply(nft, text).await {
        Ok(()) => Ok(Removed::Applied),
        Err(e) => match nftctl::flowtables(nft).await {
            Ok(v) if !listed(&v) => Ok(Removed::Nothing),
            _ => Err(e),
        },
    }
}

/// `polywan remove-offload` (FR-OFL-9, design note 11 D10), run by the
/// unit's `ExecStopPost=` after any exit of the daemon, SIGKILL included:
/// with the instance lock (a live instance holding it owns its objects:
/// nothing to do), the prepared script when it is trusted and passes the
/// grammar, else this binary's statements, applied with the `nft` the
/// script names when trusted, else [`DEFAULT_NFT`]. Nothing is applied when
/// the flowtable is absent. Fails when the removal fails.
pub async fn command(lock: &Path) -> anyhow::Result<()> {
    use tracing::{info, warn};
    if !nix::unistd::geteuid().is_root() {
        anyhow::bail!("remove-offload must run as root");
    }
    let _lock = match state::InstanceLock::acquire(lock) {
        Ok(l) => Some(l),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            info!("{e}: that instance owns its offload objects; nothing removed");
            return Ok(());
        }
        // A lock that cannot be taken never prevents the removal, the safe
        // direction: no instance runs without it.
        Err(e) => {
            warn!("instance lock {}: {e}; removing anyway", lock.display());
            None
        }
    };
    let prepared = match read(state::runtime_dir(lock)) {
        Ok(p) => p,
        Err(e) => {
            warn!("{e}: the removal of this release is used instead");
            None
        }
    };
    let trusted = |p: &Path| !crate::checks::executable(p, "nft").has_errors();
    let nft = match prepared.as_ref().and_then(|p| p.nft_path.clone()) {
        Some(p) if trusted(&p) => p,
        Some(p) => {
            warn!("{}: not trusted (FR-CFG-5); {DEFAULT_NFT} is used instead", p.display());
            PathBuf::from(DEFAULT_NFT)
        }
        None => PathBuf::from(DEFAULT_NFT),
    };
    if !trusted(&nft) {
        anyhow::bail!("{}: not a trusted executable (FR-CFG-5)", nft.display());
    }
    let text = prepared.map_or_else(nft::offload_removal, |p| p.text);
    let removed = apply(&nft, &text).await;
    // IMPL-5: the run record's completion (package 13) goes here, holding
    // the lock; its failure never prevents the removal.
    match removed {
        Ok(Removed::Nothing) => info!("no offload objects to remove"),
        Ok(Removed::Applied) => info!("offload objects removed"),
        Err(e) => anyhow::bail!("removing the offload objects: {e}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The script a daemon writes passes the grammar, and names its `nft`.
    #[test]
    fn the_written_script_passes() {
        let s = script(Path::new("/opt/nft/sbin/nft"));
        let p = parse(s.as_bytes()).unwrap();
        assert_eq!(p.text, s);
        assert_eq!(p.nft_path.as_deref(), Some(Path::new("/opt/nft/sbin/nft")));
        assert!(s.ends_with(&nft::offload_removal()));
        // A subset of the statements, without the path: an earlier form.
        let p = parse(b"delete flowtable inet polywan ofl_ft\n").unwrap();
        assert_eq!(p.nft_path, None);
    }

    /// Anything else is refused: other statements, other tables or
    /// objects, includes, a second or relative path, no statement.
    #[test]
    fn the_grammar_is_closed() {
        for bad in [
            "flush ruleset\n",
            "delete table inet polywan\n",
            "flush chain inet polywan forward\n",
            "delete flowtable inet other ofl_ft\n",
            "include \"/etc/nftables.conf\"\n",
            "delete flowtable inet polywan ofl_ft; flush ruleset\n",
            " delete flowtable inet polywan ofl_ft\n",
            "# nft_path nft\ndelete flowtable inet polywan ofl_ft\n",
            "# nft_path /a\n# nft_path /b\ndelete flowtable inet polywan ofl_ft\n",
            "# only comments\n",
            "",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(parse(&[0xff, b'\n']).is_err());
    }

    #[test]
    fn the_listing_tells_polywans_flowtable() {
        let v = |ft: &str| -> Value {
            serde_json::from_str(&format!(r#"{{"nftables":[{{"metainfo":{{}}}}{ft}]}}"#)).unwrap()
        };
        assert!(!listed(&v("")));
        assert!(listed(&v(
            r#",{"flowtable":{"family":"inet","table":"polywan","name":"ofl_ft","handle":3}}"#
        )));
        assert!(!listed(&v(
            r#",{"flowtable":{"family":"inet","table":"fw4","name":"ft","handle":3}}"#
        )));
        assert!(!listed(&v(
            r#",{"flowtable":{"family":"ip","table":"polywan","name":"ofl_ft","handle":3}}"#
        )));
    }
}
