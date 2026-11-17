//! PolyWAN 2.0: a multi-uplink policy routing daemon for Linux
//! routers. The behaviour is specified in SPEC.md; requirement identifiers
//! (for example FR-ROUTE-3) in comments refer to it.
//!
//! This library is the implementation of the `polywan` binary, published
//! with it for `cargo install`; it is not a stable API, and a release may
//! change any of it. The binary's interfaces (configuration, command line,
//! HTTP API) are the compatible ones.

#![forbid(unsafe_code)]

pub mod api;
pub mod applied;
pub mod args;
pub mod batch;
pub mod bootstrap;
pub mod checks;
pub mod cleanup;
pub mod cli;
pub mod clock;
pub mod config;
pub mod daemon;
pub mod damp;
pub mod detect;
pub mod discover;
pub mod doc;
pub mod duration;
pub mod endpoints;
pub mod events;
pub mod exceptions;
pub mod external;
pub mod flows;
pub mod forwarding;
#[doc(hidden)]
pub mod fuzzing;
pub mod groups;
pub mod health;
pub mod heartbeat;
pub mod hold;
pub mod hooks;
pub mod identify;
pub mod identity;
pub mod inbox;
pub mod incident;
pub mod interfaces;
pub mod localnet;
pub mod mail;
pub mod managers;
pub mod metrics;
pub mod model;
pub mod netlink;
pub mod nft;
pub mod nftctl;
pub mod nftscan;
pub mod notifytest;
pub mod observer;
pub mod offload;
pub mod outage;
pub mod overlay;
pub mod plan;
pub mod portal;
pub mod probe;
pub mod quality;
pub mod ra;
pub mod reconcile;
pub mod record;
pub mod recovery;
pub mod report;
pub mod runrecord;
pub mod schedule;
pub mod sdnotify;
pub mod select;
pub mod sockets;
pub mod state;
pub mod status;
pub mod status_text;
pub mod subprocess;
pub mod sysctl;
pub mod system;
pub mod tailscale;
pub mod test_hooks;
pub mod vpn;
pub mod worker;
