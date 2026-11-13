//! Groups for local policies (SPEC.md §12.5, design note 14): the group
//! programs ([`program`]), the control groups they attach to ([`cgroup`]),
//! the pins that keep their links ([`pins`]), the availability test
//! ([`avail`]) and the TCX programs that the offload's traffic-control
//! reading cannot see ([`tcx`]).

pub mod applications;
pub mod apps;
pub mod avail;
pub mod cgroup;
pub mod check;
pub mod effective;
pub mod generator;
pub mod handshake;
pub mod launch;
pub mod manager;
pub mod online;
pub mod pins;
pub mod program;
pub mod report;
pub mod request;
pub mod runtime;
pub mod tcx;
