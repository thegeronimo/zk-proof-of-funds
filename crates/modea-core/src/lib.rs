//! Mode A shared definitions: the reference statement and request
//! ([`mode_a`]) and the compact binary set snapshot ([`snapshot`]).
//!
//! These live outside `zk-pof-common` on purpose. The SP1 guest programs
//! compile `zk-pof-common`, and an SP1 verification key commits to the exact
//! guest binary, so nothing for the Noir path is added there. The set
//! contents, leaf hash and Merkle rules are used from `zk-pof-common`
//! unchanged.

pub mod mode_a;
pub mod signed_log;
pub mod snapshot;
