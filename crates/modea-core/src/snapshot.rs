//! Compact binary solvent-set snapshot (`zkpof-solvent-set-snapshot-v2`).
//!
//! The JSON `/leaves` endpoint returns every address twice, hex-encoded, in
//! pages. A prover needs the whole set (asking for one address's path would
//! reveal the address), so the set is also served as one binary file:
//!
//! ```text
//! offset  size  field
//! 0       8     magic "ZKPOFSS2"
//! 8       32    policy_id
//! 40      8     epoch, big-endian
//! 48      32    root (as published on-chain)
//! 80      4     entry count, big-endian
//! 84      24*n  entries: address (20) || streak (4, big-endian),
//!               strictly ascending by address
//! ```
//!
//! That is the raw payload (24 bytes per entry) plus an 84-byte header.
//!
//! The header is a *claim*. [`Snapshot::root_and_path`] recomputes the root
//! from the entries in the same pass that builds the caller's Merkle path,
//! and a consumer must compare that computed root with the root it trusts
//! (the on-chain one, or the one in the request it is answering).

use zk_pof_common::solvent_set::{compute_solvent_leaf, SolventSet, EMPTY_SET_ROOT};
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 8] = b"ZKPOFSS2";
pub const HEADER_LEN: usize = 84;
pub const ENTRY_LEN: usize = 24;

/// Encode a canonical set as a snapshot.
pub fn encode(policy_id: &[u8; 32], epoch: u64, set: &SolventSet) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + ENTRY_LEN * set.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(policy_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&set.root());
    out.extend_from_slice(&(set.len() as u32).to_be_bytes());
    for e in set.entries() {
        out.extend_from_slice(&e.address);
        out.extend_from_slice(&e.streak.to_be_bytes());
    }
    out
}

/// A validated view over snapshot bytes. Borrows; nothing is copied.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot<'a> {
    pub policy_id: [u8; 32],
    pub epoch: u64,
    /// The root the file claims. Not trusted until recomputed.
    pub claimed_root: [u8; 32],
    entries: &'a [u8],
}

/// Result of the single pass over a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathResult {
    /// Root recomputed from the entries.
    pub root: [u8; 32],
    /// `(leaf_index, streak, siblings leaf-to-root)` if the address is a member.
    pub member: Option<(usize, u32, Vec<[u8; 32]>)>,
    /// How many entries have `streak >= min_streak`: the anonymity set a
    /// proof with that minimum actually hides in.
    pub eligible: usize,
}

impl<'a> Snapshot<'a> {
    /// Parse and validate structure: magic, exact length, strictly ascending
    /// addresses (which also rules out duplicates).
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        ensure!(bytes.len() >= HEADER_LEN, "snapshot shorter than its header");
        ensure!(&bytes[..8] == MAGIC, "not a zkpof solvent-set snapshot (bad magic)");
        let policy_id: [u8; 32] = bytes[8..40].try_into().unwrap();
        let epoch = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
        let claimed_root: [u8; 32] = bytes[48..80].try_into().unwrap();
        let count = u32::from_be_bytes(bytes[80..84].try_into().unwrap()) as usize;
        let entries = &bytes[HEADER_LEN..];
        ensure!(
            entries.len() == count * ENTRY_LEN,
            "snapshot declares {count} entries but carries {} bytes of them",
            entries.len()
        );
        for i in 1..count {
            ensure!(
                entries[(i - 1) * ENTRY_LEN..(i - 1) * ENTRY_LEN + 20]
                    < entries[i * ENTRY_LEN..i * ENTRY_LEN + 20],
                "snapshot entries are not strictly ascending at index {i}"
            );
        }
        Ok(Self { policy_id, epoch, claimed_root, entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len() / ENTRY_LEN
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `(address, streak)` of entry `i`.
    pub fn entry(&self, i: usize) -> ([u8; 20], u32) {
        let e = &self.entries[i * ENTRY_LEN..(i + 1) * ENTRY_LEN];
        (e[..20].try_into().unwrap(), u32::from_be_bytes(e[20..].try_into().unwrap()))
    }

    /// Binary search for an address. Local only: nothing leaves the process.
    pub fn index_of(&self, address: &[u8; 20]) -> Option<usize> {
        let (mut lo, mut hi) = (0usize, self.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.entry(mid).0.cmp(address) {
                std::cmp::Ordering::Equal => return Some(mid),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// One pass: hash every leaf, fold the tree once, and collect the
    /// sibling at each level for `address` on the way up. Same tree rules as
    /// `zk_pof_common::merkle` (SHA-256 pairs, last node duplicated on odd levels).
    pub fn root_and_path(&self, address: &[u8; 20], min_streak: u32) -> PathResult {
        let n = self.len();
        let target = self.index_of(address);
        let mut eligible = 0usize;
        let mut level: Vec<[u8; 32]> = Vec::with_capacity(n);
        for i in 0..n {
            let (addr, streak) = self.entry(i);
            if streak >= min_streak {
                eligible += 1;
            }
            level.push(compute_solvent_leaf(&addr, streak));
        }
        if n == 0 {
            return PathResult { root: EMPTY_SET_ROOT, member: None, eligible: 0 };
        }

        let mut siblings = Vec::new();
        let mut idx = target.unwrap_or(0);
        while level.len() > 1 {
            if target.is_some() {
                let sib = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
                // Odd level: the last node is its own sibling.
                siblings.push(level[sib.min(level.len() - 1)]);
            }
            let pairs = (level.len() + 1) / 2;
            for i in 0..pairs {
                let left = level[2 * i];
                let right = level[(2 * i + 1).min(level.len() - 1)];
                let mut h = Sha256::new();
                h.update(left);
                h.update(right);
                level[i] = h.finalize().into();
            }
            level.truncate(pairs);
            idx /= 2;
        }
        PathResult {
            root: level[0],
            member: target.map(|i| (i, self.entry(i).1, siblings)),
            eligible,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zk_pof_common::solvent_set::{verify_solvent_membership, SolventEntry};

    fn set(n: usize) -> SolventSet {
        SolventSet::from_entries(
            (0..n)
                .map(|i| {
                    let mut address = [0u8; 20];
                    address[..8].copy_from_slice(&(i as u64 * 7919 + 1).to_be_bytes());
                    address[19] = i as u8;
                    SolventEntry { address, streak: 1 + (i as u32 % 5) }
                })
                .collect(),
        )
    }

    #[test]
    fn round_trip_matches_reference_root_and_paths() {
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 100, 257] {
            let s = set(n);
            let bytes = encode(&[7; 32], 42, &s);
            assert_eq!(bytes.len(), HEADER_LEN + ENTRY_LEN * n);
            let snap = Snapshot::parse(&bytes).unwrap();
            assert_eq!((snap.policy_id, snap.epoch, snap.len()), ([7; 32], 42, n));
            assert_eq!(snap.claimed_root, s.root());
            for e in s.entries() {
                let r = snap.root_and_path(&e.address, 0);
                assert_eq!(r.root, s.root(), "n={n}");
                let (i, streak, sibs) = r.member.expect("member");
                let (ri, rs, rsibs) = s.path_for(&e.address).unwrap();
                assert_eq!((i, streak, &sibs), (ri, rs, &rsibs), "n={n}");
                assert!(verify_solvent_membership(&e.address, streak, i, &sibs, &r.root));
            }
        }
    }

    #[test]
    fn non_member_gets_root_but_no_path() {
        let s = set(10);
        let bytes = encode(&[0; 32], 1, &s);
        let r = Snapshot::parse(&bytes).unwrap().root_and_path(&[0xee; 20], 0);
        assert_eq!(r.root, s.root());
        assert!(r.member.is_none());
    }

    #[test]
    fn eligible_counts_entries_meeting_min_streak() {
        let s = set(10); // streaks 1..=5 twice
        let bytes = encode(&[0; 32], 1, &s);
        let snap = Snapshot::parse(&bytes).unwrap();
        let a = s.entries()[0].address;
        assert_eq!(snap.root_and_path(&a, 0).eligible, 10);
        assert_eq!(snap.root_and_path(&a, 4).eligible, 4);
        assert_eq!(snap.root_and_path(&a, 6).eligible, 0);
    }

    #[test]
    fn empty_set_uses_the_sentinel() {
        let bytes = encode(&[0; 32], 1, &SolventSet::new(vec![]));
        let snap = Snapshot::parse(&bytes).unwrap();
        assert!(snap.is_empty());
        let r = snap.root_and_path(&[1; 20], 0);
        assert_eq!(r.root, EMPTY_SET_ROOT);
        assert!(r.member.is_none());
    }

    #[test]
    fn rejects_malformed_files() {
        let s = set(4);
        let good = encode(&[0; 32], 1, &s);
        assert!(Snapshot::parse(&good[..50]).is_err(), "truncated header");
        assert!(Snapshot::parse(&good[..good.len() - 1]).is_err(), "truncated entries");
        let mut extra = good.clone();
        extra.push(0);
        assert!(Snapshot::parse(&extra).is_err(), "trailing bytes");
        let mut magic = good.clone();
        magic[0] ^= 1;
        assert!(Snapshot::parse(&magic).is_err(), "bad magic");
        // Swap two entries: no longer ascending.
        let mut unsorted = good.clone();
        let (a, b) = (HEADER_LEN, HEADER_LEN + ENTRY_LEN);
        let first: Vec<u8> = unsorted[a..b].to_vec();
        unsorted.copy_within(b..b + ENTRY_LEN, a);
        unsorted[b..b + ENTRY_LEN].copy_from_slice(&first);
        assert!(Snapshot::parse(&unsorted).is_err(), "unsorted");
        // Duplicate entry.
        let mut dup = good.clone();
        dup.copy_within(a..b, b);
        assert!(Snapshot::parse(&dup).is_err(), "duplicate");
    }

    #[test]
    fn a_lying_header_root_is_exposed_by_recomputation() {
        let s = set(8);
        let mut bytes = encode(&[0; 32], 1, &s);
        bytes[48] ^= 1;
        let snap = Snapshot::parse(&bytes).unwrap();
        let r = snap.root_and_path(&s.entries()[0].address, 0);
        assert_ne!(r.root, snap.claimed_root);
        assert_eq!(r.root, s.root());
    }
}
