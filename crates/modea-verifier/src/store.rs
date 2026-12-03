//! SQLite persistence: issued requests (challenges) and tier grants.

use crate::config::TierConfig;
use crate::error::VerifyError;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::sync::Mutex;
use zk_pof_modea_core::mode_a::ProofRequest;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS requests (
    challenge         TEXT PRIMARY KEY,
    account           TEXT NOT NULL,
    statement_version INTEGER NOT NULL,
    request_json      TEXT NOT NULL,
    issued_at         INTEGER NOT NULL,
    used_at           INTEGER
);
CREATE TABLE IF NOT EXISTS grants (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account    TEXT NOT NULL,
    action     TEXT NOT NULL,
    policy_id  TEXT NOT NULL,
    epoch      INTEGER NOT NULL,
    challenge  TEXT NOT NULL UNIQUE REFERENCES requests(challenge),
    granted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_account ON grants(account);
CREATE TABLE IF NOT EXISTS attempts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge TEXT NOT NULL,
    account   TEXT NOT NULL,
    outcome   TEXT NOT NULL,
    at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS attempts_challenge ON attempts(challenge);
CREATE TABLE IF NOT EXISTS turned_away (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    account TEXT NOT NULL,
    action  TEXT NOT NULL,
    reason  TEXT NOT NULL,
    at      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requirements (
    action     TEXT PRIMARY KEY,
    label      TEXT NOT NULL,
    tier_json  TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
";

/// Outcome recorded for a submission that was granted.
pub const OUTCOME_GRANTED: &str = "granted";

/// A requirement (tier) created by staff at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRequirement {
    pub tier: TierConfig,
    pub label: String,
    pub created_at: u64,
}

/// One proof submission, as kept for the staff log. Deliberately holds no
/// proof bytes and no public inputs: only which challenge, which account
/// reference, what the outcome was and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// `granted`, or a [`VerifyError::code`].
    pub outcome: String,
    pub at: u64,
}

/// A customer who asked for a request and was refused one, so no challenge
/// exists to hang the outcome on. Kept for the staff log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnedAway {
    /// Hex of the 32-byte account field.
    pub account: String,
    pub action: String,
    /// A [`VerifyError::code`].
    pub reason: String,
    pub at: u64,
}

/// An issued request with what happened to it, for the staff log.
#[derive(Debug, Clone)]
pub struct CheckRow {
    /// Hex of the 32-byte account field the challenge was issued to.
    pub account: String,
    pub request: ProofRequest,
    pub issued_at: u64,
    pub grant: Option<Grant>,
    pub attempts: u32,
    pub last_outcome: Option<String>,
    pub last_attempt_at: Option<u64>,
}

const CHECK_SELECT: &str = "
SELECT r.account, r.request_json, r.issued_at,
       g.id, g.action, g.policy_id, g.epoch, g.granted_at, g.expires_at,
       (SELECT COUNT(*) FROM attempts a WHERE a.challenge = r.challenge),
       (SELECT a.outcome FROM attempts a WHERE a.challenge = r.challenge ORDER BY a.id DESC LIMIT 1),
       (SELECT a.at FROM attempts a WHERE a.challenge = r.challenge ORDER BY a.id DESC LIMIT 1)
FROM requests r LEFT JOIN grants g ON g.challenge = r.challenge
";

/// A request as stored at issuance.
#[derive(Debug, Clone)]
pub struct StoredRequest {
    /// Account the challenge was issued to (hex of the 32-byte account field).
    pub account: String,
    pub statement_version: u32,
    pub request: ProofRequest,
    pub used: bool,
}

/// A recorded tier grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: i64,
    pub action: String,
    pub policy_id: [u8; 32],
    pub epoch: u64,
    pub granted_at: u64,
    pub expires_at: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

impl Store {
    pub fn open(path: &std::path::Path) -> Result<Self, VerifyError> {
        Self::init(Connection::open(path).map_err(VerifyError::internal)?)
    }

    pub fn open_in_memory() -> Result<Self, VerifyError> {
        Self::init(Connection::open_in_memory().map_err(VerifyError::internal)?)
    }

    fn init(conn: Connection) -> Result<Self, VerifyError> {
        conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(VerifyError::internal)?;
        conn.execute_batch(SCHEMA).map_err(VerifyError::internal)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub fn insert_request(&self, req: &ProofRequest, statement_version: u32, now: u64) -> Result<(), VerifyError> {
        let json = serde_json::to_string(req).map_err(VerifyError::internal)?;
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO requests (challenge, account, statement_version, request_json, issued_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![h(&req.challenge), h(&req.account), statement_version, json, now as i64],
            )
            .map_err(VerifyError::internal)?;
        Ok(())
    }

    pub fn request(&self, challenge: &[u8; 32]) -> Result<Option<StoredRequest>, VerifyError> {
        let row: Option<(String, u32, String, Option<i64>)> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT account, statement_version, request_json, used_at FROM requests WHERE challenge = ?1",
                params![h(challenge)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(VerifyError::internal)?;
        row.map(|(account, statement_version, json, used_at)| {
            let request: ProofRequest = serde_json::from_str(&json).map_err(VerifyError::internal)?;
            Ok(StoredRequest { account, statement_version, request, used: used_at.is_some() })
        })
        .transpose()
    }

    /// Consume the challenge and record the grant in ONE transaction.
    ///
    /// The challenge is consumed by a conditional update (`used_at IS NULL`,
    /// same account); only if exactly one row changed is the grant inserted.
    /// Of any number of concurrent callers exactly one commits; the rest get
    /// [`VerifyError::ChallengeUsed`] and nothing is written for them.
    pub fn consume_and_grant(
        &self,
        challenge: &[u8; 32],
        account: &[u8; 32],
        action: &str,
        policy_id: &[u8; 32],
        epoch: u64,
        now: u64,
        grant_ttl_secs: u64,
    ) -> Result<Grant, VerifyError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(VerifyError::internal)?;
        let changed = tx
            .execute(
                "UPDATE requests SET used_at = ?1 WHERE challenge = ?2 AND account = ?3 AND used_at IS NULL",
                params![now as i64, h(challenge), h(account)],
            )
            .map_err(VerifyError::internal)?;
        if changed != 1 {
            // Dropping `tx` rolls back.
            return Err(VerifyError::ChallengeUsed);
        }
        let expires_at = now.saturating_add(grant_ttl_secs);
        tx.execute(
            "INSERT INTO grants (account, action, policy_id, epoch, challenge, granted_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![h(account), action, h(policy_id), epoch as i64, h(challenge), now as i64, expires_at as i64],
        )
        .map_err(VerifyError::internal)?;
        let id = tx.last_insert_rowid();
        tx.commit().map_err(VerifyError::internal)?;
        Ok(Grant { id, action: action.to_string(), policy_id: *policy_id, epoch, granted_at: now, expires_at })
    }

    /// All grants of an account, oldest first. Expired grants are kept.
    pub fn grants(&self, account: &[u8; 32]) -> Result<Vec<Grant>, VerifyError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, action, policy_id, epoch, granted_at, expires_at FROM grants
                 WHERE account = ?1 ORDER BY id",
            )
            .map_err(VerifyError::internal)?;
        let rows = stmt
            .query_map(params![h(account)], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .map_err(VerifyError::internal)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, action, policy, epoch, granted_at, expires_at) = row.map_err(VerifyError::internal)?;
            let policy_id: [u8; 32] = hex::decode(policy)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| VerifyError::Internal("corrupt grant row".into()))?;
            out.push(Grant {
                id,
                action,
                policy_id,
                epoch: epoch as u64,
                granted_at: granted_at as u64,
                expires_at: expires_at as u64,
            });
        }
        Ok(out)
    }

    /// Record one submission for the staff log. Never stores proof bytes.
    pub fn record_attempt(&self, challenge: &[u8; 32], account: &[u8; 32], outcome: &str, now: u64) -> Result<(), VerifyError> {
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO attempts (challenge, account, outcome, at) VALUES (?1, ?2, ?3, ?4)",
                params![h(challenge), h(account), outcome, now as i64],
            )
            .map_err(VerifyError::internal)?;
        Ok(())
    }

    /// Record that no request could be issued for a requirement.
    pub fn record_turned_away(&self, account: &[u8; 32], action: &str, reason: &str, now: u64) -> Result<(), VerifyError> {
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO turned_away (account, action, reason, at) VALUES (?1, ?2, ?3, ?4)",
                params![h(account), action, reason, now as i64],
            )
            .map_err(VerifyError::internal)?;
        Ok(())
    }

    /// Customers refused a request, newest first.
    pub fn turned_away(&self, limit: u32) -> Result<Vec<TurnedAway>, VerifyError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT account, action, reason, at FROM turned_away ORDER BY id DESC LIMIT ?1")
            .map_err(VerifyError::internal)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(TurnedAway { account: r.get(0)?, action: r.get(1)?, reason: r.get(2)?, at: r.get::<_, i64>(3)? as u64 })
            })
            .map_err(VerifyError::internal)?;
        rows.collect::<Result<_, _>>().map_err(VerifyError::internal)
    }

    /// Submissions against one challenge, oldest first.
    pub fn attempts(&self, challenge: &[u8; 32]) -> Result<Vec<Attempt>, VerifyError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT outcome, at FROM attempts WHERE challenge = ?1 ORDER BY id")
            .map_err(VerifyError::internal)?;
        let rows = stmt
            .query_map(params![h(challenge)], |r| Ok(Attempt { outcome: r.get(0)?, at: r.get::<_, i64>(1)? as u64 }))
            .map_err(VerifyError::internal)?;
        rows.collect::<Result<_, _>>().map_err(VerifyError::internal)
    }

    fn check_rows(&self, tail: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<CheckRow>, VerifyError> {
        type Raw = (String, String, i64, Option<i64>, Option<String>, Option<String>, Option<i64>, Option<i64>, Option<i64>, i64, Option<String>, Option<i64>);
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(&format!("{CHECK_SELECT} {tail}")).map_err(VerifyError::internal)?;
        let rows = stmt
            .query_map(args, |r| -> rusqlite::Result<Raw> {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?,
                ))
            })
            .map_err(VerifyError::internal)?;
        let corrupt = || VerifyError::Internal("corrupt check row".into());
        let mut out = Vec::new();
        for row in rows {
            let (account, json, issued_at, gid, gaction, gpolicy, gepoch, granted_at, expires_at, attempts, last_outcome, last_at) =
                row.map_err(VerifyError::internal)?;
            let request: ProofRequest = serde_json::from_str(&json).map_err(VerifyError::internal)?;
            let grant = match (gid, gaction, gpolicy, gepoch, granted_at, expires_at) {
                (Some(id), Some(action), Some(policy), Some(epoch), Some(granted_at), Some(expires_at)) => Some(Grant {
                    id,
                    action,
                    policy_id: hex::decode(policy).ok().and_then(|b| b.try_into().ok()).ok_or_else(corrupt)?,
                    epoch: epoch as u64,
                    granted_at: granted_at as u64,
                    expires_at: expires_at as u64,
                }),
                _ => None,
            };
            out.push(CheckRow {
                account,
                request,
                issued_at: issued_at as u64,
                grant,
                attempts: attempts as u32,
                last_outcome,
                last_attempt_at: last_at.map(|v| v as u64),
            });
        }
        Ok(out)
    }

    /// Issued requests with their outcome, newest first.
    pub fn checks(&self, limit: u32) -> Result<Vec<CheckRow>, VerifyError> {
        self.check_rows("ORDER BY r.issued_at DESC, r.rowid DESC LIMIT ?1", &[&(limit as i64)])
    }

    pub fn check(&self, challenge: &[u8; 32]) -> Result<Option<CheckRow>, VerifyError> {
        Ok(self.check_rows("WHERE r.challenge = ?1", &[&h(challenge)])?.pop())
    }

    /// Requirements created by staff, oldest first.
    pub fn requirements(&self) -> Result<Vec<StoredRequirement>, VerifyError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT label, tier_json, created_at FROM requirements ORDER BY created_at, action")
            .map_err(VerifyError::internal)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))
            .map_err(VerifyError::internal)?;
        let mut out = Vec::new();
        for row in rows {
            let (label, json, created_at) = row.map_err(VerifyError::internal)?;
            let tier: TierConfig = serde_json::from_str(&json).map_err(VerifyError::internal)?;
            out.push(StoredRequirement { tier, label, created_at: created_at as u64 });
        }
        Ok(out)
    }

    /// Returns false, writing nothing, if a requirement with this action exists.
    pub fn insert_requirement(&self, req: &StoredRequirement) -> Result<bool, VerifyError> {
        let json = serde_json::to_string(&req.tier).map_err(VerifyError::internal)?;
        let n = self
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO requirements (action, label, tier_json, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![req.tier.action, req.label, json, req.created_at as i64],
            )
            .map_err(VerifyError::internal)?;
        Ok(n == 1)
    }

    pub fn delete_requirement(&self, action: &str) -> Result<bool, VerifyError> {
        let n = self
            .conn
            .lock()
            .unwrap()
            .execute("DELETE FROM requirements WHERE action = ?1", params![action])
            .map_err(VerifyError::internal)?;
        Ok(n == 1)
    }
}
