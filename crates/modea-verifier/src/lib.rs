//! Relying-party ("bank") verifier for Mode A membership proofs.
//!
//! The service issues one-time EIP-712 proof requests to authenticated
//! customer accounts and verifies the zero-knowledge proofs that come back.
//! It never sees, stores or logs anything about the customer's wallet: the
//! only inputs are the request it issued itself and an opaque proof.
//!
//! Mode A has no nullifier: the same wallet can qualify any number of
//! accounts. Nothing here attempts uniqueness. See the crate README.

pub mod config;
pub mod error;
pub mod http;
pub mod roots;
pub mod service;
pub mod staff;
pub mod store;

pub use config::{
    builtin_approved_statements, ApprovedStatement, ApprovedStatements, Config, ListSource, Provenance, TierConfig,
    ToolchainIdentity, PROOF_SYSTEM,
};
pub use error::VerifyError;
pub use http::{router, AppState, Authenticator, BackendTokenAuthenticator, DemoHeaderAuthenticator, BACKEND_TOKEN_ENV};
pub use roots::{HttpListLog, ListClock, RootRecord, RootSource, SignedLogRootSource, StaticRootSource, StaticRoots};
pub use service::{account_field, Clock, GrantView, IssuedRequest, Submission, SystemClock, Verifier};
pub use staff::{staff_router, NewRequirement, STAFF_TOKEN_ENV};
pub use store::{Attempt, CheckRow, Grant, Store, StoredRequest, StoredRequirement};
