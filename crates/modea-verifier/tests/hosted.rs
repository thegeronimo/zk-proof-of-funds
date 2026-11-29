//! What a hosted deployment adds: the log read from a web address, and the
//! secret that shows a customer-route call comes from the bank's own server.
//! No proof is made here, so these need no toolchain.

use axum::http::{HeaderMap, HeaderValue};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zk_pof_modea_core::signed_log::{address_of_key, render_log, ListLog, LogWriter, PolicyDoc};
use zk_pof_modea_verifier::{
    Authenticator, BackendTokenAuthenticator, Clock, HttpListLog, RootSource, SignedLogRootSource,
};

const CHAIN: u64 = 1;
const KEY: [u8; 32] = [0x51; 32];
const POLICY: [u8; 32] = [0x33; 32];
const T0: u64 = 1_800_000_000;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn doc() -> PolicyDoc {
    PolicyDoc {
        threshold_wei: 1,
        token_address: [0; 20],
        chain_id: CHAIN,
        epoch_length_blocks: 7200,
        max_block_age: 256,
        root_ttl_blocks: 50400,
        scope: "hosted".into(),
        trusted_mode: true,
        start_block: 0,
        version: 1,
    }
}

/// What the stand-in host answers next: a status and a body.
type Answer = Arc<Mutex<(u16, String)>>;

/// A one-request-at-a-time HTTP host. Counts the requests it served.
fn host(answer: Answer, hits: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/log.jsonl", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            hits.fetch_add(1, Ordering::SeqCst);
            let (status, body) = answer.lock().unwrap().clone();
            write!(stream, "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    url
}

#[test]
fn a_log_read_from_a_web_address_is_checked_and_a_failing_host_refuses_everything() {
    let mut w = LogWriter::new(CHAIN, KEY, vec![]).unwrap();
    w.policy(T0 - 100, POLICY, doc()).unwrap();
    w.list(T0 - 50, POLICY, 7, [0x77; 32], 5, 1, T0 + 1000).unwrap();
    let answer: Answer = Arc::new(Mutex::new((200, render_log(&w.entries))));
    let hits = Arc::new(AtomicUsize::new(0));
    let url = host(answer.clone(), hits.clone());

    let clock = Arc::new(TestClock(AtomicU64::new(T0)));
    let source = |cache| {
        SignedLogRootSource::new(
            Arc::new(HttpListLog::new(&url, Duration::from_secs(cache)).unwrap()),
            CHAIN,
            address_of_key(&KEY).unwrap(),
            clock.clone(),
        )
    };

    // No reuse: every read is a download, so a change shows on the next read.
    let fresh = source(0);
    assert_eq!(fresh.latest(&POLICY).unwrap().unwrap().epoch, 7);
    assert!(!fresh.latest(&POLICY).unwrap().unwrap().revoked);
    let before = hits.load(Ordering::SeqCst);
    w.withdraw(T0 + 1, POLICY, 7).unwrap();
    answer.lock().unwrap().1 = render_log(&w.entries);
    assert!(fresh.latest(&POLICY).unwrap().unwrap().revoked, "the withdrawal is seen on the next read");
    assert!(hits.load(Ordering::SeqCst) > before);

    // With reuse, reads inside the window make no new download.
    let cached = HttpListLog::new(&url, Duration::from_secs(60)).unwrap();
    let n = hits.load(Ordering::SeqCst);
    assert_eq!(cached.read().unwrap().len(), 3);
    assert_eq!(cached.read().unwrap().len(), 3);
    assert_eq!(hits.load(Ordering::SeqCst), n + 1);

    // The host fails: nothing is served from memory once the window is over.
    *answer.lock().unwrap() = (503, "down".into());
    assert!(fresh.latest(&POLICY).is_err(), "a failing host must refuse, not fall back to the last copy");
    *answer.lock().unwrap() = (200, "not a log".into());
    assert!(fresh.latest(&POLICY).is_err());
    // An older copy (the withdrawal cut off) is refused: this service read the longer one.
    *answer.lock().unwrap() = (200, render_log(&w.entries[..2]));
    assert!(fresh.latest(&POLICY).is_err(), "a rolled-back log must be refused");
    // Back to the true log: it works again.
    *answer.lock().unwrap() = (200, render_log(&w.entries));
    assert!(fresh.latest(&POLICY).unwrap().unwrap().revoked);

    // One dropped connection is retried; the read still succeeds.
    let flaky = TcpListener::bind("127.0.0.1:0").unwrap();
    let flaky_url = format!("http://{}/log.jsonl", flaky.local_addr().unwrap());
    let body = render_log(&w.entries);
    std::thread::spawn(move || {
        for (n, stream) in flaky.incoming().enumerate() {
            let mut stream = stream.unwrap();
            if n == 0 {
                continue; // closed without an answer
            }
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    assert_eq!(HttpListLog::new(&flaky_url, Duration::ZERO).unwrap().read().unwrap().len(), 3);

    // Nothing listening at all.
    let dead = HttpListLog::new("http://127.0.0.1:9/log.jsonl", Duration::ZERO).unwrap();
    assert!(dead.read().is_err());
    assert!(HttpListLog::new("file:///etc/passwd", Duration::ZERO).is_err());
    assert!(HttpListLog::new("ftp://example.com/log", Duration::ZERO).is_err());
}

#[test]
fn customer_routes_need_the_backend_token_before_any_account_is_read() {
    let auth = BackendTokenAuthenticator::new("a-long-random-backend-token-000000");
    let headers = |token: Option<&str>, account: Option<&str>| {
        let mut h = HeaderMap::new();
        if let Some(t) = token {
            h.insert("authorization", HeaderValue::from_str(t).unwrap());
        }
        if let Some(a) = account {
            h.insert("x-account-id", HeaderValue::from_str(a).unwrap());
        }
        h
    };
    let good = "Bearer a-long-random-backend-token-000000";
    assert_eq!(auth.authenticate(&headers(Some(good), Some("acct-1"))).unwrap(), "acct-1");
    for (token, account) in [
        (None, Some("acct-1")),
        (Some("Bearer wrong"), Some("acct-1")),
        (Some("a-long-random-backend-token-000000"), Some("acct-1")),
        (Some("Bearer a-long-random-backend-token-00000"), Some("acct-1")),
        (Some(good), None),
        (Some(good), Some("  ")),
    ] {
        let r = auth.authenticate(&headers(token, account));
        assert_eq!(r.expect_err("must be refused").code(), "unauthenticated");
    }
}
