//! The publisher tool end to end, against a stand-in JSON-RPC server that
//! answers balances from a table.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use zk_pof_modea_core::signed_log::{parse_log, verify_log, Entry};
use zk_pof_modea_core::snapshot::Snapshot;
use zk_pof_modea_publisher::{build_set, run, Balance};

const CHAIN: u64 = 31337;
const POLICY: &str = "0x3333333333333333333333333333333333333333333333333333333333333333";
const TOKEN: &str = "0xa0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";

fn addr(n: u8) -> String {
    format!("0x{}", hex::encode([n; 20]))
}

/// (block, address) -> balance. A missing row is zero.
type Table = Arc<Mutex<BTreeMap<(u64, String), u128>>>;

/// Answers `eth_chainId`, `eth_getBalance` and `balanceOf` via `eth_call`.
fn serve(table: Table, chain: u64) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let p = &req["params"];
            let block = |v: &serde_json::Value| u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let bal = |b: u64, a: String| table.lock().unwrap().get(&(b, a)).copied().unwrap_or(0);
            let result = match req["method"].as_str().unwrap() {
                "eth_chainId" => format!("0x{chain:x}"),
                "eth_getBalance" => format!("0x{:x}", bal(block(&p[1]), p[0].as_str().unwrap().to_string())),
                "eth_call" => {
                    assert_eq!(p[0]["to"].as_str().unwrap(), TOKEN);
                    let data = p[0]["data"].as_str().unwrap();
                    assert!(data.starts_with("0x70a08231") && data.len() == 74);
                    format!("0x{:064x}", bal(block(&p[1]), format!("0x{}", &data[34..])))
                }
                other => panic!("unexpected method {other}"),
            };
            let out = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
            write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len()).unwrap();
        }
    });
    url
}

fn cmd(args: &[&str]) -> anyhow::Result<String> {
    run(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn a_publisher_signs_a_policy_builds_two_lists_from_balances_and_withdraws_one() {
    let dir = std::env::temp_dir().join(format!("zkpof-publish-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (key, log, policy, cands) = (dir.join("key"), dir.join("log.jsonl"), dir.join("policy.json"), dir.join("cands.txt"));
    let (list5, list6) = (dir.join("list5.bin"), dir.join("list6.bin"));

    // Key.
    let out = cmd(&["keygen", "--key-file", s(&key)]).unwrap();
    let publisher = out.trim().rsplit(' ').next().unwrap().to_string();
    assert_eq!(cmd(&["address", "--key-file", s(&key)]).unwrap().trim(), publisher);
    assert!(cmd(&["keygen", "--key-file", s(&key)]).is_err(), "never overwrite a key");

    // Policy: at least 1000 units of TOKEN, checks every 100 blocks from block 1000.
    std::fs::write(
        &policy,
        format!(
            r#"{{"policyId":"{POLICY}","thresholdWei":"1000","tokenAddress":"{TOKEN}","chainId":{CHAIN},
               "epochLengthBlocks":100,"maxBlockAge":256,"rootTTLBlocks":700,"scope":"test","trustedMode":true,
               "startBlock":1000,"version":1}}"#
        ),
    )
    .unwrap();
    let c = CHAIN.to_string();
    let signer = ["--log", s(&log), "--key-file", s(&key), "--chain-id", &c];
    cmd(&[&["policy"], &signer[..], &["--policy-file", s(&policy)]].concat()).unwrap();
    assert!(cmd(&[&["policy"], &signer[..], &["--policy-file", s(&policy)]].concat()).is_err(), "defined once");

    // Balances: 1 and 2 qualify at block 1500; at 1600, 2 and 3 do.
    let table: Table = Default::default();
    {
        let mut t = table.lock().unwrap();
        t.insert((1500, addr(1)), 1000);
        t.insert((1500, addr(2)), 5000);
        t.insert((1500, addr(3)), 999);
        t.insert((1600, addr(1)), 10);
        t.insert((1600, addr(2)), 1000);
        t.insert((1600, addr(3)), u128::MAX);
    }
    let url = serve(table.clone(), CHAIN);
    std::fs::write(&cands, format!("# candidates\n{} a label is ignored\n{}\n{}\n{}\n", addr(1), addr(2), addr(3), addr(4))).unwrap();
    let reader = ["--log", s(&log), "--publisher", &publisher, "--chain-id", &c, "--policy-id", POLICY, "--rpc-url", &url, "--candidates", s(&cands)];

    let out = cmd(&[&["build-list"], &reader[..], &["--block", "1500", "--out", s(&list5)]].concat()).unwrap();
    assert!(out.contains("check 5 at block 1500: 2 of 4 candidates qualify"), "{out}");
    // One line per candidate; the walkthrough script reads these.
    assert!(out.contains(&format!("{} holds 1000: on the list", addr(1))), "{out}");
    assert!(out.contains(&format!("{} holds 999: below the minimum", addr(3))), "{out}");
    cmd(&[&["list"], &signer[..], &["--list-file", s(&list5), "--valid-for-secs", "3600", "--block", "1500"]].concat()).unwrap();

    let out = cmd(&[&["build-list"], &reader[..], &["--block", "1600", "--out", s(&list6), "--prev-list", s(&list5)]].concat()).unwrap();
    assert!(out.contains("check 6 at block 1600: 2 of 4"), "{out}");
    cmd(&[&["list"], &signer[..], &["--list-file", s(&list6), "--valid-for-secs", "3600"]].concat()).unwrap();

    // Streaks: wallet 2 was on both lists, wallet 3 is new.
    let bytes = std::fs::read(&list6).unwrap();
    let snap = Snapshot::parse(&bytes).unwrap();
    assert_eq!(snap.epoch, 6);
    let entries: Vec<_> = (0..snap.len()).map(|i| snap.entry(i)).collect();
    assert_eq!(entries, vec![([2u8; 20], 2), ([3u8; 20], 1)]);

    // A list cannot be signed twice, nor an older one after a newer one.
    assert!(cmd(&[&["list"], &signer[..], &["--list-file", s(&list5), "--valid-for-secs", "3600"]].concat()).is_err());

    cmd(&[&["withdraw"], &signer[..], &["--policy-id", POLICY, "--epoch", "5"]].concat()).unwrap();

    // The log on disk verifies under the publisher's address and says so.
    let entries = parse_log(&std::fs::read_to_string(&log).unwrap()).unwrap();
    assert_eq!(entries.len(), 4);
    assert!(matches!(entries[3], Entry::Withdraw(_)));
    let p: [u8; 20] = hex::decode(&publisher[2..]).unwrap().try_into().unwrap();
    let st = verify_log(&entries, CHAIN, &p).unwrap();
    let id = [0x33u8; 32];
    assert!(st.lists[&(id, 5)].withdrawn && !st.lists[&(id, 6)].withdrawn);
    assert_eq!(st.lists[&(id, 6)].root, snap.root_and_path(&[0; 20], 0).root);
    let shown = cmd(&["show", "--log", s(&log), "--publisher", &publisher, "--chain-id", &c]).unwrap();
    assert!(shown.contains("check 5: 2 wallets") && shown.contains("withdrawn"), "{shown}");

    // The demonstration command adds one wallet to a copy and reads no balance.
    let demo = dir.join("demo.bin");
    cmd(&["demo-list", "--base", s(&list6), "--add", &addr(9), "--streak", "4", "--out", s(&demo)]).unwrap();
    let demo_bytes = std::fs::read(&demo).unwrap();
    let d = Snapshot::parse(&demo_bytes).unwrap();
    assert_eq!((d.epoch, d.len()), (6, 3));
    assert_eq!(d.entry(2), ([9u8; 20], 4));
    assert_eq!(d.root_and_path(&[0; 20], 0).root, d.claimed_root);
    assert!(cmd(&["demo-list", "--base", s(&list6), "--add", "0x1234", "--streak", "4", "--out", s(&demo)]).is_err());

    // Wrong chain on the RPC endpoint is refused before any balance is read.
    let other = serve(table, CHAIN + 1);
    let mut wrong = reader.to_vec();
    wrong[9] = &other;
    assert!(cmd(&[&["build-list"], &wrong[..], &["--block", "1700", "--out", s(&dir.join("x.bin"))]].concat()).is_err());

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_minimum_is_inclusive_and_balances_above_128_bits_qualify() {
    let b = |v: u128| Balance::from_quantity(&format!("0x{v:x}")).unwrap();
    assert!(b(1000).at_least(1000));
    assert!(!b(999).at_least(1000));
    let huge = Balance::from_quantity(&format!("0x1{}", "0".repeat(40))).unwrap();
    assert!(huge.at_least(u128::MAX));
    assert!(Balance::from_quantity("0x").is_err());
    assert!(Balance::from_quantity(&format!("0x{}", "f".repeat(65))).is_err());

    let balances: BTreeMap<[u8; 20], Balance> = [([1; 20], b(5)), ([2; 20], b(10))].into();
    let prev: BTreeMap<[u8; 20], u32> = [([2; 20], 7)].into();
    let set = build_set(&balances, 10, Some(&prev));
    assert_eq!(set.entries().iter().map(|e| (e.address, e.streak)).collect::<Vec<_>>(), vec![([2u8; 20], 8)]);
}
