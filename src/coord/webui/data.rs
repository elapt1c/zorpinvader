//! Read side of the panel: the controller's own result files, and the team's
//! key claims.
//!
//! The controller already owns the authoritative CSV for open ports and keys
//! ([`super::results`]). The panel does not duplicate that state — it reads the
//! same files, so what a teammate sees in the browser is exactly what will be in
//! the export. Large files are read from the tail, because `open_ports.csv` grows
//! to millions of rows and the panel only ever shows the newest slice.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::auth::write_private;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeyRow {
    pub confirmed: bool,
    pub ip: String,
    pub key: String,
    pub provider: String,
    pub category: String,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim: Option<Claim>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HitRow {
    pub ip: String,
    pub port: u16,
    pub client: String,
    pub job: String,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Claim {
    pub by: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub at: String,
}

const HITS_FILE: &str = "open_ports.csv";
const KEYS_FILE: &str = "found_keys.csv";
const CLAIMS_FILE: &str = "webui-key-claims.json";

/// Every key in the result file, newest first.
pub fn read_keys(dir: &Path) -> Vec<KeyRow> {
    let body = match std::fs::read_to_string(dir.join(KEYS_FILE)) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let mut rows = Vec::new();
    for line in body.lines() {
        if line.is_empty() || line.starts_with("confirmed,") {
            continue;
        }
        let mut fields = line.splitn(6, ',');
        let confirmed = fields.next().unwrap_or("").eq_ignore_ascii_case("true");
        let ip = fields.next().unwrap_or("").to_string();
        let key = fields.next().unwrap_or("").to_string();
        if key.is_empty() {
            continue;
        }
        rows.push(KeyRow {
            confirmed,
            ip,
            key,
            provider: fields.next().unwrap_or("").to_string(),
            category: fields.next().unwrap_or("").to_string(),
            timestamp: fields.next().unwrap_or("").to_string(),
            claim: None,
        });
    }
    rows.reverse();
    rows
}

/// The newest hits, in file order (newest last) then reversed by the caller.
pub fn read_hits(dir: &Path, max_bytes: u64) -> Vec<HitRow> {
    let path = dir.join(HITS_FILE);
    let lines = read_tail_lines(&path, max_bytes);
    let mut rows = Vec::new();
    for line in lines {
        if line.starts_with("ip,") || line.is_empty() {
            continue;
        }
        let mut fields = line.splitn(5, ',');
        let ip = fields.next().unwrap_or("").to_string();
        let port: u16 = match fields.next().and_then(|p| p.parse().ok()) {
            Some(p) => p,
            None => continue,
        };
        rows.push(HitRow {
            ip,
            port,
            client: fields.next().unwrap_or("").to_string(),
            job: fields.next().unwrap_or("").to_string(),
            timestamp: fields.next().unwrap_or("").to_string(),
        });
    }
    rows
}

/// Read the last `max_bytes` of a file, dropping the truncated first line. A CSV
/// that has never been opened returns an empty vector.
pub fn read_tail_lines(path: &Path, max_bytes: u64) -> Vec<String> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        let _ = file.seek(SeekFrom::Start(start));
    }
    let mut body = String::new();
    let _ = file.read_to_string(&mut body);
    let mut lines: Vec<String> = body.lines().map(|l| l.to_string()).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    lines
}

pub fn audit_lines(dir: &Path, want: usize) -> Vec<String> {
    let mut lines = read_tail_lines(&dir.join("webui-audit.log"), 512 * 1024);
    if lines.len() > want {
        lines.drain(0..lines.len() - want);
    }
    lines
}

pub fn load_claims(dir: &Path) -> BTreeMap<String, Claim> {
    std::fs::read_to_string(dir.join(CLAIMS_FILE))
        .ok()
        .and_then(|body| serde_json::from_str(&body).ok())
        .unwrap_or_default()
}

pub fn save_claims(dir: &Path, claims: &BTreeMap<String, Claim>) -> Result<(), String> {
    let body = serde_json::to_string_pretty(claims)
        .map_err(|e| format!("cannot serialise claims: {}", e))?;
    write_private(&dir.join(CLAIMS_FILE), body.as_bytes())
}

pub fn claim_key(dir: &Path, key: &str, by: &str, note: &str) -> Result<(), String> {
    let mut claims = load_claims(dir);
    if claims.contains_key(key) {
        return Err("someone already claimed this key — refresh to see who".to_string());
    }
    claims.insert(
        key.to_string(),
        Claim {
            by: by.to_string(),
            note: note.to_string(),
            at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        },
    );
    save_claims(dir, &claims)
}

pub fn results_dir_for(state_file: &Path, fallback: &Path) -> PathBuf {
    state_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| fallback.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zorp-data-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn keys_are_parsed_newest_first_without_the_header() {
        let dir = temp("keys");
        std::fs::write(
            dir.join(KEYS_FILE),
            "confirmed,ip_address,api_key,provider,category,timestamp\n\
             true,1.2.3.4,sk_live_one,stripe,payment,2026-01-01T00:00:00Z\n\
             false,5.6.7.8,AIzaTwo,google,cloud,2026-01-02T00:00:00Z\n",
        )
        .unwrap();
        let rows = read_keys(&dir);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].key, "AIzaTwo", "newest key comes first");
        assert!(!rows[0].confirmed);
        assert_eq!(rows[1].provider, "stripe");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hits_are_parsed_and_the_header_is_skipped() {
        let dir = temp("hits");
        std::fs::write(
            dir.join(HITS_FILE),
            "ip,port,client,job,timestamp\n1.2.3.4,80,node-a,7,2026-01-01T00:00:00Z\n\
             5.6.7.8,443,node-b,8,2026-01-01T00:00:01Z\n",
        )
        .unwrap();
        let rows = read_hits(&dir, 1 << 20);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].port, 443);
        assert_eq!(rows[1].client, "node-b");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tail_read_keeps_complete_lines_only() {
        let dir = temp("tail");
        let path = dir.join("big.csv");
        let mut body = String::new();
        for i in 0..1000 {
            body.push_str(&format!("line-{:04}\n", i));
        }
        std::fs::write(&path, body).unwrap();
        let lines = read_tail_lines(&path, 100);
        assert!(!lines.is_empty());
        // Whatever the slice, no line is a fragment of a longer one.
        for line in &lines {
            assert!(line.starts_with("line-"), "fragment: {:?}", line);
            assert_eq!(line.len(), 9);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_can_only_be_claimed_once() {
        let dir = temp("claims");
        claim_key(&dir, "sk_test", "alice", "client x").unwrap();
        assert!(claim_key(&dir, "sk_test", "bob", "").is_err());
        let claims = load_claims(&dir);
        assert_eq!(claims["sk_test"].by, "alice");
        assert_eq!(claims["sk_test"].note, "client x");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
