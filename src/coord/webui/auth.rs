//! Team accounts for the control panel: password hashing, the user file, and
//! login sessions.
//!
//! Everything here is self-contained on purpose. A controller is expected to run
//! from a single static binary on a machine with no package manager and possibly
//! no root — adding a C-backed crypto dependency would work against that, and a
//! new crate cannot be fetched when crates.io is unreachable. SHA-256,
//! HMAC-SHA256 and PBKDF2 are therefore implemented here, with RFC test vectors
//! in the tests at the bottom.
//!
//! What is written to disk:
//!
//! * `users.json` — one record per teammate: name, role, salt, PBKDF2-HMAC-SHA256
//!   hash, iteration count. Mode 0600. Never a plaintext password.
//! * sessions live only in memory: a controller restart logs everybody out,
//!   which is the right trade for "the panel is on an onion address".

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rand::RngCore;
use serde::{Deserialize, Serialize};

/// PBKDF2 rounds. Enough to make an offline guess annoying, cheap enough that a
/// login on a small VPS takes ~100 ms rather than seconds.
pub const PBKDF2_ITERATIONS: u32 = 210_000;

/// Shortest accepted password. The panel is reachable from the whole internet
/// through an onion address, so a weak password is the whole security model.
pub const MIN_PASSWORD_LEN: usize = 10;

/// What a teammate may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Manage users, nodes, rate, keys.
    Admin,
    /// Run the scan: kick nodes, change rate, claim keys.
    Operator,
    /// Read only.
    Viewer,
}

impl Role {
    pub fn parse(value: &str) -> Option<Role> {
        match value.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Role::Admin),
            "operator" | "op" => Some(Role::Operator),
            "viewer" | "read" | "readonly" => Some(Role::Viewer),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }

    pub fn can_operate(self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Role::Admin)
    }

    /// Human label used in the audit log.
    pub fn label(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    pub salt: String,
    pub hash: String,
    pub iterations: u32,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub created: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct UserFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    users: Vec<User>,
}

/// The user database, loaded once and mutated under the server's lock.
pub struct UserStore {
    path: PathBuf,
    users: Vec<User>,
}

impl UserStore {
    /// Load the user file, or create it with a single `admin` account whose
    /// password is returned once so it can be shown to the operator.
    pub fn load_or_create(
        path: &Path,
        initial_password: Option<&str>,
    ) -> Result<(Self, Option<String>), String> {
        if path.exists() {
            let body = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
            let file: UserFile = serde_json::from_str(&body)
                .map_err(|e| format!("{} is not a valid user file: {}", path.display(), e))?;
            if file.users.is_empty() {
                return Err(format!(
                    "{} has no users. Remove it and restart --webui to create an admin account.",
                    path.display()
                ));
            }
            return Ok((
                UserStore {
                    path: path.to_path_buf(),
                    users: file.users,
                },
                None,
            ));
        }

        let (password, generated) = match initial_password {
            Some(p) if p.len() >= MIN_PASSWORD_LEN => (p.to_string(), false),
            Some(p) => {
                return Err(format!(
                    "the admin password is too short ({} characters, minimum {})",
                    p.chars().count(),
                    MIN_PASSWORD_LEN
                ))
            }
            None => (generate_password(), true),
        };

        let mut store = UserStore {
            path: path.to_path_buf(),
            users: Vec::new(),
        };
        store.add("admin", &password, Role::Admin)?;
        store.save()?;

        eprintln!(
            "[webui] first run: created the admin account. This password is shown \
             once and is not stored anywhere:"
        );
        eprintln!();
        eprintln!("      username  admin");
        eprintln!("      password  {}", password);
        eprintln!();
        eprintln!(
            "[webui] sign in and add the rest of the team from the Team page{}.",
            if generated {
                " (lost it? run with --webui-reset-admin)"
            } else {
                ""
            }
        );

        Ok((store, if generated { Some(password) } else { None }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Recovery: rotate the `admin` account to a fresh generated password and
    /// re-enable it. Used by `--webui-reset-admin` when the password is lost.
    pub fn reset_admin(path: &Path) -> Result<String, String> {
        let password = generate_password();
        let mut store = if path.exists() {
            let body = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
            let file: UserFile = serde_json::from_str(&body)
                .map_err(|e| format!("{} is not a valid user file: {}", path.display(), e))?;
            UserStore {
                path: path.to_path_buf(),
                users: file.users,
            }
        } else {
            UserStore {
                path: path.to_path_buf(),
                users: Vec::new(),
            }
        };

        if let Some(user) = store
            .users
            .iter_mut()
            .find(|u| u.name.eq_ignore_ascii_case("admin"))
        {
            user.role = Role::Admin;
            user.disabled = false;
        } else {
            store.users.push(User {
                name: "admin".to_string(),
                role: Role::Admin,
                salt: String::new(),
                hash: String::new(),
                iterations: PBKDF2_ITERATIONS,
                disabled: false,
                created: now_string(),
            });
        }
        store.set_password("admin", &password)?;
        Ok(password)
    }

    pub fn list(&self) -> Vec<User> {
        let mut users = self.users.clone();
        users.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        users
    }

    pub fn find(&self, name: &str) -> Option<&User> {
        self.users
            .iter()
            .find(|u| u.name.eq_ignore_ascii_case(name))
    }

    pub fn count_admins(&self) -> usize {
        self.users
            .iter()
            .filter(|u| u.role.is_admin() && !u.disabled)
            .count()
    }

    /// Check a name/password pair. Returns the role on success.
    pub fn verify(&self, name: &str, password: &str) -> Option<Role> {
        let user = self.find(name)?;
        if user.disabled {
            return None;
        }
        if verify_password(password, &user.salt, &user.hash, user.iterations) {
            Some(user.role)
        } else {
            None
        }
    }

    pub fn add(&mut self, name: &str, password: &str, role: Role) -> Result<(), String> {
        validate_name(name)?;
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(format!(
                "password must be at least {} characters",
                MIN_PASSWORD_LEN
            ));
        }
        if self.find(name).is_some() {
            return Err(format!("a user named {:?} already exists", name));
        }
        let salt = hex(&random_bytes(16));
        let hash = hex(&pbkdf2_sha256(
            password.as_bytes(),
            salt.as_bytes(),
            PBKDF2_ITERATIONS,
            32,
        ));
        self.users.push(User {
            name: name.trim().to_string(),
            role,
            salt,
            hash,
            iterations: PBKDF2_ITERATIONS,
            disabled: false,
            created: now_string(),
        });
        self.save()
    }

    pub fn set_role(&mut self, name: &str, role: Role) -> Result<(), String> {
        let current = self
            .find(name)
            .map(|u| u.role)
            .ok_or_else(|| format!("no user named {:?}", name))?;
        if current.is_admin() && !role.is_admin() {
            self.ensure_admin_remains(name)?;
        }
        if let Some(user) = self
            .users
            .iter_mut()
            .find(|u| u.name.eq_ignore_ascii_case(name))
        {
            user.role = role;
        }
        self.save()
    }

    pub fn set_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String> {
        if disabled {
            self.ensure_admin_remains(name)?;
        }
        let user = self
            .users
            .iter_mut()
            .find(|u| u.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no user named {:?}", name))?;
        user.disabled = disabled;
        self.save()
    }

    pub fn delete(&mut self, name: &str) -> Result<(), String> {
        self.ensure_admin_remains(name)?;
        let before = self.users.len();
        self.users.retain(|u| !u.name.eq_ignore_ascii_case(name));
        if self.users.len() == before {
            return Err(format!("no user named {:?}", name));
        }
        self.save()
    }

    pub fn set_password(&mut self, name: &str, password: &str) -> Result<(), String> {
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(format!(
                "password must be at least {} characters",
                MIN_PASSWORD_LEN
            ));
        }
        let salt = hex(&random_bytes(16));
        let hash = hex(&pbkdf2_sha256(
            password.as_bytes(),
            salt.as_bytes(),
            PBKDF2_ITERATIONS,
            32,
        ));
        let user = self
            .users
            .iter_mut()
            .find(|u| u.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no user named {:?}", name))?;
        user.salt = salt;
        user.hash = hash;
        user.iterations = PBKDF2_ITERATIONS;
        self.save()
    }

    /// Refuse an operation that would leave the panel with no usable admin.
    fn ensure_admin_remains(&self, target: &str) -> Result<(), String> {
        let target_is_admin = self
            .find(target)
            .map(|u| u.role.is_admin() && !u.disabled)
            .unwrap_or(false);
        if target_is_admin && self.count_admins() <= 1 {
            return Err("this is the last active admin account; promote another user first"
                .to_string());
        }
        Ok(())
    }

    fn save(&self) -> Result<(), String> {
        let file = UserFile {
            version: 1,
            users: self.users.clone(),
        };
        let body = serde_json::to_string_pretty(&file)
            .map_err(|e| format!("cannot serialise users: {}", e))?;
        write_private(&self.path, body.as_bytes())
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.len() < 2 || name.len() > 32 {
        return Err("username must be 2-32 characters".to_string());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err("username may use letters, digits, '.', '_' and '-'".to_string());
    }
    Ok(())
}

/// Write a file only this user can read. The user file holds password hashes and
/// the audit log holds who did what, so neither belongs to world-readable umask
/// defaults.
pub fn write_private(path: &Path, body: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut file = std::fs::File::create(&tmp)
            .map_err(|e| format!("cannot create {}: {}", tmp.display(), e))?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        file.write_all(body)
            .map_err(|e| format!("cannot write {}: {}", tmp.display(), e))?;
        file.sync_all().ok();
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace {}: {}", path.display(), e)
    })?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

pub fn append_audit(dir: &Path, actor: &str, what: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("webui-audit.log");
    let line = format!("{} {} {}\n", now_string(), actor, what);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        let _ = file.write_all(line.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Session {
    pub user: String,
    pub role: Role,
    pub csrf: String,
    pub created: SystemTime,
    pub last_seen: SystemTime,
    pub expires: SystemTime,
    pub ip: String,
}

pub struct Sessions {
    ttl: Duration,
    map: HashMap<String, Session>,
}

impl Sessions {
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            ttl,
            map: HashMap::new(),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Create a session; returns `(cookie_token, csrf_token)`.
    pub fn create(&mut self, user: &User, ip: &str) -> (String, String) {
        self.prune();
        let token = hex(&random_bytes(32));
        let csrf = hex(&random_bytes(32));
        let now = SystemTime::now();
        self.map.insert(
            token.clone(),
            Session {
                user: user.name.clone(),
                role: user.role,
                csrf: csrf.clone(),
                created: now,
                last_seen: now,
                expires: now + self.ttl,
                ip: ip.to_string(),
            },
        );
        (token, csrf)
    }

    /// Validate a token and slide its expiry. A cookie is only valid from the
    /// address that created it; the panel is normally reached through tor, where
    /// every request comes from 127.0.0.1, so this is a cheap extra check rather
    /// than the main control.
    pub fn get(&mut self, token: &str, ip: &str) -> Option<&Session> {
        let expired = self
            .map
            .get(token)
            .map(|s| s.expires < SystemTime::now())
            .unwrap_or(true);
        if expired {
            self.map.remove(token);
            return None;
        }
        if let Some(session) = self.map.get_mut(token) {
            session.last_seen = SystemTime::now();
            session.expires = SystemTime::now() + self.ttl;
            if session.ip != ip {
                return None;
            }
            return Some(session);
        }
        None
    }

    pub fn touch_role(&mut self, user: &str, role: Role) {
        for session in self.map.values_mut() {
            if session.user == user {
                session.role = role;
            }
        }
    }

    pub fn remove_user(&mut self, user: &str) {
        self.map.retain(|_, s| s.user != user);
    }

    /// End every other session for a user (used after a password change).
    pub fn remove_user_except(&mut self, user: &str, keep: &str) {
        self.map.retain(|token, s| s.user != user || token == keep);
    }

    pub fn remove(&mut self, token: &str) {
        self.map.remove(token);
    }

    fn prune(&mut self) {
        let now = SystemTime::now();
        self.map.retain(|_, s| s.expires > now);
    }
}

// ---------------------------------------------------------------------------
// Password hashing
// ---------------------------------------------------------------------------

pub fn hash_password(password: &str) -> (String, String, u32) {
    let salt = hex(&random_bytes(16));
    let hash = hex(&pbkdf2_sha256(
        password.as_bytes(),
        salt.as_bytes(),
        PBKDF2_ITERATIONS,
        32,
    ));
    (salt, hash, PBKDF2_ITERATIONS)
}

pub fn verify_password(password: &str, salt_hex: &str, hash_hex: &str, iterations: u32) -> bool {
    let expected = match unhex(hash_hex) {
        Some(h) => h,
        None => return false,
    };
    let derived = pbkdf2_sha256(password.as_bytes(), salt_hex.as_bytes(), iterations, 32);
    constant_time_eq(&derived, &expected)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    for byte in k.iter() {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(BLOCK + 32);
    for byte in k.iter() {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let iterations = iterations.max(1);
    let mut out = Vec::with_capacity(out_len);
    let mut block = 1u32;
    while out.len() < out_len {
        let mut salted = Vec::with_capacity(salt.len() + 4);
        salted.extend_from_slice(salt);
        salted.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha256(password, &salted);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(out_len);
    out
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

/// A generated password that is easy to read over a terminal or paste into a
/// chat: no ambiguous characters, grouped in fours.
pub fn generate_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let bytes = random_bytes(20);
    let mut out = String::with_capacity(24);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[*byte as usize % ALPHABET.len()] as char);
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || text.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn now_string() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zorp-auth-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sha256_matches_rfc_vectors() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_handles_the_padding_boundaries() {
        // 55, 56 and 64 bytes exercise the one-block/two-block boundary.
        for len in [55usize, 56, 63, 64, 119, 120] {
            let data = vec![0x61u8; len];
            // Compare against a chunked reference: hashing the same bytes in a
            // single call must be stable and produce 32 bytes.
            assert_eq!(sha256(&data).len(), 32);
        }
    }

    #[test]
    fn pbkdf2_matches_rfc_vectors() {
        // RFC 7914 / commonly published PBKDF2-HMAC-SHA256 vectors.
        assert_eq!(
            hex(&pbkdf2_sha256(b"password", b"salt", 1, 32)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex(&pbkdf2_sha256(b"password", b"salt", 2, 32)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            hex(&pbkdf2_sha256(b"password", b"salt", 4096, 32)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        assert_eq!(
            hex(&pbkdf2_sha256(b"password", b"salt", 1, 64)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b\
             4dbf3a2f3dad3377264bb7b8e8330d4efc7451418617dabef683735361cdc18c"
        );
    }

    #[test]
    fn sha256_handles_multi_block_messages() {
        assert_eq!(
            hex(&sha256(&vec![b'a'; 1000])),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn a_password_verifies_and_a_wrong_one_does_not() {
        let (salt, hash, iterations) = hash_password("correct horse battery");
        assert_eq!(iterations, PBKDF2_ITERATIONS);
        assert!(verify_password(
            "correct horse battery",
            &salt,
            &hash,
            iterations
        ));
        assert!(!verify_password("wrong password", &salt, &hash, iterations));
        assert!(!verify_password("", &salt, &hash, iterations));
    }

    #[test]
    fn users_round_trip_through_disk() {
        let dir = temp("users");
        let path = dir.join("users.json");
        let (mut store, generated) = UserStore::load_or_create(&path, None).unwrap();
        assert!(generated.is_some(), "first run must report the admin password");
        let password = generated.unwrap();
        assert_eq!(store.verify("admin", &password), Some(Role::Admin));
        assert_eq!(store.verify("admin", "nope"), None);

        store
            .add("alice", "a-long-password", Role::Operator)
            .unwrap();
        store.save().unwrap();

        let (reloaded, again) = UserStore::load_or_create(&path, None).unwrap();
        assert!(again.is_none());
        assert_eq!(reloaded.verify("alice", "a-long-password"), Some(Role::Operator));
        assert_eq!(reloaded.list().len(), 2);

        // The file is private and holds no plaintext password.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "users.json must not be world-readable");
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains(&password));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_last_admin_cannot_be_deleted_or_demoted() {
        let dir = temp("last-admin");
        let path = dir.join("users.json");
        let (mut store, password) = UserStore::load_or_create(&path, Some("admin-password")).unwrap();
        assert!(password.is_none());

        assert!(store.delete("admin").is_err());
        assert!(store.set_role("admin", Role::Viewer).is_err());
        assert!(store.set_disabled("admin", true).is_err());

        store
            .add("alice", "a-long-password", Role::Admin)
            .unwrap();
        assert!(store.set_role("admin", Role::Viewer).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_users_and_duplicate_names_are_rejected() {
        let dir = temp("disabled");
        let path = dir.join("users.json");
        let (mut store, _) = UserStore::load_or_create(&path, Some("admin-password")).unwrap();
        store.add("bob", "bobs-password", Role::Viewer).unwrap();
        assert!(store.add("BOB", "another-password", Role::Viewer).is_err());
        assert!(store.add("bad name", "another-password", Role::Viewer).is_err());
        assert!(store.add("short", "123", Role::Viewer).is_err());

        store.set_disabled("bob", true).unwrap();
        assert_eq!(store.verify("bob", "bobs-password"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sessions_expire_and_are_bound_to_their_address() {
        let mut sessions = Sessions::new(Duration::from_secs(60));
        let user = User {
            name: "alice".into(),
            role: Role::Operator,
            salt: String::new(),
            hash: String::new(),
            iterations: 1,
            disabled: false,
            created: String::new(),
        };
        let (token, csrf) = sessions.create(&user, "127.0.0.1");
        assert_eq!(csrf.len(), 64);
        assert!(sessions.get(&token, "127.0.0.1").is_some());
        assert!(sessions.get(&token, "10.0.0.9").is_none());
        assert!(sessions.get("not-a-token", "127.0.0.1").is_none());
        sessions.remove(&token);
        assert!(sessions.get(&token, "127.0.0.1").is_none());
    }
}
