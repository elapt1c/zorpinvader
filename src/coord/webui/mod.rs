//! The opt-in web control panel (`--webui`).
//!
//! A controller is usually a small always-on box, and a team shares it. This
//! module puts a browser UI in front of the same [`Scheduler`] the API drives:
//! live coverage, per-node throughput, the shared key database, and accounts for
//! the people using it.
//!
//! Design decisions worth knowing:
//!
//! * The panel and the worker API share one listener. With `--webui` the
//!   listener binds to loopback and is published as a tor onion service, so the
//!   only way in is the generated `.onion` address. There is no separate port to
//!   forget to firewall.
//! * Auth is cookie based for the browser and bearer-token based for workers.
//!   They never mix: a worker token cannot read the panel, and a session cookie
//!   cannot claim blocks.
//! * Passwords are PBKDF2-HMAC-SHA256 over a per-user salt ([`auth`]), sessions
//!   are random 256-bit tokens held in memory, and every state-changing call
//!   needs a per-session CSRF header. Cookies are `HttpOnly` + `SameSite=Strict`
//!   but not `Secure` — the origin is `http://….onion`, and Tor already provides
//!   end-to-end encryption.
//! * The UI is one self-contained HTML document: no CDN, no external font, no
//!   build step. It loads over Tor in a second and leaks nothing to a third
//!   party.

pub mod auth;
pub mod data;

use std::collections::HashMap;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::json;

use super::http::{self, Request};
use super::server::AppState;
use auth::{append_audit, Role, Sessions, UserStore};

const PANEL_HTML: &str = include_str!("panel.html");
const LOGIN_HTML: &str = include_str!("login.html");

const COOKIE: &str = "zi_session";

/// Failed-login throttle: five bad attempts locks that name+address for a minute,
/// then exponentially longer, capped. The onion address is public by nature, so
/// password guessing is the realistic attack.
const MAX_ATTEMPTS: u32 = 5;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);

struct Attempt {
    fails: u32,
    until: Instant,
    lockout: Duration,
}

pub struct Control {
    users: Mutex<UserStore>,
    sessions: Mutex<Sessions>,
    results_dir: PathBuf,
    started: Instant,
    version: String,
    attempts: Mutex<HashMap<String, Attempt>>,
}

impl Control {
    /// Build the panel state, creating the admin account on first run. The
    /// generated password is printed by [`UserStore::load_or_create`].
    pub fn new(
        results_dir: PathBuf,
        users_path: &Path,
        session_hours: u64,
        initial_password: Option<&str>,
    ) -> Result<Arc<Control>, String> {
        std::fs::create_dir_all(&results_dir)
            .map_err(|e| format!("cannot create {}: {}", results_dir.display(), e))?;
        let (users, _) = UserStore::load_or_create(users_path, initial_password)?;
        Ok(Arc::new(Control {
            users: Mutex::new(users),
            sessions: Mutex::new(Sessions::new(Duration::from_secs(
                session_hours.max(1) * 3600,
            ))),
            results_dir,
            started: Instant::now(),
            version: crate::main_mod::conf::VERSION.to_string(),
            attempts: Mutex::new(HashMap::new()),
        }))
    }

    fn audit(&self, actor: &str, what: &str) {
        append_audit(&self.results_dir, actor, what);
    }
}

/// A request that has been authenticated as a teammate.
struct Who {
    token: String,
    name: String,
    role: Role,
    csrf: String,
}

/// Handle a panel request. Returns false when the request is not ours, so the
/// controller's worker API can answer it.
pub(crate) fn handle(req: &Request, app: &AppState, stream: &mut TcpStream, peer: &str) -> bool {
    let control = match &app.web {
        Some(c) => c,
        None => return false,
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            match authenticate(control, req, peer) {
                Some(_who) => {
                    html(stream, 200, PANEL_HTML);
                }
                None => redirect(stream, "/login"),
            }
            true
        }
        ("GET", "/login") => {
            if authenticate(control, req, peer).is_some() {
                redirect(stream, "/");
            } else {
                html(stream, 200, LOGIN_HTML);
            }
            true
        }
        ("GET", "/logout") => {
            if let Some(token) = req.cookie(COOKIE) {
                control.sessions.lock().remove(&token);
            }
            redirect_with(stream, "/login", clear_cookie());
            true
        }
        ("GET", "/favicon.ico") => {
            http::respond(stream, 204, "image/x-icon", b"");
            true
        }
        ("POST", "/ui/api/login") => {
            handle_login(control, req, stream, peer);
            true
        }
        _ if req.path.starts_with("/ui/api/") => {
            handle_api(req, app, control, stream, peer);
            true
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

fn authenticate(control: &Control, req: &Request, peer: &str) -> Option<Who> {
    let token = req.cookie(COOKIE)?;
    let mut sessions = control.sessions.lock();
    let session = sessions.get(&token, peer)?;
    if !control
        .users
        .lock()
        .find(&session.user)
        .map(|u| !u.disabled)
        .unwrap_or(false)
    {
        return None;
    }
    Some(Who {
        token,
        name: session.user.clone(),
        role: session.role,
        csrf: session.csrf.clone(),
    })
}

fn csrf_ok(req: &Request, who: &Who) -> bool {
    req.header("x-csrf-token")
        .map(|t| http::token_matches(&who.csrf, t))
        .unwrap_or(false)
}

fn handle_login(control: &Control, req: &Request, stream: &mut TcpStream, peer: &str) {
    #[derive(serde::Deserialize)]
    struct Login {
        username: String,
        password: String,
    }
    let body: Login = match req.json() {
        Ok(b) => b,
        Err(e) => return error(stream, 400, &format!("malformed request: {}", e)),
    };
    let username = body.username.trim().to_string();
    if username.is_empty() || body.password.is_empty() {
        return error(stream, 400, "username and password are required");
    }

    // Two counters: one per username+address (so a single account cannot be
    // brute-forced) and one per address (so spraying many usernames from one
    // source is throttled too).
    let key = format!("{}|{}", peer, username.to_ascii_lowercase());
    let ip_key = format!("ip|{}", peer);
    for candidate in [&key, &ip_key] {
        let attempts = control.attempts.lock();
        if let Some(attempt) = attempts.get(candidate) {
            if Instant::now() < attempt.until {
                let wait = attempt.until.saturating_duration_since(Instant::now());
                return error(
                    stream,
                    429,
                    &format!(
                        "too many failed attempts — try again in {}s",
                        wait.as_secs().max(1)
                    ),
                );
            }
        }
    }

    let verified = control.users.lock().verify(&username, &body.password);
    let role = match verified {
        Some(role) => role,
        None => {
            let mut attempts = control.attempts.lock();
            let mut locked = false;
            for candidate in [key, ip_key] {
                let entry = attempts.entry(candidate).or_insert(Attempt {
                    fails: 0,
                    until: Instant::now(),
                    lockout: ATTEMPT_WINDOW,
                });
                entry.fails += 1;
                if entry.fails >= MAX_ATTEMPTS {
                    entry.until = Instant::now() + entry.lockout;
                    entry.lockout = (entry.lockout * 2).min(Duration::from_secs(15 * 60));
                    // The lockout is tracked by `until`; restart the count so
                    // the window is fresh when it expires.
                    entry.fails = 0;
                    locked = true;
                }
            }
            if locked {
                control.audit(&username, &format!("login locked out from {}", peer));
            }
            // The same message for unknown user and wrong password: a public
            // onion address should not be a username oracle.
            return error(stream, 401, "wrong username or password");
        }
    };

    {
        let mut attempts = control.attempts.lock();
        attempts.remove(&key);
        attempts.remove(&ip_key);
    }
    let user = {
        let users = control.users.lock();
        match users.find(&username) {
            Some(u) => u.clone(),
            None => return error(stream, 401, "wrong username or password"),
        }
    };
    let (token, csrf) = control.sessions.lock().create(&user, peer);
    control.audit(
        &user.name,
        &format!("login from {} ({})", peer, role.label()),
    );
    let ttl = control.sessions.lock().ttl().as_secs();
    http::respond_full(
        stream,
        200,
        "application/json",
        &[("Set-Cookie", session_cookie(&token, ttl))],
        format!(
            "{{\"ok\":true,\"user\":{{\"name\":\"{}\",\"role\":\"{}\"}},\"csrf\":\"{}\"}}",
            json_escape(&user.name),
            role.as_str(),
            csrf
        )
        .as_bytes(),
    );
}

fn session_cookie(token: &str, ttl_s: u64) -> String {
    // HttpOnly keeps it away from script; SameSite=Strict means another site
    // cannot ride the session. `Secure` is deliberately omitted: the panel's
    // origin is http://<onion>, and Tor encrypts the transport end to end.
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        COOKIE, token, ttl_s
    )
}

fn clear_cookie() -> Vec<(&'static str, String)> {
    vec![(
        "Set-Cookie",
        format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", COOKIE),
    )]
}

fn redirect(stream: &mut TcpStream, to: &str) {
    redirect_with(stream, to, Vec::new());
}

fn redirect_with(stream: &mut TcpStream, to: &str, extra: Vec<(&'static str, String)>) {
    let mut headers = extra;
    headers.push(("Location", to.to_string()));
    http::respond_full(stream, 302, "text/plain; charset=utf-8", &headers, b"");
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

fn handle_api(
    req: &Request,
    app: &AppState,
    control: &Control,
    stream: &mut TcpStream,
    peer: &str,
) {
    let who = match authenticate(control, req, peer) {
        Some(w) => w,
        None => return error(stream, 401, "signed out"),
    };

    let is_post = req.method == "POST";
    if is_post {
        let json_content = req
            .header("content-type")
            .map(|v| v.to_ascii_lowercase().contains("application/json"))
            .unwrap_or(false);
        if !json_content || !csrf_ok(req, &who) {
            return error(stream, 403, "request rejected (missing CSRF token)");
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/ui/api/me") => {
            let conn = app.sched.lock().connection().cloned();
            let body = json!({
                "user": { "name": who.name, "role": who.role.as_str() },
                "csrf": who.csrf,
                "conn": conn_view(conn.as_ref(), who.role),
                "version": control.version,
                "uptime_s": control.started.elapsed().as_secs(),
                "can_operate": who.role.can_operate(),
                "can_admin": who.role.is_admin(),
            });
            json_response(stream, 200, &body);
        }

        ("GET", "/ui/api/overview") => {
            let (status, conn, rate_target, block_size, lease_s, include_safe, tpc) = {
                let mut sched = app.sched.lock();
                let status = sched.status();
                let conn = sched.connection().cloned();
                let rate = sched.target_rate();
                let chunk = sched.plan.chunk;
                (status, conn, rate, chunk, sched.lease_s(), sched.include_safe(), sched.tpc())
            };
            let claims = data::load_claims(&control.results_dir);
            let all_keys = data::read_keys(&control.results_dir);
            let keys_total = all_keys.len();
            let recent: Vec<data::KeyRow> = all_keys
                .into_iter()
                .take(8)
                .map(|mut k| {
                    k.claim = claims.get(&k.key).cloned();
                    k
                })
                .collect();
            let body = json!({
                "status": status,
                "keys_total": keys_total,
                "conn": conn_view(conn.as_ref(), who.role),
                "version": control.version,
                "uptime_s": control.started.elapsed().as_secs(),
                "block_size": block_size,
                "lease_s": lease_s,
                "include_safe": include_safe,
                "tpc": tpc,
                "rate_target": rate_target,
                "recent_keys": recent,
            });
            json_response(stream, 200, &body);
        }

        ("GET", "/ui/api/nodes") => {
            let (clients, conn) = {
                let mut sched = app.sched.lock();
                let status = sched.status();
                (status.clients, sched.connection().cloned())
            };
            json_response(
                stream,
                200,
                &json!({ "clients": clients, "conn": conn_view(conn.as_ref(), who.role) }),
            );
        }

        ("POST", "/ui/api/nodes/kick") => {
            if !who.role.can_operate() {
                return error(stream, 403, "your role cannot disconnect nodes");
            }
            #[derive(serde::Deserialize)]
            struct Kick {
                id: String,
            }
            let body: Kick = match req.json() {
                Ok(b) => b,
                Err(e) => return error(stream, 400, &e),
            };
            let removed = app.sched.lock().kick(&body.id);
            if removed {
                control.audit(&who.name, &format!("disconnected node {}", body.id));
                json_response(stream, 200, &json!({ "ok": true }));
            } else {
                error(stream, 404, "no such node (it may already be gone)");
            }
        }

        ("POST", "/ui/api/rate") => {
            if !who.role.can_operate() {
                return error(stream, 403, "your role cannot change the rate");
            }
            #[derive(serde::Deserialize)]
            struct Rate {
                rate: f64,
            }
            let body: Rate = match req.json() {
                Ok(b) => b,
                Err(e) => return error(stream, 400, &e),
            };
            if !body.rate.is_finite() || body.rate < 0.0 || body.rate > 100_000_000.0 {
                return error(stream, 400, "rate must be between 0 and 100000000");
            }
            app.sched.lock().set_target_rate(body.rate);
            control.audit(&who.name, &format!("set aggregate rate to {:.0} pps", body.rate));
            json_response(stream, 200, &json!({ "ok": true, "rate": body.rate }));
        }

        ("GET", "/ui/api/keys") => {
            let q = req.param("q").unwrap_or_default().to_ascii_lowercase();
            let provider = req.param("provider").unwrap_or_default().to_ascii_lowercase();
            let confirmed = req.param("confirmed").unwrap_or_default();
            let limit = clamp_limit(req.param("limit"), 500);
            let claims = data::load_claims(&control.results_dir);

            let all = data::read_keys(&control.results_dir);
            let mut providers: Vec<String> = all
                .iter()
                .map(|k| k.provider.clone())
                .filter(|p| !p.is_empty())
                .collect();
            providers.sort();
            providers.dedup();

            let mut matched: Vec<data::KeyRow> = all
                .into_iter()
                .filter(|k| {
                    if !provider.is_empty() && k.provider.to_ascii_lowercase() != provider {
                        return false;
                    }
                    if !confirmed.is_empty() && k.confirmed.to_string() != confirmed {
                        return false;
                    }
                    if !q.is_empty() {
                        let hay = format!(
                            "{}\n{}\n{}",
                            k.key.to_ascii_lowercase(),
                            k.ip,
                            k.provider.to_ascii_lowercase()
                        );
                        if !hay.contains(&q) {
                            return false;
                        }
                    }
                    true
                })
                .map(|mut k| {
                    k.claim = claims.get(&k.key).cloned();
                    k
                })
                .collect();

            let total = matched.len();
            matched.truncate(limit);
            json_response(
                stream,
                200,
                &json!({ "total": total, "keys": matched, "providers": providers }),
            );
        }

        ("GET", "/ui/api/keys.csv") => {
            let path = control.results_dir.join(super::results::KEYS_FILE);
            download(stream, &path, "zorpinvader-keys.csv", "confirmed,ip_address,api_key,provider,category,timestamp\n");
        }

        ("POST", "/ui/api/keys/claim") => {
            if !who.role.can_operate() {
                return error(stream, 403, "your role cannot claim keys");
            }
            #[derive(serde::Deserialize)]
            struct ClaimReq {
                key: String,
                #[serde(default)]
                note: String,
            }
            let body: ClaimReq = match req.json() {
                Ok(b) => b,
                Err(e) => return error(stream, 400, &e),
            };
            if body.key.trim().is_empty() {
                return error(stream, 400, "a key is required");
            }
            match data::claim_key(&control.results_dir, &body.key, &who.name, body.note.trim()) {
                Ok(()) => {
                    control.audit(&who.name, "claimed a key");
                    json_response(stream, 200, &json!({ "ok": true }));
                }
                Err(e) => error(stream, 409, &e),
            }
        }

        ("GET", "/ui/api/hits") => {
            let q = req.param("q").unwrap_or_default().to_ascii_lowercase();
            let limit = clamp_limit(req.param("limit"), 500);
            let mut rows = data::read_hits(&control.results_dir, 16 * 1024 * 1024);
            rows.reverse();
            if !q.is_empty() {
                rows.retain(|h| {
                    h.ip.contains(&q)
                        || h.port.to_string().contains(&q)
                        || h.client.to_ascii_lowercase().contains(&q)
                });
            }
            let total = rows.len();
            rows.truncate(limit);
            json_response(stream, 200, &json!({ "total": total, "hits": rows }));
        }

        ("GET", "/ui/api/hits.csv") => {
            let path = control.results_dir.join(super::results::HITS_FILE);
            download(stream, &path, "zorpinvader-open-ports.csv", "ip,port,client,job,timestamp\n");
        }

        ("GET", "/ui/api/users") => {
            if !who.role.is_admin() {
                return error(stream, 403, "admin only");
            }
            let users: Vec<serde_json::Value> = control
                .users
                .lock()
                .list()
                .into_iter()
                .map(|u| {
                    json!({
                        "name": u.name,
                        "role": u.role.as_str(),
                        "disabled": u.disabled,
                        "created": u.created,
                    })
                })
                .collect();
            json_response(stream, 200, &json!({ "users": users }));
        }

        ("POST", "/ui/api/users") => {
            if !who.role.is_admin() {
                return error(stream, 403, "admin only");
            }
            #[derive(serde::Deserialize)]
            struct UserOp {
                action: String,
                #[serde(default)]
                name: String,
                #[serde(default)]
                password: String,
                #[serde(default)]
                role: String,
                #[serde(default)]
                disabled: bool,
            }
            let body: UserOp = match req.json() {
                Ok(b) => b,
                Err(e) => return error(stream, 400, &e),
            };

            let result = match body.action.as_str() {
                "create" => {
                    let role = Role::parse(&body.role).unwrap_or(Role::Viewer);
                    control
                        .users
                        .lock()
                        .add(&body.name, &body.password, role)
                        .map(|_| format!("created account {} ({})", body.name, role.as_str()))
                }
                "role" => {
                    let role = match Role::parse(&body.role) {
                        Some(r) => r,
                        None => return error(stream, 400, "unknown role"),
                    };
                    let result = control.users.lock().set_role(&body.name, role);
                    if result.is_ok() {
                        control.sessions.lock().touch_role(&body.name, role);
                    }
                    result.map(|_| format!("set {} role to {}", body.name, role.as_str()))
                }
                "disable" => {
                    let result = control.users.lock().set_disabled(&body.name, body.disabled);
                    if result.is_ok() && body.disabled {
                        control.sessions.lock().remove_user(&body.name);
                    }
                    result.map(|_| {
                        format!(
                            "{} account {}",
                            if body.disabled { "disabled" } else { "enabled" },
                            body.name
                        )
                    })
                }
                "delete" => {
                    let result = control.users.lock().delete(&body.name);
                    if result.is_ok() {
                        control.sessions.lock().remove_user(&body.name);
                    }
                    result.map(|_| format!("deleted account {}", body.name))
                }
                "password" => control
                    .users
                    .lock()
                    .set_password(&body.name, &body.password)
                    .map(|_| format!("reset password for {}", body.name)),
                other => return error(stream, 400, &format!("unknown action: {}", other)),
            };

            match result {
                Ok(summary) => {
                    control.audit(&who.name, &summary);
                    json_response(stream, 200, &json!({ "ok": true }));
                }
                Err(e) => error(stream, 400, &e),
            }
        }

        ("POST", "/ui/api/password") => {
            #[derive(serde::Deserialize)]
            struct Change {
                current: String,
                next: String,
            }
            let body: Change = match req.json() {
                Ok(b) => b,
                Err(e) => return error(stream, 400, &e),
            };
            if control.users.lock().verify(&who.name, &body.current).is_none() {
                control.audit(&who.name, "password change rejected (wrong current password)");
                return error(stream, 403, "current password is wrong");
            }
            match control.users.lock().set_password(&who.name, &body.next) {
                Ok(()) => {
                    control
                        .sessions
                        .lock()
                        .remove_user_except(&who.name, &who.token);
                    control.audit(&who.name, "changed their password");
                    json_response(stream, 200, &json!({ "ok": true }));
                }
                Err(e) => error(stream, 400, &e),
            }
        }

        ("GET", "/ui/api/audit") => {
            if !who.role.is_admin() {
                return error(stream, 403, "admin only");
            }
            let want = clamp_limit(req.param("lines"), 200).min(1000);
            let lines = data::audit_lines(&control.results_dir, want);
            json_response(stream, 200, &json!({ "lines": lines }));
        }

        _ => error(stream, 404, "unknown endpoint"),
    }
}

fn clamp_limit(value: Option<String>, fallback: usize) -> usize {
    value
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(fallback)
        .clamp(1, 5000)
}

fn conn_view(conn: Option<&super::scheduler::ConnectionInfo>, role: Role) -> serde_json::Value {
    match conn {
        Some(c) => {
            let show_token = role.can_operate();
            // A viewer may see how to join, but not the worker token itself.
            let mut connect = c.connect.clone();
            if !show_token {
                if let Some(pos) = connect.find(" --token ") {
                    connect.truncate(pos);
                }
            }
            json!({
                "onion": c.onion.clone(),
                "url": c.url.clone(),
                "listen": c.listen.clone(),
                "token": if show_token { c.token.clone() } else { String::new() },
                "connect": connect,
            })
        }
        None => json!({ "onion": "", "url": "", "listen": "", "token": "", "connect": "" }),
    }
}

fn json_response(stream: &mut TcpStream, status: u16, value: &serde_json::Value) {
    let body = serde_json::to_string(value).unwrap_or_else(|_| "{\"error\":\"internal\"}".to_string());
    http::respond_full(
        stream,
        status,
        "application/json",
        &[("Vary", "Cookie".to_string())],
        body.as_bytes(),
    );
}

fn error(stream: &mut TcpStream, status: u16, message: &str) {
    let body = format!("{{\"error\":\"{}\"}}", json_escape(message));
    http::respond_full(
        stream,
        status,
        "application/json",
        &[("Vary", "Cookie".to_string())],
        body.as_bytes(),
    );
}

fn html(stream: &mut TcpStream, status: u16, body: &str) {
    http::respond(
        stream,
        status,
        "text/html; charset=utf-8",
        body.as_bytes(),
    );
}

fn download(stream: &mut TcpStream, path: &Path, filename: &str, fallback_header: &str) {
    let body = std::fs::read(path).unwrap_or_else(|_| fallback_header.as_bytes().to_vec());
    http::respond_full(
        stream,
        200,
        "text/csv; charset=utf-8",
        &[(
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", filename),
        )],
        &body,
    );
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
