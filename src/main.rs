#![allow(dead_code, unused_imports, unused_variables, unused_mut, unused_assignments)]

mod app;

use std::sync::Arc;

use zorpinvader::coord::{client, local, server};
use zorpinvader::main_mod::conf::{self, Mode, Operation, Zorp};
use zorpinvader::main_mod::globals;
use zorpinvader::pixie::timer;

fn prepare_portable_environment() {
    // The portable suite ships `bin/zorpinvader`, plus `tor/tor`, `bin/curl`,
    // `lib/` (musl loader and shared objects) and `share/ca-certificates.crt`.
    // Prepending those directories to PATH makes tor/curl lookups in the rest of
    // the program find the bundled copies, so a machine with neither installed
    // still works. A normal install has none of these directories and nothing
    // changes.
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(_) => return,
    };
    let dir = match exe.parent() {
        Some(dir) => dir.to_path_buf(),
        None => return,
    };
    let root = if dir.file_name().map(|n| n == "bin").unwrap_or(false) {
        match dir.parent() {
            Some(parent) => parent.to_path_buf(),
            None => dir.clone(),
        }
    } else {
        dir.clone()
    };

    let mut extra_paths: Vec<std::path::PathBuf> = Vec::new();
    for candidate in [root.join("bin"), root.join("tor")] {
        if candidate.is_dir() {
            extra_paths.push(candidate);
        }
    }
    if !extra_paths.is_empty() {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let mut parts: Vec<std::path::PathBuf> = extra_paths;
        parts.extend(std::env::split_paths(&current));
        if let Ok(joined) = std::env::join_paths(parts) {
            std::env::set_var("PATH", joined);
        }
    }

    let lib = root.join("lib");
    if lib.is_dir() {
        let current = std::env::var_os("LD_LIBRARY_PATH").unwrap_or_default();
        let mut parts = vec![lib.clone()];
        parts.extend(
            std::env::split_paths(&current)
                .filter(|p| !p.as_os_str().is_empty()),
        );
        if let Ok(joined) = std::env::join_paths(parts) {
            std::env::set_var("LD_LIBRARY_PATH", joined);
        }
    }

    // curl and tor both honour SSL_CERT_FILE; point them at the bundled CA set
    // when one is present and the user has not chosen their own.
    let ca = root.join("share").join("ca-certificates.crt");
    if ca.is_file() && std::env::var_os("SSL_CERT_FILE").is_none() {
        std::env::set_var("SSL_CERT_FILE", ca);
    }
    let ca_dir = root.join("share").join("ca-certificates");
    if ca_dir.is_dir() && std::env::var_os("SSL_CERT_DIR").is_none() {
        std::env::set_var("SSL_CERT_DIR", ca_dir);
    }
}

fn selftest() -> i32 {
    let mut failures = 0;
    failures += if zorpinvader::main_mod::dedup::DedupTable::selftest() { 0 } else { 1 };
    failures += zorpinvader::data::smack::Smack::selftest();
    failures += zorpinvader::data::rte_ring::rte_ring_selftest();
    failures += app::selftest();
    if failures != 0 {
        eprintln!("regression test: failed :( ");
        1
    } else {
        eprintln!("regression test: success!");
        0
    }
}

fn main() {
    env_logger::init();
    prepare_portable_environment();

    let _usec_start = timer::gettime();
    globals::update_global_now();

    let args: Vec<String> = std::env::args().collect();

    let mut zorp = match Zorp::from_args(&args) {
        Ok(z) => z,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    // Account recovery happens before any mode dispatch: it must never fall
    // through into a scan, and it must not need targets or an adapter.
    if zorp.webui_reset_admin {
        let users_path = zorp
            .webui_users
            .clone()
            .unwrap_or_else(|| zorp.results_dir.join("webui.users.json"));
        match zorpinvader::coord::webui::auth::UserStore::reset_admin(&users_path) {
            Ok(password) => {
                eprintln!("[webui] admin password reset:");
                eprintln!();
                eprintln!("      username  admin");
                eprintln!("      password  {}", password);
                eprintln!();
                eprintln!("[webui] user file: {}", users_path.display());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Controller mode owns the target set; a client is told what to scan and must
    // not invent ranges of its own.
    if zorp.op == Operation::Scan || zorp.op == Operation::Default {
        if zorp.mode != Mode::Client {
            if zorp.target_ranges.is_empty() {
                zorp.target_ranges.push("0.0.0.0/0".to_string());
                // Default excludes: RFC1918, CGNAT, link-local, loopback, multicast, reserved
                for excluded in [
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "100.64.0.0/10",
                    "169.254.0.0/16",
                    "127.0.0.0/8",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                ] {
                    zorp.exclude_ranges.push(excluded.to_string());
                }
            }
        }
        if zorp.ports.trim().is_empty() {
            zorp.ports = "80,8080,8443,8000,3000,5000,8888".to_string();
        }
    }

    let zorp = Arc::new(zorp);

    match zorp.op {
        Operation::Default | Operation::Scan => {
            let code = match zorp.mode {
                Mode::Server => server::run(zorp.clone()),
                Mode::Client => client::run(zorp.clone()),
                Mode::Local => local::run(zorp.clone()),
            };
            std::process::exit(code);
        }
        Operation::ListAdapters => {
            println!("Network adapters:");
            println!("  (use --adapter <name> to specify)");
        }
        Operation::Selftest => {
            std::process::exit(selftest());
        }
        Operation::Benchmark => {
            println!("=== benchmarking ({}-bits) ===\n", std::mem::size_of::<usize>() * 8);
            println!("benchmark not yet implemented");
        }
        Operation::Echo | Operation::EchoAll => {
            println!("echo not yet implemented");
        }
        Operation::EchoCidr => {
            println!("echo-cidr not yet implemented");
        }
        Operation::ListScan => {
            log::info!("List scan mode");
        }
        Operation::ReadScan => {
            log::info!("Read scan mode");
        }
        Operation::ReadRange => {
            log::info!("Read range mode");
        }
        Operation::DebugInterface => {
            log::info!("Debug interface mode");
        }
    }
}
