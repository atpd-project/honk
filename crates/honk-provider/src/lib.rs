#![recursion_limit = "256"]
#![cfg_attr(not(unix), allow(dead_code))]

//! Subscription/provider fetching, SQLite runtime state database (`state`),
//! marked/routed HTTP download client (`marked_http`, `download_route`), and
//! configuration diagnostics (`config_diagnostics`).

pub mod config_diagnostics;
pub mod download_route;
pub mod marked_http;
#[cfg_attr(not(unix), path = "state/non_unix.rs")]
pub mod state;
pub mod subscription;

#[cfg(test)]
pub mod test_support {
    pub const VALID_ECH_CONFIG_B64: &str =
        "AD7+DQA6AQAgACBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQgAEAAEAAUALZXhhbXBsZS5jb20AAA==";

    pub fn run_exact_in_child(env: &str, name: &str) -> bool {
        if std::env::var(env).as_deref() == Ok(name) {
            return false;
        }
        let executable = std::env::current_exe().unwrap();
        let listed = std::process::Command::new(&executable)
            .args(["--exact", name, "--list", "--format", "terse"])
            .output()
            .unwrap();
        assert!(listed.status.success());
        assert_eq!(
            String::from_utf8(listed.stdout).unwrap().trim(),
            format!("{name}: test")
        );
        assert!(
            std::process::Command::new(executable)
                .args(["--exact", name, "--test-threads=1", "--nocapture"])
                .env(env, name)
                .status()
                .unwrap()
                .success()
        );
        true
    }
}
