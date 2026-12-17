//! Build script for honk-core.
//!
//! Embeds the release tag or Git description for the CLI and Clash API.
//!
//! When the `ebpf` feature is enabled, this script ensures the eBPF object
//! file is available and copies it into `OUT_DIR` so `lib.rs` can embed it
//! via `include_bytes!`.  If the object does not exist yet, it is built
//! automatically using the nightly toolchain.

fn main() {
    emit_version();
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    output.status.success().then_some(())?;
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn resolve_version() -> String {
    // Release tags carry a leading `v`, while the embedded version string omits it
    // (and appends `-<short_hash>` when ahead of the nearest `v*` tag, matching sing-box).
    if let Some(tag) = std::env::var("GITHUB_REF")
        .ok()
        .and_then(|reference| reference.strip_prefix("refs/tags/").map(str::to_string))
        .filter(|tag| !tag.is_empty())
    {
        return tag.strip_prefix('v').unwrap_or(&tag).to_string();
    }
    if let Some(exact_tag) = git_output(&["describe", "--tags", "--exact-match", "--match", "v*"]) {
        return exact_tag
            .strip_prefix('v')
            .unwrap_or(&exact_tag)
            .to_string();
    }
    let short_commit = git_output(&["rev-parse", "--short", "HEAD"]);
    if let Some(nearest_tag) = git_output(&["describe", "--tags", "--abbrev=0", "--match", "v*"]) {
        let base = nearest_tag.strip_prefix('v').unwrap_or(&nearest_tag);
        return match short_commit {
            Some(hash) => format!("{base}-{hash}"),
            None => base.to_string(),
        };
    }
    match short_commit {
        Some(hash) => format!("{}-{hash}", env!("CARGO_PKG_VERSION")),
        None => env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn emit_version() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=GITHUB_REF");
    if let Some(paths) = git_output(&[
        "rev-parse",
        "--git-path",
        "HEAD",
        "--git-path",
        "refs",
        "--git-path",
        "packed-refs",
    ]) {
        // Tracking a missing packed-refs file would force every build to rerun.
        for path in paths
            .lines()
            .filter(|path| std::path::Path::new(path).exists())
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let version = resolve_version();
    println!("cargo:rustc-env=HONK_VERSION={version}");
    // The commit and target triple identify a build precisely when the version is a tag.
    let revision = git_output(&["rev-parse", "--short=12", "HEAD"]).unwrap_or_default();
    println!("cargo:rustc-env=HONK_REVISION={revision}");
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=HONK_TARGET={target}");
}
