//! Build script for `honk-native-api`.
//!
//! When the `native-ui` feature is enabled, embeds the pinned doona and doona-lite
//! bundles from `HONK_DOONA_DIR` (pre-compressed with brotli + gzip).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(all(unix, feature = "native-ui"))]
    embed_native_ui().expect("failed to embed native UI assets");
}

#[cfg(all(unix, feature = "native-ui"))]
#[path = "src/gateway/hashed_asset.rs"]
mod hashed_asset;

#[cfg(all(unix, feature = "native-ui"))]
type BuildResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[cfg(all(unix, feature = "native-ui"))]
fn embed_native_ui() -> BuildResult<()> {
    println!("cargo:rerun-if-env-changed=HONK_DOONA_DIR");
    let root = std::path::PathBuf::from(std::env::var_os("HONK_DOONA_DIR").ok_or(
        "the native-ui feature embeds doona and doona lite from HONK_DOONA_DIR and its -lite sibling; \
         fetch the pinned release with `export HONK_DOONA_DIR=$(ci/fetch-doona.sh)`",
    )?);
    if !root.is_absolute() {
        return Err(format!(
            "HONK_DOONA_DIR must be an absolute path: {}",
            root.display()
        )
        .into());
    }
    let mut lite_name = root
        .file_name()
        .ok_or("HONK_DOONA_DIR must name a directory below its parent")?
        .to_os_string();
    lite_name.push("-lite");
    embed_ui_assets(&root, "native_ui")?;
    embed_ui_assets(&root.with_file_name(lite_name), "native_ui_lite")
}

#[cfg(all(unix, feature = "native-ui"))]
fn embed_ui_assets(root: &std::path::Path, name: &str) -> BuildResult<()> {
    use std::{fmt::Write, fs, path::Path};

    fn collect(root: &Path, path: &Path, files: &mut Vec<String>) -> BuildResult<()> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "native UI assets must not contain symlinks: {}",
                path.display()
            )
            .into());
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                collect(root, &entry?.path(), files)?;
            }
        } else {
            if !metadata.is_file() {
                return Err(
                    format!("native UI asset must be a regular file: {}", path.display()).into(),
                );
            }
            files.push(
                path.strip_prefix(root)?
                    .to_str()
                    .ok_or("native UI asset paths must be UTF-8")?
                    .replace(std::path::MAIN_SEPARATOR, "/"),
            );
        }
        Ok(())
    }

    println!("cargo:rerun-if-changed={}", root.display());
    if !fs::symlink_metadata(root)
        .map_err(|e| {
            format!(
                "failed to inspect native UI directory {}: {e}",
                root.display()
            )
        })?
        .is_dir()
    {
        return Err(format!("native UI path must be a directory: {}", root.display()).into());
    }
    let mut files = Vec::new();
    collect(root, root, &mut files)?;
    files.sort_unstable();
    if files
        .binary_search_by(|path| path.as_str().cmp("index.html"))
        .is_err()
    {
        return Err(format!(
            "native UI assets must include index.html: {}",
            root.display()
        )
        .into());
    }
    let unhashed: Vec<_> = files
        .iter()
        .filter(|path| path.starts_with("assets/") && !hashed_asset::is_hashed_asset(path))
        .collect();
    if !unhashed.is_empty() {
        return Err(
            format!("native UI assets/ files must carry a content hash: {unhashed:?}").into(),
        );
    }

    let out = std::path::PathBuf::from(std::env::var("OUT_DIR")?);
    let compressed = out.join(name);
    if compressed.exists() {
        fs::remove_dir_all(&compressed)?;
    }
    fs::create_dir(&compressed)?;
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let workers = std::env::var("NUM_JOBS")
        .ok()
        .and_then(|jobs| jobs.parse::<usize>().ok())
        .map_or(workers, |jobs| workers.min(jobs.max(1)));
    let encoded = std::thread::scope(|scope| {
        #[allow(
            clippy::needless_collect,
            reason = "spawn all worker threads before joining"
        )]
        let tasks: Vec<_> = files
            .chunks(files.len().div_ceil(workers))
            .map(|chunk| {
                scope.spawn(|| {
                    chunk
                        .iter()
                        .map(|path| encode(&root.join(path)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        tasks
            .into_iter()
            .flat_map(|task| task.join().expect("native UI compression panicked"))
            .collect::<BuildResult<Vec<_>>>()
    })?;
    let mut generated = String::from("&[\n");
    for (index, (path, encoded)) in files.iter().zip(encoded).enumerate() {
        if let Some(Compressed { br, gzip, len }) = encoded {
            let br_file = compressed.join(format!("{index}.br"));
            let gzip_file = compressed.join(format!("{index}.gz"));
            fs::write(&br_file, br)?;
            fs::write(&gzip_file, gzip)?;
            writeln!(
                generated,
                "    ({path:?}, EmbeddedAsset::Encoded {{ br: include_bytes!({:?}), gzip: include_bytes!({:?}), len: {len} }}),",
                br_file.to_str().ok_or("OUT_DIR must be UTF-8")?,
                gzip_file.to_str().ok_or("OUT_DIR must be UTF-8")?,
            )?;
        } else {
            let file = root.join(path);
            let file = file.to_str().ok_or("native UI asset paths must be UTF-8")?;
            writeln!(
                generated,
                "    ({path:?}, EmbeddedAsset::Identity(include_bytes!({file:?}))),"
            )?;
        }
    }
    generated.push_str("]\n");
    fs::write(out.join(format!("{name}_assets.rs")), generated)?;
    Ok(())
}

#[cfg(all(unix, feature = "native-ui"))]
struct Compressed {
    br: Vec<u8>,
    gzip: Vec<u8>,
    len: usize,
}

#[cfg(all(unix, feature = "native-ui"))]
fn encode(file: &std::path::Path) -> BuildResult<Option<Compressed>> {
    use std::io::Write;

    const TEXT: &[&str] = &["css", "html", "js", "json", "svg", "txt", "webmanifest"];
    if !file
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| TEXT.contains(&extension))
    {
        return Ok(None);
    }
    let raw = std::fs::read(file)?;
    let mut br = brotli::CompressorWriter::new(Vec::new(), 4096, 11, 22);
    br.write_all(&raw)?;
    let br = br.into_inner();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gzip.write_all(&raw)?;
    let gzip = gzip.finish()?;
    let len = raw.len();
    Ok((br.len().max(gzip.len()) < len).then_some(Compressed { br, gzip, len }))
}
