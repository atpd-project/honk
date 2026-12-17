//! Full `honk-core` gateway entrypoint compiled into `honk-box` when built on
//! Unix with `--features core` (Linux/Android eBPF gateway + Clash/Native API).

use clap::Parser;
use honk_core::Cli;

/// Keep jemalloc's peak anonymous RSS tight across burst-to-idle transitions.
#[cfg(all(feature = "jemalloc", target_os = "linux"))]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: &[u8] = b"narenas:2,dirty_decay_ms:1000,muzzy_decay_ms:0,tcache_max:4096\0";

/// Keep the gateway's RSS high-water mark accountable at base-page granularity.
#[cfg(all(feature = "jemalloc", target_os = "linux"))]
fn disable_transparent_huge_pages() -> std::io::Result<()> {
    // SAFETY: prctl receives fixed integer arguments and no pointers.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_THP_DISABLE,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn block_on_worker<F, T>(runtime: &tokio::runtime::Runtime, future: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    runtime.block_on(runtime.spawn(future))?
}

pub fn run_with_args(args: Vec<String>) -> anyhow::Result<()> {
    honk_core::configure_process_environment();

    #[cfg(all(feature = "jemalloc", target_os = "linux"))]
    disable_transparent_huge_pages()?;

    let cli = Cli::parse_from(args);
    honk_core::preload_startup_btf(&cli);

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    #[cfg(target_os = "android")]
    builder.worker_threads(
        std::thread::available_parallelism().map_or(4, |cpus| cpus.get().clamp(2, 4)),
    );
    let runtime = builder.enable_all().build()?;
    block_on_worker(&runtime, async_main(cli))
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    if cli.command.is_some() {
        #[cfg(feature = "native-api")]
        let bridge = honk_native_api::gateway::GatewayNativeApiBridge::new();
        return honk_core::handle_clash_command_with_native(
            &cli,
            #[cfg(feature = "native-api")]
            Some(&bridge),
        )
        .await;
    }

    let result = honk_core::run_with_apis(
        cli,
        #[cfg(feature = "clash-api")]
        Some(Box::new(honk_clash_api::gateway::from_launch)),
        #[cfg(feature = "native-api")]
        Some(Box::new(
            honk_native_api::gateway::GatewayNativeApiBridge::new(),
        )),
    )
    .await;
    if let Err(error) = &result {
        tracing::error!("fatal error, shutting down: {error:#}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_level_future_runs_on_a_runtime_worker() {
        let caller = std::thread::current().id();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();

        let worker = block_on_worker(&runtime, async {
            Ok::<_, anyhow::Error>(std::thread::current().id())
        })
        .unwrap();

        assert_ne!(caller, worker);
    }

    #[test]
    fn explicit_runtime_keeps_time_and_io_enabled() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = tokio::spawn(async move { tokio::net::TcpStream::connect(address).await });
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), address.ip());
            client.await.unwrap().unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        });
    }
}
