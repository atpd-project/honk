//! Memory watermark watchdog service (`services[type="oomkiller"]`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use honk_adapter::{Service, StartStage};
use honk_netstack::buffer::ChunkPool;
use honk_netstack::compat::pressure::{MemoryPressure, PressurePublisher};
use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

/// Memory pressure level classified by [`OomKillerService`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkLevel {
    Normal,
    High,
    Exceeded,
}

/// Optional injectable RSS sampler (bytes) for deterministic unit testing.
pub type RssSampler = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// Read the current process resident set size (bytes) on Linux via `/proc/self/statm`.
pub fn read_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only POSIX query.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size <= 0 {
            return None;
        }
        resident_pages.checked_mul(page_size as u64)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Background memory watermark watchdog implementing [`Service`].
pub struct OomKillerService {
    tag: String,
    memory_limit: u64,
    check_interval: Duration,
    kill_on_exceed: bool,
    sampler: RssSampler,
    ready: Arc<AtomicBool>,
    high_events: Arc<AtomicU64>,
    exceeded_events: Arc<AtomicU64>,
    pressure: Arc<PressurePublisher>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl OomKillerService {
    pub fn new(
        tag: impl Into<String>,
        memory_limit: u64,
        check_interval_secs: u64,
        kill_on_exceed: bool,
    ) -> Self {
        Self::with_sampler(
            tag,
            memory_limit,
            Duration::from_secs(check_interval_secs.max(1)),
            kill_on_exceed,
            Arc::new(read_process_rss_bytes),
        )
    }

    pub fn with_sampler(
        tag: impl Into<String>,
        memory_limit: u64,
        check_interval: Duration,
        kill_on_exceed: bool,
        sampler: RssSampler,
    ) -> Self {
        Self {
            tag: tag.into(),
            memory_limit,
            check_interval: check_interval.max(Duration::from_millis(50)),
            kill_on_exceed,
            sampler,
            ready: Arc::new(AtomicBool::new(false)),
            high_events: Arc::new(AtomicU64::new(0)),
            exceeded_events: Arc::new(AtomicU64::new(0)),
            pressure: Arc::new(PressurePublisher::new()),
            task: Mutex::new(None),
        }
    }

    pub fn evaluate_rss(&self, rss_bytes: u64) -> WatermarkLevel {
        if self.memory_limit == 0 {
            return WatermarkLevel::Normal;
        }
        if rss_bytes >= self.memory_limit {
            WatermarkLevel::Exceeded
        } else if rss_bytes.saturating_mul(100) >= self.memory_limit.saturating_mul(85) {
            WatermarkLevel::High
        } else {
            WatermarkLevel::Normal
        }
    }

    pub fn high_events(&self) -> u64 {
        self.high_events.load(Ordering::Acquire)
    }

    pub fn exceeded_events(&self) -> u64 {
        self.exceeded_events.load(Ordering::Acquire)
    }
}

#[async_trait]
impl Service for OomKillerService {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "oomkiller"
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        match stage {
            StartStage::Initialize => Ok(()),
            StartStage::Start => {
                if self.memory_limit == 0 {
                    info!(
                        service = %self.tag,
                        "oomkiller memory_limit is 0; watchdog running in passive mode"
                    );
                    self.ready.store(true, Ordering::Release);
                    return Ok(());
                }
                let tag = self.tag.clone();
                let limit = self.memory_limit;
                let interval = self.check_interval;
                let kill = self.kill_on_exceed;
                let sampler = Arc::clone(&self.sampler);
                let high = Arc::clone(&self.high_events);
                let exceeded = Arc::clone(&self.exceeded_events);
                let pressure = Arc::clone(&self.pressure);
                let handle = tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        ticker.tick().await;
                        let Some(rss) = (sampler)() else {
                            continue;
                        };
                        if rss >= limit {
                            exceeded.fetch_add(1, Ordering::AcqRel);
                            pressure.set(MemoryPressure::Critical);
                            ChunkPool::trim_all();
                            error!(
                                service = %tag,
                                rss_bytes = rss,
                                memory_limit = limit,
                                kill_on_exceed = kill,
                                "oomkiller: process RSS exceeded memory_limit"
                            );
                            if kill {
                                std::process::exit(137);
                            }
                        } else if rss.saturating_mul(100) >= limit.saturating_mul(85) {
                            high.fetch_add(1, Ordering::AcqRel);
                            pressure.set(MemoryPressure::Warning);
                            ChunkPool::trim_all();
                            warn!(
                                service = %tag,
                                rss_bytes = rss,
                                memory_limit = limit,
                                "oomkiller: process RSS reached >=85% high watermark"
                            );
                        } else {
                            pressure.set(MemoryPressure::None);
                        }
                    }
                });
                *self.task.lock() = Some(handle);
                self.ready.store(true, Ordering::Release);
                Ok(())
            }
            StartStage::PostStart | StartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.ready.store(false, Ordering::Release);
        self.pressure.set(MemoryPressure::None);
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oomkiller_classifies_watermarks_and_runs_lifecycle() {
        let rss = Arc::new(AtomicU64::new(900));
        let rss_clone = Arc::clone(&rss);
        let svc = OomKillerService::with_sampler(
            "oom-test",
            1000,
            Duration::from_millis(50),
            false,
            Arc::new(move || Some(rss_clone.load(Ordering::Relaxed))),
        );
        assert_eq!(svc.evaluate_rss(500), WatermarkLevel::Normal);
        assert_eq!(svc.evaluate_rss(850), WatermarkLevel::High);
        assert_eq!(svc.evaluate_rss(1000), WatermarkLevel::Exceeded);

        for stage in StartStage::ALL {
            svc.start(stage).await.unwrap();
        }
        assert!(svc.is_ready());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(svc.high_events() >= 1);

        rss.store(1200, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(svc.exceeded_events() >= 1);

        svc.close().await.unwrap();
        assert!(!svc.is_ready());
    }
}
