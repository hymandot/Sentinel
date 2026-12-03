use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use sentinel_engine::{
    Alert, Config, Engine, Metrics,
    capture::{Capture, Frame},
};
use sentinel_storage::{End, Mode, Store};
use tokio::sync::mpsc::{self, Sender};

const CHANNEL_BATCHES: usize = 8;
const ALERT_BATCH: usize = 64;
const CHECKPOINT_FRAMES: u64 = 65_536;
const CHECKPOINT_INTERVAL: Duration = Duration::from_millis(750);

struct Batch {
    alerts: Vec<Alert>,
    metrics: Option<Metrics>,
}

pub struct Session {
    engine: Engine,
    sender: Sender<Batch>,
    stop: Arc<AtomicBool>,
    alerts: Vec<Alert>,
    checkpoint: Instant,
    last_metrics: Metrics,
    closed: bool,
}

impl Session {
    pub fn stopped(&self) -> bool {
        self.closed || self.stop.load(Ordering::Relaxed)
    }

    pub fn packet(&mut self, frame: Frame<'_>) {
        let sender = &self.sender;
        let queue = &mut self.alerts;
        let closed = &mut self.closed;
        self.engine
            .ingest(frame, |alert| enqueue(sender, queue, closed, alert));
        let frames = self.engine.frames();
        if frames.is_multiple_of(CHECKPOINT_FRAMES)
            || (frames & 255 == 0 && self.checkpoint.elapsed() >= CHECKPOINT_INTERVAL)
        {
            self.checkpoint();
        }
    }

    pub fn advance(&mut self, clock_ns: u64) {
        let sender = &self.sender;
        let queue = &mut self.alerts;
        let closed = &mut self.closed;
        self.engine
            .advance(clock_ns, |alert| enqueue(sender, queue, closed, alert));
        if self.checkpoint.elapsed() >= CHECKPOINT_INTERVAL {
            self.checkpoint();
        }
    }

    #[cfg(feature = "live")]
    pub(crate) fn capture_drops(&mut self, count: u64) {
        self.engine.capture_drops(count);
    }

    fn checkpoint(&mut self) {
        self.checkpoint = Instant::now();
        let metrics = self.engine.metrics();
        if !self.closed && (metrics != self.last_metrics || !self.alerts.is_empty()) {
            let alerts = std::mem::replace(&mut self.alerts, Vec::with_capacity(ALERT_BATCH));
            self.last_metrics = metrics;
            self.closed = self
                .sender
                .blocking_send(Batch {
                    alerts,
                    metrics: Some(metrics),
                })
                .is_err();
        }
    }

    fn finish(&mut self) {
        let sender = &self.sender;
        let queue = &mut self.alerts;
        let closed = &mut self.closed;
        self.engine
            .finish(|alert| enqueue(sender, queue, closed, alert));
        self.checkpoint();
    }
}

fn enqueue(sender: &Sender<Batch>, queue: &mut Vec<Alert>, closed: &mut bool, alert: Alert) {
    if *closed {
        return;
    }
    queue.push(alert);
    if queue.len() == ALERT_BATCH {
        let alerts = std::mem::replace(queue, Vec::with_capacity(ALERT_BATCH));
        *closed = sender
            .blocking_send(Batch {
                alerts,
                metrics: None,
            })
            .is_err();
    }
}

pub async fn offline(store: Store, config: Config, input: PathBuf) -> Result<(i64, Metrics)> {
    ensure!(
        input
            .metadata()
            .with_context(|| format!("inspect {}", input.display()))?
            .is_file(),
        "capture input must be a regular file"
    );
    let file = File::open(&input).with_context(|| format!("open {}", input.display()))?;
    run(store, config, Mode::Offline, move |session| {
        let mut capture = Capture::new(BufReader::with_capacity(128 * 1024, file))?;
        while !session.stopped() {
            let Some(frame) = capture.next_frame()? else {
                break;
            };
            session.packet(frame);
        }
        Ok(())
    })
    .await
}

pub async fn run(
    store: Store,
    config: Config,
    mode: Mode,
    capture: impl FnOnce(&mut Session) -> Result<()> + Send + 'static,
) -> Result<(i64, Metrics)> {
    let engine = Engine::new(config)?;
    let id = store.start(mode).await?;
    let (sender, mut receiver) = mpsc::channel(CHANNEL_BATCHES);
    let stop = Arc::new(AtomicBool::new(false));
    let listener = {
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            crate::shutdown_signal().await;
            stop.store(true, Ordering::Relaxed);
        })
    };
    let worker = tokio::task::spawn_blocking(move || {
        let mut session = Session {
            engine,
            sender,
            stop,
            alerts: Vec::with_capacity(ALERT_BATCH),
            checkpoint: Instant::now(),
            last_metrics: Metrics::default(),
            closed: false,
        };
        let result = capture(&mut session);
        let interrupted = session.stopped();
        if result.is_ok() {
            session.finish();
        } else {
            session.checkpoint();
        }
        (session.engine.metrics(), interrupted, result)
    });
    let mut batches = Vec::with_capacity(CHANNEL_BATCHES);
    let mut alerts = Vec::with_capacity(CHANNEL_BATCHES * ALERT_BATCH);
    let mut saved_metrics = None;
    let mut persistence = Ok(());
    while receiver.recv_many(&mut batches, CHANNEL_BATCHES).await != 0 {
        let mut newest = None;
        for mut batch in batches.drain(..) {
            alerts.append(&mut batch.alerts);
            newest = batch.metrics.or(newest);
        }
        if let Err(error) = store.write(id, &alerts, newest, None).await {
            receiver.close();
            persistence = Err(error);
            break;
        }
        saved_metrics = newest.or(saved_metrics);
        alerts.clear();
    }
    drop(receiver);
    let worker = worker.await;
    listener.abort();
    if let Err(error) = persistence {
        let _ = store.write(id, &[], saved_metrics, Some(End::Failed)).await;
        return Err(error).context("persist capture data");
    }
    let (metrics, interrupted, captured) = match worker {
        Ok(result) => result,
        Err(error) => {
            store
                .write(id, &[], saved_metrics, Some(End::Failed))
                .await?;
            return Err(error).context("run packet analysis worker");
        }
    };
    let end = if captured.is_err() {
        End::Failed
    } else if interrupted {
        End::Interrupted
    } else {
        End::Completed
    };
    store.write(id, &[], Some(metrics), Some(end)).await?;
    captured.with_context(|| format!("analyze capture for run {id}"))?;
    Ok((id, metrics))
}
