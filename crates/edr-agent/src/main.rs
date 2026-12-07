use clap::{Parser, ValueEnum};
use edr_core::api::{router, AppState};
use edr_core::detection::DetectionEngine;
use edr_core::event::{Event, Responder, Sensor, SensorStats};
use edr_core::process_tree::ProcessTree;
use edr_core::response::{ResponseDispatcher, ResponseMode};
use edr_core::storage::Storage;
use edr_respond_linux::LinuxResponder;
use edr_respond_windows::WindowsResponder;
use edr_sensor_linux::LinuxEbpfSensor;
use edr_sensor_windows::WindowsEtwSensor;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tracing::{info, warn};

#[derive(Debug, Clone, ValueEnum)]
enum CliMode {
    Monitor,
    DryRun,
    Enforce,
}

impl From<CliMode> for ResponseMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Monitor => ResponseMode::Monitor,
            CliMode::DryRun => ResponseMode::DryRun,
            CliMode::Enforce => ResponseMode::Enforce,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "edr-agent", about = "Lightweight Cross-Platform EDR Agent")]
struct Args {
    #[arg(long, default_value = "rules")]
    rules: PathBuf,

    #[arg(long, default_value = "edr.db")]
    db: PathBuf,

    #[arg(long, default_value = "quarantine")]
    quarantine_dir: PathBuf,

    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,

    #[arg(long, value_enum, default_value = "monitor")]
    mode: CliMode,

    #[arg(long, default_value_t = 5)]
    max_actions_per_minute: usize,

    /// Optional JSONL event file to replay through the live detection pipeline
    #[arg(long)]
    replay: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let storage = Arc::new(Storage::open(&args.db)?);
    let engine = Arc::new(Mutex::new(DetectionEngine::from_dir(&args.rules)?));
    let tree = Arc::new(RwLock::new(ProcessTree::default()));

    let responder: Arc<dyn Responder> = if cfg!(target_os = "windows") {
        Arc::new(WindowsResponder::new(&args.quarantine_dir))
    } else {
        Arc::new(LinuxResponder::new(&args.quarantine_dir))
    };

    let sensor: Arc<dyn Sensor> = if cfg!(target_os = "windows") {
        Arc::new(WindowsEtwSensor::default())
    } else {
        Arc::new(LinuxEbpfSensor::default())
    };

    let dispatcher = Arc::new(Mutex::new(ResponseDispatcher::new(
        args.mode.into(),
        args.max_actions_per_minute,
        responder,
    )));
    let sensor_stats = Arc::new(RwLock::new(SensorStats::default()));

    let state = AppState {
        storage: Arc::clone(&storage),
        tree: Arc::clone(&tree),
        engine: Arc::clone(&engine),
        dispatcher: Arc::clone(&dispatcher),
        sensor_stats: Arc::clone(&sensor_stats),
    };

    let (tx, mut rx) = mpsc::channel::<Event>(4096);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn live OS sensor
    let sensor_handle = Arc::clone(&sensor);
    let tx_sensor = tx.clone();
    tokio::spawn(async move {
        if let Err(e) = sensor_handle.run(tx_sensor, shutdown_rx).await {
            warn!("Sensor exited with error: {e}");
        }
    });

    // Periodically sync sensor stats into shared AppState
    let stats_sensor = Arc::clone(&sensor);
    let stats_state = Arc::clone(&sensor_stats);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            *stats_state.write().await = stats_sensor.stats();
        }
    });

    // Optional replay fixture injection
    if let Some(replay_path) = args.replay {
        let tx_replay = tx.clone();
        tokio::spawn(async move {
            if let Ok(raw) = std::fs::read_to_string(&replay_path) {
                for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(ev) = serde_json::from_str::<Event>(line) {
                        let _ = tx_replay.send(ev).await;
                    }
                }
                info!("Replayed telemetry fixture from {}", replay_path.display());
            }
        });
    }

    // Core event processing pipeline
    let p_storage = Arc::clone(&storage);
    let p_tree = Arc::clone(&tree);
    let p_engine = Arc::clone(&engine);
    let p_dispatcher = Arc::clone(&dispatcher);
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let _ = p_storage.insert_event(&ev);
            let alerts = {
                let mut tree_w = p_tree.write().await;
                tree_w.ingest(&ev);
                let mut eng = p_engine.lock().await;
                eng.evaluate(&ev, &tree_w)
            };

            for alert in alerts {
                info!(
                    "[ALERT] {} ({}) pid={} proc={} lineage='{}'",
                    alert.rule_name, alert.mitre_id, alert.pid, alert.process_name, alert.lineage
                );
                let _ = p_storage.insert_alert(&alert);
                let record = p_dispatcher.lock().await.handle_alert(&alert).await;
                let _ = p_storage.upsert_response(&record);
            }
        }
    });

    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    info!("EDR dashboard & REST API listening on http://{}", args.listen);

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;

    Ok(())
}
