#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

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
use tao::dpi::LogicalSize;
use tao::event::{Event as TaoEvent, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop};
use tao::window::WindowBuilder;
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use wry::WebViewBuilder;

fn resolve_project_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.join("rules").is_dir() {
                return ancestor.to_path_buf();
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn spawn_edr_backend(root: PathBuf) -> String {
    let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async move {
            let rules_dir = root.join("rules");
            let db_path = root.join("edr.db");
            let quarantine_dir = root.join("quarantine");
            let replay_path = root.join("fixtures").join("attack_replay.jsonl");

            let storage = Arc::new(Storage::open(&db_path).expect("open sqlite"));
            let engine = Arc::new(Mutex::new(
                DetectionEngine::from_dir(&rules_dir).unwrap_or_else(|_| DetectionEngine::new(vec![])),
            ));
            let tree = Arc::new(RwLock::new(ProcessTree::default()));

            let responder: Arc<dyn Responder> = if cfg!(target_os = "windows") {
                Arc::new(WindowsResponder::new(&quarantine_dir))
            } else {
                Arc::new(LinuxResponder::new(&quarantine_dir))
            };
            let sensor: Arc<dyn Sensor> = if cfg!(target_os = "windows") {
                Arc::new(WindowsEtwSensor::default())
            } else {
                Arc::new(LinuxEbpfSensor::default())
            };

            let dispatcher = Arc::new(Mutex::new(ResponseDispatcher::new(
                ResponseMode::Monitor,
                5,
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
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);

            let sensor_h = Arc::clone(&sensor);
            let tx_s = tx.clone();
            tokio::spawn(async move {
                let _ = sensor_h.run(tx_s, shutdown_rx).await;
            });

            let stats_s = Arc::clone(&sensor);
            let stats_st = Arc::clone(&sensor_stats);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    *stats_st.write().await = stats_s.stats();
                }
            });

            if replay_path.is_file() {
                if let Ok(raw) = std::fs::read_to_string(&replay_path) {
                    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                        if let Ok(ev) = serde_json::from_str::<Event>(line) {
                            let _ = tx.send(ev).await;
                        }
                    }
                }
            }

            let p_storage = Arc::clone(&storage);
            let p_tree = Arc::clone(&tree);
            let p_engine = Arc::clone(&engine);
            let p_dispatcher = Arc::clone(&dispatcher);
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    let _ = p_storage.insert_event(&ev);
                    let alerts = {
                        let mut tw = p_tree.write().await;
                        tw.ingest(&ev);
                        let mut eng = p_engine.lock().await;
                        eng.evaluate(&ev, &tw)
                    };
                    for alert in alerts {
                        let _ = p_storage.insert_alert(&alert);
                        let rec = p_dispatcher.lock().await.handle_alert(&alert).await;
                        let _ = p_storage.upsert_response(&rec);
                    }
                }
            });

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let port = listener.local_addr().expect("local addr").port();
            let _ = port_tx.send(port);

            let app = router(state);
            let _ = axum::serve(listener, app).await;
        });
    });

    let port = port_rx.recv().unwrap_or(8080);
    format!("http://127.0.0.1:{port}")
}

fn main() -> anyhow::Result<()> {
    let root = resolve_project_root();
    let url = spawn_edr_backend(root);

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Lightweight Cross-Platform EDR")
        .with_inner_size(LogicalSize::new(1240.0, 820.0))
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_url(&url)
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let TaoEvent::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
    });
}
