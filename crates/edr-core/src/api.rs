use crate::detection::{Alert, DetectionEngine, Rule};
use crate::event::SensorStats;
use crate::process_tree::{ProcessNode, ProcessTree};
use crate::response::{ResponseDispatcher, ResponseMode, ResponseRecord};
use crate::storage::Storage;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tower_http::cors::CorsLayer;

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub tree: Arc<RwLock<ProcessTree>>,
    pub engine: Arc<Mutex<DetectionEngine>>,
    pub dispatcher: Arc<Mutex<ResponseDispatcher>>,
    pub sensor_stats: Arc<RwLock<SensorStats>>,
}

#[derive(Serialize)]
struct StatusDto {
    platform: &'static str,
    mode: ResponseMode,
    circuit_tripped: bool,
    rules_loaded: usize,
    process_tree_nodes: usize,
    events_stored: u64,
    sensor: SensorStats,
}

#[derive(Deserialize)]
struct SetModeRequest {
    mode: ResponseMode,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard_html))
        .route("/api/status", get(get_status))
        .route("/api/mode", post(set_mode))
        .route("/api/alerts", get(get_alerts))
        .route("/api/responses", get(get_responses))
        .route("/api/responses/:id/approve", post(approve_response))
        .route("/api/responses/:id/undo", post(undo_response))
        .route("/api/processes", get(get_processes))
        .route("/api/rules", get(get_rules))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn get_status(State(state): State<AppState>) -> Json<StatusDto> {
    let dispatcher = state.dispatcher.lock().await;
    let engine = state.engine.lock().await;
    let tree = state.tree.read().await;
    let sensor = state.sensor_stats.read().await.clone();
    let events_stored = state.storage.count_events().unwrap_or(0);

    Json(StatusDto {
        platform: if cfg!(target_os = "windows") { "windows" } else { "linux" },
        mode: dispatcher.mode(),
        circuit_tripped: dispatcher.is_circuit_tripped(),
        rules_loaded: engine.rules().len(),
        process_tree_nodes: tree.len(),
        events_stored,
        sensor,
    })
}

async fn set_mode(
    State(state): State<AppState>,
    Json(req): Json<SetModeRequest>,
) -> Json<serde_json::Value> {
    let mut dispatcher = state.dispatcher.lock().await;
    dispatcher.set_mode(req.mode);
    Json(serde_json::json!({ "ok": true, "mode": dispatcher.mode() }))
}

async fn get_alerts(State(state): State<AppState>) -> Result<Json<Vec<Alert>>, StatusCode> {
    state
        .storage
        .list_alerts(100)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_responses(
    State(state): State<AppState>,
) -> Result<Json<Vec<ResponseRecord>>, StatusCode> {
    state
        .storage
        .list_responses(100)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn approve_response(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ResponseRecord>, StatusCode> {
    let record = state
        .storage
        .get_response(&id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    let mut dispatcher = state.dispatcher.lock().await;
    let updated = dispatcher.approve(&record).await;
    let _ = state.storage.upsert_response(&updated);
    Ok(Json(updated))
}

async fn undo_response(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ResponseRecord>, StatusCode> {
    let record = state
        .storage
        .get_response(&id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    let dispatcher = state.dispatcher.lock().await;
    let updated = dispatcher.undo(&record).await;
    let _ = state.storage.upsert_response(&updated);
    Ok(Json(updated))
}

async fn get_processes(State(state): State<AppState>) -> Json<Vec<ProcessNode>> {
    let tree = state.tree.read().await;
    Json(tree.snapshot(200))
}

async fn get_rules(State(state): State<AppState>) -> Json<Vec<Rule>> {
    let engine = state.engine.lock().await;
    Json(engine.rules().to_vec())
}

async fn dashboard_html() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}
