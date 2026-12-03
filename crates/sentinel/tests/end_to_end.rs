#[allow(dead_code)]
#[path = "../../engine/tests/support/mod.rs"]
mod support;

use std::fs::{self, File};
use std::process::{Command, Output};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use sentinel_storage::Store;
use serde_json::Value;
use tokio::sync::watch;
use tower::ServiceExt;

fn sentinel(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(args)
        .output()
        .unwrap()
}

async fn request(app: &Router, path: &str, host: &str) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .header("host", host)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, body.to_vec())
}

#[tokio::test]
async fn cli_ingest_then_serve_dashboard_api_stream_and_export() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("input.pcap");
    let db = tmp.path().join("data.sqlite3");
    let (samples, _) = support::rule_cases(1);
    support::pcap(File::create(&path).unwrap(), &samples).unwrap();
    let output = sentinel(&[
        "--db",
        db.to_str().unwrap(),
        "analyze",
        path.to_str().unwrap(),
        "--authorized",
        "--scope",
        "192.0.2.0/24",
        "--rules-only",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["run_id"], 1);
    assert_eq!(report["metrics"]["packets"], samples.len());
    assert_eq!(report["metrics"]["alerts"], 4);
    assert_eq!(report["metrics"]["active_flows"], 0);
    let store = Store::open(&db).await.unwrap();
    let (sender, changes) = watch::channel(store.revision().await.unwrap());
    let app = sentinel::api::router(store, changes, true);

    let (status, dashboard) = request(&app, "/", "127.0.0.1:8080").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8(dashboard)
            .unwrap()
            .contains("Network monitoring")
    );
    assert_eq!(
        request(&app, "/style.css", "localhost:8080").await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "/app.js", "[::1]:8080").await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "/api/health", "127.0.0.1").await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "/api/health", "external.test").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "/api/runs/2", "localhost").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "/api/alerts?limit=0", "localhost").await.0,
        StatusCode::BAD_REQUEST
    );
    let (_, body) = request(
        &app,
        "/api/alerts?run_id=1&min_score=65&limit=1",
        "localhost",
    )
    .await;
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["items"].as_array().unwrap().len(), 1);
    assert!(response["next_before"].as_i64().is_some());
    let (_, body) = request(&app, "/api/metrics", "localhost").await;
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["metrics"], report["metrics"]);
    let (_, body) = request(&app, "/api/incidents?run_id=1", "localhost").await;
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["items"].as_array().unwrap().len(), 2);
    let (_, body) = request(&app, "/api/export/json?run_id=1", "localhost").await;
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response.as_array().unwrap().len(), 4);
    let (status, body) = request(&app, "/api/export/csv?run_id=1&min_score=65", "localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(String::from_utf8(body).unwrap().lines().count(), 3);
    drop(sender);
    let (status, body) = request(&app, "/api/stream", "localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8(body).unwrap().contains("event: update"));

    let output = sentinel(&[
        "--db",
        db.to_str().unwrap(),
        "export",
        "--format",
        "csv",
        "--run-id",
        "1",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().lines().count(), 5);
}

#[tokio::test]
async fn authorization_and_truncated_capture_have_distinct_outcomes() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("input.pcap");
    let db = tmp.path().join("data.sqlite3");
    let mut bytes = Vec::new();
    let (samples, _) = support::rule_cases(1);
    support::pcap(&mut bytes, &samples).unwrap();
    bytes.pop();
    fs::write(&input, bytes).unwrap();
    let baseline = [
        "--db",
        db.to_str().unwrap(),
        "analyze",
        input.to_str().unwrap(),
    ];

    let denied = sentinel(&baseline);
    assert!(!denied.status.success());
    assert!(!db.exists());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--authorized"));

    let mut authorized = baseline.to_vec();
    authorized.extend(["--authorized", "--rules-only"]);
    let malformed = sentinel(&authorized);
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("capture I/O"));
    let run = Store::open(&db)
        .await
        .unwrap()
        .run(None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, "failed");
    assert_eq!(run.metrics.frames, (samples.len() - 1) as u64);
}

#[cfg(feature = "live")]
#[test]
fn live_capture_requires_authorized_non_default_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("data.sqlite3");
    let result = sentinel(&[
        "--db",
        db.to_str().unwrap(),
        "live",
        "--interface",
        "never-opened",
        "--authorized",
        "--scope",
        "0.0.0.0/0",
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("explicit, non-default CIDRs"));
}
