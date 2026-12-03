use std::path::Path;

use sentinel_engine::{Alert, Evidence, Metrics, Severity, Signal, packet::Protocol};
use sentinel_storage::{End, Export, Filter, Format, Mode, Store};

fn signal(time_seconds: u64, signal: Signal, score: u8) -> Alert {
    Alert {
        time_ns: time_seconds * 1_000_000_000,
        source: "192.0.2.42".parse().unwrap(),
        peer: None,
        protocol: Protocol::Tcp,
        signal,
        score,
        severity: Severity::from_score(score),
        evidence: Evidence::Threshold {
            observed: 24,
            threshold: 24,
            window_seconds: 30,
        },
    }
}

async fn open(path: &Path) -> Store {
    Store::open(path).await.unwrap()
}

async fn export_all(store: &Store, format: Format, filter: Filter) -> Vec<u8> {
    let mut export = Export::new(format, filter);
    let mut data = Vec::new();
    while let Some(chunk) = export.next(store).await.unwrap() {
        data.extend(chunk);
    }
    data
}

#[tokio::test]
async fn incident_rollup_is_atomic_persistent_and_bounded_by_run_and_time() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store.sqlite3");
    let store = open(&path).await;
    let empty = store.revision().await.unwrap();
    let id = store.start(Mode::Offline).await.unwrap();
    let alerts = [
        signal(1000, Signal::SynFanout, 72),
        signal(1200, Signal::SynBurst, 54),
        signal(1300, Signal::SynBurst, 54),
        signal(1601, Signal::SynFanout, 72),
    ];
    let metrics = Metrics {
        alerts: 4,
        ..Metrics::default()
    };
    store
        .write(id, &alerts, Some(metrics), Some(End::Completed))
        .await
        .unwrap();
    assert!(store.revision().await.unwrap() > empty);
    let second = store.start(Mode::Offline).await.unwrap();
    store
        .write(second, &alerts[..1], None, Some(End::Interrupted))
        .await
        .unwrap();
    assert!(store.write(id, &alerts, None, None).await.is_err());
    drop(store);

    let store = open(&path).await;
    let run = store.run(Some(id)).await.unwrap().unwrap();
    assert_eq!(run.status, "completed");
    assert_eq!(run.metrics, metrics);
    let found = store
        .incidents(Filter {
            run_id: Some(id),
            ..Filter::default()
        })
        .await
        .unwrap();
    assert_eq!(found.items.len(), 2);
    let combined = &found.items[1];
    assert_eq!(combined.first_ns, 1_000_000_000_000);
    assert_eq!(combined.last_ns, 1_300_000_000_000);
    assert_eq!(combined.alert_count, 3);
    assert_eq!(combined.score, 84);
    assert_eq!(combined.signals, ["syn_fanout", "syn_burst"]);
    let filtered = store
        .alerts(Filter {
            incident_id: Some(combined.id),
            min_score: Some(70),
            ..Filter::default()
        })
        .await
        .unwrap();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].alert, alerts[0]);

    let nonexistent_source = Alert {
        time_ns: u64::MAX,
        ..alerts[0].clone()
    };
    let run = store.start(Mode::Offline).await.unwrap();
    assert!(
        store
            .write(
                run,
                &[alerts[0].clone(), nonexistent_source],
                None,
                Some(End::Completed)
            )
            .await
            .is_err()
    );
    let filter = Filter {
        run_id: Some(run),
        ..Filter::default()
    };
    assert!(store.alerts(filter).await.unwrap().items.is_empty());
    assert!(store.incidents(filter).await.unwrap().items.is_empty());
    assert_eq!(
        store.run(Some(run)).await.unwrap().unwrap().status,
        "running"
    );
}

#[tokio::test]
async fn export_streams_multiple_pages_in_json_and_csv_and_purge_cascades() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("store.sqlite3");
    let store = open(&path).await;
    let id = store.start(Mode::Offline).await.unwrap();
    let alerts = vec![signal(20, Signal::SynFanout, 72); 203];
    store
        .write(id, &alerts, None, Some(End::Completed))
        .await
        .unwrap();
    let first = store
        .alerts(Filter {
            limit: Some(1),
            ..Filter::default()
        })
        .await
        .unwrap();
    let before = first.next_before;
    assert_eq!(before, Some(first.items[0].id));
    let second = store
        .alerts(Filter {
            before,
            limit: Some(1),
            ..Filter::default()
        })
        .await
        .unwrap();
    assert!(second.items[0].id < first.items[0].id);

    let json = export_all(&store, Format::Json, Filter::default()).await;
    let array: Vec<serde_json::Value> = serde_json::from_slice(&json).unwrap();
    assert_eq!(array.len(), 203);
    let csv = export_all(&store, Format::Csv, Filter::default()).await;
    let mut reader = csv::Reader::from_reader(csv.as_slice());
    assert_eq!(reader.headers().unwrap().len(), 11);
    let records: Vec<_> = reader.records().collect::<Result<_, _>>().unwrap();
    assert_eq!(records.len(), 203);
    assert_eq!(&records[0][4], "192.0.2.42");

    let maintenance =
        sqlx::SqlitePool::connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
    sqlx::query("UPDATE runs SET ended_at = 1 WHERE id = ?")
        .bind(id)
        .execute(&maintenance)
        .await
        .unwrap();
    assert_eq!(store.purge(1).await.unwrap(), 1);
    assert!(store.run(Some(id)).await.unwrap().is_none());
    assert!(
        store
            .incidents(Filter::default())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        store
            .alerts(Filter::default())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        export_all(&store, Format::Json, Filter::default()).await,
        b"[]\n"
    );
}
