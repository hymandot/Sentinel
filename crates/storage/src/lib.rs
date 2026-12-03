mod export;

pub use export::{Export, Format};

use std::fs::OpenOptions;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use sentinel_engine::{Alert, Metrics, Severity, Signal};
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, Transaction};

const CORRELATION_NS: i64 = 300_000_000_000;
const MAX_PAGE: u32 = 200;

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

#[derive(Clone, Copy, Debug)]
pub enum Mode {
    Offline,
    Live,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Live => "live",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum End {
    Completed,
    Failed,
    Interrupted,
}

impl End {
    fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Run {
    pub id: i64,
    pub mode: String,
    pub status: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub metrics: Metrics,
}

#[derive(Debug, Serialize)]
pub struct StoredAlert {
    pub id: i64,
    pub run_id: i64,
    pub incident_id: i64,
    #[serde(flatten)]
    pub alert: Alert,
}

#[derive(Debug, Serialize)]
pub struct Incident {
    pub id: i64,
    pub run_id: i64,
    pub source: String,
    pub first_ns: i64,
    pub last_ns: i64,
    pub alert_count: i64,
    pub score: u8,
    pub severity: Severity,
    pub signals: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_before: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Filter {
    pub run_id: Option<i64>,
    pub incident_id: Option<i64>,
    pub before: Option<i64>,
    pub min_score: Option<u8>,
    pub max_score: Option<u8>,
    pub limit: Option<u32>,
}

impl Filter {
    fn limit(self) -> u32 {
        self.limit.unwrap_or(50).clamp(1, MAX_PAGE)
    }
}

impl Store {
    pub async fn open(path: &Path) -> Result<Self> {
        if !path.exists() {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            if let Err(error) = options.open(path)
                && error.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(error).with_context(|| format!("create database {}", path.display()));
            }
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .pragma("secure_delete", "ON");
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .with_context(|| format!("open database {}", path.display()))?;
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&pool)
            .await?;
        ensure!(
            version <= 1,
            "database schema version {version} is unsupported"
        );
        if version == 0 {
            let mut tx = pool.begin().await?;
            sqlx::raw_sql(include_str!("schema.sql"))
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        Ok(Self { pool })
    }

    pub async fn revision(&self) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT revision FROM metadata WHERE id = 1")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn start(&self, mode: Mode) -> Result<i64> {
        let mut tx = self.pool.begin().await?;
        let id = sqlx::query(
            "INSERT INTO runs (mode, status, started_at, metrics) VALUES (?, 'running', ?, ?)",
        )
        .bind(mode.as_str())
        .bind(now())
        .bind(serde_json::to_string(&Metrics::default())?)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        bump(&mut tx).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn write(
        &self,
        id: i64,
        alerts: &[Alert],
        metrics: Option<Metrics>,
        end: Option<End>,
    ) -> Result<()> {
        if alerts.is_empty() && metrics.is_none() && end.is_none() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("UPDATE runs SET metrics = COALESCE(?, metrics), status = COALESCE(?, status), ended_at = COALESCE(?, ended_at) WHERE id = ? AND status = 'running'")
            .bind(metrics.map(|metrics| serde_json::to_string(&metrics)).transpose()?)
            .bind(end.map(End::as_str)).bind(end.map(|_| now())).bind(id)
            .execute(&mut *tx).await?.rows_affected();
        ensure!(changed == 1, "run {id} is missing or finalized");
        for alert in alerts {
            let incident_id = correlate(&mut tx, id, alert).await?;
            sqlx::query(
                "INSERT INTO alerts (run_id, incident_id, score, data) VALUES (?, ?, ?, ?)",
            )
            .bind(id)
            .bind(incident_id)
            .bind(alert.score)
            .bind(serde_json::to_string(alert)?)
            .execute(&mut *tx)
            .await?;
        }
        bump(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn run(&self, id: Option<i64>) -> Result<Option<Run>> {
        let row = if let Some(id) = id {
            sqlx::query("SELECT * FROM runs WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
        } else {
            sqlx::query("SELECT * FROM runs ORDER BY id DESC LIMIT 1")
                .fetch_optional(&self.pool)
                .await?
        };
        row.map(read_run).transpose()
    }

    pub async fn runs(&self, filter: Filter) -> Result<Page<Run>> {
        let mut query = QueryBuilder::new("SELECT * FROM runs WHERE 1 = 1");
        append_before(&mut query, filter);
        let rows = query.build().fetch_all(&self.pool).await?;
        page(rows, filter, read_run)
    }

    pub async fn alerts(&self, filter: Filter) -> Result<Page<StoredAlert>> {
        let mut query =
            QueryBuilder::new("SELECT id, run_id, incident_id, data FROM alerts WHERE 1 = 1");
        if let Some(id) = filter.incident_id {
            query.push(" AND incident_id = ").push_bind(id);
        }
        append_filters(&mut query, filter);
        let rows = query.build().fetch_all(&self.pool).await?;
        page(rows, filter, |row| {
            Ok(StoredAlert {
                id: row.try_get("id")?,
                run_id: row.try_get("run_id")?,
                incident_id: row.try_get("incident_id")?,
                alert: serde_json::from_str(row.try_get("data")?)?,
            })
        })
    }

    pub async fn incidents(&self, filter: Filter) -> Result<Page<Incident>> {
        let mut query = QueryBuilder::new("SELECT * FROM incidents WHERE 1 = 1");
        append_filters(&mut query, filter);
        let rows = query.build().fetch_all(&self.pool).await?;
        page(rows, filter, |row| {
            let score: u8 = row.try_get("score")?;
            let mask: i64 = row.try_get("signals")?;
            Ok(Incident {
                id: row.try_get("id")?,
                run_id: row.try_get("run_id")?,
                source: row.try_get("source")?,
                first_ns: row.try_get("first_ns")?,
                last_ns: row.try_get("last_ns")?,
                alert_count: row.try_get("alert_count")?,
                score,
                severity: Severity::from_score(score),
                signals: SIGNALS
                    .into_iter()
                    .filter(|signal| mask & signal_mask(*signal) != 0)
                    .map(Signal::as_str)
                    .collect(),
            })
        })
    }

    pub async fn purge(&self, days: u16) -> Result<u64> {
        ensure!(days > 0, "retention must be at least one day");
        let mut tx = self.pool.begin().await?;
        let cutoff = now().saturating_sub(i64::from(days) * 86_400);
        let count = sqlx::query("DELETE FROM runs WHERE ended_at < ?")
            .bind(cutoff)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if count > 0 {
            bump(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(count)
    }
}

fn read_run(row: SqliteRow) -> Result<Run> {
    Ok(Run {
        id: row.try_get("id")?,
        mode: row.try_get("mode")?,
        status: row.try_get("status")?,
        started_at: row.try_get("started_at")?,
        ended_at: row.try_get("ended_at")?,
        metrics: serde_json::from_str(row.try_get("metrics")?)?,
    })
}

fn append_filters(query: &mut QueryBuilder<'_, Sqlite>, filter: Filter) {
    if let Some(id) = filter.run_id {
        query.push(" AND run_id = ").push_bind(id);
    }
    if let Some(score) = filter.min_score {
        query.push(" AND score >= ").push_bind(score);
    }
    if let Some(score) = filter.max_score {
        query.push(" AND score <= ").push_bind(score);
    }
    append_before(query, filter);
}

fn append_before(query: &mut QueryBuilder<'_, Sqlite>, filter: Filter) {
    if let Some(id) = filter.before {
        query.push(" AND id < ").push_bind(id);
    }
    query
        .push(" ORDER BY id DESC LIMIT ")
        .push_bind(filter.limit() + 1);
}

fn page<T>(
    mut rows: Vec<SqliteRow>,
    filter: Filter,
    decode: impl FnMut(SqliteRow) -> Result<T>,
) -> Result<Page<T>> {
    let limit = filter.limit() as usize;
    let next_before = if rows.len() > limit {
        rows.truncate(limit);
        Some(rows[limit - 1].try_get("id")?)
    } else {
        None
    };
    let items = rows.into_iter().map(decode).collect::<Result<Vec<_>>>()?;
    Ok(Page { items, next_before })
}

async fn correlate(tx: &mut Transaction<'_, Sqlite>, run_id: i64, alert: &Alert) -> Result<i64> {
    let time = i64::try_from(alert.time_ns)?;
    let source = alert.source.to_string();
    let mask = signal_mask(alert.signal);
    let previous = sqlx::query("SELECT id, first_ns, last_ns, alert_count, signals, max_alert_score FROM incidents WHERE run_id = ? AND source = ? AND last_ns >= ? AND first_ns <= ? ORDER BY last_ns DESC, id DESC LIMIT 1")
        .bind(run_id).bind(&source).bind(time.saturating_sub(CORRELATION_NS))
        .bind(time.saturating_add(CORRELATION_NS)).fetch_optional(&mut **tx).await?;
    if let Some(row) = previous {
        let id: i64 = row.try_get("id")?;
        let first: i64 = row.try_get("first_ns")?;
        let last: i64 = row.try_get("last_ns")?;
        let previous_count: i64 = row.try_get("alert_count")?;
        let count = previous_count.saturating_add(1);
        let previous_mask: i64 = row.try_get("signals")?;
        let new_mask = previous_mask | mask;
        let previous_max: u8 = row.try_get("max_alert_score")?;
        let max_score = previous_max.max(alert.score);
        let diversity = (new_mask.count_ones() - 1) * 8;
        let recurrence = ((count - 1).min(4) * 2) as u32;
        let score = (u32::from(max_score) + diversity + recurrence).min(100) as u8;
        sqlx::query("UPDATE incidents SET first_ns = ?, last_ns = ?, alert_count = ?, signals = ?, max_alert_score = ?, score = ? WHERE id = ?")
            .bind(first.min(time)).bind(last.max(time)).bind(count).bind(new_mask).bind(max_score)
            .bind(score).bind(id).execute(&mut **tx).await?;
        return Ok(id);
    }
    Ok(sqlx::query("INSERT INTO incidents (run_id, source, first_ns, last_ns, alert_count, signals, max_alert_score, score) VALUES (?, ?, ?, ?, 1, ?, ?, ?)")
        .bind(run_id).bind(source).bind(time).bind(time).bind(mask).bind(alert.score).bind(alert.score)
        .execute(&mut **tx).await?.last_insert_rowid())
}

async fn bump(tx: &mut Transaction<'_, Sqlite>) -> Result<()> {
    sqlx::query("UPDATE metadata SET revision = revision + 1 WHERE id = 1")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

const SIGNALS: [Signal; 5] = [
    Signal::SynFanout,
    Signal::SynBurst,
    Signal::DnsEncodedLabels,
    Signal::DnsNxdomain,
    Signal::FlowAnomaly,
];

fn signal_mask(signal: Signal) -> i64 {
    match signal {
        Signal::SynFanout => 1,
        Signal::SynBurst => 2,
        Signal::DnsEncodedLabels => 4,
        Signal::DnsNxdomain => 8,
        Signal::FlowAnomaly => 16,
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
