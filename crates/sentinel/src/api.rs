use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::get,
};
use sentinel_storage::{Export, Filter, Format, Store};
use serde::Deserialize;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

#[derive(Clone)]
struct Api {
    store: Store,
    changes: watch::Receiver<i64>,
    streams: Arc<Semaphore>,
    exports: Arc<Semaphore>,
}

#[derive(Debug)]
enum Failure {
    Invalid(&'static str),
    Missing,
    Busy,
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for Failure {
    fn from(error: anyhow::Error) -> Self {
        Self::Internal(error)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Invalid(error) => (StatusCode::BAD_REQUEST, error),
            Self::Missing => (StatusCode::NOT_FOUND, "run not found"),
            Self::Busy => (
                StatusCode::TOO_MANY_REQUESTS,
                "stream limit reached, retry later",
            ),
            Self::Internal(error) => {
                eprintln!("API request failed: {error:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database operation failed",
                )
            }
        };
        (status, Json(serde_json::json!({"error": error}))).into_response()
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
struct Parameters {
    run_id: Option<i64>,
    incident_id: Option<i64>,
    before: Option<i64>,
    min_score: Option<u8>,
    max_score: Option<u8>,
    limit: Option<u32>,
}

impl Parameters {
    fn filter(self) -> Result<Filter, Failure> {
        if [self.run_id, self.incident_id, self.before]
            .into_iter()
            .flatten()
            .any(|id| id < 1)
        {
            return Err(Failure::Invalid("IDs and cursors must be positive"));
        }
        if self.limit.is_some_and(|limit| !(1..=200).contains(&limit)) {
            return Err(Failure::Invalid("limit must be between 1 and 200"));
        }
        let minimum = self.min_score.unwrap_or(0);
        let maximum = self.max_score.unwrap_or(100);
        if minimum > maximum || maximum > 100 {
            return Err(Failure::Invalid(
                "score bounds must be ordered and within 0–100",
            ));
        }
        Ok(Filter {
            run_id: self.run_id,
            incident_id: self.incident_id,
            before: self.before,
            min_score: self.min_score,
            max_score: self.max_score,
            limit: self.limit,
        })
    }
}

pub fn router(store: Store, changes: watch::Receiver<i64>, enforce_loopback_host: bool) -> Router {
    let state = Api {
        store,
        changes,
        streams: Arc::new(Semaphore::new(16)),
        exports: Arc::new(Semaphore::new(4)),
    };
    Router::new()
        .route(
            "/",
            get(|| async {
                asset(
                    "text/html; charset=utf-8",
                    include_str!("../assets/index.html"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../assets/app.js"),
                )
            }),
        )
        .route(
            "/style.css",
            get(|| async {
                asset(
                    "text/css; charset=utf-8",
                    include_str!("../assets/style.css"),
                )
            }),
        )
        .route("/api/health", get(health))
        .route("/api/metrics", get(metrics))
        .route("/api/runs", get(runs))
        .route("/api/runs/{id}", get(run))
        .route("/api/alerts", get(alerts))
        .route("/api/incidents", get(incidents))
        .route("/api/stream", get(events))
        .route("/api/export/{format}", get(export))
        .with_state(state)
        .layer(middleware::from_fn(move |request, next| {
            protect(request, next, enforce_loopback_host)
        }))
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

fn loopback_host(authority: &str) -> bool {
    let Ok(authority) = authority.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let host = authority.host().trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

async fn protect(request: Request, next: Next, enforce_loopback_host: bool) -> Response {
    if enforce_loopback_host {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            .or_else(|| {
                request
                    .uri()
                    .authority()
                    .map(axum::http::uri::Authority::as_str)
            });
        if host.is_none_or(|host| !loopback_host(host)) {
            return (StatusCode::FORBIDDEN, "invalid dashboard host").into_response();
        }
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    ));
    response
}

async fn health(State(api): State<Api>) -> Result<impl IntoResponse, Failure> {
    api.store.revision().await?;
    Ok(Json(serde_json::json!({"status": "ok"})))
}

async fn run(State(api): State<Api>, Path(id): Path<i64>) -> Result<impl IntoResponse, Failure> {
    api.store
        .run(Some(id))
        .await?
        .map(Json)
        .ok_or(Failure::Missing)
}

async fn metrics(
    State(api): State<Api>,
    Query(parameters): Query<Parameters>,
) -> Result<impl IntoResponse, Failure> {
    let filter = parameters.filter()?;
    let run = api.store.run(filter.run_id).await?;
    if run.is_none() && filter.run_id.is_some() {
        return Err(Failure::Missing);
    }
    Ok(Json(run))
}

async fn runs(
    State(api): State<Api>,
    Query(parameters): Query<Parameters>,
) -> Result<impl IntoResponse, Failure> {
    Ok(Json(api.store.runs(parameters.filter()?).await?))
}

async fn alerts(
    State(api): State<Api>,
    Query(parameters): Query<Parameters>,
) -> Result<impl IntoResponse, Failure> {
    Ok(Json(api.store.alerts(parameters.filter()?).await?))
}

async fn incidents(
    State(api): State<Api>,
    Query(parameters): Query<Parameters>,
) -> Result<impl IntoResponse, Failure> {
    Ok(Json(api.store.incidents(parameters.filter()?).await?))
}

async fn events(State(api): State<Api>) -> Result<impl IntoResponse, Failure> {
    let mut changes = api.changes.clone();
    let permit = api.streams.try_acquire_owned().map_err(|_| Failure::Busy)?;
    let stream = async_stream::stream! {
        let _permit = permit;
        loop {
            let revision = *changes.borrow_and_update();
            yield Ok::<_, Infallible>(Event::default().event("update").id(revision.to_string()).data(revision.to_string()));
            if changes.changed().await.is_err() {
                break;
            }
        }
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn export(
    State(api): State<Api>,
    Path(format): Path<String>,
    Query(parameters): Query<Parameters>,
) -> Result<Response, Failure> {
    let (format, content_type, disposition) = match format.as_str() {
        "json" => (
            Format::Json,
            "application/json",
            "attachment; filename=sentinel-alerts.json",
        ),
        "csv" => (
            Format::Csv,
            "text/csv; charset=utf-8",
            "attachment; filename=sentinel-alerts.csv",
        ),
        _ => return Err(Failure::Invalid("format must be json or csv")),
    };
    let mut export = Export::new(format, parameters.filter()?);
    let permit = api.exports.try_acquire_owned().map_err(|_| Failure::Busy)?;
    let first = export.next(&api.store).await?.unwrap_or_default();
    let stream = async_stream::stream! {
        let _permit = permit;
        yield Ok::<_, std::io::Error>(first);
        loop {
            match export.next(&api.store).await {
                Ok(Some(page)) => yield Ok(page),
                Ok(None) => break,
                Err(error) => {
                    eprintln!("export failed: {error:#}");
                    yield Err(std::io::Error::other("database export failed"));
                    break;
                }
            }
        }
    };
    Ok((
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

pub async fn serve(store: Store, address: SocketAddr, expose: bool) -> Result<()> {
    let listener = TcpListener::bind(address).await?;
    let address = listener.local_addr()?;
    eprintln!("Sentinel dashboard at http://{address}");
    let (notify, changes) = watch::channel(store.revision().await?);
    let app = router(store.clone(), changes, !expose);
    let observer = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(750));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut healthy = true;
        loop {
            interval.tick().await;
            match store.revision().await {
                Ok(revision) => {
                    healthy = true;
                    notify.send_if_modified(|last| {
                        if *last == revision {
                            return false;
                        }
                        *last = revision;
                        true
                    });
                }
                Err(error) if healthy => {
                    healthy = false;
                    eprintln!("database revision check failed: {error:#}");
                }
                Err(_) => {}
            }
        }
    });
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            crate::shutdown_signal().await;
            observer.abort();
        })
        .await;
    result?;
    Ok(())
}
