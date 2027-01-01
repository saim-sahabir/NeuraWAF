use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use neurawaf_core::config::WafConfig;
use neurawaf_core::metrics::MetricsRegistry;
use neurawaf_core::models::{Decision, InspectionRequest};
use neurawaf_engine::InspectionEngine;
use serde_json::json;
use tracing::{error, info, warn};

use crate::rate_limit::IpRateLimiter;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<WafConfig>,
    pub engine: Arc<InspectionEngine>,
    pub rate_limiter: Arc<IpRateLimiter>,
    pub metrics: Arc<MetricsRegistry>,
    pub http_client: reqwest::Client,
}

impl AppState {
    pub fn from_config(config: WafConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let engine = InspectionEngine::new(config.policy.clone(), &config.ai);
        let rate_limiter = IpRateLimiter::new(&config.rate_limit);
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(
                config.server.upstream_timeout_secs.max(1),
            ))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            config: Arc::new(config),
            engine: Arc::new(engine),
            rate_limiter: Arc::new(rate_limiter),
            metrics: Arc::new(MetricsRegistry::new()),
            http_client,
        })
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/__neurawaf/health", get(health_handler))
        .route("/__neurawaf/metrics", get(metrics_handler))
        .fallback(proxy_handler)
        .with_state(state)
}

async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "neurawaf",
        "version": env!("CARGO_PKG_VERSION"),
        "mode": state.engine.mode(),
        "ai_analyzer": state.engine.analyzer_name(),
        "upstream": state.config.server.upstream_url,
    }))
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.metrics.snapshot())
}

async fn proxy_handler(State(state): State<AppState>, req: Request) -> Response<Body> {
    let client_ip = extract_client_ip(&req);

    // 1. Sliding-window per-IP rate limiting
    let rate_status = state.rate_limiter.check(client_ip);
    if !rate_status.allowed {
        state.metrics.record_rate_limited();
        warn!(client_ip = %client_ip, retry_after = rate_status.retry_after_secs, "Rate limit exceeded");
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "rate_limit_exceeded",
                "message": "Too many requests from this client IP",
                "retry_after_secs": rate_status.retry_after_secs,
            })),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&rate_status.retry_after_secs.to_string()) {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, val);
        }
        return resp;
    }

    // 2. Extract inspectable HTTP metadata and bounded body
    let (parts, body) = req.into_parts();
    let max_body = state.config.server.max_body_bytes;
    let body_bytes = match to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(err) => {
            warn!(client_ip = %client_ip, error = %err, "Request body exceeded configured limit");
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "error": "payload_too_large",
                    "max_body_bytes": max_body,
                })),
            )
                .into_response();
        }
    };

    let headers_map: HashMap<String, String> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_ascii_lowercase(), val.to_string()))
        })
        .collect();

    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
    let inspection_req = InspectionRequest::new(
        client_ip,
        parts.method.as_str(),
        parts.uri.path(),
        parts.uri.query().map(ToString::to_string),
        headers_map,
        body_str,
    );

    // 3. Hybrid rule + AI threat inspection
    let verdict = state.engine.inspect(&inspection_req).await;
    state.metrics.record_verdict(&verdict);

    match verdict.decision {
        Decision::Block => {
            warn!(
                request_id = %verdict.request_id,
                client_ip = %client_ip,
                method = %parts.method,
                path = %parts.uri.path(),
                combined_score = verdict.combined_score,
                rule_score = verdict.rule_score,
                ai_score = verdict.ai_score,
                findings = verdict.findings.len(),
                "Blocked malicious request"
            );

            let mut resp = (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "blocked_by_neurawaf",
                    "request_id": verdict.request_id,
                    "score": verdict.combined_score,
                    "rule_score": verdict.rule_score,
                    "ai_score": verdict.ai_score,
                    "findings": verdict.findings,
                    "ai_reasoning": verdict.ai_assessment.reasoning,
                })),
            )
                .into_response();
            attach_waf_headers(resp.headers_mut(), &verdict.request_id, "block");
            return resp;
        }
        Decision::MonitorFlag => {
            warn!(
                request_id = %verdict.request_id,
                client_ip = %client_ip,
                method = %parts.method,
                path = %parts.uri.path(),
                combined_score = verdict.combined_score,
                "Monitor mode flagged suspicious request (allowed through)"
            );
        }
        Decision::Allow => {
            info!(
                request_id = %verdict.request_id,
                client_ip = %client_ip,
                method = %parts.method,
                path = %parts.uri.path(),
                combined_score = verdict.combined_score,
                latency_us = verdict.latency_us,
                "Allowed request"
            );
        }
        Decision::RateLimited => {}
    }

    // 4. Forward approved request to upstream origin
    let upstream_base = state.config.server.upstream_url.trim_end_matches('/');
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_url = format!("{upstream_base}{path_and_query}");

    let reqwest_method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let mut outbound = state.http_client.request(reqwest_method, &target_url);

    for (name, value) in &parts.headers {
        if !is_hop_by_hop(name.as_str()) && !name.as_str().eq_ignore_ascii_case("host") {
            outbound = outbound.header(name.as_str(), value.as_bytes());
        }
    }
    outbound = outbound
        .header("x-neurawaf-request-id", &verdict.request_id)
        .header("x-forwarded-for", client_ip.to_string())
        .body(body_bytes);

    let upstream_resp = match outbound.send().await {
        Ok(resp) => resp,
        Err(err) => {
            state.metrics.record_upstream_error();
            error!(
                request_id = %verdict.request_id,
                target_url = %target_url,
                error = %err,
                "Failed to forward request to upstream"
            );
            let mut resp = (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "upstream_unreachable",
                    "request_id": verdict.request_id,
                })),
            )
                .into_response();
            attach_waf_headers(resp.headers_mut(), &verdict.request_id, "upstream_error");
            return resp;
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let upstream_headers = upstream_resp.headers().clone();
    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            state.metrics.record_upstream_error();
            error!(request_id = %verdict.request_id, error = %err, "Failed reading upstream body");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "upstream_body_error",
                    "request_id": verdict.request_id,
                })),
            )
                .into_response();
        }
    };

    let mut response = Response::builder()
        .status(status)
        .body(Body::from(resp_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    for (name, value) in &upstream_headers {
        if !is_hop_by_hop(name.as_str()) {
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(name.as_str().as_bytes()),
                HeaderValue::from_bytes(value.as_bytes()),
            ) {
                response.headers_mut().append(h_name, h_val);
            }
        }
    }

    let decision_label = match verdict.decision {
        Decision::MonitorFlag => "monitor_flag",
        _ => "allow",
    };
    attach_waf_headers(response.headers_mut(), &verdict.request_id, decision_label);

    response
}

fn extract_client_ip(req: &Request) -> IpAddr {
    if let Some(xff) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if let Ok(ip) = first.parse::<IpAddr>() {
                return ip;
            }
        }
    }

    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip();
    }

    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn attach_waf_headers(headers: &mut axum::http::HeaderMap, request_id: &str, decision: &str) {
    if let Ok(id_val) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static("x-neurawaf-request-id"), id_val);
    }
    if let Ok(dec_val) = HeaderValue::from_str(decision) {
        headers.insert(HeaderName::from_static("x-neurawaf-decision"), dec_val);
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}
