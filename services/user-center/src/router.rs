use axum::Router;
use axum::routing::get;
use pero_api_axum::middleware::{
    client_ip_layer, cors_layer, process_time_layer, propagate_request_id_layer,
    set_request_id_layer, tracing_layer,
};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;

use crate::api;
use crate::state::app::AppState;
use crate::web;

pub fn build(state: AppState) -> Router {
    let config = &state.config;

    let cors = cors_layer(&config.server.cors);
    let tracing = tracing_layer(config.log.clone());
    let process_time = process_time_layer();
    let set_req_id = set_request_id_layer();
    let propagate_req_id = propagate_request_id_layer();
    let body_limit = RequestBodyLimitLayer::new(config.server.request_body_limit_bytes);
    let client_ip = client_ip_layer(
        config.server.trusted_proxies.clone(),
        config.server.client_ip_header,
    );
    let static_dir = config.frontend.static_dir.clone();

    Router::new()
        .nest("/api", api::routes())
        .merge(web::routes(state.clone()))
        .route("/health", get(api::health::health))
        .route("/ready", get(api::health::ready))
        .nest_service("/static", ServeDir::new(static_dir.clone()))
        .fallback(web::not_found)
        .layer(axum::middleware::from_fn(move |req, next| {
            let directory = static_dir.clone();
            async move { pero_api_axum::spa::serve(req, next, directory).await }
        }))
        .layer(axum::middleware::from_fn(
            pero_api_axum::headers::security_headers,
        ))
        .layer(tracing)
        .layer(cors)
        .layer(propagate_req_id)
        .layer(set_req_id)
        .layer(body_limit)
        .layer(process_time)
        .layer(axum::middleware::from_fn_with_state(
            state.monitor.clone(),
            observe_request,
        ))
        .layer(client_ip)
        .with_state(state)
}

// The inner timing layer owns the clock and overwrites this response header.
async fn observe_request(
    axum::extract::State(monitor): axum::extract::State<
        std::sync::Arc<crate::service::monitor::Monitor>,
    >,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .cloned();
    let response = next.run(request).await;
    if let Some(path) = path
        && let Some(ms) = response
            .headers()
            .get(pero_api_axum::headers::X_PROCESS_TIME_MS)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
    {
        monitor.observe(path.as_str(), response.status(), ms);
    }
    response
}
