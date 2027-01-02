mod middleware;
mod routes;
mod services;

use axum::{middleware::from_fn, routing::get, Router};
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/catalog/item", get(routes::lookup_catalog_item))
        .route("/api/catalog/version", get(routes::runtime_info))
        .layer(from_fn(middleware::require_auth))
        .with_state(state)
}
