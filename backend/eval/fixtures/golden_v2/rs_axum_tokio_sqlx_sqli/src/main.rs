mod repo;
mod routes;
mod services;

use axum::{routing::get, Router};
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/reports/search", get(routes::search_reports))
        .with_state(state)
}
