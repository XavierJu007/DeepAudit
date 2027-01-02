use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

use crate::services::{find_catalog_item, read_runtime_summary};
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct CatalogQuery {
    pub sku: String,
}

#[derive(Debug, Serialize)]
pub struct CatalogResponse {
    pub count: usize,
}

pub async fn lookup_catalog_item(
    State(state): State<AppState>,
    Query(q): Query<CatalogQuery>,
) -> Result<Json<CatalogResponse>, StatusCode> {
    if q.sku.is_empty() || q.sku.len() > 64 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let count = find_catalog_item(&state.pool, &q.sku)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(CatalogResponse { count }))
}

pub async fn runtime_info() -> Result<String, StatusCode> {
    read_runtime_summary().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
