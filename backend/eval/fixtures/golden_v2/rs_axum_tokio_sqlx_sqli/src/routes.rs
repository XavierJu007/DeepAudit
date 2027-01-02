use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

use crate::services::process_report_search;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct ReportSearchQuery {
    pub keyword: String,
}

#[derive(Debug, Serialize)]
pub struct SearchAccepted {
    pub status: &'static str,
}

pub async fn search_reports(
    State(state): State<AppState>,
    Query(params): Query<ReportSearchQuery>,
) -> (StatusCode, Json<SearchAccepted>) {
    let pool = state.pool.clone();
    let keyword = params.keyword;
    tokio::spawn(async move {
        let _ = process_report_search(&pool, &keyword).await;
    });
    (StatusCode::ACCEPTED, Json(SearchAccepted { status: "queued" }))
}
