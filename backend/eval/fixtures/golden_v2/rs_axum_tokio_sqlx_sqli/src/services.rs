use sqlx::PgPool;

use crate::repo::fetch_matching_reports;

pub async fn process_report_search(pool: &PgPool, keyword: &str) -> Result<usize, sqlx::Error> {
    let normalized = keyword.trim();
    fetch_matching_reports(pool, normalized).await
}
