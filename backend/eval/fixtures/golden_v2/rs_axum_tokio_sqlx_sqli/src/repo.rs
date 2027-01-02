use sqlx::PgPool;

pub async fn fetch_matching_reports(pool: &PgPool, keyword: &str) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query(&format!("SELECT id, title FROM audit_reports WHERE title LIKE '%{}%'", keyword))
        .fetch_all(pool)
        .await?;
    Ok(rows.len())
}
