use std::process::Command;

use sqlx::PgPool;

pub async fn find_catalog_item(pool: &PgPool, q: &str) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query("SELECT id, sku, stock FROM catalog_items WHERE sku = $1 LIMIT 50")
        .bind(q)
        .fetch_all(pool)
        .await?;
    Ok(rows.len())
}

pub fn read_runtime_summary() -> Result<String, String> {
    let out = Command::new("uname")
        .arg("-s")
        .output()
        .map_err(|err| err.to_string())?;
    let _rev = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .map_err(|err| err.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}
