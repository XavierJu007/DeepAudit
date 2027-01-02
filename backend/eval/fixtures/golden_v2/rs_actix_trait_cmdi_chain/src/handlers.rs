use actix_web::{post, web, HttpResponse};
use serde::Deserialize;

use crate::executors::ShellProbeRunner;
use crate::services::dispatch_diagnostic;

#[derive(Debug, Deserialize)]
pub struct DiagnosticPayload {
    pub host: String,
}

#[post("/api/diagnostics/run")]
pub async fn run_diagnostic(
    payload: web::Json<DiagnosticPayload>,
    runner: web::Data<ShellProbeRunner>,
) -> HttpResponse {
    match dispatch_diagnostic(runner.get_ref(), &payload.host) {
        Ok(output) => HttpResponse::Ok().body(output),
        Err(err) => HttpResponse::InternalServerError().body(err),
    }
}
