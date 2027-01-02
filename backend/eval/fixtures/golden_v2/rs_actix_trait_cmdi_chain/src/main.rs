mod executors;
mod handlers;
mod services;

use actix_web::{web, App};

use crate::executors::ShellProbeRunner;

pub fn configure_services(cfg: &mut web::ServiceConfig) {
    cfg.app_data(web::Data::new(ShellProbeRunner))
        .service(handlers::run_diagnostic);
}

pub fn build_app() -> App<
    impl actix_web::dev::ServiceFactory<
        actix_web::dev::ServiceRequest,
        Config = (),
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
        InitError = (),
    >,
> {
    App::new()
        .app_data(web::Data::new(ShellProbeRunner))
        .service(handlers::run_diagnostic)
}
