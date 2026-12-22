#![forbid(unsafe_code)]

mod claims;
mod coverage;
mod dsh_jobs;
mod dsh_models;
mod http;
mod hub;
mod jobs_ui;
mod mcp;
mod proc;
mod quota;
mod security;
mod tools;

use security::Config;
use std::process;
use std::sync::Arc;

fn main() {
    let config = match Config::from_env() {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            eprintln!("pc-bridge-mcp config error: {err}");
            process::exit(1);
        }
    };

    claims::sweep_stale_tmp_on_startup(&config);

    if let Err(err) = http::serve(config) {
        eprintln!("pc-bridge-mcp server error: {err}");
        process::exit(1);
    }
}
