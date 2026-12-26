#![forbid(unsafe_code)]

mod allowed_roots;
mod ci_status;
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
    let mut args = std::env::args().skip(1);
    if let Some(command) = args.next() {
        match command.as_str() {
            "--reset-blocked-models" => {
                let model = args.next();
                if args.next().is_some() {
                    eprintln!("usage: pc-bridge-mcp --reset-blocked-models [MODEL_ID]");
                    process::exit(2);
                }
                let health_path = match security::dsh_model_health_file_from_env() {
                    Ok(path) => path,
                    Err(err) => {
                        eprintln!("pc-bridge-mcp reset error: {err}");
                        process::exit(1);
                    }
                };
                match dsh_models::reset_blocked_models(
                    &health_path,
                    model.as_deref(),
                    dsh_models::current_unix_secs(),
                ) {
                    Ok(ids) if ids.is_empty() => {
                        println!("no blocked models in {}", health_path.display());
                    }
                    Ok(ids) => {
                        println!("reset {} blocked model(s): {}", ids.len(), ids.join(", "));
                    }
                    Err(err) => {
                        eprintln!("pc-bridge-mcp reset error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            "--help" | "-h" => {
                println!("usage: pc-bridge-mcp [--reset-blocked-models [MODEL_ID]]");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                eprintln!("usage: pc-bridge-mcp [--reset-blocked-models [MODEL_ID]]");
                process::exit(2);
            }
        }
    }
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
