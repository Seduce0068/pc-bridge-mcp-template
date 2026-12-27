use crate::proc::run_command_with_timeout;
use std::env;
use std::path::Path;
use std::time::Duration;

pub(super) const DEFAULT_SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
pub(super) const DEFAULT_MEMORY_HIGH: &str = "12G";
pub(super) const DEFAULT_MEMORY_MAX: &str = "16G";
pub(super) const DEFAULT_MEMORY_SWAP_MAX: &str = "2G";

pub(super) const ENV_SCOPE_ENABLED: &str = "PC_BRIDGE_DSH_SCOPE_ENABLED";
pub(super) const ENV_SYSTEMD_RUN: &str = "PC_BRIDGE_DSH_SCOPE_SYSTEMD_RUN";
pub(super) const ENV_MEMORY_HIGH: &str = "PC_BRIDGE_DSH_SCOPE_MEMORY_HIGH";
pub(super) const ENV_MEMORY_MAX: &str = "PC_BRIDGE_DSH_SCOPE_MEMORY_MAX";
pub(super) const ENV_MEMORY_SWAP_MAX: &str = "PC_BRIDGE_DSH_SCOPE_MEMORY_SWAP_MAX";

const MAX_UNIT_COMPONENT_CHARS: usize = 160;
const SCOPE_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const SCOPE_KILL_TIMEOUT: Duration = Duration::from_secs(1);
const SYSTEMCTL_MAX_OUTPUT_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ScopeConfig {
    pub(super) systemd_run: String,
    pub(super) memory_high: String,
    pub(super) memory_max: String,
    pub(super) memory_swap_max: String,
}

impl ScopeConfig {
    pub(super) fn from_env() -> Option<Self> {
        Self::from_lookup(|key| env::var(key).ok(), systemd_run_available)
    }

    pub(super) fn from_lookup<F, A>(lookup: F, available: A) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
        A: Fn(&str) -> bool,
    {
        if !scope_enabled(lookup(ENV_SCOPE_ENABLED).as_deref()) {
            return None;
        }
        let systemd_run = non_empty_env(lookup(ENV_SYSTEMD_RUN))
            .unwrap_or_else(|| DEFAULT_SYSTEMD_RUN.to_string());
        if !available(&systemd_run) {
            return None;
        }
        Some(Self {
            systemd_run,
            memory_high: non_empty_env(lookup(ENV_MEMORY_HIGH))
                .unwrap_or_else(|| DEFAULT_MEMORY_HIGH.to_string()),
            memory_max: non_empty_env(lookup(ENV_MEMORY_MAX))
                .unwrap_or_else(|| DEFAULT_MEMORY_MAX.to_string()),
            memory_swap_max: non_empty_env(lookup(ENV_MEMORY_SWAP_MAX))
                .unwrap_or_else(|| DEFAULT_MEMORY_SWAP_MAX.to_string()),
        })
    }
}

fn non_empty_env(raw: Option<String>) -> Option<String> {
    raw.map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn scope_enabled(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(str::trim),
        Some(value)
            if value.eq_ignore_ascii_case("false")
                || value == "0"
                || value.eq_ignore_ascii_case("no")
                || value.eq_ignore_ascii_case("off")
    )
}

fn systemd_run_available(path: &str) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

pub(super) fn sanitize_unit_component(raw: &str) -> String {
    let mut sanitized = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            if ch == '-' && sanitized.ends_with('-') {
                continue;
            }
            sanitized.push(ch);
        } else if !sanitized.ends_with('-') {
            sanitized.push('-');
        }
    }
    let trimmed = sanitized.trim_matches('-');
    let component = if trimmed.is_empty() { "job" } else { trimmed };
    component
        .chars()
        .take(MAX_UNIT_COMPONENT_CHARS)
        .collect::<String>()
}

pub(super) fn unit_base_for_job(job_id: &str) -> String {
    format!("pc-bridge-dsh-{}", sanitize_unit_component(job_id))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ScopedCommand {
    pub(super) program: String,
    pub(super) args: Vec<String>,
    pub(super) unit_name: String,
}

pub(super) fn build_scoped_command(
    config: &ScopeConfig,
    job_id: &str,
    program: &str,
    args: &[String],
) -> ScopedCommand {
    let unit_base = unit_base_for_job(job_id);
    let mut scoped_args = vec![
        "--user".to_string(),
        "--scope".to_string(),
        "--quiet".to_string(),
        "--collect".to_string(),
        format!("--unit={unit_base}"),
        "-p".to_string(),
        format!("MemoryHigh={}", config.memory_high),
        "-p".to_string(),
        format!("MemoryMax={}", config.memory_max),
        "-p".to_string(),
        format!("MemorySwapMax={}", config.memory_swap_max),
        "-p".to_string(),
        "OOMPolicy=kill".to_string(),
        "--".to_string(),
        program.to_string(),
    ];
    scoped_args.extend(args.iter().cloned());
    ScopedCommand {
        program: config.systemd_run.clone(),
        args: scoped_args,
        // `systemd-run --unit=<base>` appends `.scope`; systemctl requires the
        // explicit suffix to target the scope instead of a `.service` unit.
        unit_name: format!("{unit_base}.scope"),
    }
}

pub(super) fn applies_to_job(job_prefix: &str, program: &str) -> bool {
    job_prefix == "dsh"
        && (program == "dsh"
            || Path::new(program).file_name().and_then(|n| n.to_str()) == Some("dsh"))
}

fn systemctl_program() -> &'static str {
    for candidate in ["/usr/bin/systemctl", "/bin/systemctl"] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "systemctl"
}

pub(super) fn systemctl_stop_args(unit: &str) -> Vec<String> {
    vec!["--user".to_string(), "stop".to_string(), unit.to_string()]
}

fn run_systemctl(args: &[String], timeout: Duration) -> Result<crate::proc::CmdOutput, String> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_command_with_timeout(
        systemctl_program(),
        &refs,
        None,
        None,
        timeout,
        SYSTEMCTL_MAX_OUTPUT_BYTES,
    )
}

pub(super) fn stop_scope_unit(unit: &str) -> bool {
    let args = systemctl_stop_args(unit);
    match run_systemctl(&args, SCOPE_STOP_TIMEOUT) {
        Ok(out) if out.status_code == 0 => true,
        // Exit code 5 / "not loaded" is expected once the transient scope has
        // already been collected; there is nothing left to clean up.
        Ok(out) if out.status_code == 5 => true,
        Ok(out) => {
            eprintln!(
                "WARN: pc-bridge-mcp systemctl --user stop {unit} failed (exit={}): {}",
                out.status_code,
                out.stderr.trim()
            );
            force_kill_scope_unit(unit);
            false
        }
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp systemctl --user stop {unit} failed: {e}");
            force_kill_scope_unit(unit);
            false
        }
    }
}

fn force_kill_scope_unit(unit: &str) {
    let args = vec![
        "--user".to_string(),
        "kill".to_string(),
        "--signal=SIGKILL".to_string(),
        unit.to_string(),
    ];
    match run_systemctl(&args, SCOPE_KILL_TIMEOUT) {
        Ok(out) if out.status_code == 0 || out.status_code == 5 => {}
        Ok(out) => {
            eprintln!(
                "WARN: pc-bridge-mcp systemctl --user kill {unit} failed (exit={}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        Err(e) => {
            eprintln!("WARN: pc-bridge-mcp systemctl --user kill {unit} failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup_from<'a>(map: &'a HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| map.get(key).map(|value| (*value).to_string())
    }

    #[test]
    fn test_build_scoped_command_matches_required_argv() {
        let config = ScopeConfig {
            systemd_run: DEFAULT_SYSTEMD_RUN.to_string(),
            memory_high: DEFAULT_MEMORY_HIGH.to_string(),
            memory_max: DEFAULT_MEMORY_MAX.to_string(),
            memory_swap_max: DEFAULT_MEMORY_SWAP_MAX.to_string(),
        };
        let args = vec!["--model".to_string(), "m".to_string(), "-".to_string()];
        let scoped = build_scoped_command(&config, "dsh-1798260474-76", "dsh", &args);
        assert_eq!(scoped.program, "/usr/bin/systemd-run");
        assert_eq!(
            scoped.args,
            vec![
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--unit=pc-bridge-dsh-dsh-1798260474-76",
                "-p",
                "MemoryHigh=12G",
                "-p",
                "MemoryMax=16G",
                "-p",
                "MemorySwapMax=2G",
                "-p",
                "OOMPolicy=kill",
                "--",
                "dsh",
                "--model",
                "m",
                "-",
            ]
        );
        assert_eq!(scoped.unit_name, "pc-bridge-dsh-dsh-1798260474-76.scope");
    }

    #[test]
    fn test_scope_config_defaults_and_env_overrides() {
        let empty = HashMap::new();
        let cfg = ScopeConfig::from_lookup(lookup_from(&empty), |path| path == DEFAULT_SYSTEMD_RUN)
            .expect("default scope config");
        assert_eq!(cfg.systemd_run, DEFAULT_SYSTEMD_RUN);
        assert_eq!(cfg.memory_high, "12G");
        assert_eq!(cfg.memory_max, "16G");
        assert_eq!(cfg.memory_swap_max, "2G");

        let overrides = HashMap::from([
            (ENV_SYSTEMD_RUN, "/opt/bin/systemd-run"),
            (ENV_MEMORY_HIGH, " 10G "),
            (ENV_MEMORY_MAX, "14G"),
            (ENV_MEMORY_SWAP_MAX, "512M"),
        ]);
        let cfg = ScopeConfig::from_lookup(lookup_from(&overrides), |path| {
            path == "/opt/bin/systemd-run"
        })
        .expect("overridden scope config");
        assert_eq!(cfg.systemd_run, "/opt/bin/systemd-run");
        assert_eq!(cfg.memory_high, "10G");
        assert_eq!(cfg.memory_max, "14G");
        assert_eq!(cfg.memory_swap_max, "512M");
    }

    #[test]
    fn test_scope_config_falls_back_when_disabled_or_unavailable() {
        for disabled in ["false", "0", "no", "off"] {
            let env = HashMap::from([(ENV_SCOPE_ENABLED, disabled)]);
            assert!(
                ScopeConfig::from_lookup(lookup_from(&env), |_| true).is_none(),
                "disabled value {disabled} must fall back"
            );
        }
        let empty = HashMap::new();
        assert!(
            ScopeConfig::from_lookup(lookup_from(&empty), |_| false).is_none(),
            "missing systemd-run must fall back to direct spawn"
        );
        let env = HashMap::from([(ENV_SCOPE_ENABLED, "true")]);
        assert!(
            ScopeConfig::from_lookup(lookup_from(&env), |_| false).is_none(),
            "explicitly enabled but unavailable systemd-run must fall back"
        );
    }

    #[test]
    fn test_scope_applies_only_to_dsh_jobs() {
        assert!(applies_to_job("dsh", "dsh"));
        assert!(applies_to_job("dsh", "/usr/local/bin/dsh"));
        assert!(!applies_to_job("agy", "dsh"));
        assert!(!applies_to_job("dsh", "/bin/sh"));
        assert!(!applies_to_job("dsh", "/usr/bin/dsh-helper"));
    }

    #[test]
    fn test_unit_name_sanitizes_job_id_and_avoids_systemd_metacharacters() {
        assert_eq!(
            sanitize_unit_component("dsh-1798260474-76"),
            "dsh-1798260474-76"
        );
        assert_eq!(sanitize_unit_component("../../dsh 1:2/3"), "dsh-1-2-3");
        assert_eq!(sanitize_unit_component("dsh\n\tjob"), "dsh-job");
        assert_eq!(sanitize_unit_component("---"), "job");
        assert_eq!(sanitize_unit_component(""), "job");
        let long = "a".repeat(400);
        assert_eq!(
            sanitize_unit_component(&long).len(),
            MAX_UNIT_COMPONENT_CHARS
        );
        let unit = unit_base_for_job("../evil unit");
        assert_eq!(unit, "pc-bridge-dsh-evil-unit");
    }

    #[test]
    fn test_systemctl_stop_command_targets_scope_unit() {
        let args = systemctl_stop_args("pc-bridge-dsh-dsh-1-2.scope");
        assert_eq!(args, vec!["--user", "stop", "pc-bridge-dsh-dsh-1-2.scope",]);
    }
}
