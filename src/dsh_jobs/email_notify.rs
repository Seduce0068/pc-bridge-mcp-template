use crate::proc::run_command_with_timeout_env;
use crate::security::{Config, redact_secrets};
use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const EMAIL_QUEUE_CAPACITY: usize = 16;
pub(crate) const DEFAULT_EMAIL_TIMEOUT_SECS: u64 = 15;
pub(crate) const MIN_EMAIL_TIMEOUT_SECS: u64 = 1;
pub(crate) const MAX_EMAIL_TIMEOUT_SECS: u64 = 60;
pub(crate) const CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
pub(crate) const CIRCUIT_COOLDOWN: Duration = Duration::from_secs(600);
pub(crate) const DEFAULT_LRF_LANES: &str = "DSH-L2,DSH-L3";
pub(crate) const DEFAULT_LRF_COOLDOWN_SECS: u64 = 930;
pub(crate) const MIN_LRF_COOLDOWN_SECS: u64 = 60;
pub(crate) const MAX_LRF_COOLDOWN_SECS: u64 = 3600;

const MAX_JOB_ID_CHARS: usize = 64;
const MAX_REPO_CHARS: usize = 80;
const MAX_PR_CHARS: usize = 120;
const MAX_SUMMARY_CHARS: usize = 200;
const MAX_SUBJECT_CHARS: usize = 300;
const MAX_GWSCLI_OUTPUT_BYTES: usize = 4096;
const MAX_LOG_DETAIL_CHARS: usize = 200;
pub(crate) const MAX_NOTIFY_ROUTE_CHARS: usize = 24;
pub(crate) const MAX_NOTIFY_ROUTE_LANES: usize = 4;
pub(crate) const MAX_EXPLICIT_LRF_TRACKED_ROUTES: usize = 256;

#[derive(Clone)]
pub(crate) struct EmailNotifyConfig {
    enabled: bool,
    to: String,
    gwscli_path: String,
    timeout: Duration,
    redact_config: Config,
    notify_route: Option<String>,
    notify_route_lanes: Vec<String>,
}

impl EmailNotifyConfig {
    pub(crate) fn from_env(redact_config: &Config) -> Self {
        let enabled_raw = env::var("PC_BRIDGE_DSH_DONE_EMAIL_ENABLED").ok();
        let to_raw = env::var("PC_BRIDGE_DSH_DONE_EMAIL_TO").ok();
        let path_raw = env::var("PC_BRIDGE_DSH_DONE_GWSCLI_PATH").ok();
        let timeout_raw = env::var("PC_BRIDGE_DSH_DONE_EMAIL_TIMEOUT_SECS").ok();
        let default_gwscli = resolve_gwscli_program();
        Self::from_raw_values(
            enabled_raw.as_deref(),
            to_raw.as_deref(),
            path_raw.as_deref(),
            timeout_raw.as_deref(),
            &default_gwscli,
            redact_config,
        )
    }

    fn from_raw_values(
        enabled_raw: Option<&str>,
        to_raw: Option<&str>,
        path_raw: Option<&str>,
        timeout_raw: Option<&str>,
        default_gwscli_path: &str,
        redact_config: &Config,
    ) -> Self {
        let flag = enabled_raw
            .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "true" | "1"))
            .unwrap_or(false);
        let normalized_to = to_raw.and_then(normalize_email);
        let enabled = flag && normalized_to.is_some();
        let to = normalized_to.unwrap_or_default();
        let gwscli_path = path_raw
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| default_gwscli_path.to_string());
        let timeout_secs = parse_email_timeout_secs(timeout_raw);
        Self {
            enabled,
            to,
            gwscli_path,
            timeout: Duration::from_secs(timeout_secs),
            redact_config: redact_config.clone(),
            notify_route: None,
            notify_route_lanes: Vec::new(),
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.enabled && normalize_email(&self.to).is_some()
    }

    pub(crate) fn with_notify_route(mut self, notify_route: Option<String>) -> Self {
        self.notify_route = notify_route;
        if self.notify_route.is_some() {
            self.notify_route_lanes.clear();
        }
        self
    }

    pub(crate) fn with_notify_route_lanes(mut self, notify_route_lanes: Vec<String>) -> Self {
        self.notify_route_lanes = notify_route_lanes;
        if !self.notify_route_lanes.is_empty() {
            self.notify_route = None;
        }
        self
    }
}

pub(crate) fn validate_notify_route(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NOTIFY_ROUTE_CHARS {
        return Err(format!(
            "notify_route must be 1..={MAX_NOTIFY_ROUTE_CHARS} ASCII characters ([A-Z0-9_-])"
        ));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err("notify_route must not be empty".to_string());
    };
    if !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(
            "notify_route must start with ASCII alphanumeric and contain only [A-Z0-9_-]"
                .to_string(),
        );
    }
    Ok(trimmed.to_ascii_uppercase())
}

pub(crate) fn validate_notify_route_lanes(raw_lanes: &[String]) -> Result<Vec<String>, String> {
    if raw_lanes.is_empty() || raw_lanes.len() > MAX_NOTIFY_ROUTE_LANES {
        return Err(format!(
            "notify_route_lanes must contain 1..={MAX_NOTIFY_ROUTE_LANES} route tags"
        ));
    }
    let mut normalized = Vec::with_capacity(raw_lanes.len());
    for raw in raw_lanes {
        let tag = validate_notify_route(raw)?;
        if !normalized.contains(&tag) {
            normalized.push(tag);
        }
    }
    Ok(normalized)
}

pub(crate) fn resolve_gwscli_program() -> String {
    let home = env::var_os("HOME").map(PathBuf::from);
    resolve_gwscli_program_from_home(home.as_deref())
}

fn resolve_gwscli_program_from_home(home: Option<&Path>) -> String {
    if let Some(home) = home {
        let candidate = home.join(".local/bin/gwscli");
        if candidate.is_file() {
            return candidate.display().to_string();
        }
    }
    "gwscli".to_string()
}

fn parse_email_timeout_secs(raw: Option<&str>) -> u64 {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return DEFAULT_EMAIL_TIMEOUT_SECS;
    };
    match raw.parse::<u64>() {
        Ok(secs) => secs.clamp(MIN_EMAIL_TIMEOUT_SECS, MAX_EMAIL_TIMEOUT_SECS),
        Err(_) => DEFAULT_EMAIL_TIMEOUT_SECS,
    }
}

fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim();
    if email.is_empty()
        || email.len() > 254
        || email
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if domain.contains('@')
        || local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 253
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return None;
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(email.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnqueueOutcome {
    Disabled,
    Duplicate,
    Invalid,
    Queued,
    QueueFull,
    QueueDisconnected,
}

pub(crate) struct EmailOnceGuard {
    sent: AtomicBool,
}

impl EmailOnceGuard {
    pub(crate) fn new() -> Self {
        Self {
            sent: AtomicBool::new(false),
        }
    }

    fn try_claim(&self) -> bool {
        !self.sent.swap(true, Ordering::AcqRel)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DoneFailureMeta {
    pub(crate) model: String,
    pub(crate) classification: crate::dsh_models::FailureClassification,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DoneSalvageMeta {
    pub(crate) branch: Option<String>,
    pub(crate) salvage_branch: Option<String>,
    pub(crate) changed_files: usize,
    pub(crate) unpushed_commits: usize,
    pub(crate) diff_stat: Option<String>,
    pub(crate) worktree_path: Option<String>,
    pub(crate) worktree_cleaned: bool,
    pub(crate) note: Option<String>,
}

#[derive(Default)]
pub(crate) struct DoneEmailFields {
    pub(crate) harness: String,
    pub(crate) status: String,
    pub(crate) job_id: String,
    pub(crate) exit_code: Option<i32>,
    pub(crate) repo: String,
    pub(crate) pr: Option<String>,
    pub(crate) summary: String,
    pub(crate) failure: Option<DoneFailureMeta>,
    pub(crate) salvage: Option<DoneSalvageMeta>,
}

#[derive(Clone)]
struct EmailMessage {
    to: String,
    subject: String,
    subject_route_insert_at: usize,
    body: String,
    job_id: String,
}

impl EmailMessage {
    fn with_route_tag(&self, route: &str) -> Result<Self, String> {
        let route = validate_notify_route(route)?;
        let mut updated = self.clone();
        let tag = format!(" [ROUTE:{route}]");
        updated
            .subject
            .insert_str(self.subject_route_insert_at, &tag);
        if updated.subject.chars().count() > MAX_SUBJECT_CHARS || !is_safe_line(&updated.subject) {
            return Err("invalid subject".to_string());
        }
        Ok(updated)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LrfLaneSelection<'a> {
    pub(crate) lane_index: usize,
    pub(crate) route: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub(crate) struct LrfLaneSelector {
    lanes: Vec<Option<String>>,
    last_sent: HashMap<Option<String>, Instant>,
    cooldown: Duration,
}

impl LrfLaneSelector {
    pub(crate) fn from_env() -> Self {
        let lanes_raw = env::var("PC_BRIDGE_DSH_DONE_LRF_LANES").ok();
        let cooldown_raw = env::var("PC_BRIDGE_DSH_DONE_LRF_COOLDOWN_SECS").ok();
        Self::from_raw_values(lanes_raw.as_deref(), cooldown_raw.as_deref())
    }

    pub(crate) fn from_raw_values(lanes_raw: Option<&str>, cooldown_raw: Option<&str>) -> Self {
        let extra_lanes = parse_lrf_lanes(lanes_raw);
        let cooldown_secs = parse_lrf_cooldown_secs(cooldown_raw);
        Self::new(extra_lanes, Duration::from_secs(cooldown_secs))
    }

    pub(crate) fn new(extra_lanes: Vec<String>, cooldown: Duration) -> Self {
        let mut lanes = Vec::with_capacity(1 + extra_lanes.len());
        lanes.push(None);
        for raw in extra_lanes {
            match validate_notify_route(&raw) {
                Ok(normalized) => {
                    if !lanes
                        .iter()
                        .any(|existing| existing.as_deref() == Some(normalized.as_str()))
                    {
                        lanes.push(Some(normalized));
                    }
                }
                Err(err) => {
                    eprintln!(
                        "WARN: pc-bridge-mcp [DSH-DONE] skipping invalid LRF lane tag {raw:?}: {err}"
                    );
                }
            }
        }
        Self {
            lanes,
            last_sent: HashMap::new(),
            cooldown,
        }
    }

    #[cfg(test)]
    pub(crate) fn lanes(&self) -> &[Option<String>] {
        &self.lanes
    }

    #[cfg(test)]
    pub(crate) fn cooldown(&self) -> Duration {
        self.cooldown
    }

    pub(crate) fn select(&self, now: Instant) -> LrfLaneSelection<'_> {
        let is_ready = |last: Option<Instant>| match last {
            None => true,
            Some(sent_at) => now.saturating_duration_since(sent_at) >= self.cooldown,
        };

        let chosen = self
            .lanes
            .iter()
            .enumerate()
            .map(|(idx, key)| (idx, self.last_sent.get(key).copied()))
            .filter(|(_, last)| is_ready(*last))
            .min_by_key(|(idx, last)| (*last, *idx))
            .or_else(|| {
                self.lanes
                    .iter()
                    .enumerate()
                    .map(|(idx, key)| (idx, self.last_sent.get(key).copied()))
                    .min_by_key(|(idx, last)| (*last, *idx))
            })
            .map(|(idx, _)| idx)
            .unwrap_or(0);

        LrfLaneSelection {
            lane_index: chosen,
            route: self.lanes[chosen].as_deref(),
        }
    }

    pub(crate) fn record_success(&mut self, lane_index: usize, now: Instant) {
        if let Some(key) = self.lanes.get(lane_index).cloned() {
            self.record_route_success(key, now);
        }
    }

    pub(crate) fn select_explicit<'a>(
        &self,
        candidates: &'a [String],
        now: Instant,
    ) -> Option<&'a str> {
        if candidates.is_empty() {
            return None;
        }
        let is_ready = |last: Option<Instant>| match last {
            None => true,
            Some(sent_at) => now.saturating_duration_since(sent_at) >= self.cooldown,
        };
        let lookup = |tag: &str| {
            validate_notify_route(tag)
                .ok()
                .and_then(|norm| self.last_sent.get(&Some(norm)).copied())
        };
        let chosen = candidates
            .iter()
            .enumerate()
            .map(|(idx, tag)| (idx, lookup(tag)))
            .filter(|(_, last)| is_ready(*last))
            .min_by_key(|(idx, last)| (*last, *idx))
            .or_else(|| {
                candidates
                    .iter()
                    .enumerate()
                    .map(|(idx, tag)| (idx, lookup(tag)))
                    .min_by_key(|(idx, last)| (*last, *idx))
            })
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        candidates.get(chosen).map(String::as_str)
    }

    pub(crate) fn record_explicit_success(&mut self, route: &str, now: Instant) {
        if let Ok(normalized) = validate_notify_route(route) {
            self.record_route_success(Some(normalized), now);
        }
    }

    fn record_route_success(&mut self, key: Option<String>, now: Instant) {
        let max_entries = MAX_EXPLICIT_LRF_TRACKED_ROUTES + self.lanes.len();
        if !self.last_sent.contains_key(&key) && self.last_sent.len() >= max_entries {
            let cooldown = self.cooldown;
            let default_lanes = &self.lanes;
            self.last_sent.retain(|k, sent_at| {
                default_lanes.contains(k) || now.saturating_duration_since(*sent_at) < cooldown
            });
            if self.last_sent.len() >= max_entries
                && let Some(oldest_key) = self
                    .last_sent
                    .iter()
                    .filter(|(k, _)| !default_lanes.contains(*k))
                    .min_by_key(|(_, sent_at)| **sent_at)
                    .map(|(k, _)| k.clone())
            {
                self.last_sent.remove(&oldest_key);
            }
        }
        self.last_sent.insert(key, now);
    }
}

fn parse_lrf_lanes(raw: Option<&str>) -> Vec<String> {
    let source = match raw {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("off")
                || trimmed.eq_ignore_ascii_case("none")
            {
                return Vec::new();
            }
            trimmed
        }
        None => DEFAULT_LRF_LANES,
    };
    let mut lanes = Vec::new();
    for part in source.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        match validate_notify_route(token) {
            Ok(normalized) => {
                if !lanes.contains(&normalized) {
                    lanes.push(normalized);
                }
            }
            Err(err) => {
                eprintln!(
                    "WARN: pc-bridge-mcp [DSH-DONE] skipping invalid PC_BRIDGE_DSH_DONE_LRF_LANES entry {token:?}: {err}"
                );
            }
        }
    }
    lanes
}

fn parse_lrf_cooldown_secs(raw: Option<&str>) -> u64 {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return DEFAULT_LRF_COOLDOWN_SECS;
    };
    match raw.parse::<u64>() {
        Ok(secs) => secs.clamp(MIN_LRF_COOLDOWN_SECS, MAX_LRF_COOLDOWN_SECS),
        Err(_) => DEFAULT_LRF_COOLDOWN_SECS,
    }
}

#[derive(Clone)]
struct QueuedEmail {
    config: EmailNotifyConfig,
    message: EmailMessage,
}

type EmailSender =
    Arc<dyn Fn(&EmailNotifyConfig, &EmailMessage) -> Result<(), String> + Send + Sync>;

pub(crate) fn notify_job_done_once(
    config: &EmailNotifyConfig,
    guard: &EmailOnceGuard,
    fields: &DoneEmailFields,
) -> EnqueueOutcome {
    let outcome = dispatch_job_email(config, guard, fields, global_queue());
    match outcome {
        EnqueueOutcome::QueueFull => eprintln!(
            "WARN: pc-bridge-mcp [DSH-DONE] email queue full (capacity {EMAIL_QUEUE_CAPACITY}); dropped notification"
        ),
        EnqueueOutcome::QueueDisconnected => eprintln!(
            "WARN: pc-bridge-mcp [DSH-DONE] email worker unavailable; dropped notification"
        ),
        EnqueueOutcome::Invalid => {
            eprintln!("WARN: pc-bridge-mcp [DSH-DONE] invalid notification payload; dropped email")
        }
        EnqueueOutcome::Duplicate => {
            eprintln!("WARN: pc-bridge-mcp [DSH-DONE] duplicate notification suppressed")
        }
        EnqueueOutcome::Disabled | EnqueueOutcome::Queued => {}
    }
    outcome
}

fn dispatch_job_email(
    config: &EmailNotifyConfig,
    guard: &EmailOnceGuard,
    fields: &DoneEmailFields,
    tx: &SyncSender<QueuedEmail>,
) -> EnqueueOutcome {
    if !config.is_active() {
        return EnqueueOutcome::Disabled;
    }
    if !guard.try_claim() {
        return EnqueueOutcome::Duplicate;
    }
    let Ok(message) = build_email_message(config, fields) else {
        return EnqueueOutcome::Invalid;
    };
    let queued = QueuedEmail {
        config: config.clone(),
        message,
    };
    match tx.try_send(queued) {
        Ok(()) => EnqueueOutcome::Queued,
        Err(TrySendError::Full(_)) => EnqueueOutcome::QueueFull,
        Err(TrySendError::Disconnected(_)) => EnqueueOutcome::QueueDisconnected,
    }
}

fn global_queue() -> &'static SyncSender<QueuedEmail> {
    static QUEUE: OnceLock<SyncSender<QueuedEmail>> = OnceLock::new();
    QUEUE.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel(EMAIL_QUEUE_CAPACITY);
        let sender: EmailSender = Arc::new(send_email_via_gwscli);
        let breaker = CircuitBreaker::new(CIRCUIT_FAILURE_THRESHOLD, CIRCUIT_COOLDOWN);
        let lane_selector = LrfLaneSelector::from_env();
        if let Err(err) = thread::Builder::new()
            .name("dsh-done-email".to_string())
            .spawn(move || run_worker(rx, sender, breaker, lane_selector))
        {
            eprintln!("WARN: pc-bridge-mcp failed to start dsh-done-email worker: {err}");
        }
        tx
    })
}

fn run_worker(
    rx: Receiver<QueuedEmail>,
    sender: EmailSender,
    mut breaker: CircuitBreaker,
    mut lane_selector: LrfLaneSelector,
) {
    while let Ok(job) = rx.recv() {
        let now = Instant::now();
        enum SelectedTarget {
            DefaultLane(usize),
            ExplicitRoute(String),
        }
        let (selected_target, message) = if !job.config.notify_route_lanes.is_empty() {
            let Some(route) = lane_selector.select_explicit(&job.config.notify_route_lanes, now)
            else {
                eprintln!(
                    "WARN: pc-bridge-mcp [DSH-DONE] empty explicit LRF lanes for job {}; skipping email",
                    job.message.job_id
                );
                continue;
            };
            match job.message.with_route_tag(route) {
                Ok(updated) => (
                    Some(SelectedTarget::ExplicitRoute(route.to_string())),
                    updated,
                ),
                Err(err) => {
                    eprintln!(
                        "WARN: pc-bridge-mcp [DSH-DONE] failed to apply explicit LRF lane {route} for job {}: {err}; skipping email",
                        job.message.job_id
                    );
                    continue;
                }
            }
        } else if let Some(raw_route) = job.config.notify_route.as_deref() {
            let target = validate_notify_route(raw_route)
                .ok()
                .map(SelectedTarget::ExplicitRoute);
            (target, job.message.clone())
        } else {
            let selection = lane_selector.select(now);
            match selection.route {
                Some(route) => match job.message.with_route_tag(route) {
                    Ok(updated) => (
                        Some(SelectedTarget::DefaultLane(selection.lane_index)),
                        updated,
                    ),
                    Err(err) => {
                        eprintln!(
                            "WARN: pc-bridge-mcp [DSH-DONE] failed to apply LRF lane {route} for job {}: {err}",
                            job.message.job_id
                        );
                        (Some(SelectedTarget::DefaultLane(0)), job.message.clone())
                    }
                },
                None => (
                    Some(SelectedTarget::DefaultLane(selection.lane_index)),
                    job.message.clone(),
                ),
            }
        };
        if !breaker.allow_request(now) {
            eprintln!(
                "WARN: pc-bridge-mcp [DSH-DONE] email skipped for job {} (circuit open)",
                job.message.job_id
            );
            continue;
        }
        match sender(&job.config, &message) {
            Ok(()) => {
                breaker.record_success();
                match selected_target {
                    Some(SelectedTarget::DefaultLane(lane_index)) => {
                        lane_selector.record_success(lane_index, Instant::now());
                    }
                    Some(SelectedTarget::ExplicitRoute(route)) => {
                        lane_selector.record_explicit_success(&route, Instant::now());
                    }
                    None => {}
                }
            }
            Err(err) => {
                breaker.record_failure(Instant::now());
                let detail = sanitize_log_detail(&err, &job.config.redact_config);
                eprintln!(
                    "WARN: pc-bridge-mcp [DSH-DONE] email send failed for job {} (circuit {:?}): {detail}",
                    job.message.job_id,
                    breaker.state()
                );
            }
        }
    }
}

fn send_email_via_gwscli(config: &EmailNotifyConfig, message: &EmailMessage) -> Result<(), String> {
    let args = [
        "gmail",
        "send_message",
        "--to",
        message.to.as_str(),
        "--subject",
        message.subject.as_str(),
        "--body",
        message.body.as_str(),
    ];
    let out = run_command_with_timeout_env(
        &config.gwscli_path,
        &args,
        None,
        None,
        config.timeout,
        MAX_GWSCLI_OUTPUT_BYTES,
        &[("GOOGLE_LOGTOSTDERR", "1")],
    )?;
    if out.status_code == 0 {
        return Ok(());
    }
    let detail = if out.stderr.trim().is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };
    let safe_detail = sanitize_log_detail(detail, &config.redact_config);
    Err(format!(
        "gwscli exited with status {}: {safe_detail}",
        out.status_code
    ))
}

fn sanitize_log_detail(raw: &str, config: &Config) -> String {
    let mut cleaned = clean_text(raw);
    cleaned = redact_secrets(&cleaned, config);
    truncate_chars(&clean_text(&cleaned), MAX_LOG_DETAIL_CHARS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

pub(crate) struct CircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    consecutive_failures: u32,
    state: CircuitState,
    open_until: Option<Instant>,
}

impl CircuitBreaker {
    pub(crate) fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            consecutive_failures: 0,
            state: CircuitState::Closed,
            open_until: None,
        }
    }

    pub(crate) fn state(&self) -> CircuitState {
        self.state
    }

    pub(crate) fn allow_request(&mut self, now: Instant) -> bool {
        match self.state {
            CircuitState::Closed => true,
            CircuitState::Open => match self.open_until {
                Some(until) if now >= until => {
                    self.state = CircuitState::HalfOpen;
                    true
                }
                _ => false,
            },
            CircuitState::HalfOpen => false,
        }
    }

    pub(crate) fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = CircuitState::Closed;
        self.open_until = None;
    }

    pub(crate) fn record_failure(&mut self, now: Instant) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.state == CircuitState::HalfOpen
            || self.consecutive_failures >= self.failure_threshold
        {
            self.state = CircuitState::Open;
            self.open_until = Some(now.checked_add(self.cooldown).unwrap_or(now));
        }
    }
}

fn build_email_message(
    config: &EmailNotifyConfig,
    fields: &DoneEmailFields,
) -> Result<EmailMessage, String> {
    let redact_config = &config.redact_config;
    let harness = match fields.harness.trim().to_ascii_lowercase().as_str() {
        "dsh" => "DSH",
        "agy" => "AGY",
        _ => return Err("invalid harness".to_string()),
    };
    let status = match fields.status.as_str() {
        "completed" | "failed" | "timed_out" | "cancelled" => fields.status.as_str(),
        _ => return Err("invalid status".to_string()),
    };
    if !is_valid_job_id(&fields.job_id) {
        return Err("invalid job_id".to_string());
    }
    let exit_code = match fields.exit_code {
        Some(code) => code.to_string(),
        None => "none".to_string(),
    };
    if exit_code != "none"
        && (exit_code.len() > 16
            || !exit_code
                .strip_prefix('-')
                .unwrap_or(&exit_code)
                .chars()
                .all(|c| c.is_ascii_digit()))
    {
        return Err("invalid exit_code".to_string());
    }
    let repo = sanitize_repo(&fields.repo, redact_config);
    let summary = sanitize_summary(&fields.summary, redact_config);
    let pr_candidate = fields
        .pr
        .clone()
        .or_else(|| extract_pr_ref(&fields.summary));
    let pr = pr_candidate
        .as_deref()
        .and_then(|raw| sanitize_pr(raw, redact_config))
        .unwrap_or_else(|| "none".to_string());

    let model_tag_part = fields
        .failure
        .as_ref()
        .map(|failure| format!(" [MODEL:{}]", failure.classification.category.tag()))
        .unwrap_or_default();
    let subject_base = format!("[DSH-DONE] {harness} {status} {} ({repo})", fields.job_id);
    let subject_route_insert_at = subject_base.len();
    let subject = if !config.notify_route_lanes.is_empty() {
        if config.notify_route.is_some() {
            return Err("notify_route and notify_route_lanes are mutually exclusive".to_string());
        }
        let validated = validate_notify_route_lanes(&config.notify_route_lanes)?;
        for route in &validated {
            let preview = format!("{subject_base} [ROUTE:{route}]{model_tag_part}");
            if preview.chars().count() > MAX_SUBJECT_CHARS || !is_safe_line(&preview) {
                return Err("invalid subject".to_string());
            }
        }
        format!("{subject_base}{model_tag_part}")
    } else {
        match config.notify_route.as_deref() {
            Some(raw_route) => {
                let route = validate_notify_route(raw_route)?;
                format!("{subject_base} [ROUTE:{route}]{model_tag_part}")
            }
            None => format!("{subject_base}{model_tag_part}"),
        }
    };
    if subject.chars().count() > MAX_SUBJECT_CHARS || !is_safe_line(&subject) {
        return Err("invalid subject".to_string());
    }
    let mut body = format!(
        "job_id: {}\nstatus: {status}\nexit_code: {exit_code}\nrepo: {repo}\npr: {pr}\nsummary: {summary}",
        fields.job_id
    );
    let mut expected_lines = if let Some(failure) = fields.failure.as_ref() {
        let model = sanitize_summary(&failure.model, redact_config);
        let category = failure.classification.category.as_str();
        let detail = failure.classification.safe_detail();
        body.push_str(&format!(
            "\nmodel: {model}\nfailure_category: {category}\nfailure_detail: {detail}"
        ));
        9
    } else {
        6
    };
    if let Some(salvage) = fields.salvage.as_ref() {
        let source_branch = salvage
            .branch
            .as_deref()
            .map(|b| sanitize_summary(b, redact_config))
            .unwrap_or_else(|| "none".to_string());
        let salvage_branch = salvage
            .salvage_branch
            .as_deref()
            .map(|b| sanitize_summary(b, redact_config))
            .unwrap_or_else(|| "none".to_string());
        let diff_stat = salvage
            .diff_stat
            .as_deref()
            .map(|d| sanitize_summary(d, redact_config))
            .unwrap_or_else(|| "none".to_string());
        let worktree_path = salvage
            .worktree_path
            .as_deref()
            .map(|w| sanitize_summary(w, redact_config))
            .unwrap_or_else(|| "none".to_string());
        let note = salvage
            .note
            .as_deref()
            .map(|n| sanitize_summary(n, redact_config))
            .unwrap_or_else(|| "none".to_string());
        body.push_str(&format!(
            "\nsalvage_source_branch: {source_branch}\nsalvage_branch: {salvage_branch}\nsalvage_changed_files: {}\nsalvage_unpushed_commits: {}\nsalvage_diff_stat: {diff_stat}\nsalvage_worktree_path: {worktree_path}\nsalvage_worktree_cleaned: {}\nsalvage_note: {note}",
            salvage.changed_files, salvage.unpushed_commits, salvage.worktree_cleaned
        ));
        expected_lines += 8;
    }
    if body.split('\n').count() != expected_lines
        || !body.chars().all(|c| c == '\n' || is_safe_line_char(c))
    {
        return Err("invalid body".to_string());
    }
    Ok(EmailMessage {
        to: config.to.clone(),
        subject,
        subject_route_insert_at,
        body,
        job_id: fields.job_id.clone(),
    })
}

fn is_valid_job_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_JOB_ID_CHARS
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn is_safe_line_char(c: char) -> bool {
    !c.is_control() && !is_bidi_control(c) && c != '\u{2028}' && c != '\u{2029}'
}

fn is_safe_line(value: &str) -> bool {
    value.chars().all(is_safe_line_char)
}

fn clean_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if is_bidi_control(c) {
            continue;
        }
        if c.is_control() || c.is_whitespace() || matches!(c, '\u{2028}' | '\u{2029}') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    value
        .chars()
        .take(max_chars)
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn sanitize_single_line(raw: &str, max_chars: usize, config: &Config) -> String {
    let cleaned = clean_text(raw);
    let redacted = redact_secrets(&cleaned, config);
    truncate_chars(&clean_text(&redacted), max_chars)
}

fn sanitize_repo(raw: &str, config: &Config) -> String {
    let cleaned = sanitize_single_line(raw, MAX_REPO_CHARS.saturating_mul(2), config);
    let filtered: String = cleaned
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let truncated = truncate_chars(&filtered, MAX_REPO_CHARS);
    let trimmed = truncated
        .trim_matches(|c: char| c == '_' || c == '.')
        .to_string();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed
    }
}

fn sanitize_summary(raw: &str, config: &Config) -> String {
    let cleaned = sanitize_single_line(raw, MAX_SUMMARY_CHARS, config);
    if cleaned.is_empty() {
        "none".to_string()
    } else {
        cleaned
    }
}

fn sanitize_pr(raw: &str, config: &Config) -> Option<String> {
    let cleaned = sanitize_single_line(raw, MAX_PR_CHARS, config);
    normalize_pr_ref(&cleaned)
}

fn normalize_pr_ref(raw: &str) -> Option<String> {
    let cleaned = clean_text(raw);
    if cleaned.is_empty() || cleaned.chars().count() > MAX_PR_CHARS {
        return None;
    }
    if let Some(rest) = cleaned.strip_prefix("https://github.com/") {
        if !cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | ':'))
        {
            return None;
        }
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 4
            && !parts[0].is_empty()
            && !parts[1].is_empty()
            && parts[2] == "pull"
            && !parts[3].is_empty()
            && parts[3].chars().all(|c| c.is_ascii_digit())
            && parts[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && parts[1]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Some(format!(
                "https://github.com/{}/{}/pull/{}",
                parts[0], parts[1], parts[3]
            ));
        }
        return None;
    }
    if let Some(digits) = cleaned.strip_prefix('#')
        && !digits.is_empty()
        && digits.len() <= 9
        && digits.chars().all(|c| c.is_ascii_digit())
    {
        return Some(cleaned);
    }
    None
}

fn is_github_slug_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

fn is_valid_github_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_REPO_CHARS
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.chars().all(is_github_slug_char)
}

fn is_valid_github_owner(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 39
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn looks_like_file_path_repo(repo: &str) -> bool {
    let Some((_, ext)) = repo.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "md" | "markdown"
            | "txt"
            | "rs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "go"
            | "java"
            | "kt"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "cs"
            | "rb"
            | "php"
            | "sh"
            | "bash"
            | "zsh"
            | "json"
            | "jsonc"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "html"
            | "htm"
            | "css"
            | "scss"
            | "sql"
            | "lock"
            | "log"
            | "csv"
            | "pdf"
            | "png"
            | "jpg"
            | "jpeg"
            | "svg"
            | "webp"
            | "env"
            | "conf"
            | "cfg"
            | "ini"
            | "service"
            | "timer"
            | "diff"
            | "patch"
            | "rst"
            | "tex"
    )
}

pub(crate) fn extract_repo_and_pr_from_text(text: &str) -> (Option<String>, Option<String>) {
    let cleaned = clean_text(text);
    // 1. Prefer full GitHub PR URL: https://github.com/<owner>/<repo>/pull/<num>
    let mut search_from = 0;
    while let Some(rel) = cleaned[search_from..].find("https://github.com/") {
        let start = search_from + rel;
        let tail = &cleaned[start..];
        let raw_candidate: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | ':'))
            .collect();
        let candidate = raw_candidate.trim_end_matches(['.', ':', '/']);
        if let Some(valid) = normalize_pr_ref(candidate) {
            let repo = valid
                .strip_prefix("https://github.com/")
                .and_then(|rest| rest.split('/').nth(1))
                .filter(|r| is_valid_github_slug(r))
                .map(str::to_string);
            return (repo, Some(valid));
        }
        search_from = start + "https://github.com/".len();
    }

    // 2. Next check <owner>/<repo>#<num> shorthand
    let chars: Vec<char> = cleaned.chars().collect();
    for idx in 0..chars.len() {
        if chars[idx] != '#' {
            continue;
        }
        let mut end = idx + 1;
        while end < chars.len() && chars[end].is_ascii_digit() && end - idx <= 10 {
            end += 1;
        }
        if end <= idx + 1 {
            continue;
        }
        let digits: String = chars[idx + 1..end].iter().collect();
        if digits.len() > 9 {
            continue;
        }
        // Scan backward for <owner>/<repo> immediately preceding '#'
        if idx > 0 && is_github_slug_char(chars[idx - 1]) {
            let mut repo_start = idx;
            while repo_start > 0 && is_github_slug_char(chars[repo_start - 1]) {
                repo_start -= 1;
            }
            if repo_start > 1 && chars[repo_start - 1] == '/' {
                let slash = repo_start - 1;
                let mut owner_start = slash;
                while owner_start > 0 && is_github_slug_char(chars[owner_start - 1]) {
                    owner_start -= 1;
                }
                let owner_boundary_ok = owner_start == 0
                    || !(is_github_slug_char(chars[owner_start - 1])
                        || chars[owner_start - 1] == '/');
                if owner_boundary_ok && owner_start < slash {
                    let owner: String = chars[owner_start..slash].iter().collect();
                    let repo: String = chars[repo_start..idx].iter().collect();
                    if is_valid_github_owner(&owner)
                        && is_valid_github_slug(&repo)
                        && !looks_like_file_path_repo(&repo)
                    {
                        let url = format!("https://github.com/{owner}/{repo}/pull/{digits}");
                        if let Some(valid) = normalize_pr_ref(&url) {
                            return (Some(repo), Some(valid));
                        }
                    }
                }
            }
        }
    }

    // 3. Fallback: standalone #<num>
    for idx in 0..chars.len() {
        if chars[idx] != '#' {
            continue;
        }
        let prev_ok =
            idx == 0 || !(chars[idx - 1].is_ascii_alphanumeric() || chars[idx - 1] == '#');
        if !prev_ok {
            continue;
        }
        let mut end = idx + 1;
        while end < chars.len() && chars[end].is_ascii_digit() && end - idx <= 10 {
            end += 1;
        }
        if end > idx + 1 {
            let candidate: String = chars[idx..end].iter().collect();
            if let Some(valid) = normalize_pr_ref(&candidate) {
                return (None, Some(valid));
            }
        }
    }
    (None, None)
}

fn extract_pr_ref(summary: &str) -> Option<String> {
    extract_repo_and_pr_from_text(summary).1
}

#[cfg(test)]
mod tests;
