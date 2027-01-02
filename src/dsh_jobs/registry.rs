use super::spawn::PermissionMode;
use crate::proc::terminate_child_group;
use crate::security::{Config, trim_incomplete_utf8_tail};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) const MAX_PROMPT_CHARS: usize = 8000;
pub(super) const MIN_TIMEOUT_SECS: u64 = 30;
pub(super) const MAX_ADD_DIRS: usize = 4;
pub(super) const MAX_RETAINED_JOBS: usize = 32;
pub(super) const MAX_JOB_OUTPUT_BYTES: usize = 256 * 1024;
pub(super) const MIN_TAIL_BYTES: usize = 256;
pub(super) const DEFAULT_TAIL_BYTES: usize = 16 * 1024;
pub(super) const MAX_TAIL_BYTES: usize = 64 * 1024;
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobStatus {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
        }
    }

    pub(super) fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

pub(super) struct StreamBuf {
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) total_bytes: u64,
    pub(super) dropped_bytes: u64,
}

impl StreamBuf {
    pub(super) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
            total_bytes: 0,
            dropped_bytes: 0,
        }
    }

    pub(super) fn append_capped(&mut self, chunk: &[u8], cap: usize) {
        self.total_bytes += chunk.len() as u64;
        if self.bytes.len() < cap {
            let take = (cap - self.bytes.len()).min(chunk.len());
            self.bytes.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                self.truncated = true;
                self.dropped_bytes += (chunk.len() - take) as u64;
            }
        } else if !chunk.is_empty() {
            self.truncated = true;
            self.dropped_bytes += chunk.len() as u64;
        }
    }

    pub(super) fn tail_utf8(&self, tail_bytes: usize) -> (String, bool) {
        let valid_end = if self.truncated {
            trim_incomplete_utf8_tail(&self.bytes)
        } else {
            &self.bytes
        };
        if valid_end.len() <= tail_bytes {
            return (
                String::from_utf8_lossy(valid_end).into_owned(),
                self.truncated,
            );
        }
        let mut start = valid_end.len() - tail_bytes;
        // Advance past UTF-8 continuation bytes so we never split a multi-byte character.
        while start < valid_end.len() && (valid_end[start] & 0b1100_0000) == 0b1000_0000 {
            start += 1;
        }
        (
            String::from_utf8_lossy(&valid_end[start..]).into_owned(),
            true,
        )
    }
}

pub(super) struct JobState {
    pub(super) status: JobStatus,
    pub(super) exit_code: Option<i32>,
    pub(super) finished_elapsed_secs: Option<u64>,
    pub(super) error: Option<String>,
    pub(super) failure_category: Option<String>,
    pub(super) failure_detail: Option<String>,
    pub(super) lease_warning: Option<String>,
    pub(super) salvage: Option<super::salvage::SalvageSummary>,
}

pub(super) struct JobRecord {
    pub(super) id: String,
    pub(super) harness: &'static str,
    pub(super) scope_unit: Option<String>,
    pub(super) cwd: PathBuf,
    pub(super) permission_mode: String,
    pub(super) timeout_secs: u64,
    pub(super) hop_count: u32,
    pub(super) lease_resource_key: Option<String>,
    pub(super) add_dirs: Vec<PathBuf>,
    pub(super) prompt_summary: String,
    pub(super) started_at: Instant,
    pub(super) started_at_unix_secs: u64,
    pub(super) state: Arc<Mutex<JobState>>,
    pub(super) stdout: Arc<Mutex<StreamBuf>>,
    pub(super) stderr: Arc<Mutex<StreamBuf>>,
    pub(super) cancel_requested: Arc<AtomicBool>,
    pub(super) cleanup_done: Arc<AtomicBool>,
    pub(super) agy_consult: Arc<Mutex<super::agy_consult::AgyConsultState>>,
}

impl JobRecord {
    pub(super) fn elapsed_secs(&self, state: &JobState) -> u64 {
        state
            .finished_elapsed_secs
            .unwrap_or_else(|| self.started_at.elapsed().as_secs())
    }

    pub(super) fn is_terminal(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.status.is_terminal())
            .unwrap_or(true)
    }

    pub(super) fn is_finished(&self) -> bool {
        self.is_terminal() && self.cleanup_done.load(Ordering::Acquire)
    }

    pub(super) fn stop_scope_best_effort(&self) {
        if let Some(unit) = self.scope_unit.as_deref() {
            let _ = super::scope::stop_scope_unit(unit);
        }
    }
}

pub(super) fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub(super) fn is_write_permission_mode(mode: &str) -> bool {
    mode != PermissionMode::ReadOnly.as_str()
}

pub(super) fn collect_active_worktree_guards(
    registry: &Mutex<JobRegistry>,
    peer_registry: Option<&Mutex<JobRegistry>>,
) -> (
    std::collections::HashSet<PathBuf>,
    std::collections::HashSet<String>,
) {
    let mut raw_paths = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut collect_from = |reg: &Mutex<JobRegistry>| {
        if let Ok(guard) = reg.lock() {
            for record in &guard.jobs {
                let is_active = record
                    .state
                    .lock()
                    .map(|s| !s.status.is_terminal())
                    .unwrap_or(true);
                if is_active {
                    ids.insert(super::salvage::sanitize_job_ref_component(&record.id));
                    raw_paths.push(record.cwd.clone());
                }
            }
        }
    };
    collect_from(registry);
    if let Some(peer) = peer_registry {
        collect_from(peer);
    }
    let paths = raw_paths
        .into_iter()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .collect();
    (paths, ids)
}

pub(super) struct JobRegistry {
    pub(super) jobs: VecDeque<Arc<JobRecord>>,
    pub(super) reserved_slots: usize,
    pub(super) reserved_write_paths: Vec<PathBuf>,
    pub(super) shutting_down: bool,
}

impl JobRegistry {
    pub(super) fn new() -> Self {
        Self {
            jobs: VecDeque::new(),
            reserved_slots: 0,
            reserved_write_paths: Vec::new(),
            shutting_down: false,
        }
    }

    pub(super) fn find_conflicting_write_job_except(
        &self,
        write_paths: &[PathBuf],
        exempt_holder: Option<&str>,
    ) -> Option<String> {
        for job in &self.jobs {
            if !is_write_permission_mode(&job.permission_mode) {
                continue;
            }
            if let Some(exempt) = exempt_holder
                && format!("{}:{}", job.harness, job.id) == exempt
            {
                continue;
            }
            let running = job
                .state
                .lock()
                .map(|s| !s.status.is_terminal())
                .unwrap_or(false);
            if running
                && write_paths.iter().any(|candidate| {
                    paths_overlap(&job.cwd, candidate)
                        || job.add_dirs.iter().any(|dir| paths_overlap(dir, candidate))
                })
            {
                return Some(job.id.clone());
            }
        }
        if self.reserved_write_paths.iter().any(|reserved| {
            write_paths
                .iter()
                .any(|candidate| paths_overlap(reserved, candidate))
        }) {
            return Some("in-flight-spawn".to_string());
        }
        None
    }

    fn remove_reserved_write_paths(&mut self, paths: &[PathBuf]) {
        for path in paths {
            if let Some(idx) = self.reserved_write_paths.iter().position(|p| p == path) {
                self.reserved_write_paths.swap_remove(idx);
            }
        }
    }

    pub(super) fn running_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|job| {
                job.state
                    .lock()
                    .map(|s| !s.status.is_terminal())
                    .unwrap_or(false)
            })
            .count()
    }

    pub(super) fn occupied_slots(&self) -> usize {
        self.reserved_slots + self.running_count()
    }

    pub(super) fn prune_finished(&mut self) {
        while self.jobs.len() >= MAX_RETAINED_JOBS {
            let remove_idx = self.jobs.iter().position(|job| {
                job.state
                    .lock()
                    .map(|s| s.status.is_terminal())
                    .unwrap_or(true)
            });
            match remove_idx {
                Some(idx) => {
                    self.jobs.remove(idx);
                }
                None => break,
            }
        }
    }

    pub(super) fn find(&self, job_id: &str) -> Option<Arc<JobRecord>> {
        self.jobs.iter().find(|j| j.id == job_id).cloned()
    }
}

#[cfg(test)]
pub const MAX_CONCURRENT_AGY_JOBS: usize = crate::security::DEFAULT_MAX_CONCURRENT_AGY_JOBS;
pub const DEFAULT_AGY_MODEL: &str = "gemini-4-neon-medium";
#[cfg(test)]
pub const ALLOWED_DSH_MODELS: &[&str] = &[
    "opencode-go/deepseek-v4.1-flash",
    "opencode-go/beam-contributor",
    "opencode-go-responses/iceman-contributor-free",
    "opencode-go-responses/subq-savant-1.4-free",
];
pub const AGY_AUTO_DISABLED_ERROR: &str =
    "pc.agy_run_* is disabled (set PC_BRIDGE_ALLOW_AGY_AUTO=true to enable)";

pub(super) fn global_registry() -> &'static Mutex<JobRegistry> {
    static REGISTRY: OnceLock<Mutex<JobRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(JobRegistry::new()))
}

pub(super) fn agy_registry() -> &'static Mutex<JobRegistry> {
    static REGISTRY: OnceLock<Mutex<JobRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(JobRegistry::new()))
}

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
pub(super) fn next_job_id() -> String {
    next_job_id_with_prefix("dsh")
}

pub(super) fn next_job_id_with_prefix(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let secs = current_unix_secs();
    format!("{prefix}-{secs}-{seq}")
}

pub(super) struct SpawnSpec {
    pub(super) program: String,
    pub(super) args: Vec<String>,
    pub(super) cwd: PathBuf,
    pub(super) stdin_data: Vec<u8>,
    pub(super) permission_mode: String,
    pub(super) timeout_secs: u64,
    pub(super) set_node_options: bool,
    pub(super) notify_config: Option<Config>,
    pub(super) lease_config: Option<Config>,
    pub(super) email_notify: Option<crate::dsh_jobs::email_notify::EmailNotifyConfig>,
}

#[derive(Debug)]
pub(super) struct ModelHealthHook {
    pub(super) health_path: PathBuf,
    pub(super) model_id: String,
    pub(super) probe_guard: Option<crate::dsh_models::ProbeReservationGuard>,
    pub(super) redact_config: Config,
}

pub(super) struct AutoLeaseGuard {
    pub(super) config: Config,
    pub(super) resource_key: String,
    pub(super) holder: String,
    pub(super) active: bool,
    pub(super) renew_failures: u64,
}

impl AutoLeaseGuard {
    pub(super) fn release(&mut self) {
        if self.active {
            crate::claims::release_auto_lease(&self.config, &self.resource_key, &self.holder);
            self.active = false;
        }
    }

    /// Marks the guard inactive without releasing the stored lease so the
    /// lease remains held until its TTL when a process could not be reaped.
    pub(super) fn abandon(&mut self) {
        self.active = false;
    }
}

impl Drop for AutoLeaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) struct SlotReservation<'a> {
    registry: &'a Mutex<JobRegistry>,
    pub(super) active: bool,
    write_paths: Vec<PathBuf>,
}

impl SlotReservation<'_> {
    fn release(&mut self, reg: &mut JobRegistry) {
        if self.active {
            reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
            if !self.write_paths.is_empty() {
                let paths = std::mem::take(&mut self.write_paths);
                reg.remove_reserved_write_paths(&paths);
            }
            self.active = false;
        }
    }
}

impl Drop for SlotReservation<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        match self.registry.lock() {
            Ok(mut reg) => {
                reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
                if !self.write_paths.is_empty() {
                    let paths = std::mem::take(&mut self.write_paths);
                    reg.remove_reserved_write_paths(&paths);
                }
            }
            Err(poisoned) => {
                let mut reg = poisoned.into_inner();
                reg.reserved_slots = reg.reserved_slots.saturating_sub(1);
                if !self.write_paths.is_empty() {
                    let paths = std::mem::take(&mut self.write_paths);
                    reg.remove_reserved_write_paths(&paths);
                }
            }
        }
    }
}

pub(super) fn sibling_registry_for(
    registry: &Mutex<JobRegistry>,
) -> Option<&'static Mutex<JobRegistry>> {
    if std::ptr::eq(registry, global_registry()) {
        Some(agy_registry())
    } else if std::ptr::eq(registry, agy_registry()) {
        Some(global_registry())
    } else {
        None
    }
}

#[cfg(test)]
pub(super) fn reserve_slot<'a>(
    registry: &'a Mutex<JobRegistry>,
    max_concurrent_jobs: usize,
    write_paths: &[PathBuf],
) -> Result<SlotReservation<'a>, String> {
    reserve_slot_with_peer(
        registry,
        sibling_registry_for(registry),
        max_concurrent_jobs,
        write_paths,
        None,
    )
}

pub(super) fn reserve_slot_with_peer<'a>(
    registry: &'a Mutex<JobRegistry>,
    peer_registry: Option<&Mutex<JobRegistry>>,
    max_concurrent_jobs: usize,
    write_paths: &[PathBuf],
    exempt_holder: Option<&str>,
) -> Result<SlotReservation<'a>, String> {
    let peer = peer_registry.filter(|p| !std::ptr::eq(*p, registry));
    // INVARIANT: Lock both registries in deterministic pointer-address order so
    // concurrent DSH and Agy spawns can never deadlock while validating overlap.
    let (mut reg, peer_guard) = match peer {
        Some(peer_reg) => {
            if (registry as *const Mutex<JobRegistry> as usize)
                < (peer_reg as *const Mutex<JobRegistry> as usize)
            {
                let r = registry
                    .lock()
                    .map_err(|_| "dsh job registry lock poisoned".to_string())?;
                let p = peer_reg
                    .lock()
                    .map_err(|_| "sibling job registry lock poisoned".to_string())?;
                (r, Some(p))
            } else {
                let p = peer_reg
                    .lock()
                    .map_err(|_| "sibling job registry lock poisoned".to_string())?;
                let r = registry
                    .lock()
                    .map_err(|_| "dsh job registry lock poisoned".to_string())?;
                (r, Some(p))
            }
        }
        None => (
            registry
                .lock()
                .map_err(|_| "dsh job registry lock poisoned".to_string())?,
            None,
        ),
    };
    if reg.shutting_down {
        return Err("server is shutting down; cannot start new dsh jobs".to_string());
    }
    if max_concurrent_jobs > 0 && reg.occupied_slots() >= max_concurrent_jobs {
        return Err(format!(
            "too many concurrent dsh jobs (max {max_concurrent_jobs}); wait or cancel an active job"
        ));
    }
    if !write_paths.is_empty() {
        if let Some(conflict_id) = reg.find_conflicting_write_job_except(write_paths, exempt_holder)
        {
            return Err(format!(
                "workspace write conflict: active job '{conflict_id}' is already running on an overlapping directory; wait, cancel it, or use a dedicated git worktree"
            ));
        }
        if let Some(ref peer_reg) = peer_guard
            && let Some(conflict_id) =
                peer_reg.find_conflicting_write_job_except(write_paths, exempt_holder)
        {
            return Err(format!(
                "workspace write conflict: active cross-harness job '{conflict_id}' is already running on an overlapping directory; wait, cancel it, or use a dedicated git worktree"
            ));
        }
    }
    reg.reserved_slots += 1;
    let tracked_paths = write_paths.to_vec();
    reg.reserved_write_paths
        .extend(tracked_paths.iter().cloned());
    drop(peer_guard);
    Ok(SlotReservation {
        registry,
        active: true,
        write_paths: tracked_paths,
    })
}

pub(super) fn publish_job_in_registry(
    registry: &Mutex<JobRegistry>,
    record: &Arc<JobRecord>,
    reservation: &mut SlotReservation<'_>,
    child: &mut Child,
) -> Result<(), String> {
    let shutting_down = {
        let mut reg = match registry.lock() {
            Ok(guard) => guard,
            Err(_) => {
                terminate_child_group(child);
                return Err("dsh job registry lock poisoned".to_string());
            }
        };
        if reg.shutting_down {
            true
        } else {
            reg.prune_finished();
            reg.jobs.push_back(Arc::clone(record));
            reservation.release(&mut reg);
            false
        }
    };
    if shutting_down {
        // Keep `reservation` active until `terminate_child_group` finishes so
        // `shutdown_jobs_in_registry` waits for this in-flight child to be reaped.
        terminate_child_group(child);
        return Err("server is shutting down; aborted newly spawned dsh job".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShutdownReport {
    pub(crate) requested: usize,
    pub(crate) stopped: usize,
    pub(crate) still_running: Vec<String>,
    pub(crate) remaining_in_flight_spawns: usize,
}

pub(super) fn shutdown_jobs_in_registry(
    registry: &Mutex<JobRegistry>,
    grace: Duration,
) -> ShutdownReport {
    let running: Vec<Arc<JobRecord>> = {
        let mut reg = match registry.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        reg.shutting_down = true;
        reg.jobs
            .iter()
            .filter(|job| !job.is_finished())
            .cloned()
            .collect()
    };
    let requested = running.len();
    for job in &running {
        if !job.is_terminal() {
            job.cancel_requested.store(true, Ordering::Relaxed);
        }
    }
    for job in &running {
        job.stop_scope_best_effort();
    }
    let deadline = Instant::now() + grace;
    loop {
        let any_running = running.iter().any(|job| !job.is_finished());
        let in_flight = match registry.lock() {
            Ok(reg) => reg.reserved_slots,
            Err(poisoned) => poisoned.into_inner().reserved_slots,
        };
        if (!any_running && in_flight == 0) || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let still_running: Vec<String> = running
        .iter()
        .filter(|job| !job.is_finished())
        .map(|job| job.id.clone())
        .collect();
    let stopped = requested.saturating_sub(still_running.len());
    let remaining_in_flight_spawns = match registry.lock() {
        Ok(reg) => reg.reserved_slots,
        Err(poisoned) => poisoned.into_inner().reserved_slots,
    };
    ShutdownReport {
        requested,
        stopped,
        still_running,
        remaining_in_flight_spawns,
    }
}

pub(crate) fn shutdown_all_running_jobs(grace: Duration) -> ShutdownReport {
    let dsh = shutdown_jobs_in_registry(global_registry(), grace);
    let agy = shutdown_jobs_in_registry(agy_registry(), grace);
    let mut still_running = dsh.still_running;
    still_running.extend(agy.still_running);
    ShutdownReport {
        requested: dsh.requested + agy.requested,
        stopped: dsh.stopped + agy.stopped,
        still_running,
        remaining_in_flight_spawns: dsh.remaining_in_flight_spawns + agy.remaining_in_flight_spawns,
    }
}

pub(crate) fn is_shutting_down() -> bool {
    let dsh_down = global_registry()
        .lock()
        .map(|reg| reg.shutting_down)
        .unwrap_or(true);
    let agy_down = agy_registry()
        .lock()
        .map(|reg| reg.shutting_down)
        .unwrap_or(true);
    dsh_down || agy_down
}

pub(crate) fn running_jobs_count() -> usize {
    global_registry()
        .lock()
        .map(|reg| reg.running_count())
        .unwrap_or(0)
}

pub(crate) fn running_all_jobs_count() -> usize {
    let dsh = running_jobs_count();
    let agy = agy_registry()
        .lock()
        .map(|reg| reg.running_count())
        .unwrap_or(0);
    dsh + agy
}
