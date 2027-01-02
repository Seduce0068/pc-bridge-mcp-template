use super::tests::dummy_dsh_config;
use super::*;
use crate::security::DangerFullAccessPolicy;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

fn fake_job(
    id: &str,
    harness: &'static str,
    started_at_unix_secs: u64,
    status: JobStatus,
    prompt_summary: &str,
    stdout: &str,
    error: Option<&str>,
) -> Arc<JobRecord> {
    let mut out = StreamBuf::new();
    out.append_capped(stdout.as_bytes(), 64 * 1024);
    Arc::new(JobRecord {
        id: id.to_string(),
        harness,
        scope_unit: None,
        cwd: PathBuf::from("/tmp"),
        permission_mode: "read-only".to_string(),
        timeout_secs: 60,
        hop_count: 0,
        lease_resource_key: None,
        add_dirs: Vec::new(),
        prompt_summary: prompt_summary.to_string(),
        started_at: Instant::now(),
        started_at_unix_secs,
        state: Arc::new(Mutex::new(JobState {
            status,
            exit_code: None,
            finished_elapsed_secs: None,
            error: error.map(str::to_string),
            failure_category: None,
            failure_detail: None,
            lease_warning: None,
            salvage: None,
        })),
        stdout: Arc::new(Mutex::new(out)),
        stderr: Arc::new(Mutex::new(StreamBuf::new())),
        cancel_requested: Arc::new(AtomicBool::new(false)),
        cleanup_done: Arc::new(AtomicBool::new(true)),
        agy_consult: Arc::new(Mutex::new(super::agy_consult::AgyConsultState::disabled())),
    })
}

struct GlobalRegistryGuard {
    dsh_ids: Vec<String>,
    agy_ids: Vec<String>,
}

impl Drop for GlobalRegistryGuard {
    fn drop(&mut self) {
        let targets = [
            (global_registry(), &self.dsh_ids),
            (agy_registry(), &self.agy_ids),
        ];
        for (registry, ids) in targets {
            if let Ok(mut reg) = registry.lock() {
                reg.jobs.retain(|job| !ids.iter().any(|id| id == &job.id));
                reg.reserved_slots = 0;
            }
        }
    }
}

#[test]
fn test_jobs_snapshot_and_api_merge_dsh_and_agy_jobs() {
    let secret = "tok-jobs-ui-integration-secret";
    let (cfg, _tmp) = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    let cfg = Config {
        token: secret.to_string(),
        ..cfg
    };

    let dsh_ids = vec!["dsh-100-5".to_string(), "dsh-200-2".to_string()];
    let agy_ids = vec!["agy-100-3".to_string(), "agy-300-1".to_string()];
    let _guard = GlobalRegistryGuard {
        dsh_ids: dsh_ids.clone(),
        agy_ids: agy_ids.clone(),
    };
    {
        let mut reg = global_registry().lock().unwrap();
        reg.jobs.push_back(fake_job(
            &dsh_ids[0],
            "dsh",
            100,
            JobStatus::Completed,
            &format!("dsh prompt {secret}"),
            &format!("dsh stdout {secret}"),
            Some(&format!("dsh error {secret}")),
        ));
        reg.jobs.push_back(fake_job(
            &dsh_ids[1],
            "dsh",
            200,
            JobStatus::Running,
            "dsh running",
            "dsh running stdout",
            None,
        ));
        reg.reserved_slots = 1;
    }
    {
        let mut reg = agy_registry().lock().unwrap();
        reg.jobs.push_back(fake_job(
            &agy_ids[0],
            "agy",
            100,
            JobStatus::Running,
            &format!("agy prompt {secret}"),
            &format!("agy stdout {secret}"),
            Some(&format!("agy error {secret}")),
        ));
        reg.jobs.push_back(fake_job(
            &agy_ids[1],
            "agy",
            300,
            JobStatus::Failed,
            "agy failed",
            "agy failed stdout",
            None,
        ));
    }

    let snapshot_text = jobs_snapshot_json(&cfg, 8 * 1024);
    assert!(
        !snapshot_text.contains(secret),
        "snapshot leaked secret: {snapshot_text}"
    );
    let snapshot: Value = serde_json::from_str(&snapshot_text).unwrap();
    let expected_jobs = [
        ("agy-300-1", "agy", 300_u64),
        ("dsh-200-2", "dsh", 200_u64),
        ("dsh-100-5", "dsh", 100_u64),
        ("agy-100-3", "agy", 100_u64),
    ];
    assert_eq!(snapshot["running_count"], 2);
    assert_eq!(snapshot["reserved_slots"], 1);
    assert_eq!(snapshot["occupied_slots"], 3);
    assert_eq!(snapshot["retained_count"], 4);
    assert_eq!(snapshot["dsh_running_count"], 1);
    assert_eq!(snapshot["agy_running_count"], 1);
    assert_eq!(snapshot["dsh_retained_count"], 2);
    assert_eq!(snapshot["agy_retained_count"], 2);
    assert!(!snapshot["shutting_down"].as_bool().unwrap());
    let snapshot_jobs = snapshot["jobs"].as_array().unwrap();
    assert_eq!(snapshot_jobs.len(), expected_jobs.len());
    for (job, (expected_id, expected_harness, started_at)) in
        snapshot_jobs.iter().zip(expected_jobs)
    {
        assert_eq!(job["job_id"], expected_id);
        assert_eq!(job["started_at_unix_secs"], started_at);
        assert_eq!(job["harness"], expected_harness);
        assert_eq!(job["tail_bytes_applied"], 8 * 1024);
    }
    assert_eq!(snapshot_jobs[2]["prompt_summary"], "dsh prompt [REDACTED]");
    assert_eq!(snapshot_jobs[2]["stdout"], "dsh stdout [REDACTED]");
    assert_eq!(snapshot_jobs[2]["error"], "dsh error [REDACTED]");
    assert_eq!(snapshot_jobs[3]["prompt_summary"], "agy prompt [REDACTED]");
    assert_eq!(snapshot_jobs[3]["stdout"], "agy stdout [REDACTED]");
    assert_eq!(snapshot_jobs[3]["error"], "agy error [REDACTED]");

    let api_text = crate::jobs_ui::jobs_api_json(&cfg);
    assert!(
        !api_text.contains(secret),
        "jobs API leaked secret: {api_text}"
    );
    let api: Value = serde_json::from_str(&api_text).unwrap();
    assert_eq!(api["dsbot"]["status"], "unavailable");
    assert_eq!(api["dsbot"]["reason"], "not_configured");
    assert_eq!(api["dsbot"]["running_count"], 0);
    assert_eq!(api["dsbot"]["runs"].as_array().unwrap().len(), 0);
    let api_jobs_val = &api["jobs"];
    assert_eq!(api_jobs_val["running_count"], 2);
    assert_eq!(api_jobs_val["reserved_slots"], 1);
    assert_eq!(api_jobs_val["occupied_slots"], 3);
    assert_eq!(api_jobs_val["retained_count"], 4);
    assert_eq!(api_jobs_val["dsh_running_count"], 1);
    assert_eq!(api_jobs_val["agy_running_count"], 1);
    assert_eq!(api_jobs_val["dsh_retained_count"], 2);
    assert_eq!(api_jobs_val["agy_retained_count"], 2);
    let api_jobs = api_jobs_val["jobs"].as_array().unwrap();
    assert_eq!(api_jobs.len(), expected_jobs.len());
    for (job, (expected_id, expected_harness, _)) in api_jobs.iter().zip(expected_jobs) {
        assert_eq!(job["job_id"], expected_id);
        assert_eq!(job["harness"], expected_harness);
        assert_eq!(job["tail_bytes_applied"], 0);
        assert_eq!(job["stdout"], "");
        assert_eq!(job["stderr"], "");
        assert!(job["stdout_total_bytes"].as_u64().unwrap() > 0);
    }

    let log_text = jobs_log_json(&cfg, "id=dsh-100-5").unwrap();
    assert!(
        !log_text.contains(secret),
        "jobs log leaked secret: {log_text}"
    );
    let log: Value = serde_json::from_str(&log_text).unwrap();
    assert_eq!(log["job_id"], "dsh-100-5");
    assert_eq!(log["stdout"], "dsh stdout [REDACTED]");
    assert_eq!(log["stderr"], "");
    assert_eq!(log["tail_bytes_applied"], DEFAULT_JOBS_LOG_TAIL_BYTES);

    let agy_log_text = jobs_log_json(&cfg, "id=agy-300-1").unwrap();
    let agy_log: Value = serde_json::from_str(&agy_log_text).unwrap();
    assert_eq!(agy_log["job_id"], "agy-300-1");
    assert_eq!(agy_log["stdout"], "agy failed stdout");
}

#[test]
fn test_jobs_log_json_rejects_invalid_ids_and_unknown_jobs() {
    let (cfg, _tmp) = dummy_dsh_config(DangerFullAccessPolicy::Disabled);
    for query in [
        "",
        "id=",
        "id=bad/id",
        "id=bad%2Fid",
        "job_id=dsh-1",
        "id=dsh-1&id=dsh-2",
        "id=dsh-1&extra=1",
        "id=dsh-1&",
        " id=dsh-1",
        "id=dsh 1",
        "id=dsh-1?x=1",
        "id=dsh-\u{3042}",
    ] {
        assert_eq!(
            jobs_log_json(&cfg, query),
            Err(JobLogError::InvalidId),
            "query should be rejected: {query:?}"
        );
    }
    assert_eq!(
        jobs_log_json(&cfg, "id=dsh-999999-999"),
        Err(JobLogError::NotFound)
    );
}
