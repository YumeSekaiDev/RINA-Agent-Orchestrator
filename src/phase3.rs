//! Phase 3 controlled autonomous workflow (TMUX-P3-IMPL-001, spec Rev 3.1).
//!
//! Modest implementation: one binary, layered internals, pinned crates
//! (`serde`, `serde_json`, `sha2`, `toml`) only. Phase 2 behaviour is preserved:
//! single-role CLI runs through the original path; Phase 3 commands are additive.

use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn p3(message: impl Into<String>) -> Error {
    Error::Phase3 {
        message: message.into(),
    }
}

pub(crate) fn is_phase3_command(arg: &str) -> bool {
    matches!(
        arg,
        "run-assignment" | "resume" | "control" | "dashboard" | "verify-audit" | "package" | "show"
    )
}

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_file(path: &Path) -> Result<String, Error> {
    let mut file = fs::File::open(path).map_err(|e| p3(format!("read {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        use std::io::Read as _;
        let n = file
            .read(&mut buf)
            .map_err(|e| p3(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// RFC3339 UTC timestamp from epoch seconds (civil-date algorithm, no chrono).
fn format_ts(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (hour, minute, second) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn now_ts() -> String {
    format_ts(epoch_secs())
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

/// Redacts credential-shaped tokens. Primary control (U18) is never logging values;
/// this is a backstop for agent-produced text we persist.
pub(crate) fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let mut i = 0;
    while i < text.len() {
        let rest = &lower[i..];
        let mut masked_until: Option<usize> = None;
        // sk-... tokens
        if rest.starts_with("sk-") {
            let mut j = i + 3;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            if j - (i + 3) >= 8 {
                out.push_str("sk-***");
                i = j;
                continue;
            }
        }
        for marker in [
            "authorization:",
            "bearer ",
            "api_key",
            "apikey",
            "password",
            "secret",
        ] {
            if rest.starts_with(marker) {
                // mask the following token after separators
                let mut j = i + marker.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b':' | b'=' | b'"' | b'\'') {
                    j += 1;
                }
                let start = j;
                while j < bytes.len()
                    && !bytes[j].is_ascii_whitespace()
                    && bytes[j] != b'"'
                    && bytes[j] != b'\''
                    && bytes[j] != b','
                {
                    j += 1;
                }
                if j > start {
                    out.push_str(&text[i..start]);
                    out.push_str("***");
                    masked_until = Some(j);
                }
                break;
            }
        }
        if let Some(j) = masked_until {
            i = j;
            continue;
        }
        let ch_len = text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn set_mode_600(path: &Path) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

fn ensure_dir_private(path: &Path) -> Result<(), Error> {
    fs::create_dir_all(path).map_err(|e| p3(format!("create {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| p3(format!("chmod {}: {e}", path.display())))?;
        let mode = fs::metadata(path)
            .map_err(|e| p3(format!("stat {}: {e}", path.display())))?
            .permissions()
            .mode();
        if mode & 0o022 != 0 {
            return Err(p3(format!(
                "directory {} is group/world writable",
                path.display()
            )));
        }
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        ensure_dir_private(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| p3(format!("write {}: {e}", path.display())))?;
    f.write_all(bytes)
        .map_err(|e| p3(format!("write {}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| p3(format!("sync {}: {e}", path.display())))?;
    set_mode_600(path);
    Ok(())
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        ensure_dir_private(parent)?;
    }
    let tmp = path.with_extension("tmp");
    write_private(&tmp, bytes)?;
    fs::rename(&tmp, path).map_err(|e| p3(format!("rename {}: {e}", path.display())))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
    }
    set_mode_600(path);
    Ok(())
}

fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    return rest.split_whitespace().nth(1).and_then(|v| v.parse().ok());
                }
            }
        }
    }
    None
}

fn check_dir_ownership(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        let meta = fs::metadata(path).map_err(|e| p3(format!("stat {}: {e}", path.display())))?;
        if let (Some(uid), owner) = (current_uid(), meta.uid())
            && uid != owner
        {
            return Err(p3(format!(
                "state directory {} is owned by another user",
                path.display()
            )));
        }
        let _ = meta.permissions().mode();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Configuration (spec §13, U11/U15/U19)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Phase3Config {
    #[serde(default)]
    pub protocol: ProtocolCfg,
    #[serde(default)]
    pub agents: AgentsCfg,
    #[serde(default)]
    pub wait: WaitCfg,
    #[serde(default)]
    pub budget: BudgetCfg,
    #[serde(default)]
    pub paths: PathsCfg,
    #[serde(default)]
    pub audit: AuditCfg,
    #[serde(default)]
    pub security: SecurityCfg,
    #[serde(default)]
    pub ui: UiCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolCfg {
    #[serde(default = "default_sentinel")]
    pub completion_sentinel: String,
    #[serde(default = "default_verdict_grammar")]
    pub verdict_grammar: String,
}

fn default_sentinel() -> String {
    DEFAULT_COMPLETION_SENTINEL.to_string()
}
fn default_verdict_grammar() -> String {
    "v1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsCfg {
    #[serde(default = "default_lead_session")]
    pub lead_session: String,
    #[serde(default = "default_auditor_session")]
    pub auditor_session: String,
}
fn default_lead_session() -> String {
    "engineer".to_string()
}
fn default_auditor_session() -> String {
    "auditor".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitCfg {
    #[serde(default = "default_poll")]
    pub poll_ms: u64,
    #[serde(default = "default_stable")]
    pub stable_ms: u64,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_subprocess")]
    pub subprocess_timeout_ms: u64,
}
fn default_poll() -> u64 {
    1000
}
fn default_stable() -> u64 {
    5000
}
fn default_timeout() -> u64 {
    1_800_000
}
fn default_subprocess() -> u64 {
    300_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetCfg {
    #[serde(default = "default_wall")]
    pub assignment_wall_clock_s: u64,
    #[serde(default = "default_runs")]
    pub max_lead_runs: u64,
    #[serde(default = "default_runs")]
    pub max_auditor_runs: u64,
    #[serde(default = "default_one")]
    pub max_correction_cycles: u64,
    #[serde(default = "default_one")]
    pub max_transport_retries: u64,
    #[serde(default = "default_deliverables_bytes")]
    pub max_deliverable_bytes: u64,
}
fn default_wall() -> u64 {
    3600
}
fn default_runs() -> u64 {
    2
}
fn default_one() -> u64 {
    1
}
fn default_deliverables_bytes() -> u64 {
    268_435_456
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsCfg {
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    #[serde(default = "default_deliverables_dir")]
    pub deliverables_dir: String,
}
fn default_state_dir() -> String {
    "~/.local/state/tmux-orchestrator".to_string()
}
fn default_deliverables_dir() -> String {
    "Deliverables".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCfg {
    #[serde(default = "default_hash_chain")]
    pub hash_chain: String,
    #[serde(default = "default_checkpoint_every")]
    pub checkpoint_every: u64,
}
fn default_hash_chain() -> String {
    "sha256".to_string()
}
fn default_checkpoint_every() -> u64 {
    25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityCfg {
    #[serde(default = "default_umask")]
    pub umask_required: String,
    #[serde(default = "default_true")]
    pub require_private_state_dir: bool,
    /// Optional env var name whose *presence* is validated before dispatch (U18).
    /// The value is never read, logged, or forwarded.
    #[serde(default)]
    pub credential_env: String,
}
fn default_umask() -> String {
    "077".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiCfg {
    #[serde(default = "default_refresh")]
    pub dashboard_refresh_ms: u64,
    #[serde(default = "default_true")]
    pub bell_on_gate: bool,
}
fn default_refresh() -> u64 {
    1000
}

impl Default for Phase3Config {
    fn default() -> Self {
        Self {
            protocol: ProtocolCfg {
                completion_sentinel: default_sentinel(),
                verdict_grammar: default_verdict_grammar(),
            },
            agents: AgentsCfg {
                lead_session: default_lead_session(),
                auditor_session: default_auditor_session(),
            },
            wait: WaitCfg {
                poll_ms: default_poll(),
                stable_ms: default_stable(),
                timeout_ms: default_timeout(),
                subprocess_timeout_ms: default_subprocess(),
            },
            budget: BudgetCfg {
                assignment_wall_clock_s: default_wall(),
                max_lead_runs: default_runs(),
                max_auditor_runs: default_runs(),
                max_correction_cycles: default_one(),
                max_transport_retries: default_one(),
                max_deliverable_bytes: default_deliverables_bytes(),
            },
            paths: PathsCfg {
                state_dir: default_state_dir(),
                deliverables_dir: default_deliverables_dir(),
            },
            audit: AuditCfg {
                hash_chain: default_hash_chain(),
                checkpoint_every: default_checkpoint_every(),
            },
            security: SecurityCfg {
                umask_required: default_umask(),
                require_private_state_dir: true,
                credential_env: String::new(),
            },
            ui: UiCfg {
                dashboard_refresh_ms: default_refresh(),
                bell_on_gate: true,
            },
        }
    }
}

impl Default for ProtocolCfg {
    fn default() -> Self {
        Self {
            completion_sentinel: default_sentinel(),
            verdict_grammar: default_verdict_grammar(),
        }
    }
}
impl Default for AgentsCfg {
    fn default() -> Self {
        Self {
            lead_session: default_lead_session(),
            auditor_session: default_auditor_session(),
        }
    }
}
impl Default for WaitCfg {
    fn default() -> Self {
        Self {
            poll_ms: default_poll(),
            stable_ms: default_stable(),
            timeout_ms: default_timeout(),
            subprocess_timeout_ms: default_subprocess(),
        }
    }
}
impl Default for BudgetCfg {
    fn default() -> Self {
        Self {
            assignment_wall_clock_s: default_wall(),
            max_lead_runs: default_runs(),
            max_auditor_runs: default_runs(),
            max_correction_cycles: default_one(),
            max_transport_retries: default_one(),
            max_deliverable_bytes: default_deliverables_bytes(),
        }
    }
}
impl Default for PathsCfg {
    fn default() -> Self {
        Self {
            state_dir: default_state_dir(),
            deliverables_dir: default_deliverables_dir(),
        }
    }
}
impl Default for AuditCfg {
    fn default() -> Self {
        Self {
            hash_chain: default_hash_chain(),
            checkpoint_every: default_checkpoint_every(),
        }
    }
}
impl Default for SecurityCfg {
    fn default() -> Self {
        Self::default_inner()
    }
}
impl SecurityCfg {
    fn default_inner() -> Self {
        Self {
            umask_required: default_umask(),
            require_private_state_dir: true,
            credential_env: String::new(),
        }
    }
}
impl Default for UiCfg {
    fn default() -> Self {
        Self {
            dashboard_refresh_ms: default_refresh(),
            bell_on_gate: true,
        }
    }
}

impl Phase3Config {
    pub fn config_path() -> PathBuf {
        match env::var("HOME") {
            Ok(home) => PathBuf::from(home).join(".config/tmux-orchestrator/config.toml"),
            Err(_) => PathBuf::from("~/.config/tmux-orchestrator/config.toml"),
        }
    }

    pub fn load(explicit: Option<&Path>) -> Result<Self, Error> {
        let path = explicit
            .map(PathBuf::from)
            .unwrap_or_else(Self::config_path);
        let mut cfg = if path.exists() {
            let text = fs::read_to_string(&path)
                .map_err(|e| p3(format!("read config {}: {e}", path.display())))?;
            toml::from_str::<Phase3Config>(&text)
                .map_err(|e| p3(format!("invalid config {}: {e}", path.display())))?
        } else if explicit.is_some() {
            return Err(p3(format!("config not found: {}", path.display())));
        } else {
            Self::default()
        };
        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_env_overrides(&mut self) -> Result<(), Error> {
        let read_ms = |name: &str| -> Result<Option<u64>, Error> {
            match env::var(name) {
                Ok(v) => Ok(Some(parse_duration_ms(name, &v)?.as_millis() as u64)),
                Err(env::VarError::NotPresent) => Ok(None),
                Err(env::VarError::NotUnicode(v)) => Err(Error::Config {
                    name: name.to_string(),
                    value: v.to_string_lossy().into_owned(),
                    reason: "must be valid UTF-8".to_string(),
                }),
            }
        };
        if let Some(v) = read_ms(ENV_POLL_MS)? {
            self.wait.poll_ms = v;
        }
        if let Some(v) = read_ms(ENV_STABLE_MS)? {
            self.wait.stable_ms = v;
        }
        if let Some(v) = read_ms(ENV_TIMEOUT_MS)? {
            self.wait.timeout_ms = v;
        }
        if let Some(v) = read_ms(ENV_SUBPROCESS_TIMEOUT_MS)? {
            self.wait.subprocess_timeout_ms = v;
        }
        if let Ok(v) = env::var(ENV_COMPLETION_SENTINEL) {
            self.protocol.completion_sentinel = v;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), Error> {
        let cfg_err = |name: &str, reason: String| Error::Config {
            name: name.to_string(),
            value: String::new(),
            reason,
        };
        for (name, v) in [
            ("poll_ms", self.wait.poll_ms),
            ("stable_ms", self.wait.stable_ms),
            ("timeout_ms", self.wait.timeout_ms),
            ("subprocess_timeout_ms", self.wait.subprocess_timeout_ms),
            (
                "assignment_wall_clock_s",
                self.budget.assignment_wall_clock_s,
            ),
            ("max_lead_runs", self.budget.max_lead_runs),
            ("max_auditor_runs", self.budget.max_auditor_runs),
            ("max_deliverable_bytes", self.budget.max_deliverable_bytes),
            ("checkpoint_every", self.audit.checkpoint_every),
            ("dashboard_refresh_ms", self.ui.dashboard_refresh_ms),
        ] {
            if v == 0 {
                return Err(cfg_err(name, "must be greater than zero".to_string()));
            }
        }
        if self.wait.stable_ms >= self.wait.timeout_ms {
            return Err(cfg_err(
                "stable_ms",
                "must be less than timeout_ms".to_string(),
            ));
        }
        if self.wait.subprocess_timeout_ms >= self.wait.timeout_ms {
            return Err(cfg_err(
                "subprocess_timeout_ms",
                "must be less than timeout_ms".to_string(),
            ));
        }
        if self.budget.max_correction_cycles != 1 {
            return Err(cfg_err(
                "max_correction_cycles",
                "must be 1 in Phase 3".to_string(),
            ));
        }
        if self.budget.max_transport_retries > 1 {
            return Err(cfg_err(
                "max_transport_retries",
                "must be at most 1 (U7)".to_string(),
            ));
        }
        validate_sentinel(ENV_COMPLETION_SENTINEL, &self.protocol.completion_sentinel)?;
        if self.protocol.verdict_grammar != "v1" {
            return Err(cfg_err("verdict_grammar", "must be \"v1\"".to_string()));
        }
        if self.audit.hash_chain != "sha256" {
            return Err(cfg_err("hash_chain", "must be \"sha256\"".to_string()));
        }
        if self.security.umask_required != "077" {
            return Err(cfg_err("umask_required", "must be \"077\"".to_string()));
        }
        for session in [&self.agents.lead_session, &self.agents.auditor_session] {
            if session.is_empty()
                || session.starts_with('-')
                || session.chars().any(|c| c.is_whitespace())
            {
                return Err(cfg_err(
                    "session name",
                    format!("invalid session name {session:?}"),
                ));
            }
        }
        if self.paths.state_dir.is_empty() || self.paths.deliverables_dir.is_empty() {
            return Err(cfg_err(
                "paths",
                "state_dir and deliverables_dir are required".to_string(),
            ));
        }
        Ok(())
    }

    pub fn state_dir(&self) -> PathBuf {
        expand_home(&self.paths.state_dir)
    }
    pub fn deliverables_dir(&self) -> PathBuf {
        expand_home(&self.paths.deliverables_dir)
    }
    pub fn wait_config(&self) -> WaitConfig {
        WaitConfig {
            poll_interval: Duration::from_millis(self.wait.poll_ms),
            stable_for: Duration::from_millis(self.wait.stable_ms),
            timeout: Duration::from_millis(self.wait.timeout_ms),
            subprocess_timeout: Duration::from_millis(self.wait.subprocess_timeout_ms),
        }
    }

    /// U18: presence-only credential availability check. Never returns or logs a value.
    pub fn credential_available(&self) -> bool {
        let named = &self.security.credential_env;
        if !named.is_empty() {
            return env::var(named).is_ok_and(|v| !v.is_empty());
        }
        for name in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CODEX_API_KEY"] {
            if env::var(name).is_ok_and(|v| !v.is_empty()) {
                return true;
            }
        }
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(&home).join(".codex/auth.json").exists()
                || PathBuf::from(&home)
                    .join(".config/opencode/auth.json")
                    .exists();
        }
        false
    }
}

// ---------------------------------------------------------------------------
// State machine (spec §7 + Appendix B)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum State {
    Created,
    Validating,
    LeadRunning,
    LeadComplete,
    AuditRunning,
    AuditComplete,
    AwaitingPoReview,
    CorrectionAuthorized,
    CorrectionRunning,
    CorrectionComplete,
    FinalAuditRunning,
    FinalAuditComplete,
    PassPendingAcceptance,
    PassWithFindingsPendingReview,
    Accepted,
    ChangesRequested,
    Paused,
    Interrupted,
    Blocked,
    Failed,
    Cancelled,
    Revoked,
}

impl State {
    #[allow(dead_code)]
    pub fn all() -> [State; 22] {
        use State::*;
        [
            Created,
            Validating,
            LeadRunning,
            LeadComplete,
            AuditRunning,
            AuditComplete,
            AwaitingPoReview,
            CorrectionAuthorized,
            CorrectionRunning,
            CorrectionComplete,
            FinalAuditRunning,
            FinalAuditComplete,
            PassPendingAcceptance,
            PassWithFindingsPendingReview,
            Accepted,
            ChangesRequested,
            Paused,
            Interrupted,
            Blocked,
            Failed,
            Cancelled,
            Revoked,
        ]
    }
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            State::Accepted
                | State::ChangesRequested
                | State::Failed
                | State::Cancelled
                | State::Revoked
        )
    }
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            State::Validating
                | State::LeadRunning
                | State::AuditRunning
                | State::CorrectionRunning
                | State::FinalAuditRunning
        )
    }
    pub fn is_waiting(&self) -> bool {
        matches!(
            self,
            State::AwaitingPoReview
                | State::CorrectionAuthorized
                | State::PassPendingAcceptance
                | State::PassWithFindingsPendingReview
        )
    }
    pub fn is_agent_running(&self) -> bool {
        matches!(
            self,
            State::LeadRunning
                | State::AuditRunning
                | State::CorrectionRunning
                | State::FinalAuditRunning
        )
    }
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            State::LeadComplete
                | State::AuditComplete
                | State::CorrectionComplete
                | State::FinalAuditComplete
        )
    }
    pub fn is_suspended(&self) -> bool {
        matches!(self, State::Paused | State::Interrupted | State::Blocked)
    }
    pub fn name(&self) -> &'static str {
        match self {
            State::Created => "CREATED",
            State::Validating => "VALIDATING",
            State::LeadRunning => "LEAD_RUNNING",
            State::LeadComplete => "LEAD_COMPLETE",
            State::AuditRunning => "AUDIT_RUNNING",
            State::AuditComplete => "AUDIT_COMPLETE",
            State::AwaitingPoReview => "AWAITING_PO_REVIEW",
            State::CorrectionAuthorized => "CORRECTION_AUTHORIZED",
            State::CorrectionRunning => "CORRECTION_RUNNING",
            State::CorrectionComplete => "CORRECTION_COMPLETE",
            State::FinalAuditRunning => "FINAL_AUDIT_RUNNING",
            State::FinalAuditComplete => "FINAL_AUDIT_COMPLETE",
            State::PassPendingAcceptance => "PASS_PENDING_ACCEPTANCE",
            State::PassWithFindingsPendingReview => "PASS_WITH_FINDINGS_PENDING_REVIEW",
            State::Accepted => "ACCEPTED",
            State::ChangesRequested => "CHANGES_REQUESTED",
            State::Paused => "PAUSED",
            State::Interrupted => "INTERRUPTED",
            State::Blocked => "BLOCKED",
            State::Failed => "FAILED",
            State::Cancelled => "CANCELLED",
            State::Revoked => "REVOKED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Event {
    Start,
    ValidateOk,
    ValidateFailed,
    LeadReplyVerified,
    AuditDispatched,
    AuditReplyVerified,
    VerdictPass,
    VerdictPassWithFindings,
    VerdictFail,
    VerdictInvalid,
    VerdictStale,
    PoApprovesCorrection,
    PoRequestsChanges,
    CorrectionDispatched,
    CorrectionReplyVerified,
    FinalAuditDispatched,
    FinalAuditReplyVerified,
    FinalVerdictPass,
    FinalVerdictPassWithFindings,
    FinalVerdictFail,
    FinalVerdictInvalid,
    PoAccepts,
    PoAcceptsWithFindings,
    PoPauses,
    PoResumes,
    PoCancels,
    PoRevokes,
    PoAuthorizesRecovery,
    PoAuthorizesModelSwitch,
    AgentTimeout,
    AgentTerminated,
    CaptureTruncated,
    SubprocessTimeout,
    DuplicateSubmission,
    PromptInvalid,
    TransportError,
    StorageError,
    IntegrityError,
    SecurityViolation,
    BudgetExhausted,
    ModelLimitReached,
    InvariantViolation,
    LockContention,
    ProcessRestart,
    ModelSwitchReadyVerified,
}

impl Event {
    #[allow(dead_code)]
    pub fn all() -> Vec<Event> {
        use Event::*;
        vec![
            Start,
            ValidateOk,
            ValidateFailed,
            LeadReplyVerified,
            AuditDispatched,
            AuditReplyVerified,
            VerdictPass,
            VerdictPassWithFindings,
            VerdictFail,
            VerdictInvalid,
            VerdictStale,
            PoApprovesCorrection,
            PoRequestsChanges,
            CorrectionDispatched,
            CorrectionReplyVerified,
            FinalAuditDispatched,
            FinalAuditReplyVerified,
            FinalVerdictPass,
            FinalVerdictPassWithFindings,
            FinalVerdictFail,
            FinalVerdictInvalid,
            PoAccepts,
            PoAcceptsWithFindings,
            PoPauses,
            PoResumes,
            PoCancels,
            PoRevokes,
            PoAuthorizesRecovery,
            PoAuthorizesModelSwitch,
            AgentTimeout,
            AgentTerminated,
            CaptureTruncated,
            SubprocessTimeout,
            DuplicateSubmission,
            PromptInvalid,
            TransportError,
            StorageError,
            IntegrityError,
            SecurityViolation,
            BudgetExhausted,
            ModelLimitReached,
            InvariantViolation,
            LockContention,
            ProcessRestart,
            ModelSwitchReadyVerified,
        ]
    }
    pub fn name(&self) -> &'static str {
        // SAFETY of naming: derive from Debug via a static table is overkill; use match.
        match self {
            Event::Start => "START",
            Event::ValidateOk => "VALIDATE_OK",
            Event::ValidateFailed => "VALIDATE_FAILED",
            Event::LeadReplyVerified => "LEAD_REPLY_VERIFIED",
            Event::AuditDispatched => "AUDIT_DISPATCHED",
            Event::AuditReplyVerified => "AUDIT_REPLY_VERIFIED",
            Event::VerdictPass => "VERDICT_PASS",
            Event::VerdictPassWithFindings => "VERDICT_PASS_WITH_FINDINGS",
            Event::VerdictFail => "VERDICT_FAIL",
            Event::VerdictInvalid => "VERDICT_INVALID",
            Event::VerdictStale => "VERDICT_STALE",
            Event::PoApprovesCorrection => "PO_APPROVES_CORRECTION",
            Event::PoRequestsChanges => "PO_REQUESTS_CHANGES",
            Event::CorrectionDispatched => "CORRECTION_DISPATCHED",
            Event::CorrectionReplyVerified => "CORRECTION_REPLY_VERIFIED",
            Event::FinalAuditDispatched => "FINAL_AUDIT_DISPATCHED",
            Event::FinalAuditReplyVerified => "FINAL_AUDIT_REPLY_VERIFIED",
            Event::FinalVerdictPass => "FINAL_VERDICT_PASS",
            Event::FinalVerdictPassWithFindings => "FINAL_VERDICT_PASS_WITH_FINDINGS",
            Event::FinalVerdictFail => "FINAL_VERDICT_FAIL",
            Event::FinalVerdictInvalid => "FINAL_VERDICT_INVALID",
            Event::PoAccepts => "PO_ACCEPTS",
            Event::PoAcceptsWithFindings => "PO_ACCEPTS_WITH_FINDINGS",
            Event::PoPauses => "PO_PAUSES",
            Event::PoResumes => "PO_RESUMES",
            Event::PoCancels => "PO_CANCELS",
            Event::PoRevokes => "PO_REVOKES",
            Event::PoAuthorizesRecovery => "PO_AUTHORIZES_RECOVERY",
            Event::PoAuthorizesModelSwitch => "PO_AUTHORIZES_MODEL_SWITCH",
            Event::AgentTimeout => "AGENT_TIMEOUT",
            Event::AgentTerminated => "AGENT_TERMINATED",
            Event::CaptureTruncated => "CAPTURE_TRUNCATED",
            Event::SubprocessTimeout => "SUBPROCESS_TIMEOUT",
            Event::DuplicateSubmission => "DUPLICATE_SUBMISSION",
            Event::PromptInvalid => "PROMPT_INVALID",
            Event::TransportError => "TRANSPORT_ERROR",
            Event::StorageError => "STORAGE_ERROR",
            Event::IntegrityError => "INTEGRITY_ERROR",
            Event::SecurityViolation => "SECURITY_VIOLATION",
            Event::BudgetExhausted => "BUDGET_EXHAUSTED",
            Event::ModelLimitReached => "MODEL_LIMIT_REACHED",
            Event::InvariantViolation => "INVARIANT_VIOLATION",
            Event::LockContention => "LOCK_CONTENTION",
            Event::ProcessRestart => "PROCESS_RESTART",
            Event::ModelSwitchReadyVerified => "MODEL_SWITCH_READY_VERIFIED",
        }
    }
}

/// Pure legality (Appendix B): target state, or `None` if rejected.
/// `resume` supplies the target for resume/recovery/model-switch events.
pub fn transition_target(from: State, event: Event, resume: Option<State>) -> Option<State> {
    use Event as E;
    use State as S;
    if event == E::ProcessRestart {
        return Some(if from.is_active() || from.is_transient() {
            S::Interrupted
        } else {
            from
        });
    }
    // PO controls (Table B-2)
    match event {
        E::PoPauses => {
            return if from.is_active() || from.is_waiting() {
                Some(S::Paused)
            } else {
                None
            };
        }
        E::PoCancels => {
            return if !from.is_terminal() {
                Some(S::Cancelled)
            } else {
                None
            };
        }
        E::PoRevokes => {
            return if !from.is_terminal() {
                Some(S::Revoked)
            } else {
                None
            };
        }
        _ => {}
    }
    // Failure transitions (Table B-3)
    match event {
        E::AgentTimeout | E::AgentTerminated | E::CaptureTruncated | E::SubprocessTimeout => {
            return if from.is_agent_running() {
                Some(S::Interrupted)
            } else {
                None
            };
        }
        E::DuplicateSubmission | E::PromptInvalid | E::ModelLimitReached => {
            return if from.is_agent_running() {
                Some(S::Blocked)
            } else {
                None
            };
        }
        E::TransportError | E::LockContention | E::BudgetExhausted => {
            return if from.is_active() {
                Some(S::Blocked)
            } else {
                None
            };
        }
        E::StorageError | E::SecurityViolation | E::InvariantViolation => {
            return if !from.is_terminal() {
                Some(S::Failed)
            } else {
                None
            };
        }
        E::IntegrityError => {
            return if !from.is_terminal() {
                Some(S::Blocked)
            } else {
                None
            };
        }
        _ => {}
    }
    // Normal transitions (Table B-1)
    match (from, event) {
        (S::Created, E::Start) => Some(S::Validating),
        (S::Validating, E::ValidateOk) => Some(S::LeadRunning),
        (S::Validating, E::ValidateFailed) => Some(S::Blocked),
        (S::LeadRunning, E::LeadReplyVerified) => Some(S::LeadComplete),
        (S::LeadComplete, E::AuditDispatched) => Some(S::AuditRunning),
        (S::AuditRunning, E::AuditReplyVerified) => Some(S::AuditComplete),
        (S::AuditComplete, E::VerdictPass) => Some(S::PassPendingAcceptance),
        (S::AuditComplete, E::VerdictPassWithFindings) => Some(S::PassWithFindingsPendingReview),
        (S::AuditComplete, E::VerdictFail) => Some(S::AwaitingPoReview),
        (S::AuditComplete, E::VerdictInvalid) => Some(S::Blocked),
        (S::AuditComplete, E::VerdictStale) => Some(S::Blocked),
        (S::AwaitingPoReview, E::PoApprovesCorrection) => Some(S::CorrectionAuthorized),
        (S::AwaitingPoReview, E::PoRequestsChanges) => Some(S::ChangesRequested),
        (S::CorrectionAuthorized, E::CorrectionDispatched) => Some(S::CorrectionRunning),
        (S::CorrectionRunning, E::CorrectionReplyVerified) => Some(S::CorrectionComplete),
        (S::CorrectionComplete, E::FinalAuditDispatched) => Some(S::FinalAuditRunning),
        (S::FinalAuditRunning, E::FinalAuditReplyVerified) => Some(S::FinalAuditComplete),
        (S::FinalAuditComplete, E::FinalVerdictPass) => Some(S::PassPendingAcceptance),
        (S::FinalAuditComplete, E::FinalVerdictPassWithFindings) => {
            Some(S::PassWithFindingsPendingReview)
        }
        (S::FinalAuditComplete, E::FinalVerdictFail) => Some(S::AwaitingPoReview),
        (S::FinalAuditComplete, E::FinalVerdictInvalid) => Some(S::Blocked),
        (S::PassPendingAcceptance, E::PoAccepts) => Some(S::Accepted),
        (S::PassPendingAcceptance, E::PoRequestsChanges) => Some(S::ChangesRequested),
        (S::PassWithFindingsPendingReview, E::PoAcceptsWithFindings) => Some(S::Accepted),
        (S::PassWithFindingsPendingReview, E::PoRequestsChanges) => Some(S::ChangesRequested),
        (S::Paused, E::PoResumes) => resume,
        (S::Interrupted, E::PoAuthorizesRecovery) => resume,
        (S::Blocked, E::PoAuthorizesRecovery) => resume,
        (S::Blocked, E::PoAuthorizesModelSwitch) => Some(S::Blocked),
        (S::Blocked, E::ModelSwitchReadyVerified) => resume,
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Verdict parsing (spec §5.4, U16)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictKind {
    Pass,
    PassWithFindings,
    Fail,
}

impl VerdictKind {
    pub fn name(&self) -> &'static str {
        match self {
            VerdictKind::Pass => "PASS",
            VerdictKind::PassWithFindings => "PASS_WITH_FINDINGS",
            VerdictKind::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub kind: VerdictKind,
    pub target_sha256: String,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerdictError {
    Invalid(String),
    Stale { expected: String, found: String },
}

impl fmt::Display for VerdictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerdictError::Invalid(m) => write!(f, "invalid verdict: {m}"),
            VerdictError::Stale { expected, found } => {
                write!(f, "stale verdict: target {found} != expected {expected}")
            }
        }
    }
}

fn parse_one_block(lines: &[&str], start: usize) -> Result<(Verdict, usize), VerdictError> {
    let inv = |m: &str| VerdictError::Invalid(m.to_string());
    let first = lines[start].trim();
    let kind_str = first
        .strip_prefix("VERDICT:")
        .map(str::trim)
        .ok_or_else(|| inv("missing VERDICT:"))?;
    let kind = match kind_str {
        "PASS" => VerdictKind::Pass,
        "PASS_WITH_FINDINGS" => VerdictKind::PassWithFindings,
        "FAIL" => VerdictKind::Fail,
        other => return Err(inv(&format!("unknown verdict {other:?}"))),
    };
    let target_line = lines
        .get(start + 1)
        .ok_or_else(|| inv("incomplete verdict: missing TARGET_SHA256"))?
        .trim();
    let target = target_line
        .strip_prefix("TARGET_SHA256:")
        .map(str::trim)
        .ok_or_else(|| inv("missing TARGET_SHA256"))?
        .to_string();
    if target.len() != 64 || !target.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(inv("TARGET_SHA256 must be 64 hex characters"));
    }
    let findings_line = lines
        .get(start + 2)
        .ok_or_else(|| inv("incomplete verdict: missing FINDINGS"))?
        .trim();
    let findings_str = findings_line
        .strip_prefix("FINDINGS:")
        .map(str::trim)
        .ok_or_else(|| inv("missing FINDINGS"))?;
    let mut idx = start + 3;
    let mut findings = Vec::new();
    if findings_str == "none" {
        // no finding lines follow
    } else if let Ok(count) = findings_str.parse::<usize>() {
        for _ in 0..count {
            let Some(line) = lines.get(idx).map(|l| l.trim()) else {
                return Err(inv("incomplete verdict: findings count not met"));
            };
            if !line.starts_with("- [") || !line.contains("] ") {
                return Err(inv("malformed finding line"));
            }
            findings.push(line.to_string());
            idx += 1;
        }
    } else {
        return Err(verdict_invalid_findings());
    }
    Ok((
        Verdict {
            kind,
            target_sha256: target.to_ascii_lowercase(),
            findings,
        },
        idx,
    ))
}

fn verdict_invalid_findings() -> VerdictError {
    VerdictError::Invalid("FINDINGS must be \"none\" or a count".to_string())
}

/// Parses the auditor verdict from a *verified reply region* (never the echoed prompt).
/// Malformed, incomplete, or conflicting blocks are rejected; identical duplicates dedupe.
pub fn parse_verdict(report: &str, expected_target_sha256: &str) -> Result<Verdict, VerdictError> {
    let lines: Vec<&str> = report.lines().collect();
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim().starts_with("VERDICT:"))
        .map(|(i, _)| i)
        .collect();
    if starts.is_empty() {
        return Err(VerdictError::Invalid("no VERDICT block".to_string()));
    }
    let mut parsed = Vec::new();
    for start in &starts {
        parsed.push(parse_one_block(&lines, *start)?);
    }
    let first = &parsed[0].0;
    if parsed.iter().any(|(v, _)| v != first) {
        return Err(VerdictError::Invalid(
            "conflicting verdict blocks".to_string(),
        ));
    }
    let verdict = first.clone();
    if !verdict
        .target_sha256
        .eq_ignore_ascii_case(expected_target_sha256)
    {
        return Err(VerdictError::Stale {
            expected: expected_target_sha256.to_ascii_lowercase(),
            found: verdict.target_sha256.clone(),
        });
    }
    Ok(verdict)
}

// ---------------------------------------------------------------------------
// Assignment record + store (spec §9, §14)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeRecord {
    pub paths: Vec<String>,
    pub restrictions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRecord {
    pub path: String,
    pub sha256_before: Option<String>,
    pub sha256_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRunRecord {
    pub kind: String,
    pub task_id: String,
    pub session: String,
    pub dispatched_at: String,
    pub outcome: String,
    pub verdict: Option<String>,
    pub report_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationRecord {
    pub kind: String,
    pub granted_by: String,
    pub at: String,
    pub scope: String,
    pub assignment_revision: u64,
    pub record_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetRecord {
    pub started_epoch_s: u64,
    pub wall_clock_s: u64,
    pub max_lead_runs: u64,
    pub max_auditor_runs: u64,
    pub lead_runs_used: u64,
    pub auditor_runs_used: u64,
    pub transport_retries_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifiedFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub seq: u64,
    pub state: State,
    pub record_digest: String,
    pub modified_files: Vec<ModifiedFile>,
    pub test_results_digest: String,
    pub recovery_resume_state: Option<State>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssignmentRecord {
    pub format_version: u64,
    pub assignment_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub revision: u64,
    pub state: State,
    pub resume_state: Option<State>,
    pub objective: String,
    pub scope: ScopeRecord,
    pub source: SourceRecord,
    pub lead_runs: Vec<AgentRunRecord>,
    pub auditor_runs: Vec<AgentRunRecord>,
    pub correction_cycles_used: u64,
    pub max_correction_cycles: u64,
    pub correction_authorized: bool,
    pub model_switch_authorized: bool,
    pub block_reason: Option<String>,
    pub last_correction_scope: String,
    pub authorizations: Vec<AuthorizationRecord>,
    pub budget: BudgetRecord,
    pub checkpoints: Vec<CheckpointRecord>,
    pub journal_head: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEvent {
    pub seq: u64,
    pub ts: String,
    pub assignment_id: String,
    pub revision: u64,
    pub actor: String,
    pub action: String,
    pub from_state: Option<State>,
    pub to_state: Option<State>,
    pub detail: serde_json::Value,
    pub inputs_digest: String,
    pub outputs_digest: String,
    pub prev: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRecord {
    pub record_id: String,
    pub assignment_id: String,
    pub kind: String,
    pub scope: String,
    pub revision_bound: u64,
    pub granted_by: String,
    pub at: String,
    pub consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend_lead_runs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend_auditor_runs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend_wall_clock_s: Option<u64>,
}

pub struct Store {
    pub dir: PathBuf,
    pub assignment_id: String,
    pub checkpoint_every: u64,
}

struct LockGuard(PathBuf);
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn event_hash(event: &JournalEvent) -> String {
    let mut bare = event.clone();
    bare.hash = String::new();
    let bytes = serde_json::to_vec(&bare).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hasher.update(event.prev.as_bytes());
    hex(&hasher.finalize())
}

fn modified_inventory(paths: &[String]) -> Vec<ModifiedFile> {
    let mut out = Vec::new();
    for raw in paths {
        let root = expand_home(raw);
        let mut stack = vec![root];
        while let Some(p) = stack.pop() {
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                if let Ok(entries) = fs::read_dir(&p) {
                    for entry in entries.flatten() {
                        stack.push(entry.path());
                    }
                }
            } else if let Ok(hash) = hash_file(&p) {
                out.push(ModifiedFile {
                    path: p.display().to_string(),
                    sha256: hash,
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.truncate(10_000);
    out
}

impl Store {
    pub fn dir_for(state_dir: &Path, assignment_id: &str) -> PathBuf {
        state_dir.join("assignments").join(assignment_id)
    }

    fn acquire_lock(&self) -> Result<LockGuard, Error> {
        let lock_path = self
            .dir
            .join("locks")
            .join(format!("{}.lock", self.assignment_id));
        ensure_dir_private(&self.dir.join("locks"))?;
        match fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                let _ = f.sync_all();
                Ok(LockGuard(lock_path))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(p3(format!(
                "assignment {} is locked by another process (LOCK_CONTENTION)",
                self.assignment_id
            ))),
            Err(e) => Err(p3(format!("lock {}: {e}", lock_path.display()))),
        }
    }

    fn record_path(&self) -> PathBuf {
        self.dir.join("record.json")
    }
    fn journal_path(&self) -> PathBuf {
        self.dir.join("journal.jsonl")
    }

    pub fn load_record(&self) -> Result<AssignmentRecord, Error> {
        let bytes = fs::read(self.record_path()).map_err(|e| p3(format!("read record: {e}")))?;
        serde_json::from_slice(&bytes).map_err(|e| p3(format!("parse record: {e}")))
    }

    fn write_record(&self, record: &AssignmentRecord) -> Result<(), Error> {
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| p3(e.to_string()))?;
        write_atomic_private(&self.record_path(), &bytes)
    }

    pub(crate) fn write_record_direct(&self, record: &AssignmentRecord) -> Result<(), Error> {
        self.write_record(record)
    }

    pub fn read_journal(&self) -> Result<Vec<JournalEvent>, Error> {
        verify_journal_path(&self.journal_path())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_event_locked(
        &self,
        record: &AssignmentRecord,
        revision: u64,
        actor: &str,
        action: &str,
        from: Option<State>,
        to: Option<State>,
        detail: serde_json::Value,
        inputs_digest: &str,
        outputs_digest: &str,
    ) -> Result<(u64, String), Error> {
        let events = self.read_journal_raw()?;
        let seq = events.len() as u64 + 1;
        let prev = events
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS_PREV.to_string());
        let mut event = JournalEvent {
            seq,
            ts: now_ts(),
            assignment_id: self.assignment_id.clone(),
            revision,
            actor: actor.to_string(),
            action: action.to_string(),
            from_state: from,
            to_state: to,
            detail,
            inputs_digest: inputs_digest.to_string(),
            outputs_digest: outputs_digest.to_string(),
            prev,
            hash: String::new(),
        };
        event.hash = event_hash(&event);
        let line = serde_json::to_string(&event).map_err(|e| p3(e.to_string()))?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.journal_path())
            .map_err(|e| p3(format!("open journal: {e}")))?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .map_err(|e| p3(format!("append journal (STORAGE_ERROR): {e}")))?;
        f.sync_all()
            .map_err(|e| p3(format!("sync journal (STORAGE_ERROR): {e}")))?;
        set_mode_600(&self.journal_path());
        let _ = record;
        Ok((seq, event.hash))
    }

    fn read_journal_raw(&self) -> Result<Vec<JournalEvent>, Error> {
        let path = self.journal_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path).map_err(|e| p3(format!("read journal: {e}")))?;
        let mut out = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let ev: JournalEvent = serde_json::from_str(line)
                .map_err(|e| p3(format!("journal line {}: {e}", idx + 1)))?;
            out.push(ev);
        }
        Ok(out)
    }

    pub fn verify_chain(&self) -> Result<(String, u64), String> {
        verify_chain_in_events(&self.read_journal_raw().map_err(|e| e.to_string())?)
    }

    fn maybe_checkpoint(
        &self,
        record: &AssignmentRecord,
        seq: u64,
        force: bool,
    ) -> Result<(), Error> {
        let due = force || (self.checkpoint_every > 0 && seq.is_multiple_of(self.checkpoint_every));
        if !due {
            return Ok(());
        }
        let record_bytes = serde_json::to_vec(record).unwrap_or_default();
        let test_digest = match fs::read(self.dir.join("artifacts/test-results.txt")) {
            Ok(bytes) => sha256_hex(&bytes),
            Err(_) => sha256_hex(b""),
        };
        let checkpoint = CheckpointRecord {
            seq,
            state: record.state,
            record_digest: sha256_hex(&record_bytes),
            modified_files: modified_inventory(&record.scope.paths),
            test_results_digest: test_digest,
            recovery_resume_state: record.resume_state,
        };
        let name = format!("{:04}-{:?}.json", seq, record.state.name());
        let path = self.dir.join("checkpoints").join(name);
        let bytes = serde_json::to_vec_pretty(&checkpoint).map_err(|e| p3(e.to_string()))?;
        write_private(&path, &bytes)
    }

    pub fn create(
        state_dir: &Path,
        assignment_id: &str,
        mut record: AssignmentRecord,
        checkpoint_every: u64,
    ) -> Result<Store, Error> {
        validate_assignment_id(assignment_id)?;
        let dir = Self::dir_for(state_dir, assignment_id);
        if dir.join("record.json").exists() {
            return Err(p3(format!("assignment {assignment_id} already exists")));
        }
        ensure_dir_private(&dir)?;
        check_dir_ownership(&dir)?;
        let store = Store {
            dir,
            assignment_id: assignment_id.to_string(),
            checkpoint_every,
        };
        let _lock = store.acquire_lock()?;
        record.revision = 1;
        record.journal_head = GENESIS_PREV.to_string();
        let (seq, head) = store.append_event_locked(
            &record,
            1,
            "orchestrator",
            "assignment.created",
            None,
            Some(record.state),
            serde_json::json!({ "objective": record.objective }),
            "",
            "",
        )?;
        record.journal_head = head;
        store.write_record(&record)?;
        let mut rec = store.load_record()?;
        rec.checkpoints.push(CheckpointRecord {
            seq,
            state: rec.state,
            record_digest: sha256_hex(&serde_json::to_vec(&rec).unwrap_or_default()),
            modified_files: modified_inventory(&rec.scope.paths),
            test_results_digest: sha256_hex(b""),
            recovery_resume_state: rec.resume_state,
        });
        store.write_record(&rec)?;
        Ok(store)
    }

    pub fn open(
        state_dir: &Path,
        assignment_id: &str,
        checkpoint_every: u64,
    ) -> Result<Store, Error> {
        validate_assignment_id(assignment_id)?;
        let dir = Self::dir_for(state_dir, assignment_id);
        if !dir.join("record.json").exists() {
            return Err(p3(format!("assignment {assignment_id} not found")));
        }
        check_dir_ownership(&dir)?;
        let store = Store {
            dir,
            assignment_id: assignment_id.to_string(),
            checkpoint_every,
        };
        store.load_record()?;
        Ok(store)
    }

    fn resume_for(from: State, event: Event) -> Option<State> {
        if from.is_agent_running() || from == State::Validating {
            return Some(from);
        }
        match (from, event) {
            (State::AuditComplete, _) => Some(State::AuditRunning),
            (State::FinalAuditComplete, _) => Some(State::FinalAuditRunning),
            _ => None,
        }
    }

    /// Applies one transition. PO events require a validated control record.
    pub fn apply(
        &self,
        event: Event,
        actor: &str,
        detail: serde_json::Value,
        control: Option<&ControlRecord>,
    ) -> Result<State, Error> {
        let _lock = self.acquire_lock()?;
        self.apply_locked(event, actor, detail, control)
    }

    fn apply_locked(
        &self,
        event: Event,
        actor: &str,
        detail: serde_json::Value,
        control: Option<&ControlRecord>,
    ) -> Result<State, Error> {
        let mut record = self.load_record()?;
        // Integrity gate: a broken chain cannot be extended silently.
        let (head, _seq) = self
            .verify_chain()
            .map_err(|broken| p3(format!("journal integrity failure: {broken}")))?;
        if !record.journal_head.is_empty()
            && record.journal_head != GENESIS_PREV
            && head != record.journal_head
            && !self.read_journal_raw()?.is_empty()
        {
            // Record head must match the verified chain head.
            if head != record.journal_head {
                return Err(p3(format!(
                    "journal integrity failure: record head {} != chain head {head}",
                    record.journal_head
                )));
            }
        }
        let from = record.state;
        let target = transition_target(from, event, record.resume_state);
        let Some(target) = target else {
            if let Ok((_seq, head)) = self.append_event_locked(
                &record,
                record.revision,
                actor,
                "transition.rejected",
                Some(from),
                Some(from),
                serde_json::json!({ "event": event.name(), "state": from.name(), "detail": detail }),
                "",
                "",
            ) {
                let mut rec = record.clone();
                rec.journal_head = head;
                let _ = self.write_record(&rec);
            }
            return Err(p3(format!(
                "transition rejected: {} --{}--> (illegal)",
                from.name(),
                event.name()
            )));
        };
        // Guards
        let is_po_event = matches!(
            event,
            Event::PoApprovesCorrection
                | Event::PoRequestsChanges
                | Event::PoAccepts
                | Event::PoAcceptsWithFindings
                | Event::PoPauses
                | Event::PoResumes
                | Event::PoCancels
                | Event::PoRevokes
                | Event::PoAuthorizesRecovery
                | Event::PoAuthorizesModelSwitch
        );
        if is_po_event {
            let Some(ctrl) = control else {
                return Err(p3(format!(
                    "transition {} requires a PO control record",
                    event.name()
                )));
            };
            if ctrl.assignment_id != record.assignment_id || ctrl.consumed {
                return Err(p3(
                    "control record assignment mismatch or already consumed".to_string()
                ));
            }
            if ctrl.revision_bound != record.revision {
                return Err(p3(format!(
                    "stale control record: bound revision {} != current {}",
                    ctrl.revision_bound, record.revision
                )));
            }
        }
        match event {
            Event::PoApprovesCorrection => {
                if record.correction_cycles_used >= record.max_correction_cycles {
                    return Err(p3("correction cycle limit reached (I1)".to_string()));
                }
            }
            Event::CorrectionDispatched => {
                if !record.correction_authorized {
                    return Err(p3(
                        "correction dispatch without PO authorization (I2)".to_string()
                    ));
                }
            }
            Event::PoAuthorizesRecovery => {
                let role_lead = matches!(
                    record.resume_state,
                    Some(State::LeadRunning | State::CorrectionRunning)
                );
                let (used, max) = if role_lead {
                    (record.budget.lead_runs_used, record.budget.max_lead_runs)
                } else {
                    (
                        record.budget.auditor_runs_used,
                        record.budget.max_auditor_runs,
                    )
                };
                if used >= max {
                    return Err(p3(
                        "recovery refused: run budget exhausted; PO budget extension required (G9/U3)"
                            .to_string(),
                    ));
                }
            }
            Event::ModelSwitchReadyVerified
                if (record.block_reason.as_deref() != Some("MODEL_SWITCH_REQUIRED")
                    || !record.model_switch_authorized) =>
            {
                return Err(p3(
                    "model-switch readiness requires a prior PO model-switch authorization (U17)"
                        .to_string(),
                ));
            }
            _ => {}
        }

        let new_revision = record.revision + 1;
        let (seq, head) = self.append_event_locked(
            &record,
            new_revision,
            actor,
            &format!("state.entered:{}", event.name()),
            Some(from),
            Some(target),
            detail.clone(),
            "",
            "",
        )?;
        // Mutations
        if target == State::Paused || target == State::Interrupted {
            record.resume_state = Some(from);
        }
        if target == State::Blocked {
            if from.is_agent_running()
                || from == State::Validating
                || matches!(from, State::AuditComplete | State::FinalAuditComplete)
            {
                record.resume_state = Self::resume_for(from, event);
            }
            record.block_reason = detail
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| Some(event.name().to_string()));
        } else {
            record.block_reason = None;
        }
        match event {
            Event::PoApprovesCorrection => {
                record.correction_cycles_used += 1;
                record.correction_authorized = true;
                record.last_correction_scope = control.map(|c| c.scope.clone()).unwrap_or_default();
            }
            Event::CorrectionDispatched => record.correction_authorized = false,
            Event::PoAuthorizesModelSwitch => record.model_switch_authorized = true,
            Event::ModelSwitchReadyVerified => record.model_switch_authorized = false,
            _ => {}
        }
        if let Some(ctrl) = control {
            record.authorizations.push(AuthorizationRecord {
                kind: ctrl.kind.clone(),
                granted_by: ctrl.granted_by.clone(),
                at: ctrl.at.clone(),
                scope: ctrl.scope.clone(),
                assignment_revision: ctrl.revision_bound,
                record_id: ctrl.record_id.clone(),
            });
        }
        record.state = target;
        record.revision = new_revision;
        record.updated_at = now_ts();
        record.journal_head = head.clone();
        self.write_record(&record)?;
        let force_checkpoint = target.is_waiting() || target.is_suspended() || target.is_terminal();
        self.maybe_checkpoint(&record, seq, force_checkpoint)?;
        // Persist checkpoint metadata back into the record (summary list).
        let mut latest = self.load_record()?;
        latest.checkpoints.push(CheckpointRecord {
            seq,
            state: target,
            record_digest: sha256_hex(&serde_json::to_vec(&record).unwrap_or_default()),
            modified_files: modified_inventory(&latest.scope.paths),
            test_results_digest: sha256_hex(b""),
            recovery_resume_state: latest.resume_state,
        });
        if latest.checkpoints.len() > 100 {
            let excess = latest.checkpoints.len() - 100;
            latest.checkpoints.drain(0..excess);
        }
        self.write_record(&latest)?;
        let _ = head;
        Ok(target)
    }

    /// Appends an informational journal event without a state transition.
    pub fn journal_only(
        &self,
        actor: &str,
        action: &str,
        detail: serde_json::Value,
    ) -> Result<(), Error> {
        let _lock = self.acquire_lock()?;
        let mut record = self.load_record()?;
        let new_revision = record.revision + 1;
        let (_seq, head) = self.append_event_locked(
            &record,
            new_revision,
            actor,
            action,
            Some(record.state),
            Some(record.state),
            detail,
            "",
            "",
        )?;
        record.revision = new_revision;
        record.updated_at = now_ts();
        record.journal_head = head;
        self.write_record(&record)
    }

    pub fn reconcile_restart(&self) -> Result<State, Error> {
        let record = self.load_record()?;
        self.verify_chain()
            .map_err(|b| p3(format!("integrity failure on restart: {b}")))?;
        if record.state.is_active() || record.state.is_transient() {
            self.apply(
                Event::ProcessRestart,
                "orchestrator",
                serde_json::json!({ "reason": "process restart" }),
                None,
            )
        } else {
            self.journal_only(
                "orchestrator",
                "process.restarted",
                serde_json::json!({ "state": record.state.name() }),
            )?;
            Ok(record.state)
        }
    }

    pub fn write_artifact(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf, Error> {
        validate_assignment_id_rel(rel)?;
        let path = self.dir.join("artifacts").join(rel);
        write_private(&path, bytes)?;
        Ok(path)
    }

    pub fn read_artifact(&self, rel: &str) -> Result<Vec<u8>, Error> {
        validate_assignment_id_rel(rel)?;
        fs::read(self.dir.join("artifacts").join(rel))
            .map_err(|e| p3(format!("read artifact {rel}: {e}")))
    }

    pub fn write_control(&self, control: &ControlRecord) -> Result<PathBuf, Error> {
        validate_assignment_id(&control.record_id)?;
        let path = self
            .dir
            .join("controls")
            .join(format!("{}.json", control.record_id));
        let bytes = serde_json::to_vec_pretty(control).map_err(|e| p3(e.to_string()))?;
        write_private(&path, &bytes)?;
        Ok(path)
    }

    fn list_controls(&self) -> Result<Vec<ControlRecord>, Error> {
        let dir = self.dir.join("controls");
        let mut out = Vec::new();
        if !dir.exists() {
            return Ok(out);
        }
        for entry in fs::read_dir(&dir).map_err(|e| p3(format!("read controls: {e}")))? {
            let entry = entry.map_err(|e| p3(format!("read controls: {e}")))?;
            let path = entry.path();
            if path.extension().is_some_and(|x| x == "json") {
                let bytes = fs::read(&path).map_err(|e| p3(format!("read control: {e}")))?;
                let ctrl: ControlRecord = serde_json::from_slice(&bytes)
                    .map_err(|e| p3(format!("parse control: {e}")))?;
                out.push(ctrl);
            }
        }
        out.sort_by(|a, b| a.record_id.cmp(&b.record_id));
        Ok(out)
    }

    pub fn apply_control(&self, kind: &str) -> Result<State, Error> {
        let _lock = self.acquire_lock()?;
        let record = self.load_record()?;
        let mut candidates: Vec<ControlRecord> = self
            .list_controls()?
            .into_iter()
            .filter(|c| c.kind == kind && !c.consumed && c.assignment_id == self.assignment_id)
            .collect();
        let Some(control) = candidates.pop() else {
            return Err(p3(format!("no unconsumed control record of kind {kind}")));
        };
        if control.revision_bound != record.revision {
            // Consume the stale record so it cannot be replayed, then refuse.
            let mut stale = control.clone();
            stale.consumed = true;
            let _ = self.write_control(&stale);
            return Err(p3(format!(
                "stale control record {}: bound revision {} != current {}",
                control.record_id, control.revision_bound, record.revision
            )));
        }
        let event = match kind {
            "pause" => Event::PoPauses,
            "resume" => Event::PoResumes,
            "cancel" => Event::PoCancels,
            "revoke" => Event::PoRevokes,
            "authorize-correction" => Event::PoApprovesCorrection,
            "accept" => Event::PoAccepts,
            "accept-with-findings" => Event::PoAcceptsWithFindings,
            "request-changes" => Event::PoRequestsChanges,
            "authorize-recovery" => Event::PoAuthorizesRecovery,
            "authorize-model-switch" => Event::PoAuthorizesModelSwitch,
            "extend-budget" => {
                // No state transition: journal + budget maxima update, record consumed.
                let mut rec = self.load_record()?;
                if let Some(v) = control.extend_lead_runs {
                    rec.budget.max_lead_runs = v;
                }
                if let Some(v) = control.extend_auditor_runs {
                    rec.budget.max_auditor_runs = v;
                }
                if let Some(v) = control.extend_wall_clock_s {
                    rec.budget.wall_clock_s = v;
                }
                let new_revision = rec.revision + 1;
                let (_seq, head) = self.append_event_locked(
                    &rec,
                    new_revision,
                    "product-owner",
                    "po.authorization:extend-budget",
                    Some(rec.state),
                    Some(rec.state),
                    serde_json::json!({ "record_id": control.record_id }),
                    "",
                    "",
                )?;
                rec.revision = new_revision;
                rec.updated_at = now_ts();
                rec.journal_head = head;
                rec.authorizations.push(AuthorizationRecord {
                    kind: control.kind.clone(),
                    granted_by: control.granted_by.clone(),
                    at: control.at.clone(),
                    scope: control.scope.clone(),
                    assignment_revision: control.revision_bound,
                    record_id: control.record_id.clone(),
                });
                self.write_record(&rec)?;
                let mut done = control.clone();
                done.consumed = true;
                self.write_control(&done)?;
                return Ok(rec.state);
            }
            other => return Err(p3(format!("unknown control kind {other}"))),
        };
        let target = self.apply_locked(
            event,
            "product-owner",
            serde_json::json!({ "kind": kind, "scope": control.scope, "record_id": control.record_id }),
            Some(&control),
        )?;
        let mut done = control.clone();
        done.consumed = true;
        self.write_control(&done)?;
        Ok(target)
    }

    pub fn pending_control_kinds(&self) -> Vec<String> {
        self.list_controls()
            .unwrap_or_default()
            .into_iter()
            .filter(|c| !c.consumed)
            .map(|c| c.kind)
            .collect()
    }
}

pub fn validate_assignment_id(id: &str) -> Result<(), Error> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(p3(format!("invalid assignment id {id:?}")));
    }
    Ok(())
}

fn validate_assignment_id_rel(rel: &str) -> Result<(), Error> {
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(p3(format!("invalid artifact path {rel:?}")));
    }
    Ok(())
}

pub fn verify_chain_in_events(events: &[JournalEvent]) -> Result<(String, u64), String> {
    let mut prev = GENESIS_PREV.to_string();
    for (idx, ev) in events.iter().enumerate() {
        let expected_seq = idx as u64 + 1;
        if ev.seq != expected_seq {
            return Err(format!(
                "seq gap at event {} (found {})",
                expected_seq, ev.seq
            ));
        }
        if ev.prev != prev {
            return Err(format!("prev mismatch at seq {}", ev.seq));
        }
        if event_hash(ev) != ev.hash {
            return Err(format!("hash mismatch at seq {}", ev.seq));
        }
        prev = ev.hash.clone();
    }
    Ok((prev, events.len() as u64))
}

pub fn verify_journal_path(path: &Path) -> Result<Vec<JournalEvent>, Error> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| p3(format!("read journal: {e}")))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(
            serde_json::from_str(line).map_err(|e| p3(format!("journal line {}: {e}", idx + 1)))?,
        );
    }
    Ok(out)
}

/// Verifies a journal file and returns (head, count) or the first broken seq.
pub fn verify_audit_file(
    path: &Path,
    expected_head: Option<&str>,
) -> Result<(String, u64), String> {
    let events = verify_journal_path(path).map_err(|e| e.to_string())?;
    let (head, count) = verify_chain_in_events(&events)?;
    if let Some(expected) = expected_head
        && head != expected
    {
        return Err(format!(
            "head mismatch: journal {head} != expected {expected}"
        ));
    }
    Ok((head, count))
}

// ---------------------------------------------------------------------------
// Workflow engine (spec §5, §7, §8, §9.4, §10)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunKind {
    Lead,
    Audit,
    Correction,
    FinalAudit,
}

impl RunKind {
    pub fn label(&self) -> &'static str {
        match self {
            RunKind::Lead => "lead",
            RunKind::Audit => "auditor",
            RunKind::Correction => "correction",
            RunKind::FinalAudit => "final-audit",
        }
    }
    pub fn is_auditor(&self) -> bool {
        matches!(self, RunKind::Audit | RunKind::FinalAudit)
    }
}

pub enum RunOutcome {
    Verified(AgentResponse),
    Stopped,
}

pub struct Engine<'a> {
    pub tmux: &'a Tmux,
    pub store: Store,
    pub config: Phase3Config,
}

pub fn create_assignment_record(
    assignment_id: &str,
    objective: &str,
    source_path: &str,
    scope_paths: Vec<String>,
    restrictions: Vec<String>,
    config: &Phase3Config,
) -> Result<AssignmentRecord, Error> {
    validate_assignment_id(assignment_id)?;
    Ok(AssignmentRecord {
        format_version: 1,
        assignment_id: assignment_id.to_string(),
        created_at: now_ts(),
        updated_at: now_ts(),
        revision: 0,
        state: State::Created,
        resume_state: None,
        objective: objective.to_string(),
        scope: ScopeRecord {
            paths: scope_paths,
            restrictions,
        },
        source: SourceRecord {
            path: source_path.to_string(),
            sha256_before: None,
            sha256_after: None,
        },
        lead_runs: Vec::new(),
        auditor_runs: Vec::new(),
        correction_cycles_used: 0,
        max_correction_cycles: config.budget.max_correction_cycles,
        correction_authorized: false,
        model_switch_authorized: false,
        block_reason: None,
        last_correction_scope: String::new(),
        authorizations: Vec::new(),
        budget: BudgetRecord {
            started_epoch_s: epoch_secs(),
            wall_clock_s: config.budget.assignment_wall_clock_s,
            max_lead_runs: config.budget.max_lead_runs,
            max_auditor_runs: config.budget.max_auditor_runs,
            lead_runs_used: 0,
            auditor_runs_used: 0,
            transport_retries_used: 0,
        },
        checkpoints: Vec::new(),
        journal_head: String::new(),
    })
}

pub fn create_assignment(
    config: &Phase3Config,
    assignment_id: &str,
    objective: &str,
    source_path: &str,
) -> Result<Store, Error> {
    let record = create_assignment_record(
        assignment_id,
        objective,
        source_path,
        vec![source_path.to_string()],
        vec!["no git operations".to_string()],
        config,
    )?;
    Store::create(
        &config.state_dir(),
        assignment_id,
        record,
        config.audit.checkpoint_every,
    )
}

impl<'a> Engine<'a> {
    pub fn new(tmux: &'a Tmux, store: Store, config: Phase3Config) -> Self {
        Self {
            tmux,
            store,
            config,
        }
    }

    fn record(&self) -> Result<AssignmentRecord, Error> {
        self.store.load_record()
    }

    fn apply(&self, event: Event, detail: serde_json::Value) -> Result<State, Error> {
        self.store.apply(event, "orchestrator", detail, None)
    }

    fn source_hash_now(&self, record: &AssignmentRecord) -> Result<Option<String>, Error> {
        let path = expand_home(&record.source.path);
        if path.exists() {
            Ok(Some(hash_file(&path)?))
        } else {
            Ok(None)
        }
    }

    fn budget_exhausted(&self, record: &AssignmentRecord, lead: bool) -> bool {
        let elapsed = epoch_secs().saturating_sub(record.budget.started_epoch_s);
        if elapsed > record.budget.wall_clock_s && record.budget.wall_clock_s > 0 {
            return true;
        }
        if lead {
            record.budget.lead_runs_used >= record.budget.max_lead_runs
        } else {
            record.budget.auditor_runs_used >= record.budget.max_auditor_runs
        }
    }

    fn notify_gate(&self, state: State) {
        if self.config.ui.bell_on_gate
            && (state.is_waiting() || state.is_suspended() || state.is_terminal())
        {
            eprint!("\x07");
        }
    }

    fn apply_pending_stop_controls(&self) -> Result<bool, Error> {
        for kind in ["cancel", "revoke", "pause"] {
            if self.store.pending_control_kinds().iter().any(|k| k == kind) {
                match self.store.apply_control(kind) {
                    Ok(_) => return Ok(true),
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(false)
    }

    fn validate_step(&self) -> Result<(), Error> {
        let mut record = self.record()?;
        let mut reason: Option<String> = None;
        if let Err(e) = self.tmux.ensure_session(&self.config.agents.lead_session) {
            reason = Some(format!("lead session: {e}"));
        } else if let Err(e) = self
            .tmux
            .ensure_session(&self.config.agents.auditor_session)
        {
            reason = Some(format!("auditor session: {e}"));
        }
        let source_hash = match self.source_hash_now(&record) {
            Ok(Some(h)) => Some(h),
            Ok(None) => {
                reason.get_or_insert_with(|| "source file missing".to_string());
                None
            }
            Err(e) => {
                reason.get_or_insert_with(|| e.to_string());
                None
            }
        };
        if !self.config.credential_available() {
            reason.get_or_insert_with(|| {
                "credential availability validation failed (no value read or logged)".to_string()
            });
        }
        if let Some(reason) = reason {
            self.apply(
                Event::ValidateFailed,
                serde_json::json!({ "reason": redact_secrets(&reason) }),
            )?;
            return Ok(());
        }
        if record.source.sha256_before.is_none() {
            record.source.sha256_before = source_hash.clone();
            record.source.sha256_after = source_hash;
            let _lock_note = record.revision;
            self.store.write_record_direct(&record)?;
        }
        self.apply(
            Event::ValidateOk,
            serde_json::json!({ "source_sha256": record.source.sha256_before }),
        )?;
        Ok(())
    }

    fn load_prompt(&self, kind: RunKind) -> Result<String, Error> {
        let rel = format!("prompts/{}.txt", kind.label());
        let bytes = self.store.read_artifact(&rel)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn save_prompt(&self, kind: RunKind, prompt: &str) -> Result<(), Error> {
        self.store
            .write_artifact(&format!("prompts/{}.txt", kind.label()), prompt.as_bytes())?;
        Ok(())
    }

    fn last_report_text(&self, kind: RunKind) -> String {
        let record = match self.record() {
            Ok(r) => r,
            Err(_) => return String::new(),
        };
        let runs = if kind.is_auditor() {
            &record.auditor_runs
        } else {
            &record.lead_runs
        };
        let Some(last) = runs.last() else {
            return String::new();
        };
        let rel = format!("{}-{}.md", kind.label(), last.task_id);
        self.store
            .read_artifact(&rel)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    fn render_auditor_prompt(
        &self,
        template: &str,
        auditor_task: &TaskId,
        record: &AssignmentRecord,
        lead: &AgentResponse,
        target_hash: &str,
    ) -> String {
        template
            .replace("{TASK_ID}", &auditor_task.0)
            .replace("{LEAD_REPORT}", &lead.report)
            .replace("{LEAD_CONTENT}", &lead.content)
            .replace("{ASSIGNMENT_ID}", &record.assignment_id)
            .replace("{SOURCE_SHA256}", target_hash)
            .replace("{SPEC_PATH}", "")
    }

    fn default_auditor_template() -> &'static str {
        "You are the Independent Auditor (Kilo Code) for assignment {ASSIGNMENT_ID}.\n\
         Audit the Lead Engineer output against the source at {SOURCE_SHA256}.\n\
         End your reply with the structured verdict block:\n\
         VERDICT: PASS | PASS_WITH_FINDINGS | FAIL\n\
         TARGET_SHA256: {SOURCE_SHA256}\n\
         FINDINGS: none | <count>\n\
         Lead report:\n{LEAD_REPORT}\n"
    }

    fn apply_failure(&self, kind: RunKind, err: &Error) -> Result<(), Error> {
        let record = self.record()?;
        let from = record.state;
        if !from.is_agent_running() {
            return Err(p3(format!(
                "agent failure in unexpected state {}: {err}",
                from.name()
            )));
        }
        let (event, reason) = match err {
            Error::CompletionSignalMissing { .. } => (Event::AgentTimeout, "agent timeout"),
            Error::AgentTerminated { .. } => (Event::AgentTerminated, "agent terminated"),
            Error::OutputTruncated { .. } => (Event::CaptureTruncated, "capture truncated"),
            Error::SubprocessTimeout { .. } => (Event::SubprocessTimeout, "subprocess timeout"),
            Error::DuplicateSubmissionDetected { .. } => {
                (Event::DuplicateSubmission, "duplicate submission")
            }
            Error::PromptContainsTaskMarker { .. } => (Event::PromptInvalid, "prompt invalid"),
            Error::SessionMissing { .. } => (Event::TransportError, "session missing"),
            Error::CommandTimeout { .. } | Error::Spawn { .. } | Error::Command { .. } => {
                (Event::TransportError, "transport error")
            }
            _ => (Event::TransportError, "agent error"),
        };
        let _ = kind;
        self.apply(
            event,
            serde_json::json!({ "reason": reason, "error": redact_secrets(&err.to_string()) }),
        )?;
        Ok(())
    }

    fn note_transport_retries(&self, before: u32) -> Result<(), Error> {
        let used = self.tmux.total_retries().saturating_sub(before) as u64;
        if used == 0 {
            return Ok(());
        }
        let mut record = self.record()?;
        record.budget.transport_retries_used += used;
        self.store.write_record_direct(&record)
    }

    fn run_agent(
        &self,
        kind: RunKind,
        task_id: &TaskId,
        prompt: &str,
    ) -> Result<(RunOutcome, Option<String>), Error> {
        let record = self.record()?;
        let session = if matches!(kind, RunKind::Lead | RunKind::Correction) {
            self.config.agents.lead_session.clone()
        } else {
            self.config.agents.auditor_session.clone()
        };
        let sentinel = self.config.protocol.completion_sentinel.clone();
        let target_hash = if kind.is_auditor() {
            self.source_hash_now(&record)?
        } else {
            record
                .source
                .sha256_after
                .clone()
                .or_else(|| record.source.sha256_before.clone())
        };
        if prompt_contains_task_markers(prompt, task_id, &sentinel) {
            let err = Error::PromptContainsTaskMarker {
                task_id: task_id.clone(),
            };
            self.finish_run_record(kind, task_id, None, Some("failed"));
            self.apply_failure(kind, &err)?;
            return Ok((RunOutcome::Stopped, target_hash));
        }
        self.save_prompt(kind, prompt)?;
        // G10 (U18): validate credential availability before dispatch, without values.
        if !self.config.credential_available() {
            let err = p3("credential availability validation failed before dispatch (U18)");
            self.finish_run_record(kind, task_id, None, Some("failed"));
            self.apply_failure(kind, &err)?;
            return Ok((RunOutcome::Stopped, target_hash));
        }
        // Journal the dispatch before the side effect (I4), then count the run (U3).
        self.store.journal_only(
            "orchestrator",
            "agent.dispatched",
            serde_json::json!({
                "kind": kind.label(), "task_id": task_id.0, "session": session,
                "inputs_digest": sha256_hex(prompt.as_bytes()),
            }),
        )?;
        {
            let mut rec = self.record()?;
            match kind {
                RunKind::Lead | RunKind::Correction => rec.budget.lead_runs_used += 1,
                RunKind::Audit | RunKind::FinalAudit => rec.budget.auditor_runs_used += 1,
            }
            rec.lead_runs_or_add(
                kind,
                AgentRunRecord {
                    kind: kind.label().to_string(),
                    task_id: task_id.0.clone(),
                    session: session.clone(),
                    dispatched_at: now_ts(),
                    outcome: "dispatched".to_string(),
                    verdict: None,
                    report_digest: None,
                },
            );
            self.store.write_record_direct(&rec)?;
        }
        let retries_before = self.tmux.total_retries();
        let result = send_prompt(self.tmux, &session, prompt, task_id, &sentinel).and_then(|()| {
            wait_until_idle(
                self.tmux,
                &session,
                self.config.wait_config(),
                &sentinel,
                task_id,
            )
        });
        let _ = self.note_transport_retries(retries_before);
        match result {
            Ok(response) => {
                let redacted = redact_secrets(&response.report);
                let rel = format!("{}-{}.md", kind.label(), task_id.0);
                let _ = self.store.write_artifact(&rel, redacted.as_bytes());
                self.finish_run_record(kind, task_id, Some(&response), None);
                if response
                    .report
                    .lines()
                    .any(|l| l.trim() == "MODEL_LIMIT_REACHED")
                {
                    self.finish_run_record(kind, task_id, None, Some("model-limit"));
                    self.apply(
                        Event::ModelLimitReached,
                        serde_json::json!({ "reason": "MODEL_SWITCH_REQUIRED" }),
                    )?;
                    return Ok((RunOutcome::Stopped, target_hash));
                }
                Ok((RunOutcome::Verified(response), target_hash))
            }
            Err(err) => {
                self.finish_run_record(kind, task_id, None, Some("failed"));
                self.apply_failure(kind, &err)?;
                Ok((RunOutcome::Stopped, target_hash))
            }
        }
    }

    fn finish_run_record(
        &self,
        kind: RunKind,
        task_id: &TaskId,
        response: Option<&AgentResponse>,
        outcome: Option<&str>,
    ) {
        if let Ok(mut rec) = self.record() {
            let runs = if kind.is_auditor() {
                &mut rec.auditor_runs
            } else {
                &mut rec.lead_runs
            };
            if let Some(run) = runs.iter_mut().rev().find(|r| r.task_id == task_id.0) {
                if let Some(resp) = response {
                    run.outcome = "verified".to_string();
                    run.report_digest = Some(sha256_hex(resp.report.as_bytes()));
                } else if let Some(o) = outcome {
                    run.outcome = o.to_string();
                }
            }
            if response.is_some()
                && let Ok(Some(h)) = self.source_hash_now(&rec)
            {
                rec.source.sha256_after = Some(h);
            }
            let _ = self.store.write_record_direct(&rec);
        }
    }

    fn dispatch_lead_like(&self, kind: RunKind) -> Result<RunOutcome, Error> {
        let prompt = self.load_prompt(kind)?;
        let task_id = TaskId::new();
        let (outcome, _) = self.run_agent(kind, &task_id, &prompt)?;
        Ok(outcome)
    }

    fn dispatch_audit_like(
        &self,
        kind: RunKind,
        lead_task_id_for_prompt: &TaskId,
    ) -> Result<RunOutcome, Error> {
        let record = self.record()?;
        // Reconstruct a minimal lead response view for template rendering from artifacts.
        let lead_fallback_kind = if kind == RunKind::FinalAudit {
            RunKind::Correction
        } else {
            RunKind::Lead
        };
        let lead_report = self.last_report_text(lead_fallback_kind);
        let lead_response = AgentResponse {
            task_id: lead_task_id_for_prompt.clone(),
            session: self.config.agents.lead_session.clone(),
            report: lead_report.clone(),
            content: lead_report,
            completed_at: Duration::ZERO,
            capture: CaptureInfo {
                history_size: 0,
                history_limit: 0,
                alternate_screen: false,
            },
        };
        let target_hash = self
            .source_hash_now(&record)?
            .or_else(|| record.source.sha256_after.clone())
            .unwrap_or_default();
        let template = self.load_prompt(kind)?;
        let auditor_task = TaskId::new();
        let prompt = self.render_auditor_prompt(
            &template,
            &auditor_task,
            &record,
            &lead_response,
            &target_hash,
        );
        let (outcome, _hash) = self.run_agent(kind, &auditor_task, &prompt)?;
        let AgentResponse { report, .. } = match &outcome {
            RunOutcome::Verified(r) => r.clone(),
            RunOutcome::Stopped => return Ok(RunOutcome::Stopped),
        };
        // Verified reply received: record the transition, then parse the verdict (U16).
        let verified_event = if kind == RunKind::FinalAudit {
            Event::FinalAuditReplyVerified
        } else {
            Event::AuditReplyVerified
        };
        self.apply(verified_event, serde_json::json!({ "kind": kind.label() }))?;
        let expected = if target_hash.is_empty() {
            record
                .source
                .sha256_after
                .clone()
                .or_else(|| record.source.sha256_before.clone())
                .unwrap_or_default()
        } else {
            target_hash
        };
        match parse_verdict(&report, &expected) {
            Ok(verdict) => {
                self.set_last_auditor_verdict(kind, &verdict, &report);
                let event = match (kind, verdict.kind) {
                    (RunKind::Audit, VerdictKind::Pass) => Event::VerdictPass,
                    (RunKind::Audit, VerdictKind::PassWithFindings) => {
                        Event::VerdictPassWithFindings
                    }
                    (RunKind::Audit, VerdictKind::Fail) => Event::VerdictFail,
                    (RunKind::FinalAudit, VerdictKind::Pass) => Event::FinalVerdictPass,
                    (RunKind::FinalAudit, VerdictKind::PassWithFindings) => {
                        Event::FinalVerdictPassWithFindings
                    }
                    (RunKind::FinalAudit, VerdictKind::Fail) => Event::FinalVerdictFail,
                    _ => unreachable!("non-auditor kind"),
                };
                self.apply(
                    event,
                    serde_json::json!({
                        "verdict": verdict.kind.name(),
                        "target_sha256": verdict.target_sha256,
                        "findings": verdict.findings.len(),
                    }),
                )?;
            }
            Err(VerdictError::Stale { .. }) => {
                let event = if kind == RunKind::FinalAudit {
                    Event::FinalVerdictInvalid
                } else {
                    Event::VerdictStale
                };
                self.apply(event, serde_json::json!({ "reason": "stale verdict (I9)" }))?;
            }
            Err(VerdictError::Invalid(reason)) => {
                let event = if kind == RunKind::FinalAudit {
                    Event::FinalVerdictInvalid
                } else {
                    Event::VerdictInvalid
                };
                self.apply(
                    event,
                    serde_json::json!({ "reason": redact_secrets(&reason) }),
                )?;
            }
        }
        Ok(RunOutcome::Stopped)
    }

    fn set_last_auditor_verdict(&self, kind: RunKind, verdict: &Verdict, _report: &str) {
        if let Ok(mut rec) = self.record() {
            if let Some(run) = rec.auditor_runs.last_mut() {
                run.verdict = Some(verdict.kind.name().to_string());
                run.outcome = "verified".to_string();
            }
            let _ = kind;
            let _ = self.store.write_record_direct(&rec);
        }
    }

    pub(crate) fn prepare_lead_prompt(&self, objective: &str) -> Result<TaskId, Error> {
        let task_id = TaskId::new();
        let record = self.record()?;
        let prompt = format!(
            "Assignment {id}: {objective}\n\
             Scope paths: {paths}\n\
             Restrictions: {restrictions}\n\
             Deliverables directory: {deliverables}\n\
             Implement the objective, run the required verification, and report \
             what changed, what was verified, and any limitations.",
            id = record.assignment_id,
            paths = record.scope.paths.join(", "),
            restrictions = record.scope.restrictions.join("; "),
            deliverables = self.config.deliverables_dir().display(),
        );
        self.save_prompt(RunKind::Lead, &prompt)?;
        Ok(task_id)
    }

    fn prepare_correction_prompt(&self) -> Result<(), Error> {
        let record = self.record()?;
        let prior = self.last_report_text(RunKind::Audit);
        let prompt = format!(
            "Correction for assignment {} (authorized scope: {}).\n\
             Prior auditor report:\n{}\n\
             Fix only the authorized scope, re-run verification, and report \
             what changed and the evidence.",
            record.assignment_id, record.last_correction_scope, prior
        );
        self.save_prompt(RunKind::Correction, &prompt)
    }

    fn prepare_audit_prompt(&self, kind: RunKind) -> Result<TaskId, Error> {
        let template = Self::default_auditor_template().to_string();
        self.save_prompt(kind, &template)?;
        Ok(TaskId::new())
    }

    /// Drives the workflow until it reaches a PO gate, a suspended state, or a terminal state.
    pub fn drive_until_gate(&self) -> Result<State, Error> {
        for _ in 0..64 {
            if self.apply_pending_stop_controls()? {
                let state = self.record()?.state;
                self.notify_gate(state);
                return Ok(state);
            }
            let record = self.record()?;
            match record.state {
                State::Created => {
                    self.apply(Event::Start, serde_json::json!({}))?;
                }
                State::Validating => {
                    self.validate_step()?;
                }
                State::LeadRunning => {
                    if self.budget_exhausted(&record, true) {
                        self.apply(
                            Event::BudgetExhausted,
                            serde_json::json!({ "reason": "lead run budget or wall clock exhausted" }),
                        )?;
                        continue;
                    }
                    match self.dispatch_lead_like(RunKind::Lead)? {
                        RunOutcome::Verified(_) => {
                            self.apply(
                                Event::LeadReplyVerified,
                                serde_json::json!({ "kind": "lead" }),
                            )?;
                        }
                        RunOutcome::Stopped => {}
                    }
                }
                State::LeadComplete => {
                    self.prepare_audit_prompt(RunKind::Audit)?;
                    self.apply(
                        Event::AuditDispatched,
                        serde_json::json!({ "kind": "auditor" }),
                    )?;
                }
                State::AuditRunning => {
                    if self.budget_exhausted(&record, false) {
                        self.apply(
                            Event::BudgetExhausted,
                            serde_json::json!({ "reason": "auditor run budget or wall clock exhausted" }),
                        )?;
                        continue;
                    }
                    let lead_task = record
                        .lead_runs
                        .last()
                        .map(|r| TaskId(r.task_id.clone()))
                        .unwrap_or_else(TaskId::new);
                    self.dispatch_audit_like(RunKind::Audit, &lead_task)?;
                }
                State::AuditComplete | State::FinalAuditComplete => {
                    // Crash-window recovery: verdict was stored on the run record.
                    let verdict_name = record
                        .auditor_runs
                        .last()
                        .and_then(|r| r.verdict.clone())
                        .unwrap_or_default();
                    let final_audit = record.state == State::FinalAuditComplete;
                    let event = match (final_audit, verdict_name.as_str()) {
                        (false, "PASS") => Event::VerdictPass,
                        (false, "PASS_WITH_FINDINGS") => Event::VerdictPassWithFindings,
                        (false, "FAIL") => Event::VerdictFail,
                        (true, "PASS") => Event::FinalVerdictPass,
                        (true, "PASS_WITH_FINDINGS") => Event::FinalVerdictPassWithFindings,
                        (true, "FAIL") => Event::FinalVerdictFail,
                        _ => {
                            if final_audit {
                                Event::FinalVerdictInvalid
                            } else {
                                Event::VerdictInvalid
                            }
                        }
                    };
                    self.apply(event, serde_json::json!({ "recovered": true }))?;
                }
                State::CorrectionAuthorized => {
                    self.prepare_correction_prompt()?;
                    self.apply(
                        Event::CorrectionDispatched,
                        serde_json::json!({ "kind": "correction" }),
                    )?;
                }
                State::CorrectionRunning => {
                    if self.budget_exhausted(&record, true) {
                        self.apply(
                            Event::BudgetExhausted,
                            serde_json::json!({ "reason": "lead run budget or wall clock exhausted" }),
                        )?;
                        continue;
                    }
                    match self.dispatch_lead_like(RunKind::Correction)? {
                        RunOutcome::Verified(_) => {
                            self.apply(
                                Event::CorrectionReplyVerified,
                                serde_json::json!({ "kind": "correction" }),
                            )?;
                        }
                        RunOutcome::Stopped => {}
                    }
                }
                State::CorrectionComplete => {
                    self.prepare_audit_prompt(RunKind::FinalAudit)?;
                    self.apply(
                        Event::FinalAuditDispatched,
                        serde_json::json!({ "kind": "final-audit" }),
                    )?;
                }
                State::FinalAuditRunning => {
                    if self.budget_exhausted(&record, false) {
                        self.apply(
                            Event::BudgetExhausted,
                            serde_json::json!({ "reason": "auditor run budget or wall clock exhausted" }),
                        )?;
                        continue;
                    }
                    let lead_task = record
                        .lead_runs
                        .last()
                        .map(|r| TaskId(r.task_id.clone()))
                        .unwrap_or_else(TaskId::new);
                    self.dispatch_audit_like(RunKind::FinalAudit, &lead_task)?;
                }
                _ => {
                    self.notify_gate(record.state);
                    return Ok(record.state);
                }
            }
        }
        Err(p3("drive_until_gate exceeded its step bound".to_string()))
    }
}

trait LeadRunsOrAdd {
    fn lead_runs_or_add(&mut self, kind: RunKind, run: AgentRunRecord);
}
impl LeadRunsOrAdd for AssignmentRecord {
    fn lead_runs_or_add(&mut self, kind: RunKind, run: AgentRunRecord) {
        match kind {
            RunKind::Lead | RunKind::Correction => self.lead_runs.push(run),
            RunKind::Audit | RunKind::FinalAudit => self.auditor_runs.push(run),
        }
    }
}

// ---------------------------------------------------------------------------
// Dashboard (read-only, §12.2 U10) and packaging (§15)
// ---------------------------------------------------------------------------

pub fn dashboard_text(
    state_dir: &Path,
    assignment_id: &str,
    checkpoint_every: u64,
) -> Result<String, Error> {
    let store = Store::open(state_dir, assignment_id, checkpoint_every)?;
    let record = store.load_record()?;
    let chain = match store.verify_chain() {
        Ok((head, count)) => format!("OK events={count} head={head}"),
        Err(broken) => format!("BROKEN {broken}"),
    };
    let events = store.read_journal().unwrap_or_default();
    let mut out = String::new();
    out.push_str("TMUX Orchestrator Phase 3 dashboard (read-only)\n");
    out.push_str(&format!("Assignment: {}\n", record.assignment_id));
    out.push_str(&format!(
        "State: {} (revision {})\n",
        record.state.name(),
        record.revision
    ));
    out.push_str(&format!(
        "Correction cycles: {}/{}\n",
        record.correction_cycles_used, record.max_correction_cycles
    ));
    out.push_str(&format!(
        "Runs: lead {}/{} auditor {}/{} transport-retries {}\n",
        record.budget.lead_runs_used,
        record.budget.max_lead_runs,
        record.budget.auditor_runs_used,
        record.budget.max_auditor_runs,
        record.budget.transport_retries_used
    ));
    out.push_str(&format!(
        "Wall clock: started {} (limit {}s)\n",
        record.budget.started_epoch_s, record.budget.wall_clock_s
    ));
    out.push_str(&format!("Audit chain: {chain}\n"));
    if record.state.is_waiting() {
        out.push_str("Pending Product Owner gate: YES (use CLI control commands)\n");
    }
    if let Some(reason) = &record.block_reason {
        out.push_str(&format!("Block reason: {}\n", redact_secrets(reason)));
    }
    out.push_str("Recent events:\n");
    for ev in events.iter().rev().take(10).rev() {
        out.push_str(&format!(
            "  #{} {} {} {}->{}\n",
            ev.seq,
            ev.ts,
            ev.action,
            ev.from_state.map(|s| s.name()).unwrap_or("-"),
            ev.to_state.map(|s| s.name()).unwrap_or("-")
        ));
    }
    Ok(redact_secrets(&out))
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            if let Ok(entries) = fs::read_dir(&p) {
                for e in entries.flatten() {
                    stack.push(e.path());
                }
            }
        } else {
            out.push(p);
        }
    }
    out.sort();
    out
}

pub fn build_package(store: &Store, config: &Phase3Config) -> Result<PathBuf, Error> {
    let record = store.load_record()?;
    let (head, _count) = store
        .verify_chain()
        .map_err(|b| p3(format!("journal integrity failure: {b}")))?;
    let root = config.deliverables_dir();
    ensure_dir_private(&root)?;
    let target = root.join(&record.assignment_id);
    if let Ok(md) = fs::symlink_metadata(&target)
        && md.file_type().is_symlink()
    {
        return Err(p3(format!(
            "deliverable target {} is a symlink; refusing",
            target.display()
        )));
    }
    // Path-escape guard: canonical target parent must stay under root.
    let canonical_root = fs::canonicalize(&root).map_err(|e| p3(e.to_string()))?;
    ensure_dir_private(&target)?;
    let canonical_target = fs::canonicalize(&target).map_err(|e| p3(e.to_string()))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(p3(
            "deliverable target escapes deliverables root".to_string()
        ));
    }
    for sub in [
        "source",
        "reports",
        "evidence/verification",
        "evidence/e2e",
        "audit",
    ] {
        // Clear payload subdirs from any previous build so no stale file can
        // linger unlisted or with a stale hash (AC17 P-1).
        let subdir = target.join(sub);
        if subdir.exists() {
            fs::remove_dir_all(&subdir)
                .map_err(|e| p3(format!("clear {}: {e}", subdir.display())))?;
        }
        ensure_dir_private(&subdir)?;
    }
    // Source copies (by filename; siblings such as phase3.rs included).
    let source_path = expand_home(&record.source.path);
    let mut source_files: Vec<PathBuf> = Vec::new();
    if source_path.is_file() {
        source_files.push(source_path.clone());
        if let Some(dir) = source_path.parent()
            && let Ok(entries) = fs::read_dir(dir)
        {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "rs") && p != source_path {
                    source_files.push(p);
                }
            }
        }
    }
    source_files.sort();
    for src in &source_files {
        let name = src.file_name().unwrap_or_default();
        let dest = target.join("source").join(name);
        let bytes = fs::read(src).map_err(|e| p3(format!("read source copy: {e}")))?;
        write_private(&dest, &bytes)?;
    }
    if let Ok(diff) = store.read_artifact("source-diff.patch") {
        write_private(&target.join("source/SOURCE_DIFF.patch"), &diff)?;
    }
    // Reports from artifacts (redacted at write time).
    let write_report =
        |subdir_file: &str, kind_label: &str, runs: &[AgentRunRecord]| -> Result<(), Error> {
            let dest = target.join("reports").join(subdir_file);
            let text = runs.last().and_then(|last| {
                store
                    .read_artifact(&format!("{kind_label}-{}.md", last.task_id))
                    .ok()
            });
            let content = match text {
                Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                None => format!("# {} report\n\n(not recorded)\n", kind_label),
            };
            write_private(&dest, content.as_bytes())
        };
    write_report("LEAD_REPORT.md", "correction", &record.lead_runs)?;
    // Prefer the most recent lead-ish report: correction artifact if present else lead.
    let _ = write_report("AUDIT_REPORT.md", "final-audit", &record.auditor_runs);
    if !target.join("reports/AUDIT_REPORT.md").exists() {
        let _ = write_report("AUDIT_REPORT.md", "auditor", &record.auditor_runs);
    }
    // Audit trail copy + head.
    let journal_bytes = fs::read(store.journal_path()).unwrap_or_default();
    write_private(&target.join("audit/journal.jsonl"), &journal_bytes)?;
    write_private(
        &target.join("audit/audit_chain.txt"),
        format!("{head}\n").as_bytes(),
    )?;
    if let Ok(tr) = store.read_artifact("test-results.txt") {
        write_private(&target.join("evidence/verification/test-results.txt"), &tr)?;
    }
    let source_sha256 = record
        .source
        .sha256_after
        .clone()
        .or_else(|| source_files.first().and_then(|p| hash_file(p).ok()))
        .unwrap_or_default();
    // Completion report is payload: write it BEFORE inventorying (AC17 P-1).
    let completion = format!(
        "# Completion report ({})\n\nState: {}\nSource SHA-256: {}\nJournal head: {}\nAcceptance claimed: {}\n",
        record.assignment_id,
        record.state.name(),
        source_sha256,
        head,
        record.state == State::Accepted
    );
    write_private(&target.join("COMPLETION_REPORT.md"), completion.as_bytes())?;
    // Size guard (spec §10.1).
    let total: u64 = walk_files(&target)
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    if total > config.budget.max_deliverable_bytes {
        return Err(p3(format!(
            "deliverable size {total} exceeds limit {}",
            config.budget.max_deliverable_bytes
        )));
    }
    // Manifest last; inventory every payload file except manifest.json itself
    // (a manifest never contains its own hash: no self-referential entry).
    let mut files = Vec::new();
    for p in walk_files(&target) {
        let rel = p.strip_prefix(&target).unwrap_or(&p).display().to_string();
        if rel == "manifest.json" {
            continue;
        }
        files.push(serde_json::json!({
            "path": rel,
            "sha256": hash_file(&p)?,
            "role": if rel.starts_with("source/") { "source" }
                    else if rel.starts_with("reports/") { "report" }
                    else if rel.starts_with("audit/") { "audit" }
                    else { "evidence" }
        }));
    }
    let verdicts: Vec<serde_json::Value> = record
        .auditor_runs
        .iter()
        .filter_map(|r| {
            r.verdict
                .as_ref()
                .map(|v| serde_json::json!({ "kind": r.kind, "task_id": r.task_id, "verdict": v }))
        })
        .collect();
    let manifest = serde_json::json!({
        "format": "phase3.deliverables.v1",
        "assignment_id": record.assignment_id,
        "created_at": now_ts(),
        "source_sha256": source_sha256,
        "verdicts": verdicts,
        "journal_head": head,
        "files": files,
        "acceptance": { "claimed": record.state == State::Accepted },
        "state": record.state.name(),
    });
    write_private(
        &target.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)
            .map_err(|e| p3(e.to_string()))?
            .as_slice(),
    )?;
    // The generated package must validate from disk before it is returned.
    validate_package(&target)?;
    Ok(target)
}

fn invalid_manifest(message: impl Into<String>) -> Error {
    p3(format!("invalid manifest: {}", message.into()))
}

fn manifest_structure(value: &serde_json::Value) -> Result<(), Error> {
    let format = value
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if format != "phase3.deliverables.v1" {
        return Err(invalid_manifest(format!(
            "unsupported deliverable format {format:?} (expected phase3.deliverables.v1)"
        )));
    }
    let assignment_id = value
        .get("assignment_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    validate_assignment_id(assignment_id).map_err(|_| invalid_manifest("invalid assignment_id"))?;
    for field in ["source_sha256", "journal_head", "state"] {
        if !value
            .get(field)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
        {
            return Err(invalid_manifest(format!("missing or empty {field}")));
        }
    }
    for field in ["source_sha256", "journal_head"] {
        let text = value
            .get(field)
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if text.len() != 64 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid_manifest(format!(
                "{field} must be 64 hex characters"
            )));
        }
    }
    let state = value
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if !State::all().iter().any(|s| s.name() == state) {
        return Err(invalid_manifest(format!("unknown state {state:?}")));
    }
    if !value.get("verdicts").is_some_and(|v| v.is_array()) {
        return Err(invalid_manifest("verdicts must be an array"));
    }
    let claimed = value
        .get("acceptance")
        .and_then(|a| a.get("claimed"))
        .and_then(|v| v.as_bool());
    let Some(claimed) = claimed else {
        return Err(invalid_manifest("acceptance.claimed must be a boolean"));
    };
    if claimed != (state == "ACCEPTED") {
        return Err(p3(format!(
            "invalid acceptance state: claimed={claimed} but state={state} (claimed must be true only for ACCEPTED)"
        )));
    }
    let files = value
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or_else(|| invalid_manifest("files must be an array"))?;
    let mut seen = std::collections::HashSet::new();
    for entry in files {
        let path = entry
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_manifest("file entry missing path"))?;
        let sha = entry
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_manifest("file entry missing sha256"))?;
        if path == "manifest.json" {
            return Err(invalid_manifest(
                "self-referential manifest.json entry is not allowed",
            ));
        }
        let rel = Path::new(path);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(invalid_manifest(format!("unsafe file path {path:?}")));
        }
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid_manifest(format!(
                "file {path:?} sha256 must be 64 hex characters"
            )));
        }
        if !seen.insert(path.to_string()) {
            return Err(invalid_manifest(format!("duplicate file entry {path:?}")));
        }
    }
    Ok(())
}

pub fn load_manifest(path: &Path) -> Result<serde_json::Value, Error> {
    let bytes = fs::read(path).map_err(|e| p3(format!("read manifest: {e}")))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| invalid_manifest(format!("parse manifest: {e}")))?;
    manifest_structure(&value)?;
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageValidation {
    pub assignment_id: String,
    pub state: String,
    pub acceptance_claimed: bool,
    pub journal_head: String,
    pub payload_files: usize,
}

/// Independently validates a package directory from disk (AC17): structure,
/// format, acceptance consistency, inventory completeness, and payload hashes.
/// `manifest.json` itself is structurally checked but never hash-inventoried.
pub fn validate_package(root: &Path) -> Result<PackageValidation, Error> {
    let manifest_path = root.join("manifest.json");
    if fs::symlink_metadata(&manifest_path).is_ok_and(|md| md.file_type().is_symlink()) {
        return Err(invalid_manifest("manifest.json is a symlink"));
    }
    let manifest = load_manifest(&manifest_path)?;
    let claimed = manifest
        .get("acceptance")
        .and_then(|a| a.get("claimed"))
        .and_then(|v| v.as_bool())
        .unwrap_or_default();
    let listed: std::collections::BTreeMap<String, String> = manifest
        .get("files")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    Some((
                        e.get("path")?.as_str()?.to_string(),
                        e.get("sha256")?.as_str()?.to_ascii_lowercase(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    // Actual payload inventory (excluding manifest.json), rejecting symlinks.
    let mut actual: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let md = fs::symlink_metadata(&p).map_err(|e| p3(format!("stat {}: {e}", p.display())))?;
        if md.file_type().is_symlink() {
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            if rel != "manifest.json" {
                return Err(p3(format!("unexpected file: {rel} (symlink)")));
            }
            continue;
        }
        if md.is_dir() {
            for entry in fs::read_dir(&p).map_err(|e| p3(format!("read {}: {e}", p.display())))? {
                stack.push(
                    entry
                        .map_err(|e| p3(format!("read {}: {e}", p.display())))?
                        .path(),
                );
            }
        } else {
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            if rel != "manifest.json" {
                actual.insert(rel, hash_file(&p)?);
            }
        }
    }
    for rel in listed.keys() {
        if !actual.contains_key(rel) {
            return Err(p3(format!("missing file: {rel}")));
        }
    }
    for rel in actual.keys() {
        if !listed.contains_key(rel) {
            return Err(p3(format!("unexpected file: {rel}")));
        }
    }
    for (rel, want) in &listed {
        if actual.get(rel).is_some_and(|got| got != want) {
            return Err(p3(format!("hash mismatch: {rel}")));
        }
    }
    Ok(PackageValidation {
        assignment_id: manifest
            .get("assignment_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        state: manifest
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        acceptance_claimed: claimed,
        journal_head: manifest
            .get("journal_head")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        payload_files: listed.len(),
    })
}

// ---------------------------------------------------------------------------
// CLI (spec §12.4, §13.1, §16.2) - additive subcommands
// ---------------------------------------------------------------------------

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn positional_args(args: &[String]) -> Vec<String> {
    let valued = [
        "--config",
        "--state-dir",
        "--deliverables-dir",
        "--assignment",
        "--objective",
        "--source",
        "--lead-prompt",
        "--lead-prompt-file",
        "--auditor-template",
        "--auditor-template-file",
        "--scope",
        "--extend-lead-runs",
        "--extend-auditor-runs",
        "--extend-wall-clock-s",
        "--expected-head",
        "--watch",
        "--revision",
    ];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if valued.contains(&args[i].as_str()) {
            i += 2;
            continue;
        }
        if args[i].starts_with("--") {
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

fn load_config_for(args: &[String]) -> Result<Phase3Config, Error> {
    let explicit = flag_value(args, "--config").map(PathBuf::from);
    let mut cfg = Phase3Config::load(explicit.as_deref())?;
    if let Some(v) = flag_value(args, "--state-dir") {
        cfg.paths.state_dir = v;
    }
    if let Some(v) = flag_value(args, "--deliverables-dir") {
        cfg.paths.deliverables_dir = v;
    }
    cfg.validate()?;
    Ok(cfg)
}

fn read_text_flag(
    args: &[String],
    value_flag: &str,
    file_flag: &str,
) -> Result<Option<String>, Error> {
    if let Some(path) = flag_value(args, file_flag) {
        return fs::read_to_string(expand_home(&path))
            .map(Some)
            .map_err(|e| p3(format!("read {path}: {e}")));
    }
    Ok(flag_value(args, value_flag))
}

fn generate_assignment_id() -> String {
    let stamp = format_ts(epoch_secs()).replace(['-', ':'], "");
    let date = &stamp[..8.min(stamp.len())];
    let nonce = sha256_hex(&epoch_secs().to_le_bytes())[..6].to_string();
    format!("A-{date}-{nonce}")
}

fn generate_record_id() -> String {
    format!(
        "ctl-{}-{}",
        epoch_secs(),
        &sha256_hex(&epoch_secs().to_le_bytes())[..8]
    )
}

pub fn cli(args: &[String]) -> Result<(), Error> {
    let Some(command) = args.first() else {
        return Err(Error::Usage);
    };
    let rest: Vec<String> = args[1..].to_vec();
    match command.as_str() {
        "run-assignment" => {
            let config = load_config_for(&rest)?;
            let assignment_id =
                flag_value(&rest, "--assignment").unwrap_or_else(generate_assignment_id);
            let objective = flag_value(&rest, "--objective")
                .or_else(|| {
                    let pos = positional_args(&rest);
                    if pos.is_empty() {
                        None
                    } else {
                        Some(pos.join(" "))
                    }
                })
                .ok_or_else(|| p3("--objective is required"))?;
            let source_path =
                flag_value(&rest, "--source").unwrap_or_else(|| "src/main.rs".to_string());
            ensure_dir_private(&config.state_dir())?;
            check_dir_ownership(&config.state_dir())?;
            let store = create_assignment(&config, &assignment_id, &objective, &source_path)?;
            let tmux =
                Tmux::new().with_transport_retries(config.budget.max_transport_retries as u8);
            let engine = Engine::new(&tmux, store, config.clone());
            let lead_prompt = read_text_flag(&rest, "--lead-prompt", "--lead-prompt-file")?;
            match lead_prompt {
                Some(text) => {
                    engine.save_prompt(RunKind::Lead, &text)?;
                }
                None => {
                    engine.prepare_lead_prompt(&objective)?;
                }
            }
            if let Some(template) =
                read_text_flag(&rest, "--auditor-template", "--auditor-template-file")?
            {
                engine.save_prompt(RunKind::Audit, &template)?;
                engine.save_prompt(RunKind::FinalAudit, &template)?;
            }
            let state = engine.drive_until_gate()?;
            println!("assignment {assignment_id} state={}", state.name());
            Ok(())
        }
        "resume" => {
            let config = load_config_for(&rest)?;
            let id =
                flag_value(&rest, "--assignment").ok_or_else(|| p3("--assignment is required"))?;
            let store = Store::open(&config.state_dir(), &id, config.audit.checkpoint_every)?;
            let _ = store.reconcile_restart()?;
            let tmux =
                Tmux::new().with_transport_retries(config.budget.max_transport_retries as u8);
            let engine = Engine::new(&tmux, store, config);
            let state = engine.drive_until_gate()?;
            println!("assignment {id} state={}", state.name());
            Ok(())
        }
        "control" => {
            let config = load_config_for(&rest)?;
            let id =
                flag_value(&rest, "--assignment").ok_or_else(|| p3("--assignment is required"))?;
            let pos = positional_args(&rest);
            let kind = pos
                .first()
                .cloned()
                .ok_or_else(|| p3("control kind is required"))?;
            let store = Store::open(&config.state_dir(), &id, config.audit.checkpoint_every)?;
            let record = store.load_record()?;
            let control = ControlRecord {
                record_id: generate_record_id(),
                assignment_id: id.clone(),
                kind: kind.clone(),
                scope: flag_value(&rest, "--scope").unwrap_or_default(),
                revision_bound: record.revision,
                granted_by: "product-owner".to_string(),
                at: now_ts(),
                consumed: false,
                extend_lead_runs: flag_value(&rest, "--extend-lead-runs")
                    .and_then(|v| v.parse().ok()),
                extend_auditor_runs: flag_value(&rest, "--extend-auditor-runs")
                    .and_then(|v| v.parse().ok()),
                extend_wall_clock_s: flag_value(&rest, "--extend-wall-clock-s")
                    .and_then(|v| v.parse().ok()),
            };
            store.write_control(&control)?;
            match store.apply_control(&kind) {
                Ok(state) => {
                    println!("control {kind} applied; state={}", state.name());
                    Ok(())
                }
                Err(e) => {
                    println!("control {kind} recorded (pending): {e}");
                    Ok(())
                }
            }
        }
        "dashboard" => {
            let config = load_config_for(&rest)?;
            let watch_secs: u64 = flag_value(&rest, "--watch")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let ids: Vec<String> = match flag_value(&rest, "--assignment") {
                Some(id) => vec![id],
                None => {
                    let root = config.state_dir().join("assignments");
                    let mut v = Vec::new();
                    if let Ok(entries) = fs::read_dir(&root) {
                        for e in entries.flatten() {
                            if e.path().is_dir()
                                && let Some(name) = e.file_name().to_str()
                            {
                                v.push(name.to_string());
                            }
                        }
                    }
                    v.sort();
                    v
                }
            };
            if ids.is_empty() {
                println!("no assignments");
                return Ok(());
            }
            let deadline = epoch_secs() + watch_secs;
            loop {
                for id in &ids {
                    print!(
                        "{}",
                        dashboard_text(&config.state_dir(), id, config.audit.checkpoint_every)?
                    );
                }
                if watch_secs == 0 || epoch_secs() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(
                    config.ui.dashboard_refresh_ms.max(50),
                ));
                print!("\x1b[2J\x1b[H");
            }
            Ok(())
        }
        "show" => {
            let config = load_config_for(&rest)?;
            let id =
                flag_value(&rest, "--assignment").ok_or_else(|| p3("--assignment is required"))?;
            let store = Store::open(&config.state_dir(), &id, config.audit.checkpoint_every)?;
            let record = store.load_record()?;
            println!(
                "{}",
                redact_secrets(
                    &serde_json::to_string_pretty(&record).map_err(|e| p3(e.to_string()))?
                )
            );
            Ok(())
        }
        "verify-audit" => {
            let config = load_config_for(&rest)?;
            let path = match flag_value(&rest, "--assignment") {
                Some(id) => Store::dir_for(&config.state_dir(), &id).join("journal.jsonl"),
                None => positional_args(&rest)
                    .first()
                    .map(PathBuf::from)
                    .ok_or_else(|| p3("journal path or --assignment is required"))?,
            };
            let expected = flag_value(&rest, "--expected-head");
            match verify_audit_file(&path, expected.as_deref()) {
                Ok((head, count)) => {
                    println!("OK head={head} events={count}");
                    Ok(())
                }
                Err(broken) => Err(p3(format!("BROKEN {broken}"))),
            }
        }
        "package" => {
            let config = load_config_for(&rest)?;
            let id =
                flag_value(&rest, "--assignment").ok_or_else(|| p3("--assignment is required"))?;
            let store = Store::open(&config.state_dir(), &id, config.audit.checkpoint_every)?;
            let target = build_package(&store, &config)?;
            println!("package={}", target.display());
            Ok(())
        }
        other => Err(p3(format!("unknown Phase 3 command {other:?}"))),
    }
}

// ---------------------------------------------------------------------------
// Phase 3 tests (spec §17): unit, integration, failure injection, recovery,
// security. All deterministic; fake tmux scripts or private sockets only.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn test_dir(tag: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let dir = env::temp_dir().join(format!("tmux-p3-test-{}-{tag}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(crate) fn fast_config(dir: &Path, credential_env: &str) -> Phase3Config {
        Phase3Config {
            wait: WaitCfg {
                poll_ms: 10,
                stable_ms: 30,
                timeout_ms: 4000,
                subprocess_timeout_ms: 3000,
            },
            paths: PathsCfg {
                state_dir: dir.join("state").display().to_string(),
                deliverables_dir: dir.join("deliverables").display().to_string(),
            },
            security: SecurityCfg {
                credential_env: credential_env.to_string(),
                ..SecurityCfg::default()
            },
            ..Phase3Config::default()
        }
    }

    pub(crate) fn set_cred(name: &str) {
        unsafe {
            env::set_var(name, "test-credential-present-not-logged");
        }
    }

    const FAKE_SCRIPT: &str = r#"#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls.log"
sess=""
buf=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-t" ]; then sess="$a"; fi
  if [ "$prev" = "-b" ]; then buf="$a"; fi
  prev="$a"
done
case "$1" in
  has-session|list-sessions) exit 0 ;;
  display-message) echo "10,5|100|2000|0|bash"; exit 0 ;;
  load-buffer) cat > "$dir/pasted.bin"; exit 0 ;;
  paste-buffer)
    task=${buf#tmux-orchestrator-}
    echo "$task" > "$dir/$sess.task"
    exit 0 ;;
  send-keys|delete-buffer) exit 0 ;;
  capture-pane)
    mode=$(cat "$dir/mode" 2>/dev/null || echo complete-pass)
    if [ "$mode" = "never" ]; then echo "working"; exit 0; fi
    task=$(cat "$dir/$sess.task" 2>/dev/null || echo task-unknown)
    if [ "$sess" = "auditor" ]; then
      target=$(cat "$dir/target_hash" 2>/dev/null || echo "")
      case "$mode" in
        complete-pass)
          printf 'TASK_START:%s\nprompt\nTASK_PROMPT_END:%s\nreport\nVERDICT: PASS\nTARGET_SHA256: %s\nFINDINGS: none\n:::TASK_COMPLETE::: %s\n' "$task" "$task" "$target" "$task" ;;
        complete-findings)
          printf 'TASK_START:%s\nprompt\nTASK_PROMPT_END:%s\nreport\nVERDICT: PASS_WITH_FINDINGS\nTARGET_SHA256: %s\nFINDINGS: 1\n- [LOW] F-1: minor issue (src/main.rs:1)\n:::TASK_COMPLETE::: %s\n' "$task" "$task" "$target" "$task" ;;
        complete-fail)
          printf 'TASK_START:%s\nprompt\nTASK_PROMPT_END:%s\nreport\nVERDICT: FAIL\nTARGET_SHA256: %s\nFINDINGS: 1\n- [HIGH] F-9: broken (src/main.rs:2)\n:::TASK_COMPLETE::: %s\n' "$task" "$task" "$target" "$task" ;;
        invalid)
          printf 'TASK_START:%s\nprompt\nTASK_PROMPT_END:%s\nreport\nVERDICT: MAYBE\nTARGET_SHA256: %s\nFINDINGS: none\n:::TASK_COMPLETE::: %s\n' "$task" "$task" "$target" "$task" ;;
        stale)
          printf 'TASK_START:%s\nprompt\nTASK_PROMPT_END:%s\nreport\nVERDICT: PASS\nTARGET_SHA256: %064d\nFINDINGS: none\n:::TASK_COMPLETE::: %s\n' "$task" "$task" 0 "$task" ;;
        *) echo "working";;
      esac
    else
      printf 'TASK_START:%s\nprompt\nTASK_PROMPT_END:%s\nlead report\n:::TASK_COMPLETE::: %s\n' "$task" "$task" "$task"
    fi
    exit 0 ;;
  *) exit 0 ;;
esac
"#;

    struct FakeP3 {
        dir: PathBuf,
    }

    impl FakeP3 {
        fn new(mode: &str, target_hash: &str) -> Self {
            let dir = test_dir("fake");
            fs::write(dir.join("tmux"), FAKE_SCRIPT).unwrap();
            fs::write(dir.join("mode"), mode).unwrap();
            fs::write(dir.join("target_hash"), target_hash).unwrap();
            Self { dir }
        }
        fn tmux(&self) -> Tmux {
            Tmux::with_command(
                "/bin/sh",
                vec![self.dir.join("tmux").to_string_lossy().into_owned()],
            )
        }
        fn set_mode(&self, mode: &str) {
            fs::write(self.dir.join("mode"), mode).unwrap();
        }
        fn calls(&self) -> String {
            fs::read_to_string(self.dir.join("calls.log")).unwrap_or_default()
        }
    }

    impl Drop for FakeP3 {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn setup(tag: &str, mode: &str, cred_env: &str) -> (PathBuf, Phase3Config, FakeP3, Store) {
        let dir = test_dir(tag);
        let source = dir.join("main.rs");
        fs::write(&source, "fn main() { /* SOURCE_MARKER_XYZ */ }\n").unwrap();
        let target_hash = sha256_hex(&fs::read(&source).unwrap());
        let fake = FakeP3::new(mode, &target_hash);
        let cfg = fast_config(&dir, cred_env);
        set_cred(cred_env);
        let store = create_assignment(
            &cfg,
            &format!("A-{tag}"),
            "test objective",
            source.to_str().unwrap(),
        )
        .unwrap();
        (dir, cfg, fake, store)
    }

    pub(crate) fn write_control(store: &Store, kind: &str, scope: &str) -> ControlRecord {
        let record = store.load_record().unwrap();
        static CTL: AtomicU64 = AtomicU64::new(0);
        let n = CTL.fetch_add(1, Ordering::SeqCst);
        let control = ControlRecord {
            record_id: format!("ctl-test-{n}"),
            assignment_id: record.assignment_id.clone(),
            kind: kind.to_string(),
            scope: scope.to_string(),
            revision_bound: record.revision,
            granted_by: "product-owner".to_string(),
            at: now_ts(),
            consumed: false,
            extend_lead_runs: None,
            extend_auditor_runs: None,
            extend_wall_clock_s: None,
        };
        store.write_control(&control).unwrap();
        control
    }

    fn drive_to_gate(fake: &FakeP3, cfg: &Phase3Config, store: Store) -> (Engine<'static>, State) {
        // NOTE: engine borrows tmux; caller keeps fake alive.
        let tmux = fake.tmux();
        let engine = Engine::new(Box::leak(Box::new(tmux)), store, cfg.clone());
        engine.prepare_lead_prompt("test objective").unwrap();
        let state = engine.drive_until_gate().unwrap();
        (engine, state)
    }

    // --- state machine ----------------------------------------------------

    #[test]
    fn state_machine_exhaustive_pairs() {
        // Independent expected table (Appendix B): for each pair, expected target.
        fn expected(from: State, event: Event, resume: State) -> Option<State> {
            use Event as E;
            use State as S;
            if event == E::ProcessRestart {
                return Some(if from.is_active() || from.is_transient() {
                    S::Interrupted
                } else {
                    from
                });
            }
            match event {
                E::PoPauses if from.is_active() || from.is_waiting() => return Some(S::Paused),
                E::PoCancels if !from.is_terminal() => return Some(S::Cancelled),
                E::PoRevokes if !from.is_terminal() => return Some(S::Revoked),
                E::AgentTimeout
                | E::AgentTerminated
                | E::CaptureTruncated
                | E::SubprocessTimeout
                    if from.is_agent_running() =>
                {
                    return Some(S::Interrupted);
                }
                E::DuplicateSubmission | E::PromptInvalid | E::ModelLimitReached
                    if from.is_agent_running() =>
                {
                    return Some(S::Blocked);
                }
                E::TransportError | E::LockContention | E::BudgetExhausted if from.is_active() => {
                    return Some(S::Blocked);
                }
                E::StorageError | E::SecurityViolation | E::InvariantViolation
                    if !from.is_terminal() =>
                {
                    return Some(S::Failed);
                }
                E::IntegrityError if !from.is_terminal() => return Some(S::Blocked),
                _ => {}
            }
            match (from, event) {
                (S::Created, E::Start) => Some(S::Validating),
                (S::Validating, E::ValidateOk) => Some(S::LeadRunning),
                (S::Validating, E::ValidateFailed) => Some(S::Blocked),
                (S::LeadRunning, E::LeadReplyVerified) => Some(S::LeadComplete),
                (S::LeadComplete, E::AuditDispatched) => Some(S::AuditRunning),
                (S::AuditRunning, E::AuditReplyVerified) => Some(S::AuditComplete),
                (S::AuditComplete, E::VerdictPass) => Some(S::PassPendingAcceptance),
                (S::AuditComplete, E::VerdictPassWithFindings) => {
                    Some(S::PassWithFindingsPendingReview)
                }
                (S::AuditComplete, E::VerdictFail) => Some(S::AwaitingPoReview),
                (S::AuditComplete, E::VerdictInvalid) => Some(S::Blocked),
                (S::AuditComplete, E::VerdictStale) => Some(S::Blocked),
                (S::AwaitingPoReview, E::PoApprovesCorrection) => Some(S::CorrectionAuthorized),
                (S::AwaitingPoReview, E::PoRequestsChanges) => Some(S::ChangesRequested),
                (S::CorrectionAuthorized, E::CorrectionDispatched) => Some(S::CorrectionRunning),
                (S::CorrectionRunning, E::CorrectionReplyVerified) => Some(S::CorrectionComplete),
                (S::CorrectionComplete, E::FinalAuditDispatched) => Some(S::FinalAuditRunning),
                (S::FinalAuditRunning, E::FinalAuditReplyVerified) => Some(S::FinalAuditComplete),
                (S::FinalAuditComplete, E::FinalVerdictPass) => Some(S::PassPendingAcceptance),
                (S::FinalAuditComplete, E::FinalVerdictPassWithFindings) => {
                    Some(S::PassWithFindingsPendingReview)
                }
                (S::FinalAuditComplete, E::FinalVerdictFail) => Some(S::AwaitingPoReview),
                (S::FinalAuditComplete, E::FinalVerdictInvalid) => Some(S::Blocked),
                (S::PassPendingAcceptance, E::PoAccepts) => Some(S::Accepted),
                (S::PassPendingAcceptance, E::PoRequestsChanges) => Some(S::ChangesRequested),
                (S::PassWithFindingsPendingReview, E::PoAcceptsWithFindings) => Some(S::Accepted),
                (S::PassWithFindingsPendingReview, E::PoRequestsChanges) => {
                    Some(S::ChangesRequested)
                }
                (S::Paused, E::PoResumes) => Some(resume),
                (S::Interrupted, E::PoAuthorizesRecovery) => Some(resume),
                (S::Blocked, E::PoAuthorizesRecovery) => Some(resume),
                (S::Blocked, E::PoAuthorizesModelSwitch) => Some(S::Blocked),
                (S::Blocked, E::ModelSwitchReadyVerified) => Some(resume),
                _ => None,
            }
        }
        let resume = State::LeadRunning;
        let mut permitted = 0;
        for state in State::all() {
            for event in Event::all() {
                let want = expected(state, event, resume);
                let got = transition_target(state, event, Some(resume));
                assert_eq!(got, want, "{} --{}-->", state.name(), event.name());
                if got.is_some() {
                    permitted += 1;
                }
            }
        }
        assert_eq!(State::all().len() * Event::all().len(), 990);
        assert!(
            permitted > 50,
            "expected the permitted set to be substantial"
        );
    }

    #[test]
    fn state_machine_rejects_cross_gate_and_terminal_events() {
        use Event as E;
        use State as S;
        // U5 separate gates
        assert_eq!(
            transition_target(S::PassWithFindingsPendingReview, E::PoAccepts, None),
            None
        );
        assert_eq!(
            transition_target(S::PassPendingAcceptance, E::PoAcceptsWithFindings, None),
            None
        );
        // Terminal states reject everything except restart mapping (same state)
        for s in [
            S::Accepted,
            S::ChangesRequested,
            S::Failed,
            S::Cancelled,
            S::Revoked,
        ] {
            assert_eq!(
                transition_target(s, E::PoCancels, None),
                None,
                "{}",
                s.name()
            );
            assert_eq!(
                transition_target(s, E::PoAccepts, None),
                None,
                "{}",
                s.name()
            );
        }
        // Correction before audit / without authorization state
        assert_eq!(
            transition_target(S::LeadRunning, E::CorrectionDispatched, None),
            None
        );
        assert_eq!(
            transition_target(S::AwaitingPoReview, E::CorrectionDispatched, None),
            None
        );
    }

    // --- verdict parser ------------------------------------------------------

    fn verdict_report(verdict: &str, target: &str, findings: &str) -> String {
        format!("report\nVERDICT: {verdict}\nTARGET_SHA256: {target}\nFINDINGS: {findings}\n")
    }

    #[test]
    fn verdict_parser_accepts_valid_blocks() {
        let hash = "a".repeat(64);
        let v = parse_verdict(&verdict_report("PASS", &hash, "none"), &hash).unwrap();
        assert_eq!(v.kind, VerdictKind::Pass);
        let v = parse_verdict(
            &verdict_report("FAIL", &hash, "1\n- [HIGH] F-1: broken (src/main.rs:1)"),
            &hash,
        )
        .unwrap();
        assert_eq!(v.kind, VerdictKind::Fail);
        assert_eq!(v.findings.len(), 1);
        // Identical duplicate blocks dedupe.
        let dup = format!(
            "{}{}",
            verdict_report("PASS", &hash, "none"),
            verdict_report("PASS", &hash, "none")
        );
        assert!(parse_verdict(&dup, &hash).is_ok());
    }

    #[test]
    fn verdict_parser_rejects_malformed_incomplete_conflicting_and_stale() {
        let hash = "b".repeat(64);
        // malformed verdict value
        assert!(matches!(
            parse_verdict(&verdict_report("MAYBE", &hash, "none"), &hash),
            Err(VerdictError::Invalid(_))
        ));
        // incomplete: missing TARGET
        assert!(matches!(
            parse_verdict("VERDICT: PASS\nFINDINGS: none\n", &hash),
            Err(VerdictError::Invalid(_))
        ));
        // incomplete findings count
        assert!(matches!(
            parse_verdict(
                &verdict_report("FAIL", &hash, "2\n- [LOW] F-1: x (a:1)"),
                &hash
            ),
            Err(VerdictError::Invalid(_))
        ));
        // conflicting blocks
        let conflict = format!(
            "{}VERDICT: FAIL\nTARGET_SHA256: {hash}\nFINDINGS: none\n",
            verdict_report("PASS", &hash, "none")
        );
        assert!(matches!(
            parse_verdict(&conflict, &hash),
            Err(VerdictError::Invalid(_))
        ));
        // stale target
        assert!(matches!(
            parse_verdict(&verdict_report("PASS", &"0".repeat(64), "none"), &hash),
            Err(VerdictError::Stale { .. })
        ));
        // no block
        assert!(matches!(
            parse_verdict("just text", &hash),
            Err(VerdictError::Invalid(_))
        ));
    }

    // --- config --------------------------------------------------------------

    #[test]
    fn config_defaults_and_validation() {
        let cfg = Phase3Config::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.budget.max_correction_cycles, 1);

        let mut bad = Phase3Config::default();
        bad.budget.max_correction_cycles = 2;
        assert!(bad.validate().is_err());

        let mut bad2 = Phase3Config::default();
        bad2.wait.stable_ms = bad2.wait.timeout_ms;
        assert!(bad2.validate().is_err());

        let mut bad3 = Phase3Config::default();
        bad3.budget.max_transport_retries = 2;
        assert!(bad3.validate().is_err());
    }

    #[test]
    fn config_rejects_unknown_keys() {
        let err =
            toml::from_str::<Phase3Config>("[budget]\nmax_correction_cycles = 1\nbogus_key = 3\n")
                .unwrap_err();
        assert!(err.to_string().contains("bogus_key"), "{err}");
    }

    #[test]
    fn config_env_overrides_apply() {
        let dir = test_dir("cfgenv");
        let path = dir.join("cfg.toml");
        fs::write(&path, "[wait]\npoll_ms = 999\n").unwrap();
        let name = "TMUX_ORCH_TEST_POLL_X";
        unsafe {
            env::set_var(ENV_POLL_MS, "42");
        }
        let cfg = Phase3Config::load(Some(&path)).unwrap();
        unsafe {
            env::remove_var(ENV_POLL_MS);
        }
        let _ = name;
        assert_eq!(cfg.wait.poll_ms, 42);
        let _ = fs::remove_dir_all(&dir);
    }

    // --- security helpers ----------------------------------------------------

    #[test]
    fn redaction_removes_credential_shapes() {
        let out = redact_secrets("token sk-abcdefgh12345678 api_key: hunter2secret normal text");
        assert!(!out.contains("abcdefgh12345678"), "{out}");
        assert!(!out.contains("hunter2secret"), "{out}");
        assert!(out.contains("normal text"));
    }

    #[test]
    fn assignment_id_validation_rejects_traversal() {
        assert!(validate_assignment_id("../evil").is_err());
        assert!(validate_assignment_id("A-2026_01").is_ok());
        assert!(validate_assignment_id("").is_err());
    }

    #[test]
    fn transport_retry_is_bounded_and_counted() {
        let dir = test_dir("retry");
        let script = dir.join("slow");
        fs::write(&script, "#!/bin/sh\nsleep 5\n").unwrap();
        let tmux = Tmux::with_command("/bin/sh", vec![script.to_string_lossy().into_owned()])
            .with_transport_retries(1);
        let started = Instant::now();
        let err = tmux
            .execute(&["capture-pane"], None, Duration::from_millis(200), 1024)
            .unwrap_err();
        assert!(matches!(err, Error::CommandTimeout { .. }), "{err}");
        assert_eq!(tmux.total_retries(), 1);
        assert_eq!(tmux.last_attempts(), 2);
        assert!(started.elapsed() < Duration::from_secs(4));
        let _ = fs::remove_dir_all(&dir);
    }

    // --- store / journal -----------------------------------------------------

    #[test]
    fn journal_chain_verifies_and_detects_tampering() {
        let dir = test_dir("journal");
        let source = dir.join("main.rs");
        fs::write(&source, "x").unwrap();
        let cfg = fast_config(&dir, "TMUX_ORCH_TEST_CRED_J");
        set_cred("TMUX_ORCH_TEST_CRED_J");
        let store = create_assignment(&cfg, "A-journal", "obj", source.to_str().unwrap()).unwrap();
        store
            .journal_only("orchestrator", "test.event", serde_json::json!({}))
            .unwrap();
        let (head, count) = store.verify_chain().unwrap();
        assert_eq!(count, 2);
        let journal = store.dir.join("journal.jsonl");
        let mut text = fs::read_to_string(&journal).unwrap();
        text = text.replace("assignment.created", "assignment.forged");
        fs::write(&journal, text).unwrap();
        let broken = verify_audit_file(&journal, Some(&head)).unwrap_err();
        assert!(
            broken.contains("hash mismatch") || broken.contains("prev mismatch"),
            "{broken}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn store_permissions_are_private() {
        let dir = test_dir("perms");
        let source = dir.join("main.rs");
        fs::write(&source, "x").unwrap();
        let cfg = fast_config(&dir, "TMUX_ORCH_TEST_CRED_P");
        set_cred("TMUX_ORCH_TEST_CRED_P");
        let store = create_assignment(&cfg, "A-perms", "obj", source.to_str().unwrap()).unwrap();
        let dir_mode = fs::metadata(&store.dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(store.dir.join("record.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "{dir_mode:o}");
        assert_eq!(file_mode, 0o600, "{file_mode:o}");
        let _ = fs::remove_dir_all(&dir);
    }

    // --- workflow integration --------------------------------------------------

    #[test]
    fn workflow_pass_then_formal_acceptance() {
        let (_dir, cfg, fake, store) = setup("pass", "complete-pass", "TMUX_ORCH_TEST_CRED_1");
        let (_engine, state) = drive_to_gate(&fake, &cfg, store);
        assert_eq!(state, State::PassPendingAcceptance);
        // Wrong gate rejected, control stays usable for the right gate.
        let engine_store = &_engine.store;
        write_control(engine_store, "accept-with-findings", "");
        assert!(engine_store.apply_control("accept-with-findings").is_err());
        assert_eq!(
            engine_store.load_record().unwrap().state,
            State::PassPendingAcceptance
        );
        write_control(engine_store, "accept", "");
        assert_eq!(
            engine_store.apply_control("accept").unwrap(),
            State::Accepted
        );
        // Package validates and claims acceptance only now.
        let target = build_package(engine_store, &cfg).unwrap();
        let manifest = load_manifest(&target.join("manifest.json")).unwrap();
        assert_eq!(manifest["format"], "phase3.deliverables.v1");
        assert_eq!(manifest["acceptance"]["claimed"], true);
    }

    #[test]
    fn workflow_findings_gate_is_separate() {
        let (_dir, cfg, fake, store) =
            setup("findings", "complete-findings", "TMUX_ORCH_TEST_CRED_2");
        let (engine, state) = drive_to_gate(&fake, &cfg, store);
        assert_eq!(state, State::PassWithFindingsPendingReview);
        write_control(&engine.store, "accept", "");
        assert!(engine.store.apply_control("accept").is_err());
        write_control(&engine.store, "accept-with-findings", "");
        assert_eq!(
            engine.store.apply_control("accept-with-findings").unwrap(),
            State::Accepted
        );
    }

    #[test]
    fn workflow_fail_correction_final_pass_and_max_one() {
        let (_dir, cfg, fake, store) = setup("corr", "complete-fail", "TMUX_ORCH_TEST_CRED_3");
        let (engine, state) = drive_to_gate(&fake, &cfg, store);
        assert_eq!(state, State::AwaitingPoReview);
        // No correction without PO authorization (I2).
        assert!(
            engine
                .store
                .apply(
                    Event::CorrectionDispatched,
                    "orchestrator",
                    serde_json::json!({}),
                    None
                )
                .is_err()
        );
        write_control(&engine.store, "authorize-correction", "fix F-9 only");
        assert_eq!(
            engine.store.apply_control("authorize-correction").unwrap(),
            State::CorrectionAuthorized
        );
        fake.set_mode("complete-pass");
        let engine2 = Engine::new(
            Box::leak(Box::new(fake.tmux())),
            Store::open(&cfg.state_dir(), "A-corr", cfg.audit.checkpoint_every).unwrap(),
            cfg.clone(),
        );
        assert_eq!(
            engine2.drive_until_gate().unwrap(),
            State::PassPendingAcceptance
        );
        let record = engine2.store.load_record().unwrap();
        assert_eq!(record.correction_cycles_used, 1);
        // Second correction impossible after acceptance path / cycle limit.
        write_control(&engine2.store, "accept", "");
        engine2.store.apply_control("accept").unwrap();
        write_control(&engine2.store, "authorize-correction", "again");
        assert!(engine2.store.apply_control("authorize-correction").is_err());
    }

    #[test]
    fn workflow_invalid_and_stale_verdicts_block() {
        let (_d1, cfg1, fake1, store1) = setup("invalid", "invalid", "TMUX_ORCH_TEST_CRED_4");
        let (_e1, state1) = drive_to_gate(&fake1, &cfg1, store1);
        assert_eq!(state1, State::Blocked);

        let (_d2, cfg2, fake2, store2) = setup("stale", "stale", "TMUX_ORCH_TEST_CRED_5");
        let (_e2, state2) = drive_to_gate(&fake2, &cfg2, store2);
        assert_eq!(state2, State::Blocked);
    }

    #[test]
    fn workflow_timeout_interrupts_then_recovery_counts_run_budget() {
        let (_dir, mut cfg, fake, store) = setup("timeout", "never", "TMUX_ORCH_TEST_CRED_6");
        cfg.wait.timeout_ms = 300;
        cfg.wait.stable_ms = 30;
        let (_engine, state) = drive_to_gate(&fake, &cfg, store);
        assert_eq!(state, State::Interrupted);
        let store2 =
            Store::open(&cfg.state_dir(), "A-timeout", cfg.audit.checkpoint_every).unwrap();
        assert_eq!(store2.load_record().unwrap().budget.lead_runs_used, 1);
        // Recovery without authorization is rejected at the transition level.
        assert!(
            store2
                .apply(
                    Event::PoAuthorizesRecovery,
                    "orchestrator",
                    serde_json::json!({}),
                    None
                )
                .is_err()
        );
        fake.set_mode("complete-pass");
        write_control(&store2, "authorize-recovery", "retry lead");
        assert_eq!(
            store2.apply_control("authorize-recovery").unwrap(),
            State::LeadRunning
        );
        let engine2 = Engine::new(Box::leak(Box::new(fake.tmux())), store2, cfg.clone());
        assert_eq!(
            engine2.drive_until_gate().unwrap(),
            State::PassPendingAcceptance
        );
        let record = engine2.store.load_record().unwrap();
        // U3: recovery redispatch counted against lead runs, not correction cycles.
        assert_eq!(record.budget.lead_runs_used, 2);
        assert_eq!(record.correction_cycles_used, 0);
    }

    #[test]
    fn workflow_credential_unavailable_blocks_before_dispatch() {
        let dir = test_dir("cred");
        let source = dir.join("main.rs");
        fs::write(&source, "x").unwrap();
        let fake = FakeP3::new("complete-pass", &sha256_hex(b"x"));
        let cfg = fast_config(&dir, "TMUX_ORCH_TEST_CRED_ABSENT_ZZZ");
        unsafe {
            env::remove_var("TMUX_ORCH_TEST_CRED_ABSENT_ZZZ");
        }
        let store = create_assignment(&cfg, "A-cred", "obj", source.to_str().unwrap()).unwrap();
        let (_engine, state) = drive_to_gate(&fake, &cfg, store);
        assert_eq!(state, State::Blocked);
        assert!(!fake.calls().contains("paste-buffer"), "{}", fake.calls());
    }

    #[test]
    fn po_pause_resume_cancel_and_revoke() {
        let (_dir, cfg, fake, store) = setup("pause", "complete-pass", "TMUX_ORCH_TEST_CRED_7");
        let (engine, state) = drive_to_gate(&fake, &cfg, store);
        assert_eq!(state, State::PassPendingAcceptance);
        write_control(&engine.store, "pause", "");
        assert_eq!(engine.store.apply_control("pause").unwrap(), State::Paused);
        write_control(&engine.store, "resume", "");
        assert_eq!(
            engine.store.apply_control("resume").unwrap(),
            State::PassPendingAcceptance
        );
        write_control(&engine.store, "cancel", "");
        assert_eq!(
            engine.store.apply_control("cancel").unwrap(),
            State::Cancelled
        );

        let (_d2, _cfg2, _fake2, store2) =
            setup("revoke", "complete-pass", "TMUX_ORCH_TEST_CRED_8");
        write_control(&store2, "revoke", "");
        assert_eq!(store2.apply_control("revoke").unwrap(), State::Revoked);
    }

    #[test]
    fn dashboard_is_read_only_and_checkpoint_has_no_source_copy() {
        let (dir, cfg, fake, store) = setup("dash", "complete-pass", "TMUX_ORCH_TEST_CRED_9");
        let source = dir.join("main.rs");
        let (_engine, _state) = drive_to_gate(&fake, &cfg, store);
        let store2 = Store::open(&cfg.state_dir(), "A-dash", cfg.audit.checkpoint_every).unwrap();
        let record_before = fs::read(store2.dir.join("record.json")).unwrap();
        let journal_before = fs::read(store2.dir.join("journal.jsonl")).unwrap();
        let text = dashboard_text(&cfg.state_dir(), "A-dash", cfg.audit.checkpoint_every).unwrap();
        assert!(text.contains("PASS_PENDING_ACCEPTANCE"), "{text}");
        assert_eq!(
            fs::read(store2.dir.join("record.json")).unwrap(),
            record_before
        );
        assert_eq!(
            fs::read(store2.dir.join("journal.jsonl")).unwrap(),
            journal_before
        );
        // Checkpoint must not embed source content.
        let ckpt_dir = store2.dir.join("checkpoints");
        let mut found = String::new();
        for entry in fs::read_dir(&ckpt_dir).unwrap().flatten() {
            found.push_str(&fs::read_to_string(entry.path()).unwrap());
        }
        assert!(
            !found.contains("SOURCE_MARKER_XYZ"),
            "checkpoint leaked source content"
        );
        assert!(found.contains("modified_files"));
        let _ = source;
    }

    #[test]
    fn restart_reconciles_active_state_to_interrupted() {
        let (_dir, cfg, _fake, store) = setup("restart", "complete-pass", "TMUX_ORCH_TEST_CRED_10");
        // Simulate a crash mid-run: move CREATED -> VALIDATING -> LEAD_RUNNING manually.
        store
            .apply(Event::Start, "orchestrator", serde_json::json!({}), None)
            .unwrap();
        store
            .apply(
                Event::ValidateOk,
                "orchestrator",
                serde_json::json!({}),
                None,
            )
            .unwrap();
        drop(store);
        let store2 =
            Store::open(&cfg.state_dir(), "A-restart", cfg.audit.checkpoint_every).unwrap();
        assert_eq!(store2.reconcile_restart().unwrap(), State::Interrupted);
        assert_eq!(
            store2.load_record().unwrap().resume_state,
            Some(State::LeadRunning)
        );
    }
}

#[cfg(test)]
mod e2e_tests {
    use super::tests::*;
    use super::*;

    const AGENT_SCRIPT: &str = r#"import re, sys, termios, tty
role = sys.argv[1]
target = sys.argv[2] if len(sys.argv) > 2 else ""
sys.stdout.write("\x1b[?2004h")
sys.stdout.flush()
old_attrs = termios.tcgetattr(sys.stdin.fileno())
tty.setraw(sys.stdin.fileno())
buf = b""
while not re.search(rb"TASK_PROMPT_END:task-[A-Za-z0-9_-]+[\r\n\x1b]", buf):
    chunk = sys.stdin.buffer.read(1)
    if not chunk:
        break
    buf += chunk
termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_attrs)
text = buf.decode("utf-8", "replace")
clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
m = re.search(r"TASK_START:(task-[A-Za-z0-9_-]+)", clean)
task = m.group(1) if m else "task-unknown"
sys.stdout.write(clean)
if not clean.endswith("\n"):
    sys.stdout.write("\n")
sys.stdout.write("agent report for " + role + "\n")
if role == "auditor":
    sys.stdout.write("VERDICT: PASS\nTARGET_SHA256: " + target + "\nFINDINGS: none\n")
sys.stdout.write(":::TASK_COMPLETE::: " + task + "\n")
sys.stdout.flush()
sys.stdin.buffer.read()
"#;

    struct PrivateServer {
        socket: PathBuf,
    }
    impl Drop for PrivateServer {
        fn drop(&mut self) {
            let _ = Command::new("tmux")
                .arg("-S")
                .arg(&self.socket)
                .arg("kill-server")
                .status();
            let _ = fs::remove_file(&self.socket);
        }
    }

    /// Real-tmux end-to-end (spec §17): scripted pane agents on a private socket.
    /// Runs only with TMUX_ORCHESTRATOR_REAL_TUI=1; otherwise reports a skip.
    #[test]
    fn phase3_real_tmux_workflow_e2e() {
        if env::var("TMUX_ORCHESTRATOR_REAL_TUI").as_deref() != Ok("1") {
            eprintln!("skipping Phase 3 real-tmux E2E (set TMUX_ORCHESTRATOR_REAL_TUI=1)");
            return;
        }
        let dir = test_dir("e2e");
        let source = dir.join("main.rs");
        fs::write(&source, "fn main() {}\n").unwrap();
        let target = sha256_hex(&fs::read(&source).unwrap());
        let agent = dir.join("agent.py");
        fs::write(&agent, AGENT_SCRIPT).unwrap();
        let socket = dir.join("tmux.sock");
        let server = PrivateServer {
            socket: socket.clone(),
        };
        for (session, role) in [("engineer", "lead"), ("auditor", "auditor")] {
            let status = Command::new("tmux")
                .args(["-S", socket.to_str().unwrap(), "-f", "/dev/null"])
                .args(["new-session", "-d", "-s", session, "-x", "120", "-y", "40"])
                .arg(format!("python3 {} {role} {target}", agent.display()))
                .status()
                .expect("spawn tmux session");
            assert!(status.success(), "tmux session spawn failed");
        }
        thread::sleep(Duration::from_millis(500));
        let mut cfg = fast_config(&dir, "TMUX_ORCH_TEST_CRED_E2E");
        cfg.wait.stable_ms = 3000;
        cfg.wait.timeout_ms = 30_000;
        set_cred("TMUX_ORCH_TEST_CRED_E2E");
        let cred = cfg.security.credential_env.clone();
        let _ = cred;
        let store =
            create_assignment(&cfg, "A-e2e", "e2e objective", source.to_str().unwrap()).unwrap();
        let tmux = Tmux::with_command(
            "tmux",
            vec!["-S".to_string(), socket.to_string_lossy().into_owned()],
        )
        .with_transport_retries(1);
        let engine = Engine::new(&tmux, store, cfg.clone());
        engine.prepare_lead_prompt("e2e objective").unwrap();
        assert_eq!(
            engine.drive_until_gate().unwrap(),
            State::PassPendingAcceptance
        );
        write_control(&engine.store, "accept", "");
        assert_eq!(
            engine.store.apply_control("accept").unwrap(),
            State::Accepted
        );
        let target_dir = build_package(&engine.store, &cfg).unwrap();
        let manifest = load_manifest(&target_dir.join("manifest.json")).unwrap();
        assert_eq!(manifest["acceptance"]["claimed"], true);
        drop(engine);
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod ac17_tests {
    use super::tests::*;
    use super::*;

    fn copy_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap().flatten() {
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if from.is_dir() {
                copy_tree(&from, &to);
            } else {
                fs::copy(&from, &to).unwrap();
            }
        }
    }

    fn built_package(tag: &str) -> (PathBuf, Phase3Config, Store, PathBuf) {
        let dir = test_dir(tag);
        let source = dir.join("main.rs");
        fs::write(&source, "fn main() { /* AC17_TEST_SOURCE */ }\n").unwrap();
        let cfg = fast_config(&dir, "TMUX_ORCH_TEST_CRED_AC17");
        set_cred("TMUX_ORCH_TEST_CRED_AC17");
        let store =
            create_assignment(&cfg, "A-ac17", "ac17 test", source.to_str().unwrap()).unwrap();
        let target = build_package(&store, &cfg).unwrap();
        (dir, cfg, store, target)
    }

    fn edit_manifest(root: &Path, f: impl FnOnce(&mut serde_json::Value)) {
        let path = root.join("manifest.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        f(&mut value);
        fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }

    #[test]
    fn ac17_package_rebuild_inventory_is_consistent_and_unclaimed() {
        let (_dir, cfg, store, target) = built_package("ac17rebuild");
        let v1 = validate_package(&target).unwrap();
        assert!(!v1.acceptance_claimed);
        assert_eq!(v1.state, "CREATED");
        // Rebuild into the same directory: inventory must not go stale.
        let target2 = build_package(&store, &cfg).unwrap();
        assert_eq!(target, target2);
        let v2 = validate_package(&target).unwrap();
        assert_eq!(v2.payload_files, v1.payload_files);
        // Source snapshot is the actual source file with matching hash.
        let manifest = load_manifest(&target.join("manifest.json")).unwrap();
        let source_hash = manifest["source_sha256"].as_str().unwrap();
        let copied = fs::read(target.join("source/main.rs")).unwrap();
        assert_eq!(sha256_hex(&copied), source_hash);
        // No self-referential entry.
        let files = manifest["files"].as_array().unwrap();
        assert!(files.iter().all(|f| f["path"] != "manifest.json"));
        assert!(files.iter().any(|f| f["path"] == "COMPLETION_REPORT.md"));
    }

    #[test]
    fn ac17_validation_distinguishes_tamper_categories() {
        let (dir, _cfg, _store, target) = built_package("ac17tamper");
        let fresh = |name: &str| -> PathBuf {
            let dst = dir.join(name);
            copy_tree(&target, &dst);
            dst
        };
        // Missing file
        let p = fresh("missing");
        fs::remove_file(p.join("reports/LEAD_REPORT.md")).unwrap();
        let e = validate_package(&p).unwrap_err().to_string();
        assert!(e.contains("missing file"), "{e}");
        // Unexpected file
        let p = fresh("unexpected");
        fs::write(p.join("extra.txt"), "x").unwrap();
        let e = validate_package(&p).unwrap_err().to_string();
        assert!(e.contains("unexpected file"), "{e}");
        // Hash mismatch
        let p = fresh("hashmismatch");
        fs::write(p.join("source/main.rs"), "tampered").unwrap();
        let e = validate_package(&p).unwrap_err().to_string();
        assert!(e.contains("hash mismatch"), "{e}");
        // Invalid structure / unknown format major
        let p = fresh("badformat");
        edit_manifest(&p, |m| {
            m["format"] = serde_json::json!("phase3.deliverables.v99");
        });
        let e = validate_package(&p).unwrap_err().to_string();
        assert!(e.contains("invalid manifest"), "{e}");
        // Invalid acceptance state: claimed=true while state is CREATED
        let p = fresh("badaccept");
        edit_manifest(&p, |m| {
            m["acceptance"]["claimed"] = serde_json::json!(true);
        });
        let e = validate_package(&p).unwrap_err().to_string();
        assert!(e.contains("invalid acceptance"), "{e}");
        // Self-referential entry rejected as invalid manifest
        let p = fresh("selfref");
        edit_manifest(&p, |m| {
            m["files"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({ "path": "manifest.json", "sha256": "0".repeat(64), "role": "evidence" }));
        });
        let e = validate_package(&p).unwrap_err().to_string();
        assert!(
            e.contains("invalid manifest") && e.contains("self-referential"),
            "{e}"
        );
    }
}
