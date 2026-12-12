//! TMUX Orchestrator, Phase 2 remediation (Assignment 003).
//!
//! The orchestrator drives one tmux pane that runs an agent TUI (OpenCode, Codex, ...).
//! A prompt is submitted as one bracketed paste framed by task-specific markers:
//!
//! ```text
//! TASK_START:<task-id>
//! <prompt text>
//! <protocol footer>
//! TASK_PROMPT_END:<task-id>
//! ```
//!
//! A reply is accepted only when the captured pane contains, in this order, the
//! `TASK_PROMPT_END:<task-id>` boundary of the same task, then the completion token
//! `<sentinel> <task-id>` emitted by the agent, and the `TASK_START:<task-id>` marker
//! is still retained above the boundary. Anything else is either "still pending" or an
//! explicit `OutputTruncated` error. A reply is never returned on screen stability alone.

use std::collections::hash_map::RandomState;
use std::env;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, Command, ExitCode, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

mod phase3;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_STABLE_FOR: Duration = Duration::from_secs(5);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const DEFAULT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Deadline applied to every tmux CLI invocation made by the orchestrator.
const DEFAULT_TMUX_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a running tmux child is checked for exit while its deadline is pending.
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Upper bound on the bytes retained from one tmux invocation's stdout or stderr.
const MAX_COMMAND_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

const CLEAR_SETTLE: Duration = Duration::from_millis(100);
const TEXT_SETTLE: Duration = Duration::from_millis(200);

const ENV_POLL_MS: &str = "TMUX_ORCHESTRATOR_POLL_MS";
const ENV_STABLE_MS: &str = "TMUX_ORCHESTRATOR_STABLE_MS";
const ENV_TIMEOUT_MS: &str = "TMUX_ORCHESTRATOR_TIMEOUT_MS";
const ENV_SUBPROCESS_TIMEOUT_MS: &str = "TMUX_ORCHESTRATOR_SUBPROCESS_TIMEOUT_MS";
const ENV_COMPLETION_SENTINEL: &str = "TMUX_ORCHESTRATOR_COMPLETION_SENTINEL";
const ENV_TASK_ID: &str = "TMUX_ORCHESTRATOR_TASK_ID";

const DEFAULT_COMPLETION_SENTINEL: &str = ":::TASK_COMPLETE:::";
const MAX_TASK_ID_LEN: usize = 128;

/// Pane metadata in one tmux round trip. Fields are separated by `|`; the command is last
/// so that a `|` inside a process name cannot shift the other fields.
const PANE_META_FORMAT: &str = "#{cursor_x},#{cursor_y}|#{history_size}|#{history_limit}|#{alternate_on}|#{pane_current_command}";

static TASK_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Identifies one submission. Format: `task-<pid>-<counter>-<nonce>`.
///
/// Uniqueness across process invocations rests on three parts: the PID (distinct among
/// live processes), a per-process counter (distinct within a process), and a 64-bit nonce
/// from `RandomState`, which is seeded from OS randomness in every process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskId(pub String);

impl TaskId {
    pub fn new() -> Self {
        let pid = std::process::id();
        let counter = TASK_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = RandomState::new().build_hasher().finish();
        Self(format!("task-{pid}-{counter}-{nonce:016x}"))
    }

    /// Reads `TMUX_ORCHESTRATOR_TASK_ID`, validating it because the id is embedded in markers.
    pub fn from_env() -> Result<Option<Self>, Error> {
        match env::var(ENV_TASK_ID) {
            Ok(value) => Self::validated(ENV_TASK_ID, &value).map(Some),
            Err(env::VarError::NotPresent) => Ok(None),
            Err(env::VarError::NotUnicode(value)) => Err(Error::Config {
                name: ENV_TASK_ID.to_string(),
                value: value.to_string_lossy().into_owned(),
                reason: "must be valid UTF-8".to_string(),
            }),
        }
    }

    fn validated(name: &str, value: &str) -> Result<Self, Error> {
        let valid =
            !value.is_empty() && value.len() <= MAX_TASK_ID_LEN && value.chars().all(is_id_char);
        if valid {
            Ok(Self(value.to_string()))
        } else {
            Err(Error::Config {
                name: name.to_string(),
                value: value.to_string(),
                reason: format!(
                    "task ids must be 1 to {MAX_TASK_ID_LEN} characters from [A-Za-z0-9_-]"
                ),
            })
        }
    }
}

impl Default for TaskId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn is_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn start_marker(task_id: &TaskId) -> String {
    format!("TASK_START:{}", task_id.0)
}

fn prompt_end_marker(task_id: &TaskId) -> String {
    format!("TASK_PROMPT_END:{}", task_id.0)
}

/// The completion token the agent must emit as the last line of its reply.
fn completion_token(sentinel: &str, task_id: &TaskId) -> String {
    format!("{sentinel} {}", task_id.0)
}

#[derive(Debug)]
pub enum Error {
    Usage,
    UnknownRole(String),
    InvalidArgument {
        value: String,
    },
    Config {
        name: String,
        value: String,
        reason: String,
    },
    Spawn {
        program: String,
        source: io::Error,
    },
    Command {
        command: String,
        status: ExitStatus,
        stderr: String,
    },
    CommandTimeout {
        command: String,
        timeout: Duration,
    },
    OutputLimitExceeded {
        command: String,
        limit: usize,
    },
    MalformedOutput {
        command: String,
        output: String,
    },
    SessionMissing {
        session: String,
        detail: String,
    },
    SubprocessTimeout {
        session: String,
        timeout: Duration,
    },
    CompletionSignalMissing {
        session: String,
        task_id: TaskId,
        expected_sentinel: String,
    },
    OutputTruncated {
        session: String,
        task_id: TaskId,
        detail: String,
    },
    AgentTerminated {
        session: String,
        from_command: String,
        to_command: String,
    },
    DuplicateSubmissionDetected {
        session: String,
        task_id: TaskId,
    },
    PromptContainsTaskMarker {
        task_id: TaskId,
    },
    Phase3 {
        message: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage => write!(f, "Usage: tmux-orchestrator <lead|auditor> <prompt>"),
            Error::UnknownRole(role) => {
                write!(f, "Unknown role: {role} (expected 'lead' or 'auditor')")
            }
            Error::InvalidArgument { value } => {
                write!(f, "Invalid UTF-8 argument: {value:?}")
            }
            Error::Config {
                name,
                value,
                reason,
            } => {
                write!(f, "Invalid value {value:?} for {name}: {reason}")
            }
            Error::Spawn { program, source } => {
                write!(f, "Failed to run {program:?}: {source}")
            }
            Error::Command {
                command,
                status,
                stderr,
            } => {
                if stderr.is_empty() {
                    write!(f, "tmux command failed ({status}): {command}")
                } else {
                    write!(f, "tmux command failed ({status}): {command}: {stderr}")
                }
            }
            Error::CommandTimeout { command, timeout } => write!(
                f,
                "tmux command exceeded its {timeout:?} deadline and was terminated: {command}"
            ),
            Error::OutputLimitExceeded { command, limit } => write!(
                f,
                "Output of tmux command exceeded {limit} bytes and was rejected: {command}"
            ),
            Error::MalformedOutput { command, output } => {
                write!(f, "Unexpected output from {command}: {output:?}")
            }
            Error::SessionMissing { session, detail } => {
                write!(f, "tmux session {session:?} does not exist")?;
                if !detail.is_empty() {
                    write!(f, " ({detail})")?;
                }
                Ok(())
            }
            Error::SubprocessTimeout { session, timeout } => write!(
                f,
                "Subprocess in session {session:?} exceeded timeout {timeout:?}"
            ),
            Error::CompletionSignalMissing {
                session,
                task_id,
                expected_sentinel,
            } => write!(
                f,
                "Session {session:?} did not emit completion sentinel {expected_sentinel:?} for task {task_id} before the wait ended"
            ),
            Error::OutputTruncated {
                session,
                task_id,
                detail,
            } => write!(
                f,
                "Output for task {task_id} in session {session:?} is incomplete ({detail}). No response was returned."
            ),
            Error::AgentTerminated {
                session,
                from_command,
                to_command,
            } => write!(
                f,
                "Agent in session {session:?} terminated unexpectedly (from {from_command:?} to {to_command:?})"
            ),
            Error::DuplicateSubmissionDetected { session, task_id } => write!(
                f,
                "Duplicate submission detected for session {session:?} with task {task_id}"
            ),
            Error::PromptContainsTaskMarker { task_id } => write!(
                f,
                "Prompt contains an orchestrator marker for task {task_id}; refusing to submit ambiguous input"
            ),
            Error::Phase3 { message } => write!(f, "Phase 3 error: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Spawn { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitConfig {
    pub poll_interval: Duration,
    pub stable_for: Duration,
    pub timeout: Duration,
    pub subprocess_timeout: Duration,
}

impl Default for WaitConfig {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL,
            stable_for: DEFAULT_STABLE_FOR,
            timeout: DEFAULT_TIMEOUT,
            subprocess_timeout: DEFAULT_SUBPROCESS_TIMEOUT,
        }
    }
}

impl WaitConfig {
    pub fn from_env() -> Result<Self, Error> {
        Self::from_getter(|name| match env::var(name) {
            Ok(value) => Some(value),
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(value)) => Some(value.to_string_lossy().into_owned()),
        })
    }

    fn from_getter(get: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let defaults = Self::default();
        let poll_interval = match get(ENV_POLL_MS) {
            Some(value) => parse_duration_ms(ENV_POLL_MS, &value)?,
            None => defaults.poll_interval,
        };
        let stable_for = match get(ENV_STABLE_MS) {
            Some(value) => parse_duration_ms(ENV_STABLE_MS, &value)?,
            None => defaults.stable_for,
        };
        let timeout = match get(ENV_TIMEOUT_MS) {
            Some(value) => parse_duration_ms(ENV_TIMEOUT_MS, &value)?,
            None => defaults.timeout,
        };
        let subprocess_timeout = match get(ENV_SUBPROCESS_TIMEOUT_MS) {
            Some(value) => parse_duration_ms(ENV_SUBPROCESS_TIMEOUT_MS, &value)?,
            None => defaults.subprocess_timeout,
        };
        if stable_for >= timeout {
            return Err(Error::Config {
                name: ENV_STABLE_MS.to_string(),
                value: stable_for.as_millis().to_string(),
                reason: format!("must be less than the timeout ({} ms)", timeout.as_millis()),
            });
        }
        if subprocess_timeout >= timeout {
            return Err(Error::Config {
                name: ENV_SUBPROCESS_TIMEOUT_MS.to_string(),
                value: subprocess_timeout.as_millis().to_string(),
                reason: format!(
                    "must be less than the main timeout ({} ms)",
                    timeout.as_millis()
                ),
            });
        }
        Ok(Self {
            poll_interval,
            stable_for,
            timeout,
            subprocess_timeout,
        })
    }
}

fn parse_duration_ms(name: &str, value: &str) -> Result<Duration, Error> {
    let millis: u64 = value.trim().parse().map_err(|_| Error::Config {
        name: name.to_string(),
        value: value.to_string(),
        reason: "expected a positive integer number of milliseconds".to_string(),
    })?;
    if millis == 0 {
        return Err(Error::Config {
            name: name.to_string(),
            value: value.to_string(),
            reason: "must be greater than zero".to_string(),
        });
    }
    Ok(Duration::from_millis(millis))
}

fn validate_sentinel(name: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.contains(['\n', '\r']) {
        return Err(Error::Config {
            name: name.to_string(),
            value: value.to_string(),
            reason: "must be non-empty and contain no line breaks".to_string(),
        });
    }
    Ok(())
}

fn completion_sentinel_from_env() -> Result<String, Error> {
    match env::var(ENV_COMPLETION_SENTINEL) {
        Ok(value) => {
            validate_sentinel(ENV_COMPLETION_SENTINEL, &value)?;
            Ok(value)
        }
        Err(env::VarError::NotPresent) => Ok(DEFAULT_COMPLETION_SENTINEL.to_string()),
        Err(env::VarError::NotUnicode(value)) => Err(Error::Config {
            name: ENV_COMPLETION_SENTINEL.to_string(),
            value: value.to_string_lossy().into_owned(),
            reason: "must be valid UTF-8".to_string(),
        }),
    }
}

/// Everything a tmux CLI invocation needs. Production code uses `Tmux::new()`, which targets
/// the default tmux server. Tests and integration checks use `with_command`, which points at
/// a fake script or a private socket, never the user's live sessions.
#[derive(Debug, Clone)]
struct Tmux {
    program: String,
    prefix_args: Vec<String>,
    transport_retries: u8,
    last_attempts: std::cell::Cell<u32>,
    total_retries: std::cell::Cell<u32>,
}

/// Results from reading one child pipe.
struct Capture {
    bytes: Vec<u8>,
    overflowed: bool,
}

enum PipeEvent {
    Stdout(io::Result<Capture>),
    Stderr(io::Result<Capture>),
    Stdin(io::Result<()>),
}

impl Tmux {
    #[cfg(not(test))]
    fn new() -> Self {
        Self {
            program: "tmux".to_string(),
            prefix_args: Vec::new(),
            transport_retries: 0,
            last_attempts: std::cell::Cell::new(0),
            total_retries: std::cell::Cell::new(0),
        }
    }

    fn with_transport_retries(mut self, retries: u8) -> Self {
        self.transport_retries = retries.min(1);
        self
    }

    #[allow(dead_code)]
    fn last_attempts(&self) -> u32 {
        self.last_attempts.get()
    }

    fn total_retries(&self) -> u32 {
        self.total_retries.get()
    }

    /// Guard: unit tests must never reach the default tmux server, which may hold live sessions.
    #[cfg(test)]
    fn new() -> Self {
        panic!("tests must use Tmux::with_command with a fake script or a private socket");
    }

    #[cfg(test)]
    fn with_command(program: impl Into<String>, prefix_args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            prefix_args,
            transport_retries: 0,
            last_attempts: std::cell::Cell::new(0),
            total_retries: std::cell::Cell::new(0),
        }
    }

    fn command(&self, args: &[&str], has_stdin: bool) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.prefix_args);
        command.args(args);
        command.stdin(if has_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Own process group, so a timeout can terminate the whole tree, not just the child.
            command.process_group(0);
        }
        command
    }

    fn command_line(&self, args: &[&str]) -> String {
        let mut parts = vec![self.program.clone()];
        parts.extend(self.prefix_args.iter().cloned());
        parts.extend(args.iter().map(|arg| (*arg).to_string()));
        parts.join(" ")
    }

    fn spawn_error(&self, source: io::Error) -> Error {
        Error::Spawn {
            program: self.program.clone(),
            source,
        }
    }

    /// Runs one tmux invocation with a deadline. Both pipes are drained while the child runs,
    /// so a large output cannot block the child. On timeout, polling error, or a descendant
    /// that keeps a pipe open past the deadline, the child's whole process group is killed
    /// and the child is reaped before returning.
    fn execute(
        &self,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Output, Error> {
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            self.last_attempts.set(attempts);
            match self.execute_once(args, stdin_data, timeout, max_bytes) {
                Ok(output) => return Ok(output),
                Err(error) => {
                    let retryable =
                        matches!(error, Error::CommandTimeout { .. } | Error::Spawn { .. });
                    if retryable && attempts <= u32::from(self.transport_retries) {
                        self.total_retries.set(self.total_retries.get() + 1);
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }

    fn execute_once(
        &self,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Output, Error> {
        let command_line = self.command_line(args);
        let deadline = Instant::now() + timeout;
        let mut child = self
            .command(args, stdin_data.is_some())
            .spawn()
            .map_err(|source| self.spawn_error(source))?;

        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            terminate_and_reap(&mut child);
            return Err(self.spawn_error(io::Error::other(
                "pipes for the tmux child were not created",
            )));
        };
        let (sender, receiver) = mpsc::channel::<PipeEvent>();
        spawn_reader(stdout, max_bytes, sender.clone(), PipeEvent::Stdout);
        spawn_reader(stderr, max_bytes, sender.clone(), PipeEvent::Stderr);

        let mut expected_events = 2;
        if let Some(data) = stdin_data {
            let Some(stdin) = child.stdin.take() else {
                terminate_and_reap(&mut child);
                return Err(self.spawn_error(io::Error::other(
                    "stdin pipe for the tmux child was not created",
                )));
            };
            spawn_stdin_writer(stdin, data.to_vec(), sender.clone());
            expected_events += 1;
        }
        drop(sender);

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        terminate_and_reap(&mut child);
                        return Err(Error::CommandTimeout {
                            command: command_line,
                            timeout,
                        });
                    }
                    thread::sleep(CHILD_POLL_INTERVAL.min(deadline - now));
                }
                Err(source) => {
                    terminate_and_reap(&mut child);
                    return Err(self.spawn_error(source));
                }
            }
        };

        // The child has exited. Its pipes close only when every holder has exited too.
        let mut stdout_result = None;
        let mut stderr_result = None;
        let mut stdin_result = None;
        for _ in 0..expected_events {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(remaining) {
                Ok(PipeEvent::Stdout(result)) => stdout_result = Some(result),
                Ok(PipeEvent::Stderr(result)) => stderr_result = Some(result),
                Ok(PipeEvent::Stdin(result)) => stdin_result = Some(result),
                Err(RecvTimeoutError::Timeout) => {
                    // A descendant still holds one of our pipes past the deadline.
                    terminate_group(child.id());
                    return Err(Error::CommandTimeout {
                        command: command_line,
                        timeout,
                    });
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        let (Some(stdout), Some(stderr)) = (stdout_result, stderr_result) else {
            return Err(self.spawn_error(io::Error::other(
                "tmux output pipe closed before the command finished",
            )));
        };
        let stdout = stdout.map_err(|source| self.spawn_error(source))?;
        let stderr = stderr.map_err(|source| self.spawn_error(source))?;
        if let Some(result) = stdin_result {
            result.map_err(|source| self.spawn_error(source))?;
        }
        if stdout.overflowed || stderr.overflowed {
            return Err(Error::OutputLimitExceeded {
                command: command_line,
                limit: max_bytes,
            });
        }
        Ok(Output {
            status,
            stdout: stdout.bytes,
            stderr: stderr.bytes,
        })
    }

    fn output(&self, args: &[&str]) -> Result<Output, Error> {
        self.execute(
            args,
            None,
            DEFAULT_TMUX_COMMAND_TIMEOUT,
            MAX_COMMAND_OUTPUT_BYTES,
        )
    }

    fn run(&self, args: &[&str]) -> Result<String, Error> {
        let output = self.output(args)?;
        Self::check_status(args, self, &output)?;
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn run_with_stdin(&self, args: &[&str], input: &[u8]) -> Result<(), Error> {
        let output = self.execute(
            args,
            Some(input),
            DEFAULT_TMUX_COMMAND_TIMEOUT,
            MAX_COMMAND_OUTPUT_BYTES,
        )?;
        Self::check_status(args, self, &output)
    }

    fn check_status(args: &[&str], tmux: &Tmux, output: &Output) -> Result<(), Error> {
        if output.status.success() {
            return Ok(());
        }
        Err(Error::Command {
            command: tmux.command_line(args),
            status: output.status,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }

    fn ensure_session(&self, session: &str) -> Result<(), Error> {
        let output = self.output(&["has-session", "-t", session])?;
        if output.status.success() {
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();

        let server = self.output(&["list-sessions"])?;
        if server.status.success() {
            Err(Error::SessionMissing {
                session: session.to_string(),
                detail,
            })
        } else {
            Err(Error::Command {
                command: self.command_line(&["list-sessions"]),
                status: server.status,
                stderr: String::from_utf8_lossy(&server.stderr).trim().to_string(),
            })
        }
    }

    /// Full pane history plus the visible area. `-J` joins soft-wrapped lines so that tmux
    /// pane width does not change the report text.
    fn capture(&self, session: &str) -> Result<String, Error> {
        self.run(&["capture-pane", "-p", "-J", "-S", "-", "-t", session])
    }

    fn snapshot(&self, session: &str) -> Result<PaneSnapshot, Error> {
        let meta_line = self.run(&["display-message", "-p", "-t", session, PANE_META_FORMAT])?;
        let meta = PaneMeta::parse(&meta_line).ok_or_else(|| Error::MalformedOutput {
            command: "display-message".to_string(),
            output: meta_line.clone(),
        })?;
        let content = self.capture(session)?;
        Ok(PaneSnapshot { content, meta })
    }

    fn send_enter(&self, session: &str) -> Result<(), Error> {
        self.run(&["send-keys", "-t", session, "Enter"])?;
        Ok(())
    }

    fn clear_input(&self, session: &str) -> Result<(), Error> {
        self.run(&["send-keys", "-t", session, "C-u"])?;
        Ok(())
    }

    /// Delivers the submission as one bracketed paste. `-p` uses bracketed paste when the
    /// application has requested it, and `-r` keeps LF instead of converting it to CR, so no
    /// line break in the payload can act as a submit key. The payload travels over stdin, so
    /// its size is not limited by argument length.
    fn paste_submission(&self, session: &str, buffer: &str, payload: &str) -> Result<(), Error> {
        self.run_with_stdin(&["load-buffer", "-b", buffer, "-"], payload.as_bytes())?;
        let pasted = self.run(&[
            "paste-buffer",
            "-p",
            "-r",
            "-d",
            "-b",
            buffer,
            "-t",
            session,
        ]);
        if pasted.is_err() {
            let _ = self.run(&["delete-buffer", "-b", buffer]);
        }
        pasted.map(|_| ())
    }

    fn check_duplicate_task(&self, session: &str, task_id: &TaskId) -> Result<bool, Error> {
        let content = self.capture(session)?;
        Ok(find_token(&content, &start_marker(task_id), 0).is_some())
    }
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
    sender: Sender<PipeEvent>,
    wrap: fn(io::Result<Capture>) -> PipeEvent,
) {
    thread::spawn(move || {
        let result = read_capped(&mut reader, max_bytes);
        let _ = sender.send(wrap(result));
    });
}

fn spawn_stdin_writer(mut stdin: ChildStdin, data: Vec<u8>, sender: Sender<PipeEvent>) {
    thread::spawn(move || {
        let result = match stdin.write_all(&data) {
            // The child may exit before reading everything; its exit status reports that.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            other => other,
        };
        drop(stdin);
        let _ = sender.send(PipeEvent::Stdin(result));
    });
}

/// Reads to EOF, retaining at most `max_bytes`. Excess is discarded but still drained, so
/// the writer never blocks, and the caller turns the overflow into an explicit error.
fn read_capped(reader: &mut impl Read, max_bytes: usize) -> io::Result<Capture> {
    let mut bytes = Vec::new();
    let mut overflowed = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let room = max_bytes.saturating_sub(bytes.len());
                if read > room {
                    overflowed = true;
                }
                bytes.extend_from_slice(&chunk[..read.min(room)]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(Capture { bytes, overflowed })
}

/// Terminates the child's process group, then the child itself, then reaps it.
fn terminate_and_reap(child: &mut Child) {
    terminate_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn terminate_group(pid: u32) {
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    if let Ok(pid) = i32::try_from(pid)
        && pid > 0
    {
        // SAFETY: `kill` takes plain integers and has no memory-safety preconditions. A negative
        // argument addresses the process group whose id is `pid`. Every child spawned by `Tmux`
        // leads its own group (`process_group(0)`), so no unrelated group can be targeted.
        unsafe {
            kill(-pid, SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn terminate_group(_pid: u32) {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PaneMeta {
    cursor_x: u16,
    cursor_y: u16,
    history_size: u64,
    history_limit: u64,
    alternate_screen: bool,
    pane_command: String,
}

impl PaneMeta {
    fn parse(line: &str) -> Option<Self> {
        let mut fields = line.trim_end_matches(['\r', '\n']).splitn(5, '|');
        let (cursor_x, cursor_y) = fields.next()?.split_once(',')?;
        let history_size = fields.next()?.parse().ok()?;
        let history_limit = fields.next()?.parse().ok()?;
        let alternate_screen = match fields.next()? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        Some(Self {
            cursor_x: cursor_x.parse().ok()?,
            cursor_y: cursor_y.parse().ok()?,
            history_size,
            history_limit,
            alternate_screen,
            pane_command: fields.next()?.trim().to_string(),
        })
    }

    fn is_shell(&self) -> bool {
        is_shell_command_name(&self.pane_command)
    }

    /// A foreground process other than the agent itself and a shell. The agent is excluded
    /// because a TUI agent is the foreground process of its own pane.
    fn is_subprocess(&self, agent_command: Option<&str>) -> bool {
        !self.pane_command.is_empty()
            && self.pane_command != "tmux"
            && !self.is_shell()
            && agent_command != Some(self.pane_command.as_str())
    }
}

#[derive(Debug, Clone)]
struct PaneSnapshot {
    content: String,
    meta: PaneMeta,
}

impl PaneSnapshot {
    fn capture_info(&self) -> CaptureInfo {
        CaptureInfo {
            history_size: self.meta.history_size,
            history_limit: self.meta.history_limit,
            alternate_screen: self.meta.alternate_screen,
        }
    }

    fn activity_level(&self, previous: Option<&PaneSnapshot>) -> ActivityLevel {
        if let Some(prev) = previous {
            if self.content != prev.content {
                return ActivityLevel::ContentChanged;
            }
            if self.meta.cursor_x != prev.meta.cursor_x || self.meta.cursor_y != prev.meta.cursor_y
            {
                return ActivityLevel::CursorMoved;
            }
            if self.meta.pane_command != prev.meta.pane_command {
                return ActivityLevel::CommandChanged;
            }
        }
        ActivityLevel::None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityLevel {
    None,
    CursorMoved,
    CommandChanged,
    ContentChanged,
}

/// Finds `needle` at or after `from` where the following character is not an id character,
/// so `task-12` never matches inside `task-123`.
fn find_token(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let first = needle.chars().next()?;
    let mut search = from;
    while let Some(tail) = haystack.get(search..) {
        let pos = search + tail.find(needle)?;
        let after = pos + needle.len();
        if !haystack[after..].chars().next().is_some_and(is_id_char) {
            return Some(pos);
        }
        search = pos + first.len_utf8();
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    /// Not yet verifiable; keep polling.
    Pending,
    /// The reply between the prompt boundary and this task's completion token, which was the
    /// final content of the capture.
    Complete { report: String },
    /// The completion token is visible but the capture cannot prove the reply is complete.
    Truncated { detail: String },
}

/// Finds the last occurrence of `needle` at or after `from` that satisfies the token boundary
/// rule of `find_token`.
fn find_last_token(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let mut found = None;
    let mut search = from;
    while let Some(pos) = find_token(haystack, needle, search) {
        found = Some(pos);
        search = pos + needle.len();
    }
    found
}

/// Returns `(line_start, line_end)` of the line containing `pos`, excluding the line ending.
fn line_bounds(content: &str, pos: usize) -> (usize, usize) {
    let line_start = content[..pos].rfind('\n').map_or(0, |index| index + 1);
    let line_end = content[pos..]
        .find('\n')
        .map_or(content.len(), |index| pos + index);
    (line_start, line_end)
}

/// True when the token at `pos` occupies a whole line: only whitespace precedes it on its line
/// and only whitespace follows it before the line ending. Indentation from a TUI is tolerated;
/// any other text on the line means the token is not a complete line.
fn token_is_complete_line(content: &str, pos: usize, token: &str) -> bool {
    let (line_start, line_end) = line_bounds(content, pos);
    let after = pos + token.len();
    content[line_start..pos].trim().is_empty() && content[after..line_end].trim().is_empty()
}

/// True when a line is pure TUI structure: only non-alphanumeric characters once trimmed, such
/// as a box border (`┃`), a rule (`─────`), or the bottom edge of a composer (`╹▀▀▀`).
fn is_ui_structural_line(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && !trimmed.chars().any(char::is_alphanumeric)
}

/// True when `text` contains a numeric duration or throughput figure, such as `41ms`, `<1s`,
/// `2.5s`, or `100.0 tok/s`.
fn contains_duration(text: &str) -> bool {
    let mut rest = text;
    while let Some(index) = rest.find(|c: char| c.is_ascii_digit()) {
        let from_digit = &rest[index..];
        let number_len = from_digit
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(from_digit.len());
        let tail = &from_digit[number_len..];
        if tail.starts_with("ms") || tail.starts_with("tok/s") {
            return true;
        }
        if let Some(after_s) = tail.strip_prefix('s')
            && !after_s.starts_with(|c: char| c.is_alphanumeric())
        {
            return true;
        }
        rest = tail;
        if rest.is_empty() {
            break;
        }
    }
    false
}

/// True when a line is a TUI turn summary rather than agent prose: it carries a separator dot
/// (`·` or `•`) together with a duration or throughput figure. Observed forms are Codex's
/// `Worked for <1s • 3:48 PM` and OpenCode's `Build · GPT-6.1 Terra · 41ms · 100.0 tok/s · 11ms`.
fn is_turn_summary_line(line: &str) -> bool {
    let has_separator = line.contains('·') || line.contains('•');
    has_separator && contains_duration(line)
}

/// Decides whether what follows the completion token is only TUI chrome (composer, status,
/// footer) rather than more of the reply. This is the reply boundary: the token must end the
/// agent's reply, not the whole pane capture.
///
/// Accepted after the token: blank lines (tmux pads pane lines and `\r` endings are
/// whitespace); at most one turn-summary line; then, if anything else remains, a contiguous
/// chrome block that starts at a structural UI line and contains no interior blank line.
/// Anything else is treated as further reply content and prevents completion.
fn trailing_is_chrome_only(content: &str, from: usize) -> bool {
    let lines: Vec<&str> = content[from..].lines().collect();
    let mut index = 0;
    let mut summary_allowed = true;
    while index < lines.len() {
        let trimmed = lines[index].trim();
        if trimmed.is_empty() {
            index += 1;
            continue;
        }
        if summary_allowed && is_turn_summary_line(trimmed) {
            summary_allowed = false;
            index += 1;
            continue;
        }
        break;
    }
    let rest = &lines[index..];
    let Some(first) = rest.first() else {
        return true;
    };
    if !is_ui_structural_line(first) {
        return false;
    }
    // The chrome block is one contiguous run: a reply line glued to it would be indistinguishable,
    // but a reply separated by a blank line breaks the run and is rejected.
    let last_non_blank = rest
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .unwrap_or(0);
    let block = &rest[..=last_non_blank];
    // A real composer/status area draws at least two structural elements (a box top and bottom, or
    // a rule plus a footer rule). A single rule is more likely a markdown horizontal rule in the
    // reply, so it does not open the chrome block.
    block
        .iter()
        .filter(|line| is_ui_structural_line(line))
        .count()
        >= 2
        && block.iter().all(|line| !line.trim().is_empty())
}

/// Decides what a capture proves for one task. Acceptance requires, in order: the task's
/// `TASK_PROMPT_END` boundary; this task's completion token after it, as a complete line and
/// the final content of the capture; and the task's `TASK_START` marker above the boundary.
/// Retention is what makes this sound: tmux drops history from the oldest end, so a retained
/// marker implies everything after it is retained.
fn evaluate_capture(content: &str, task_id: &TaskId, sentinel: &str) -> Observation {
    let start = start_marker(task_id);
    let end = prompt_end_marker(task_id);
    let token = completion_token(sentinel, task_id);

    let Some(end_pos) = find_token(content, &end, 0) else {
        return if find_token(content, &token, 0).is_some() {
            Observation::Truncated {
                detail: format!("the completion token is visible but {end} is not retained"),
            }
        } else {
            Observation::Pending
        };
    };
    let reply_start = end_pos + end.len();
    // The last occurrence is the candidate: a token emitted early is superseded by any later
    // one, and only the last can be the final line of the reply.
    let Some(token_pos) = find_last_token(content, &token, reply_start) else {
        return Observation::Pending;
    };
    match find_token(content, &start, 0) {
        Some(start_pos) if start_pos < end_pos => {
            if token_is_complete_line(content, token_pos, &token)
                && trailing_is_chrome_only(content, token_pos + token.len())
            {
                Observation::Complete {
                    report: content[reply_start..token_pos].trim().to_string(),
                }
            } else {
                // Premature sentinel: the agent produced more content after it. Keep polling;
                // a final token may still arrive, and a stable screen without one fails.
                Observation::Pending
            }
        }
        _ => Observation::Truncated {
            detail: format!("{start} is not retained above the prompt boundary"),
        },
    }
}

fn is_shell_command_name(cmd: &str) -> bool {
    matches!(
        cmd,
        "bash" | "zsh" | "fish" | "sh" | "tcsh" | "cmd.exe" | "powershell"
    ) || cmd.ends_with("sh")
}

fn agent_command_candidate(pane_command: &str) -> Option<String> {
    (!pane_command.is_empty() && pane_command != "tmux" && !is_shell_command_name(pane_command))
        .then(|| pane_command.to_string())
}

trait Clock {
    fn now(&self) -> Duration;
    fn sleep(&mut self, duration: Duration);
}

struct RealClock {
    start: Instant,
}

impl RealClock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Clock for RealClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn sleep(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
}

fn wait_until_idle(
    tmux: &Tmux,
    session: &str,
    config: WaitConfig,
    sentinel: &str,
    task_id: &TaskId,
) -> Result<AgentResponse, Error> {
    wait_until_idle_with_clock(
        tmux,
        session,
        config,
        sentinel,
        task_id,
        &mut RealClock::new(),
    )
}

fn completion_missing(session: &str, task_id: &TaskId, sentinel: &str) -> Error {
    Error::CompletionSignalMissing {
        session: session.to_string(),
        task_id: task_id.clone(),
        expected_sentinel: sentinel.to_string(),
    }
}

/// Error for a wait that ends without a verified completion. `lost` carries the capture state
/// when the task's start marker was visible earlier in the wait and has since scrolled out.
fn missing_completion(
    session: &str,
    task_id: &TaskId,
    sentinel: &str,
    lost: Option<CaptureInfo>,
) -> Error {
    match lost {
        Some(capture) => Error::OutputTruncated {
            session: session.to_string(),
            task_id: task_id.clone(),
            detail: format!(
                "the task start marker was visible during the wait but scrolled out of the captured output before any completion token appeared; history-size {}, history-limit {}, alternate-screen {}",
                capture.history_size,
                capture.history_limit,
                if capture.alternate_screen {
                    "on"
                } else {
                    "off"
                }
            ),
        },
        None => completion_missing(session, task_id, sentinel),
    }
}

fn wait_until_idle_with_clock(
    tmux: &Tmux,
    session: &str,
    config: WaitConfig,
    sentinel: &str,
    task_id: &TaskId,
    clock: &mut dyn Clock,
) -> Result<AgentResponse, Error> {
    tmux.ensure_session(session)?;

    let mut last_snapshot = tmux.snapshot(session)?;
    let agent_command = agent_command_candidate(&last_snapshot.meta.pane_command);
    let mut unchanged_since = clock.now();
    let mut subprocess_started_at: Option<Duration> = None;
    let mut previous_pane_command = last_snapshot.meta.pane_command.clone();
    // The start marker visible once and gone before completion means the output scrolled out
    // (alternate screen or history limit). The agent may still have been working, but the reply
    // cannot be bounded, so that case is reported as truncation rather than a missing signal.
    let start = start_marker(task_id);
    let mut start_seen = find_token(&last_snapshot.content, &start, 0).is_some();
    let mut start_visible = start_seen;
    let mut latest_capture = last_snapshot.capture_info();

    loop {
        let now = clock.now();

        if now >= config.timeout {
            let lost = (start_seen && !start_visible).then_some(latest_capture);
            return Err(missing_completion(session, task_id, sentinel, lost));
        }

        let sleep_duration = config.poll_interval.min(config.timeout.saturating_sub(now));
        clock.sleep(sleep_duration);

        let current = tmux.snapshot(session)?;
        start_visible = find_token(&current.content, &start, 0).is_some();
        start_seen |= start_visible;
        latest_capture = current.capture_info();

        match evaluate_capture(&current.content, task_id, sentinel) {
            Observation::Complete { report } => {
                return Ok(AgentResponse {
                    task_id: task_id.clone(),
                    session: session.to_string(),
                    report,
                    capture: current.capture_info(),
                    content: current.content,
                    completed_at: clock.now(),
                });
            }
            Observation::Truncated { detail } => {
                let capture = current.capture_info();
                return Err(Error::OutputTruncated {
                    session: session.to_string(),
                    task_id: task_id.clone(),
                    detail: format!(
                        "{detail}; history-size {}, history-limit {}, alternate-screen {}",
                        capture.history_size,
                        capture.history_limit,
                        if capture.alternate_screen {
                            "on"
                        } else {
                            "off"
                        }
                    ),
                });
            }
            Observation::Pending => {}
        }

        let agent_terminated = !previous_pane_command.is_empty()
            && current.meta.is_shell()
            && !is_shell_command_name(&previous_pane_command);
        if agent_terminated {
            return Err(Error::AgentTerminated {
                session: session.to_string(),
                from_command: previous_pane_command,
                to_command: current.meta.pane_command.clone(),
            });
        }

        if current.meta.is_subprocess(agent_command.as_deref()) {
            let started = *subprocess_started_at.get_or_insert(now);
            unchanged_since = now;
            previous_pane_command = current.meta.pane_command.clone();
            last_snapshot = current;

            if now.saturating_sub(started) >= config.subprocess_timeout {
                return Err(Error::SubprocessTimeout {
                    session: session.to_string(),
                    timeout: config.subprocess_timeout,
                });
            }
            continue;
        }

        subprocess_started_at = None;
        previous_pane_command = current.meta.pane_command.clone();

        match current.activity_level(Some(&last_snapshot)) {
            ActivityLevel::None => {
                let now = clock.now();
                if now.saturating_sub(unchanged_since) >= config.stable_for {
                    // A stable screen is never a completion. Without the token, fail.
                    let lost = (start_seen && !start_visible).then_some(latest_capture);
                    return Err(missing_completion(session, task_id, sentinel, lost));
                }
            }
            _ => {
                unchanged_since = now;
                last_snapshot = current;
            }
        }
    }
}

/// Reply to one submitted task, accepted only once `evaluate_capture` verified it.
#[derive(Debug, Clone)]
pub struct AgentResponse {
    pub task_id: TaskId,
    pub session: String,
    /// The agent's reply: the text between the prompt boundary and the completion token.
    pub report: String,
    /// Full pane capture (history plus visible area) at the moment of completion.
    pub content: String,
    pub completed_at: Duration,
    pub capture: CaptureInfo,
}

/// Diagnostics describing how the pane output was retained when the reply was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureInfo {
    pub history_size: u64,
    pub history_limit: u64,
    pub alternate_screen: bool,
}

fn send_prompt(
    tmux: &Tmux,
    session: &str,
    text: &str,
    task_id: &TaskId,
    sentinel: &str,
) -> Result<(), Error> {
    tmux.ensure_session(session)?;

    if prompt_contains_task_markers(text, task_id, sentinel) {
        return Err(Error::PromptContainsTaskMarker {
            task_id: task_id.clone(),
        });
    }

    if tmux.check_duplicate_task(session, task_id)? {
        return Err(Error::DuplicateSubmissionDetected {
            session: session.to_string(),
            task_id: task_id.clone(),
        });
    }

    tmux.clear_input(session)?;
    thread::sleep(CLEAR_SETTLE);

    let submission = build_submission(text, task_id, sentinel);
    let buffer = format!("tmux-orchestrator-{}", task_id.0);
    tmux.paste_submission(session, &buffer, &submission)?;
    thread::sleep(TEXT_SETTLE);
    // The paste precedes this key on the same pty stream, so the submit follows the whole prompt.
    tmux.send_enter(session)
}

fn prompt_contains_task_markers(text: &str, task_id: &TaskId, sentinel: &str) -> bool {
    [
        start_marker(task_id),
        prompt_end_marker(task_id),
        completion_token(sentinel, task_id),
    ]
    .iter()
    .any(|marker| find_token(text, marker, 0).is_some())
}

/// The protocol footer names the completion line with a `<TASK_ID>` placeholder instead of
/// the literal token, so the echoed footer can never satisfy the completion check.
fn protocol_footer(task_id: &TaskId, sentinel: &str) -> String {
    format!(
        "Orchestrator protocol for task {id}: when your reply is complete, make its final line read {sentinel} <TASK_ID>, with <TASK_ID> replaced by the task id from the TASK_START line above. Write that line only once.",
        id = task_id.0
    )
}

fn build_submission(prompt: &str, task_id: &TaskId, sentinel: &str) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        start_marker(task_id),
        prompt.trim_end_matches('\n'),
        protocol_footer(task_id, sentinel),
        prompt_end_marker(task_id)
    )
}

fn session_for_role(role: &str) -> Result<&'static str, Error> {
    match role {
        "lead" => Ok("engineer"),
        "auditor" => Ok("auditor"),
        other => Err(Error::UnknownRole(other.to_string())),
    }
}

#[derive(Debug, Clone)]
pub struct OrchestrationConfig {
    pub wait_config: WaitConfig,
    pub sentinel: String,
    pub task_id: TaskId,
}

impl Default for OrchestrationConfig {
    fn default() -> Self {
        Self {
            wait_config: WaitConfig::default(),
            sentinel: DEFAULT_COMPLETION_SENTINEL.to_string(),
            task_id: TaskId::new(),
        }
    }
}

impl OrchestrationConfig {
    pub fn from_env() -> Result<Self, Error> {
        let wait_config = WaitConfig::from_env()?;
        let sentinel = completion_sentinel_from_env()?;
        let task_id = TaskId::from_env()?.unwrap_or_default();
        Ok(Self {
            wait_config,
            sentinel,
            task_id,
        })
    }

    pub fn with_task_id(mut self, task_id: TaskId) -> Self {
        self.task_id = task_id;
        self
    }

    pub fn with_sentinel(mut self, sentinel: String) -> Self {
        self.sentinel = sentinel;
        self
    }

    fn validate(&self) -> Result<(), Error> {
        validate_sentinel(ENV_COMPLETION_SENTINEL, &self.sentinel)
    }

    #[cfg(test)]
    fn from_getter(get: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let wait_config = WaitConfig::from_getter(&get)?;
        let sentinel =
            get(ENV_COMPLETION_SENTINEL).unwrap_or_else(|| DEFAULT_COMPLETION_SENTINEL.to_string());
        let task_id = match get(ENV_TASK_ID) {
            Some(value) => TaskId::validated(ENV_TASK_ID, &value)?,
            None => TaskId::new(),
        };
        Ok(Self {
            wait_config,
            sentinel,
            task_id,
        })
    }
}

/// Runs one role's task against the default tmux server.
pub fn run_single_role(
    role: &str,
    prompt: &str,
    config: &OrchestrationConfig,
) -> Result<AgentResponse, Error> {
    // Check the role before touching tmux.
    session_for_role(role)?;
    run_single_role_with(&Tmux::new(), role, prompt, config)
}

fn run_single_role_with(
    tmux: &Tmux,
    role: &str,
    prompt: &str,
    config: &OrchestrationConfig,
) -> Result<AgentResponse, Error> {
    let session = session_for_role(role)?;
    config.validate()?;

    send_prompt(tmux, session, prompt, &config.task_id, &config.sentinel)?;

    wait_until_idle(
        tmux,
        session,
        config.wait_config,
        &config.sentinel,
        &config.task_id,
    )
}

fn render_auditor_prompt(template: &str, cycle_task_id: &TaskId, lead: &AgentResponse) -> String {
    template
        .replace("{TASK_ID}", &cycle_task_id.0)
        .replace("{LEAD_REPORT}", &lead.report)
        .replace("{LEAD_CONTENT}", &lead.content)
}

/// Runs the lead, then the auditor. The auditor submission gets its own task identity,
/// so the lead's completion token, which the auditor sees echoed in `{LEAD_CONTENT}`,
/// can never satisfy the auditor's check.
pub fn run_orchestration_cycle(
    lead_prompt: &str,
    auditor_prompt_template: &str,
    config: OrchestrationConfig,
) -> Result<(AgentResponse, AgentResponse), Error> {
    run_orchestration_cycle_with(&Tmux::new(), lead_prompt, auditor_prompt_template, config)
}

fn run_orchestration_cycle_with(
    tmux: &Tmux,
    lead_prompt: &str,
    auditor_prompt_template: &str,
    config: OrchestrationConfig,
) -> Result<(AgentResponse, AgentResponse), Error> {
    let lead_response = run_single_role_with(tmux, "lead", lead_prompt, &config)?;

    let auditor_prompt =
        render_auditor_prompt(auditor_prompt_template, &config.task_id, &lead_response);
    let auditor_config = auditor_config_for(&config);
    let auditor_response = run_single_role_with(tmux, "auditor", &auditor_prompt, &auditor_config)?;

    Ok((lead_response, auditor_response))
}

/// The auditor submission gets its own task identity; see `run_orchestration_cycle`.
fn auditor_config_for(lead: &OrchestrationConfig) -> OrchestrationConfig {
    OrchestrationConfig {
        task_id: TaskId::new(),
        ..lead.clone()
    }
}

fn run(args: &[String]) -> Result<(), Error> {
    if args
        .first()
        .is_some_and(|arg| phase3::is_phase3_command(arg))
    {
        return phase3::cli(args);
    }
    if args.len() < 2 {
        return Err(Error::Usage);
    }

    let config = OrchestrationConfig::from_env()?;
    let role = &args[0];
    let prompt = args[1..].join(" ");

    let response = run_single_role(role, &prompt, &config)?;

    println!("{}", response.report);

    Ok(())
}

fn arg_to_string(arg: std::ffi::OsString) -> Result<String, Error> {
    arg.into_string().map_err(|arg| Error::InvalidArgument {
        value: arg.to_string_lossy().into_owned(),
    })
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, Error> = env::args_os().skip(1).map(arg_to_string).collect();
    let result = args.and_then(|args| run(&args));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    static NEXT_FAKE_ID: AtomicU64 = AtomicU64::new(0);
    const TEST_SENTINEL: &str = ":::TASK_COMPLETE:::";

    fn fresh_dir() -> PathBuf {
        let id = NEXT_FAKE_ID.fetch_add(1, Ordering::SeqCst);
        let dir = env::temp_dir().join(format!(
            "tmux-orchestrator-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fake tmux dir");
        dir
    }

    /// Fake tmux whose responses come from files: the Nth `display-message` returns the Nth
    /// meta item and the Nth `capture-pane` returns the Nth capture. The last item repeats.
    const SEQUENCED_SCRIPT: &str = r####"#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls.log"
next() {
    seq="$dir/$1"
    n=$(cat "$seq.counter" 2>/dev/null || echo 0)
    n=$((n + 1))
    echo "$n" > "$seq.counter"
    if [ -f "$seq/$n" ]; then
        cat "$seq/$n"
    else
        last=$(ls "$seq" | sort -n | tail -n 1)
        cat "$seq/$last"
    fi
}
case "$1" in
  has-session)
    if [ -f "$dir/no-session" ]; then echo "can't find session: $3" >&2; exit 1; fi
    exit 0 ;;
  list-sessions) exit 0 ;;
  display-message) next meta; exit 0 ;;
  capture-pane)
    if [ -f "$dir/capture-error" ]; then echo "session died" >&2; exit 1; fi
    next captures; exit 0 ;;
  load-buffer) cat > "$dir/pasted.bin"; exit 0 ;;
  *) exit 0 ;;
esac
"####;

    const SCRIPT_SESSION_MISSING: &str = r####"#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls.log"
case "$1" in
  has-session) echo "can't find session: $3" >&2; exit 1 ;;
  list-sessions) exit 0 ;;
  *) exit 0 ;;
esac
"####;

    const SCRIPT_SERVER_UNAVAILABLE: &str = r####"#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls.log"
echo "error connecting to /tmp/tmux-1000/default (Operation not permitted)" >&2
exit 1
"####;

    const SCRIPT_COMMAND_ERROR: &str = r####"#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls.log"
echo "boom: tmux exploded" >&2
exit 3
"####;

    /// Writes `items` as numbered files `dir/1`, `dir/2`, ...
    fn write_sequence(dir: &Path, items: &[&str]) {
        fs::create_dir_all(dir).expect("create sequence dir");
        for (index, item) in items.iter().enumerate() {
            fs::write(dir.join((index + 1).to_string()), item).expect("write sequence item");
        }
    }

    struct FakeTmux {
        dir: PathBuf,
    }

    impl FakeTmux {
        fn new(script: &str) -> Self {
            let dir = fresh_dir();
            fs::write(dir.join("tmux"), script).expect("write fake tmux script");
            Self { dir }
        }

        fn scripted(captures: &[&str], metas: &[&str]) -> Self {
            let fake = Self::new(SEQUENCED_SCRIPT);
            write_sequence(&fake.dir.join("captures"), captures);
            write_sequence(&fake.dir.join("meta"), metas);
            fake
        }

        fn tmux(&self) -> Tmux {
            Tmux::with_command(
                "/bin/sh",
                vec![self.dir.join("tmux").to_string_lossy().into_owned()],
            )
        }

        fn calls(&self) -> String {
            fs::read_to_string(self.dir.join("calls.log")).unwrap_or_default()
        }

        fn pasted(&self) -> Vec<u8> {
            fs::read(self.dir.join("pasted.bin")).unwrap_or_default()
        }
    }

    impl Drop for FakeTmux {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    struct FakeClock {
        now: Duration,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                now: Duration::ZERO,
            }
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            self.now
        }

        fn sleep(&mut self, duration: Duration) {
            self.now += duration;
        }
    }

    fn meta(command: &str) -> String {
        format!("10,5|120|2000|0|{command}")
    }

    fn fast_config() -> WaitConfig {
        WaitConfig {
            poll_interval: Duration::from_millis(10),
            stable_for: Duration::from_millis(30),
            timeout: Duration::from_secs(1),
            subprocess_timeout: Duration::from_millis(900),
        }
    }

    /// A pane capture as the orchestrator expects after one task completed: the echoed
    /// submission with its boundary, then the reply and the completion token.
    fn completed_capture(task_id: &TaskId, reply: &str, sentinel: &str) -> String {
        format!(
            "{}\nprompt line\n{}\n{}\n{reply}\n{}\n",
            start_marker(task_id),
            protocol_footer(task_id, sentinel),
            prompt_end_marker(task_id),
            completion_token(sentinel, task_id)
        )
    }

    /// A pane capture with the task's start marker and prompt boundary, followed by `tail`.
    fn capture_with_tail(task_id: &TaskId, tail: &str) -> String {
        format!(
            "{}\nprompt line\n{}\n{}",
            start_marker(task_id),
            prompt_end_marker(task_id),
            tail
        )
    }

    fn wait_with_fake(
        fake: &FakeTmux,
        config: WaitConfig,
        task_id: &TaskId,
    ) -> Result<AgentResponse, Error> {
        wait_until_idle_with_clock(
            &fake.tmux(),
            "engineer",
            config,
            TEST_SENTINEL,
            task_id,
            &mut FakeClock::new(),
        )
    }

    // ---- roles, config and identity -------------------------------------------------

    #[test]
    fn role_mapping_preserves_existing_sessions() {
        assert_eq!(session_for_role("lead").unwrap(), "engineer");
        assert_eq!(session_for_role("auditor").unwrap(), "auditor");

        let error = session_for_role("reviewer").unwrap_err();
        assert!(matches!(error, Error::UnknownRole(ref role) if role == "reviewer"));
        assert!(error.to_string().contains("Unknown role: reviewer"));
    }

    #[test]
    fn task_id_generation_is_robust() {
        let id1 = TaskId::new();
        let id2 = TaskId::new();
        assert_ne!(id1.0, id2.0);
        assert!(id1.0.starts_with("task-"));
        assert!(id1.0.split('-').count() >= 4);
    }

    #[test]
    fn task_id_generation_no_collision_in_rapid_succession() {
        let ids: Vec<String> = (0..1000).map(|_| TaskId::new().0).collect();
        let unique: HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len(), "1000 rapid TaskIds must be unique");
    }

    /// A-01: task ids must be unique across separate process invocations. This launches
    /// independent processes of the test binary, each generating ids, and compares them.
    #[test]
    fn task_id_is_unique_across_independent_processes() {
        const CHILDREN: usize = 6;
        const IDS_PER_CHILD: usize = 50;

        let exe = env::current_exe().expect("test binary path");
        let mut children = Vec::new();
        for _ in 0..CHILDREN {
            children.push(
                Command::new(&exe)
                    .args([
                        "--exact",
                        "tests::emit_task_ids_for_cross_process_test",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(EMIT_IDS_ENV, IDS_PER_CHILD.to_string())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn independent test process"),
            );
        }

        let mut all_ids = Vec::new();
        let mut process_ids = HashSet::new();
        for child in children {
            let output = child.wait_with_output().expect("wait for child process");
            assert!(output.status.success(), "child process failed");
            // libtest prints "test <name> ... " without a newline, so the first id can share
            // a line with that prefix. Match the marker anywhere in the line.
            let ids: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter_map(|line| {
                    line.find("TASK_ID=")
                        .map(|at| line[at + "TASK_ID=".len()..].trim().to_string())
                })
                .collect();
            assert_eq!(ids.len(), IDS_PER_CHILD, "child emitted every id");
            let pid = ids[0].split('-').nth(1).expect("pid component").to_string();
            process_ids.insert(pid);
            all_ids.extend(ids);
        }
        all_ids.extend((0..IDS_PER_CHILD).map(|_| TaskId::new().0));

        assert_eq!(
            process_ids.len(),
            CHILDREN,
            "each child must be a separate process"
        );
        let unique: HashSet<&String> = all_ids.iter().collect();
        assert_eq!(
            unique.len(),
            all_ids.len(),
            "task ids collided across processes"
        );
    }

    const EMIT_IDS_ENV: &str = "TMUX_ORCH_TEST_EMIT_TASK_IDS";

    /// Helper executed only in child processes by the cross-process test above.
    #[test]
    fn emit_task_ids_for_cross_process_test() {
        let Some(count) = env::var(EMIT_IDS_ENV)
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
        else {
            return;
        };
        for _ in 0..count {
            println!("TASK_ID={}", TaskId::new().0);
        }
    }

    #[test]
    fn task_id_from_env_reads_correctly() {
        let config = OrchestrationConfig::from_getter(|name| {
            (name == ENV_TASK_ID).then(|| "task-env-123".to_string())
        })
        .unwrap();
        assert_eq!(config.task_id.0, "task-env-123");
    }

    #[test]
    fn task_id_from_env_rejects_marker_breaking_characters() {
        for bad in ["task 1", "task:1", "", "task\n1"] {
            let error = TaskId::validated(ENV_TASK_ID, bad).unwrap_err();
            assert!(matches!(error, Error::Config { .. }), "{bad:?}");
        }
    }

    #[test]
    fn wait_config_defaults_are_preserved() {
        let config = WaitConfig::default();
        assert_eq!(config.poll_interval, Duration::from_secs(1));
        assert_eq!(config.stable_for, Duration::from_secs(5));
        assert_eq!(config.timeout, Duration::from_secs(30 * 60));
        assert_eq!(config.subprocess_timeout, Duration::from_secs(5 * 60));
    }

    #[test]
    fn wait_config_reads_overrides() {
        let values = [
            (ENV_POLL_MS, "25"),
            (ENV_STABLE_MS, "250"),
            (ENV_TIMEOUT_MS, "9000"),
            (ENV_SUBPROCESS_TIMEOUT_MS, "6000"),
        ];
        let config = WaitConfig::from_getter(|name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
        .unwrap();

        assert_eq!(config.poll_interval, Duration::from_millis(25));
        assert_eq!(config.stable_for, Duration::from_millis(250));
        assert_eq!(config.timeout, Duration::from_millis(9000));
        assert_eq!(config.subprocess_timeout, Duration::from_millis(6000));
    }

    #[test]
    fn wait_config_rejects_invalid_values() {
        let error =
            WaitConfig::from_getter(|name| (name == ENV_POLL_MS).then(|| "abc".to_string()))
                .unwrap_err();
        assert!(matches!(error, Error::Config { .. }));
        assert!(error.to_string().contains(ENV_POLL_MS));

        let error =
            WaitConfig::from_getter(|name| (name == ENV_TIMEOUT_MS).then(|| "0".to_string()))
                .unwrap_err();
        assert!(matches!(error, Error::Config { .. }));
        assert!(error.to_string().contains("greater than zero"));
    }

    #[test]
    fn wait_config_rejects_stability_window_not_shorter_than_timeout() {
        let error = WaitConfig::from_getter(|name| match name {
            ENV_STABLE_MS => Some("5000".to_string()),
            ENV_TIMEOUT_MS => Some("5000".to_string()),
            _ => None,
        })
        .unwrap_err();

        assert!(matches!(error, Error::Config { .. }));
        assert!(error.to_string().contains("must be less than the timeout"));
    }

    #[test]
    fn wait_config_rejects_subprocess_timeout_not_shorter_than_main_timeout() {
        let error = WaitConfig::from_getter(|name| match name {
            ENV_POLL_MS => Some("100".to_string()),
            ENV_STABLE_MS => Some("1000".to_string()),
            ENV_TIMEOUT_MS => Some("5000".to_string()),
            ENV_SUBPROCESS_TIMEOUT_MS => Some("10000".to_string()),
            _ => None,
        })
        .unwrap_err();

        assert!(matches!(error, Error::Config { .. }));
        assert!(
            error
                .to_string()
                .contains("must be less than the main timeout")
        );
    }

    #[test]
    fn orchestration_config_from_env() {
        let values = [
            (ENV_POLL_MS, "100"),
            (ENV_STABLE_MS, "500"),
            (ENV_TIMEOUT_MS, "20000"),
            (ENV_SUBPROCESS_TIMEOUT_MS, "10000"),
            (ENV_COMPLETION_SENTINEL, "CUSTOM_SENTINEL"),
            (ENV_TASK_ID, "task-custom-123"),
        ];
        let config = OrchestrationConfig::from_getter(|name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
        .unwrap();

        assert_eq!(config.wait_config.poll_interval, Duration::from_millis(100));
        assert_eq!(config.wait_config.stable_for, Duration::from_millis(500));
        assert_eq!(config.wait_config.timeout, Duration::from_millis(20000));
        assert_eq!(
            config.wait_config.subprocess_timeout,
            Duration::from_millis(10000)
        );
        assert_eq!(config.sentinel, "CUSTOM_SENTINEL");
        assert_eq!(config.task_id.0, "task-custom-123");
    }

    #[test]
    fn orchestration_config_rejects_empty_or_multiline_sentinel() {
        assert!(validate_sentinel(ENV_COMPLETION_SENTINEL, "").is_err());
        assert!(validate_sentinel(ENV_COMPLETION_SENTINEL, "A\nB").is_err());
        assert!(validate_sentinel(ENV_COMPLETION_SENTINEL, "DONE").is_ok());
    }

    #[test]
    fn run_requires_role_and_prompt() {
        for args in [vec![], vec!["lead".to_string()]] {
            let error = run(&args).unwrap_err();
            assert!(matches!(error, Error::Usage), "{args:?}");
            assert!(
                error
                    .to_string()
                    .starts_with("Usage: tmux-orchestrator <lead|auditor> <prompt>")
            );
        }

        // Role validation happens before any tmux access.
        let error = run(&["reviewer".to_string(), "hi".to_string()]).unwrap_err();
        assert!(matches!(error, Error::UnknownRole(_)));
    }

    #[test]
    fn non_utf8_arguments_are_rejected_without_panicking() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let error = arg_to_string(OsString::from_vec(vec![0xff, 0xfe])).unwrap_err();
        assert!(matches!(error, Error::InvalidArgument { .. }));
        assert!(error.to_string().contains("Invalid UTF-8 argument"));
    }

    #[test]
    fn agent_response_report_is_task_bound_and_custom_sentinel_aware() {
        let task = TaskId("task-123".to_string());
        let content = completed_capture(&task, "report line 1\nreport line 2", "CUSTOM_SENTINEL");
        match evaluate_capture(&content, &task, "CUSTOM_SENTINEL") {
            Observation::Complete { report } => {
                assert_eq!(report, "report line 1\nreport line 2");
            }
            other => panic!("expected completion, got {other:?}"),
        }
    }

    #[test]
    fn auditor_submission_has_distinct_task_identity_and_same_sentinel() {
        let lead = OrchestrationConfig::default();
        let auditor = auditor_config_for(&lead);
        assert_ne!(auditor.task_id, lead.task_id);
        assert_eq!(auditor.sentinel, lead.sentinel);
        assert_eq!(auditor.wait_config, lead.wait_config);
    }

    #[test]
    fn render_auditor_prompt_substitutes_placeholders() {
        let lead = AgentResponse {
            task_id: TaskId("task-lead".to_string()),
            session: "engineer".to_string(),
            report: "lead report".to_string(),
            content: "lead content".to_string(),
            completed_at: Duration::ZERO,
            capture: CaptureInfo {
                history_size: 0,
                history_limit: 2000,
                alternate_screen: false,
            },
        };
        let prompt = render_auditor_prompt(
            "task={TASK_ID} report={LEAD_REPORT} content={LEAD_CONTENT}",
            &TaskId("task-cycle".to_string()),
            &lead,
        );
        assert_eq!(
            prompt,
            "task=task-cycle report=lead report content=lead content"
        );
    }

    // ---- subprocess execution (M-01) ------------------------------------------------

    #[test]
    fn tmux_command_failure_reports_status_and_stderr() {
        let fake = FakeTmux::new(SCRIPT_COMMAND_ERROR);
        let error = fake.tmux().run(&["list-sessions"]).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("boom: tmux exploded"), "{message}");
        assert!(message.contains("exit status: 3"), "{message}");
    }

    #[test]
    fn tmux_spawn_failure_is_reported() {
        let tmux = Tmux::with_command("/definitely/not/a/tmux/binary", Vec::new());
        let error = tmux.run(&["has-session", "-t", "engineer"]).unwrap_err();
        assert!(matches!(error, Error::Spawn { .. }));
        assert!(error.to_string().contains("/definitely/not/a/tmux/binary"));
    }

    #[test]
    fn tmux_command_timeout_enforcement() {
        let fake = FakeTmux::new(
            r####"#!/bin/sh
sleep 20
"####,
        );
        let started = Instant::now();
        let error = fake
            .tmux()
            .execute(
                &["capture-pane"],
                None,
                Duration::from_millis(300),
                MAX_COMMAND_OUTPUT_BYTES,
            )
            .unwrap_err();
        assert!(matches!(error, Error::CommandTimeout { .. }), "{error}");
        assert!(error.to_string().contains("deadline"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[cfg(target_os = "linux")]
    fn process_is_running(pid: u32) -> bool {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => {
                let state = stat
                    .rsplit(')')
                    .next()
                    .and_then(|rest| rest.trim().chars().next());
                !matches!(state, Some('Z') | Some('X') | None)
            }
            Err(_) => false,
        }
    }

    #[cfg(target_os = "linux")]
    fn wait_until_gone(pid: u32) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !process_is_running(pid) {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// M-01: a timed-out child is killed and reaped, and so is the descendant holding its pipe.
    #[cfg(target_os = "linux")]
    #[test]
    fn tmux_subprocess_timeout_kills_and_reaps_child_and_descendants() {
        let fake = FakeTmux::new(
            r####"#!/bin/sh
dir=$(dirname "$0")
sleep 60 &
echo $! > "$dir/grandchild.pid"
echo $$ > "$dir/child.pid"
echo started
sleep 60
"####,
        );
        let started = Instant::now();
        let error = fake
            .tmux()
            .execute(
                &["capture-pane"],
                None,
                Duration::from_millis(400),
                MAX_COMMAND_OUTPUT_BYTES,
            )
            .unwrap_err();
        assert!(matches!(error, Error::CommandTimeout { .. }), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "must not wait for the descendant"
        );

        let child_pid: u32 = fs::read_to_string(fake.dir.join("child.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let grandchild_pid: u32 = fs::read_to_string(fake.dir.join("grandchild.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wait_until_gone(child_pid),
            "child {child_pid} still running"
        );
        assert!(
            wait_until_gone(grandchild_pid),
            "descendant {grandchild_pid} still running after timeout"
        );
    }

    /// M-01 regression: output larger than a pipe buffer (typically 64 KiB) must be drained
    /// while the child runs. Before the fix this child blocked on write until the deadline.
    #[test]
    fn tmux_stdout_larger_than_pipe_capacity_is_fully_drained() {
        let fake = FakeTmux::new("#!/bin/sh\nhead -c 1048576 /dev/zero | tr '\\0' 'a'\n");
        let output = fake
            .tmux()
            .execute(
                &["capture-pane"],
                None,
                Duration::from_secs(5),
                MAX_COMMAND_OUTPUT_BYTES,
            )
            .expect("large stdout must not deadlock");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 1_048_576);
    }

    #[test]
    fn tmux_stderr_larger_than_pipe_capacity_is_fully_drained() {
        let fake =
            FakeTmux::new("#!/bin/sh\nhead -c 1048576 /dev/zero | tr '\\0' 'b' >&2\necho ok\n");
        let output = fake
            .tmux()
            .execute(
                &["capture-pane"],
                None,
                Duration::from_secs(5),
                MAX_COMMAND_OUTPUT_BYTES,
            )
            .expect("large stderr must not deadlock");
        assert!(output.status.success());
        assert_eq!(output.stderr.len(), 1_048_576);
        assert_eq!(output.stdout, b"ok\n");
    }

    /// Stdin and both output pipes are busy at once: a large payload through `cat`.
    #[test]
    fn tmux_large_stdin_payload_does_not_deadlock() {
        let payload = vec![b'x'; 1_048_576];
        let tmux = Tmux::with_command("/bin/cat", Vec::new());
        let output = tmux
            .execute(
                &[],
                Some(&payload),
                Duration::from_secs(5),
                MAX_COMMAND_OUTPUT_BYTES,
            )
            .expect("large stdin must not deadlock");
        assert_eq!(output.stdout, payload);
    }

    #[test]
    fn tmux_output_limit_is_enforced_without_blocking_child() {
        let fake = FakeTmux::new("#!/bin/sh\nhead -c 2097152 /dev/zero\n");
        let error = fake
            .tmux()
            .execute(&["capture-pane"], None, Duration::from_secs(5), 1024)
            .unwrap_err();
        assert!(
            matches!(error, Error::OutputLimitExceeded { limit: 1024, .. }),
            "{error}"
        );
    }

    #[test]
    fn tmux_abnormal_termination_is_reported_with_signal() {
        let fake = FakeTmux::new("#!/bin/sh\nkill -9 $$\n");
        let error = fake.tmux().run(&["capture-pane"]).unwrap_err();
        let message = error.to_string();
        assert!(matches!(error, Error::Command { .. }), "{message}");
        assert!(message.contains("signal"), "{message}");
    }

    #[test]
    fn session_validation_accepts_existing_session() {
        let fake = FakeTmux::new(SEQUENCED_SCRIPT);
        assert!(fake.tmux().ensure_session("engineer").is_ok());
    }

    #[test]
    fn session_validation_reports_missing_session() {
        let fake = FakeTmux::new(SCRIPT_SESSION_MISSING);
        let error = fake.tmux().ensure_session("engineer").unwrap_err();
        assert!(matches!(
            error,
            Error::SessionMissing { ref session, .. } if session == "engineer"
        ));
        assert!(error.to_string().contains("can't find session"));
    }

    #[test]
    fn session_validation_reports_server_errors() {
        let fake = FakeTmux::new(SCRIPT_SERVER_UNAVAILABLE);
        let error = fake.tmux().ensure_session("engineer").unwrap_err();
        assert!(matches!(error, Error::Command { .. }));
        assert!(error.to_string().contains("Operation not permitted"));
    }

    // ---- pane snapshots and truncation (M-04) ----------------------------------------

    #[test]
    fn snapshot_parses_history_and_alternate_screen_metadata() {
        let fake = FakeTmux::scripted(&["hello"], &["12,7|1500|2000|1|codex"]);
        let snapshot = fake.tmux().snapshot("engineer").unwrap();
        assert_eq!(snapshot.content, "hello");
        assert_eq!(
            snapshot.meta,
            PaneMeta {
                cursor_x: 12,
                cursor_y: 7,
                history_size: 1500,
                history_limit: 2000,
                alternate_screen: true,
                pane_command: "codex".to_string(),
            }
        );
    }

    #[test]
    fn malformed_pane_metadata_is_rejected() {
        let fake = FakeTmux::scripted(&["hello"], &["not-metadata"]);
        let error = fake.tmux().snapshot("engineer").unwrap_err();
        assert!(matches!(error, Error::MalformedOutput { .. }), "{error}");
    }

    #[test]
    fn complete_report_within_history_is_returned_intact() {
        let task = TaskId("task-long-report".to_string());
        let report: String = (1..=1500).map(|i| format!("report line {i}\n")).collect();
        let content = completed_capture(&task, report.trim_end(), TEST_SENTINEL);
        match evaluate_capture(&content, &task, TEST_SENTINEL) {
            Observation::Complete { report: got } => assert_eq!(got, report.trim_end()),
            other => panic!("expected completion, got {other:?}"),
        }
    }

    #[test]
    fn wait_reports_truncation_when_start_marker_scrolled_out() {
        let task = TaskId("task-truncated".to_string());
        // Boundary and completion token are retained, but the start marker has been dropped.
        let content = format!(
            "{}\nreply\n{}\n",
            prompt_end_marker(&task),
            completion_token(TEST_SENTINEL, &task)
        );
        let fake = FakeTmux::scripted(&[&content], &[&meta("codex")]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        assert!(matches!(error, Error::OutputTruncated { .. }), "{error}");
        assert!(error.to_string().contains("No response was returned"));
    }

    #[test]
    fn truncation_error_names_alternate_screen_and_history_limit() {
        let task = TaskId("task-alt-screen".to_string());
        let content = format!(
            "{}\nreply\n{}\n",
            prompt_end_marker(&task),
            completion_token(TEST_SENTINEL, &task)
        );
        let fake = FakeTmux::scripted(&[&content], &["10,5|0|2000|1|opencode"]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("alternate-screen on"), "{message}");
        assert!(message.contains("history-limit 2000"), "{message}");
    }

    #[test]
    fn truncation_when_boundary_is_missing_is_not_success() {
        let task = TaskId("task-no-boundary".to_string());
        let content = format!("reply\n{}\n", completion_token(TEST_SENTINEL, &task));
        let fake = FakeTmux::scripted(&[&content], &[&meta("codex")]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        assert!(matches!(error, Error::OutputTruncated { .. }), "{error}");
    }

    #[test]
    fn wait_captures_long_output_with_scrollback() {
        let task = TaskId("task-long-output".to_string());
        let report: String = (1..=150)
            .map(|i| format!("Line {i} of long report\n"))
            .collect();
        let content = completed_capture(&task, report.trim_end(), TEST_SENTINEL);
        let fake = FakeTmux::scripted(&[&content], &[&meta("bash")]);
        let response = wait_with_fake(&fake, fast_config(), &task).unwrap();
        assert_eq!(response.report.lines().count(), 150);
        assert!(fake.calls().contains("capture-pane -p -J -S - -t engineer"));
    }

    // ---- completion identity (M-03) ---------------------------------------------------

    #[test]
    fn evaluate_accepts_completion_bound_to_current_task() {
        let task = TaskId("task-current-1".to_string());
        let content = completed_capture(&task, "done", TEST_SENTINEL);
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Complete {
                report: "done".to_string()
            }
        );
    }

    // F-01: the completion token must be a complete line and the final line of the reply.

    #[test]
    fn completion_token_on_final_line_is_accepted() {
        let task = TaskId("task-final-1".to_string());
        // Trailing newlines, blank lines, and whitespace-padded lines are terminal formatting.
        let content = capture_with_tail(
            &task,
            "report line 1\nreport line 2\n:::TASK_COMPLETE::: task-final-1\n\n   \n        \n",
        );
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Complete {
                report: "report line 1\nreport line 2".to_string()
            }
        );
    }

    #[test]
    fn completion_token_followed_by_crlf_and_padding_is_accepted() {
        let task = TaskId("task-crlf-1".to_string());
        let content = capture_with_tail(
            &task,
            "report\r\n  :::TASK_COMPLETE::: task-crlf-1  \r\n\r\n        \r\n",
        );
        assert!(
            matches!(
                evaluate_capture(&content, &task, TEST_SENTINEL),
                Observation::Complete { .. }
            ),
            "CRLF line endings and trailing padding must not reject a final token"
        );
    }

    #[test]
    fn completion_token_in_middle_of_response_is_not_accepted() {
        let task = TaskId("task-middle-1".to_string());
        let content = capture_with_tail(
            &task,
            "partial report\n:::TASK_COMPLETE::: task-middle-1\ncontinued analysis\nmore output\n",
        );
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn completion_token_followed_by_one_non_empty_line_is_not_accepted() {
        let task = TaskId("task-mid-2".to_string());
        let content = capture_with_tail(
            &task,
            "partial\n:::TASK_COMPLETE::: task-mid-2\nlate line\n",
        );
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn final_completion_token_for_another_task_is_not_accepted() {
        let task = TaskId("task-mine-1".to_string());
        let content = capture_with_tail(&task, "report\n:::TASK_COMPLETE::: task-other-2\n");
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn missing_or_incomplete_sentinel_is_pending_or_truncated() {
        let task = TaskId("task-incomplete-1".to_string());

        // No token at all: still pending.
        assert_eq!(
            evaluate_capture(
                &capture_with_tail(&task, "still working\n"),
                &task,
                TEST_SENTINEL
            ),
            Observation::Pending
        );
        // A token naming only a prefix of the task id is not this task's token.
        assert_eq!(
            evaluate_capture(
                &capture_with_tail(&task, ":::TASK_COMPLETE::: task-incomplete\n"),
                &task,
                TEST_SENTINEL
            ),
            Observation::Pending
        );
        // Token retained but the prompt boundary gone: the existing truncation behaviour.
        let truncated = format!("reply\n:::TASK_COMPLETE::: {}\n", task.0);
        assert!(matches!(
            evaluate_capture(&truncated, &task, TEST_SENTINEL),
            Observation::Truncated { .. }
        ));
    }

    #[test]
    fn existing_valid_completion_behavior_remains_unchanged() {
        let task = TaskId("task-existing-1".to_string());
        let content = completed_capture(&task, "existing reply", TEST_SENTINEL);
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Complete {
                report: "existing reply".to_string()
            }
        );
    }

    #[test]
    fn token_with_other_text_on_its_line_is_not_a_complete_line() {
        let task = TaskId("task-inline-1".to_string());
        for tail in [
            "see :::TASK_COMPLETE::: task-inline-1\n",
            ":::TASK_COMPLETE::: task-inline-1 extra\n",
        ] {
            assert_eq!(
                evaluate_capture(&capture_with_tail(&task, tail), &task, TEST_SENTINEL),
                Observation::Pending,
                "{tail:?}"
            );
        }
    }

    #[test]
    fn last_token_occurrence_decides() {
        let task = TaskId("task-twice-1".to_string());
        let content = capture_with_tail(
            &task,
            ":::TASK_COMPLETE::: task-twice-1\ncontinued analysis\n:::TASK_COMPLETE::: task-twice-1\n",
        );
        assert!(matches!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Complete { .. }
        ));
    }

    // A4-01: the token must end the reply, not the whole pane capture. The chrome fixtures are
    // verbatim tails of Deliverables/evidence/e2e/pane_history_codex.txt and
    // pane_history_opencode.txt, starting after the token line.

    const CODEX_PANE_CHROME: &str = r#"
  Worked for <1s • 3:48 PM

────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
› Ask Codex to do anything
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  GPT-6.2-Sol default · /tmp · TASK_START:task-270220-0-c61b97e995f23ecf LONG-REPLY: produ…
  ← for agents · ? for shortcuts                                                               ⚠ 1 warning · f2 to view
"#;
    const OPENCODE_PANE_CHROME: &str = r#"
     Build · GPT-6.1 Terra · 41ms · 100.0 tok/s · 11ms ttft

  ┃
  ┃
  ┃
  ┃  Build · GPT-6.1 Terra OpenAI
  ╹▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
  /tmp                                                                                 2 (0%) · $0.00  ctrl+p commands

"#;

    fn capture_with_chrome(task: &TaskId, reply: &str, chrome: &str) -> String {
        format!(
            "{}\nprompt line\n{}\n{}\n{}{}",
            start_marker(task),
            prompt_end_marker(task),
            reply,
            completion_token(TEST_SENTINEL, task),
            chrome
        )
    }

    #[test]
    fn codex_pane_history_fixture_accepts_completed_reply() {
        let task = TaskId("task-fixture-codex-1".to_string());
        let reply = "report line 1\nreport line 2";
        let content = capture_with_chrome(&task, reply, CODEX_PANE_CHROME);
        match evaluate_capture(&content, &task, TEST_SENTINEL) {
            Observation::Complete { report } => assert_eq!(report, reply),
            other => panic!("expected completion, got {other:?}"),
        }
    }

    #[test]
    fn opencode_pane_history_fixture_accepts_completed_reply() {
        let task = TaskId("task-fixture-opencode-1".to_string());
        let reply = "report line 1\nreport line 2";
        let content = capture_with_chrome(&task, reply, OPENCODE_PANE_CHROME);
        match evaluate_capture(&content, &task, TEST_SENTINEL) {
            Observation::Complete { report } => assert_eq!(report, reply),
            other => panic!("expected completion, got {other:?}"),
        }
    }

    #[test]
    fn report_extracted_from_fixture_excludes_tui_chrome() {
        let task = TaskId("task-fixture-report-1".to_string());
        let content = capture_with_chrome(&task, "only the reply", CODEX_PANE_CHROME);
        let Observation::Complete { report } = evaluate_capture(&content, &task, TEST_SENTINEL)
        else {
            panic!("expected completion");
        };
        assert_eq!(report, "only the reply");
        for chrome in ["Ask Codex to do anything", "GPT-6.2-Sol default"] {
            assert!(
                !report.contains(chrome),
                "report contains chrome {chrome:?}"
            );
        }
    }

    #[test]
    fn reply_content_after_token_before_chrome_is_rejected() {
        let task = TaskId("task-fixture-more-1".to_string());
        let content = format!(
            "{}\nprompt line\n{}\nreply\n{}\nmore reply text\n{}",
            start_marker(&task),
            prompt_end_marker(&task),
            completion_token(TEST_SENTINEL, &task),
            ""
        ) + CODEX_PANE_CHROME;
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn markdown_rule_after_token_does_not_open_the_chrome_block() {
        let task = TaskId("task-fixture-rule-1".to_string());
        let content = capture_with_tail(
            &task,
            &format!(
                "reply\n{}\n---\nstill the reply\n",
                completion_token(TEST_SENTINEL, &task)
            ),
        );
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn turn_summary_shape_requires_separator_and_duration() {
        assert!(is_turn_summary_line("Worked for <1s • 3:48 PM"));
        assert!(is_turn_summary_line(
            "Build · GPT-6.1 Terra · 41ms · 100.0 tok/s · 11ms ttft"
        ));
        assert!(!is_turn_summary_line("Worked for a while"));
        assert!(!is_turn_summary_line("continued analysis · no figure"));
        assert!(!is_turn_summary_line("report line 61"));
    }

    #[test]
    fn wait_does_not_complete_when_token_precedes_more_response_content() {
        let task = TaskId("task-wait-mid-1".to_string());
        let content = capture_with_tail(
            &task,
            "partial\n:::TASK_COMPLETE::: task-wait-mid-1\nmore output\n",
        );
        let fake = FakeTmux::scripted(&[&content], &[&meta("codex")]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        assert!(
            matches!(error, Error::CompletionSignalMissing { .. }),
            "{error}"
        );
    }

    #[test]
    fn stale_completion_from_previous_task_does_not_satisfy_new_task() {
        let old = TaskId("task-old-456".to_string());
        let new = TaskId("task-new-789".to_string());
        let content = format!(
            "{}{}\nnew prompt\n{}\n",
            completed_capture(&old, "old report", TEST_SENTINEL),
            start_marker(&new),
            prompt_end_marker(&new)
        );
        assert_eq!(
            evaluate_capture(&content, &new, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn mismatched_task_identifier_is_not_accepted() {
        let task = TaskId("task-expected-1".to_string());
        let other = TaskId("task-other-9".to_string());
        // Boundary belongs to the expected task, but the token names another task.
        let content = format!(
            "{}\nprompt\n{}\nreply\n{}\n",
            start_marker(&task),
            prompt_end_marker(&task),
            completion_token(TEST_SENTINEL, &other)
        );
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn task_id_prefix_does_not_match_longer_identifier() {
        let short = TaskId("task-1".to_string());
        let long = TaskId("task-12".to_string());
        let content = completed_capture(&long, "long reply", TEST_SENTINEL);
        assert_eq!(
            evaluate_capture(&content, &short, TEST_SENTINEL),
            Observation::Pending,
            "task-1 must not be satisfied by task-12"
        );
        let short_content = completed_capture(&short, "short reply", TEST_SENTINEL);
        assert_eq!(
            evaluate_capture(&short_content, &long, TEST_SENTINEL),
            Observation::Pending,
            "task-12 must not be satisfied by task-1"
        );
    }

    #[test]
    fn completion_token_echoed_in_prompt_does_not_complete_task() {
        let task = TaskId("task-echo-1".to_string());
        // The submission echo contains the literal token before the boundary.
        let content = format!(
            "{}\nplease finish with {}\n{}\n",
            start_marker(&task),
            completion_token(TEST_SENTINEL, &task),
            prompt_end_marker(&task)
        );
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn lead_completion_echoed_to_auditor_does_not_complete_auditor() {
        let lead = TaskId("task-lead-1".to_string());
        let auditor = TaskId("task-auditor-2".to_string());
        // The auditor prompt embeds the lead's full capture, including the lead's token.
        let content = format!(
            "{}\n{}\n{}\n",
            start_marker(&auditor),
            completed_capture(&lead, "lead reply", TEST_SENTINEL),
            prompt_end_marker(&auditor)
        );
        assert_eq!(
            evaluate_capture(&content, &auditor, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn custom_sentinel_is_bound_to_task_and_default_is_ignored() {
        let task = TaskId("task-sentinel-1".to_string());
        let content = completed_capture(&task, "custom done", "CUSTOM_DONE");
        assert!(matches!(
            evaluate_capture(&content, &task, "CUSTOM_DONE"),
            Observation::Complete { .. }
        ));
        assert_eq!(
            evaluate_capture(&content, &task, TEST_SENTINEL),
            Observation::Pending
        );
    }

    #[test]
    fn wait_rejects_stale_sentinel_from_previous_task() {
        let old = TaskId("task-old-456".to_string());
        let new = TaskId("task-new-789".to_string());
        let content = format!(
            "{}{}\nnew work\n",
            completed_capture(&old, "old report", TEST_SENTINEL),
            start_marker(&new)
        );
        let fake = FakeTmux::scripted(&[&content], &[&meta("bash")]);
        let error = wait_with_fake(&fake, fast_config(), &new).unwrap_err();
        assert!(matches!(error, Error::CompletionSignalMissing { .. }));
        assert!(error.to_string().contains("completion sentinel"));
    }

    #[test]
    fn wait_rejects_mismatched_task_id_in_sentinel() {
        let task = TaskId("completely-different-task-999".to_string());
        let other = TaskId("task-test-123".to_string());
        let content = completed_capture(&other, "report", TEST_SENTINEL);
        let fake = FakeTmux::scripted(&[&content], &[&meta("bash")]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        assert!(matches!(error, Error::CompletionSignalMissing { .. }));
    }

    #[test]
    fn wait_detects_completion_sentinel() {
        let task = TaskId("task-test-123".to_string());
        let content = completed_capture(&task, "report content", TEST_SENTINEL);
        let fake = FakeTmux::scripted(&[&content], &[&meta("bash")]);
        let response = wait_with_fake(&fake, fast_config(), &task).unwrap();
        assert_eq!(response.report, "report content");
        assert_eq!(response.task_id, task);
        assert_eq!(response.capture.history_limit, 2000);
        assert!(!response.capture.alternate_screen);
    }

    #[test]
    fn wait_detects_missing_sentinel_on_stable_idle() {
        let task = TaskId::new();
        let fake = FakeTmux::scripted(&["stable screen$"], &[&meta("bash")]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        assert!(matches!(error, Error::CompletionSignalMissing { .. }));
    }

    #[test]
    fn wait_reports_truncation_when_start_marker_scrolls_out_during_wait() {
        let task = TaskId("task-scrolled-1".to_string());
        let visible = format!(
            "{}\nprompt\n{}\n",
            start_marker(&task),
            prompt_end_marker(&task)
        );
        let scrolled = "report line 1\nreport line 2\n";
        let fake = FakeTmux::scripted(&[visible.as_str(), scrolled], &[&meta("codex")]);
        let error = wait_with_fake(&fake, fast_config(), &task).unwrap_err();
        assert!(matches!(error, Error::OutputTruncated { .. }), "{error}");
        assert!(error.to_string().contains("scrolled out"), "{error}");
    }

    #[test]
    fn wait_without_any_start_marker_still_reports_missing_signal() {
        let fake = FakeTmux::scripted(&["unrelated output"], &[&meta("codex")]);
        let error = wait_with_fake(&fake, fast_config(), &TaskId::new()).unwrap_err();
        assert!(
            matches!(error, Error::CompletionSignalMissing { .. }),
            "{error}"
        );
    }

    #[test]
    fn wait_requires_sentinel_for_stable_shell() {
        let fake = FakeTmux::scripted(&["stable screen$"], &[&meta("bash")]);
        let mut clock = FakeClock::new();
        let task = TaskId::new();

        let error = wait_until_idle_with_clock(
            &fake.tmux(),
            "engineer",
            fast_config(),
            TEST_SENTINEL,
            &task,
            &mut clock,
        )
        .unwrap_err();

        assert!(matches!(error, Error::CompletionSignalMissing { .. }));
        assert_eq!(clock.now(), Duration::from_millis(30));
        // One capture before the loop, then one per iteration (three iterations here).
        assert_eq!(fake.calls().matches("capture-pane").count(), 4);
    }

    #[test]
    fn wait_times_out_when_screen_keeps_changing() {
        let captures: Vec<String> = (1..=30).map(|i| format!("screen {i}")).collect();
        let capture_refs: Vec<&str> = captures.iter().map(String::as_str).collect();
        let fake = FakeTmux::scripted(&capture_refs, &[&meta("bash")]);
        let config = WaitConfig {
            poll_interval: Duration::from_millis(10),
            stable_for: Duration::from_millis(30),
            timeout: Duration::from_millis(55),
            subprocess_timeout: Duration::from_millis(54),
        };
        let mut clock = FakeClock::new();
        let task = TaskId::new();

        let error = wait_until_idle_with_clock(
            &fake.tmux(),
            "engineer",
            config,
            TEST_SENTINEL,
            &task,
            &mut clock,
        )
        .unwrap_err();

        assert!(matches!(error, Error::CompletionSignalMissing { .. }));
        assert!(error.to_string().contains("completion sentinel"));
        assert_eq!(clock.now(), Duration::from_millis(55));
    }

    #[test]
    fn wait_poll_interval_controls_capture_cadence() {
        let captures_for = |poll_ms: u64| {
            let fake = FakeTmux::scripted(&["stable"], &[&meta("bash")]);
            let config = WaitConfig {
                poll_interval: Duration::from_millis(poll_ms),
                stable_for: Duration::from_millis(100),
                timeout: Duration::from_secs(1),
                subprocess_timeout: Duration::from_millis(900),
            };
            let result = wait_with_fake(&fake, config, &TaskId::new());
            assert!(matches!(result, Err(Error::CompletionSignalMissing { .. })));
            fake.calls().matches("capture-pane").count()
        };
        let slow = captures_for(20);
        let fast = captures_for(5);
        assert!(
            fast > slow * 2,
            "5 ms polling must capture far more often than 20 ms (fast={fast}, slow={slow})"
        );
    }

    #[test]
    fn wait_propagates_capture_errors() {
        let fake = FakeTmux::scripted(&["unused"], &[&meta("bash")]);
        fs::write(fake.dir.join("capture-error"), "").unwrap();
        let mut clock = FakeClock::new();
        let error = wait_until_idle_with_clock(
            &fake.tmux(),
            "engineer",
            WaitConfig::default(),
            TEST_SENTINEL,
            &TaskId::new(),
            &mut clock,
        )
        .unwrap_err();

        assert!(matches!(error, Error::Command { .. }));
        assert!(error.to_string().contains("session died"));
    }

    #[test]
    fn wait_validates_session_before_polling() {
        let fake = FakeTmux::new(SCRIPT_SESSION_MISSING);
        let mut clock = FakeClock::new();

        let error = wait_until_idle_with_clock(
            &fake.tmux(),
            "engineer",
            WaitConfig::default(),
            TEST_SENTINEL,
            &TaskId::new(),
            &mut clock,
        )
        .unwrap_err();

        assert!(matches!(error, Error::SessionMissing { .. }));
        assert!(
            !fake.calls().contains("capture-pane"),
            "capture-pane must not run: {}",
            fake.calls()
        );
    }

    #[test]
    fn wait_detects_agent_terminated() {
        let fake = FakeTmux::scripted(&["session ended"], &[&meta("opencode"), &meta("bash")]);
        let error = wait_with_fake(&fake, fast_config(), &TaskId::new()).unwrap_err();
        assert!(matches!(error, Error::AgentTerminated { .. }), "{error}");
    }

    #[test]
    fn wait_times_out_on_subprocess_running() {
        let fake = FakeTmux::scripted(&["editing file"], &[&meta("codex"), &meta("vim")]);
        let config = WaitConfig {
            poll_interval: Duration::from_millis(10),
            stable_for: Duration::from_millis(30),
            timeout: Duration::from_secs(10),
            subprocess_timeout: Duration::from_millis(50),
        };
        let error = wait_with_fake(&fake, config, &TaskId::new()).unwrap_err();
        assert!(matches!(error, Error::SubprocessTimeout { .. }), "{error}");
    }

    /// The agent is the foreground process of its own pane. Its command must not be treated
    /// as a subprocess, or a long agent run would fail at the subprocess deadline.
    #[test]
    fn agent_command_is_not_treated_as_subprocess() {
        let fake = FakeTmux::scripted(&["thinking"], &[&meta("codex")]);
        let config = WaitConfig {
            poll_interval: Duration::from_millis(10),
            stable_for: Duration::from_millis(100),
            timeout: Duration::from_secs(1),
            subprocess_timeout: Duration::from_millis(20),
        };
        let error = wait_with_fake(&fake, config, &TaskId::new()).unwrap_err();
        assert!(
            matches!(error, Error::CompletionSignalMissing { .. }),
            "agent must be governed by stability, not the subprocess deadline: {error}"
        );
    }

    #[test]
    fn run_single_role_returns_error_on_missing_sentinel() {
        let fake = FakeTmux::scripted(&["ready$"], &[&meta("bash")]);
        let config = OrchestrationConfig {
            wait_config: fast_config(),
            sentinel: TEST_SENTINEL.to_string(),
            task_id: TaskId::new(),
        };

        let result = run_single_role_with(&fake.tmux(), "lead", "test prompt", &config);
        assert!(matches!(result, Err(Error::CompletionSignalMissing { .. })));
    }

    #[test]
    fn run_orchestration_cycle_requires_verified_lead() {
        let fake = FakeTmux::scripted(&["ready$"], &[&meta("bash")]);
        let config = OrchestrationConfig {
            wait_config: fast_config(),
            sentinel: TEST_SENTINEL.to_string(),
            task_id: TaskId::new(),
        };

        let result = run_orchestration_cycle_with(
            &fake.tmux(),
            "lead prompt",
            "auditor: {LEAD_REPORT}",
            config,
        );
        assert!(matches!(result, Err(Error::CompletionSignalMissing { .. })));
        assert!(
            !fake.calls().contains("auditor"),
            "the auditor must not be prompted without a verified lead reply"
        );
    }

    // ---- prompt delivery (M-05) -------------------------------------------------------

    #[test]
    fn submission_wraps_prompt_between_start_and_end_markers() {
        let task = TaskId("task-wrap-1".to_string());
        let submission = build_submission("line 1\nline 2\n", &task, TEST_SENTINEL);
        let lines: Vec<&str> = submission.lines().collect();
        assert_eq!(lines.first(), Some(&"TASK_START:task-wrap-1"));
        assert_eq!(lines.last(), Some(&"TASK_PROMPT_END:task-wrap-1"));
        assert!(submission.contains("\nline 1\nline 2\n"));
    }

    #[test]
    fn submission_never_contains_the_completion_token() {
        let task = TaskId("task-footer-1".to_string());
        let submission = build_submission("hello", &task, TEST_SENTINEL);
        assert!(
            find_token(&submission, &completion_token(TEST_SENTINEL, &task), 0).is_none(),
            "the echoed footer must not carry the literal completion token"
        );
    }

    #[test]
    fn prompt_multiline_delivery_preserves_structure() {
        let fake = FakeTmux::scripted(&["ready"], &[&meta("bash")]);
        let task = TaskId::new();
        let prompt = "line 1\nline 2\nline 3";

        send_prompt(&fake.tmux(), "engineer", prompt, &task, TEST_SENTINEL).unwrap();

        let delivered = String::from_utf8(fake.pasted()).unwrap();
        assert_eq!(delivered, build_submission(prompt, &task, TEST_SENTINEL));
        assert!(delivered.contains("\nline 1\nline 2\nline 3\n"));
    }

    #[test]
    fn send_prompt_sends_one_bracketed_paste_then_one_enter() {
        let fake = FakeTmux::scripted(&["ready"], &[&meta("bash")]);
        let task = TaskId::new();

        send_prompt(
            &fake.tmux(),
            "engineer",
            "first line\nsecond line\n",
            &task,
            TEST_SENTINEL,
        )
        .unwrap();

        let calls = fake.calls();
        assert!(calls.contains("send-keys -t engineer C-u"), "{calls}");
        assert!(
            calls.contains(&format!(
                "paste-buffer -p -r -d -b tmux-orchestrator-{} -t engineer",
                task.0
            )),
            "{calls}"
        );
        assert_eq!(
            calls.matches("send-keys -t engineer Enter").count(),
            1,
            "exactly one submit key: {calls}"
        );
        assert!(
            !calls.contains("send-keys -t engineer -l"),
            "text must not be typed key by key: {calls}"
        );
    }

    #[test]
    fn send_prompt_detects_duplicate_task() {
        let task = TaskId("task-test-123".to_string());
        let fake = FakeTmux::scripted(&["TASK_START:task-test-123"], &[&meta("bash")]);

        let error =
            send_prompt(&fake.tmux(), "engineer", "hello", &task, TEST_SENTINEL).unwrap_err();
        assert!(matches!(error, Error::DuplicateSubmissionDetected { .. }));
        assert!(fake.pasted().is_empty(), "nothing may be pasted");
    }

    #[test]
    fn send_prompt_refuses_prompt_containing_task_markers() {
        let task = TaskId("task-ambiguous-1".to_string());
        let fake = FakeTmux::scripted(&["ready"], &[&meta("bash")]);
        let prompt = format!("please end with {}", completion_token(TEST_SENTINEL, &task));

        let error =
            send_prompt(&fake.tmux(), "engineer", &prompt, &task, TEST_SENTINEL).unwrap_err();
        assert!(matches!(error, Error::PromptContainsTaskMarker { .. }));
        assert!(fake.pasted().is_empty());
    }

    #[test]
    fn send_prompt_refuses_missing_session() {
        let fake = FakeTmux::new(SCRIPT_SESSION_MISSING);
        let task = TaskId::new();
        let error =
            send_prompt(&fake.tmux(), "engineer", "hello", &task, TEST_SENTINEL).unwrap_err();
        assert!(matches!(error, Error::SessionMissing { .. }));
        assert!(
            !fake.calls().contains("send-keys"),
            "send-keys must not run: {}",
            fake.calls()
        );
    }

    #[test]
    fn send_prompt_empty_text_is_still_delimited() {
        let fake = FakeTmux::scripted(&["ready"], &[&meta("bash")]);
        let task = TaskId::new();

        send_prompt(&fake.tmux(), "engineer", "", &task, TEST_SENTINEL).unwrap();

        let delivered = String::from_utf8(fake.pasted()).unwrap();
        assert!(delivered.starts_with(&start_marker(&task)));
        assert!(delivered.ends_with(&prompt_end_marker(&task)));
    }

    // ---- real tmux on private sockets -------------------------------------------------

    static NEXT_PRIVATE_SERVER: AtomicU64 = AtomicU64::new(0);

    fn tmux_installed() -> bool {
        Command::new("tmux")
            .arg("-V")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    /// A tmux server on its own socket, torn down on drop. It never uses the default socket.
    struct PrivateTmux {
        socket: PathBuf,
        session: String,
    }

    impl PrivateTmux {
        /// Returns `None` (after printing a notice) when tmux is not installed.
        fn start(history_limit: Option<u32>, pane_command: &str) -> Option<Self> {
            if !tmux_installed() {
                eprintln!("skipping real tmux test: tmux is not installed");
                return None;
            }
            let id = NEXT_PRIVATE_SERVER.fetch_add(1, Ordering::SeqCst);
            let socket =
                env::temp_dir().join(format!("tmux-orch-test-{}-{id}.sock", std::process::id()));
            let _ = fs::remove_file(&socket);
            let session = format!("orch{id}");

            let mut command = Command::new("tmux");
            command
                .arg("-S")
                .arg(&socket)
                .args(["-f", "/dev/null", "start-server"]);
            if let Some(limit) = history_limit {
                command.args([";", "set-option", "-g", "history-limit", &limit.to_string()]);
            }
            command.args([
                ";",
                "new-session",
                "-d",
                "-s",
                session.as_str(),
                "-x",
                "120",
                "-y",
                "40",
                pane_command,
            ]);
            let status = command.status().expect("run tmux");
            assert!(status.success(), "failed to start private tmux server");
            Some(Self { socket, session })
        }

        fn tmux(&self) -> Tmux {
            Tmux::with_command(
                "tmux",
                vec!["-S".to_string(), self.socket.to_string_lossy().into_owned()],
            )
        }

        fn wait_for_capture(&self, needle: &str) -> bool {
            let tmux = self.tmux();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if tmux
                    .capture(&self.session)
                    .is_ok_and(|content| content.contains(needle))
                {
                    return true;
                }
                thread::sleep(Duration::from_millis(20));
            }
            false
        }
    }

    /// A scratch directory for pane scripts and captured output, removed on drop.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new() -> Self {
            Self(fresh_dir())
        }

        /// Writes `body` to `name` and returns the pane command that runs it.
        fn script(&self, name: &str, body: &str) -> String {
            let path = self.0.join(name);
            fs::write(&path, body).expect("write pane script");
            format!("sh {}", path.display())
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Drop for PrivateTmux {
        fn drop(&mut self) {
            let _ = Command::new("tmux")
                .arg("-S")
                .arg(&self.socket)
                .arg("kill-server")
                .status();
            let _ = fs::remove_file(&self.socket);
        }
    }

    fn real_config(task_id: &TaskId) -> (WaitConfig, TaskId) {
        (
            WaitConfig {
                poll_interval: Duration::from_millis(50),
                stable_for: Duration::from_secs(5),
                timeout: Duration::from_secs(20),
                subprocess_timeout: Duration::from_secs(15),
            },
            task_id.clone(),
        )
    }

    /// M-01 with real tmux: `capture-pane` of more than a pipe buffer of history.
    #[test]
    fn real_tmux_capture_larger_than_pipe_capacity_is_complete() {
        let script = "i=1\nwhile [ $i -le 3000 ]; do printf '%0100d\\n' $i; i=$((i+1)); done\nprintf 'READY-MARKER\\n'\nsleep 60\n";
        let scratch = ScratchDir::new();
        let command = scratch.script("big.sh", script);
        let Some(server) = PrivateTmux::start(None, &command) else {
            return;
        };
        assert!(server.wait_for_capture("READY-MARKER"));

        let content = server.tmux().capture(&server.session).unwrap();
        assert!(
            content.len() > 64 * 1024,
            "capture must exceed one pipe buffer, got {} bytes",
            content.len()
        );
        assert!(content.contains("READY-MARKER"));
        assert!(content.contains(&format!("{:0>100}", 2999)));
    }

    /// M-04 with real tmux: output that exceeds the configured history limit must be reported
    /// as truncated, never returned as a complete response.
    #[test]
    fn real_tmux_output_beyond_history_limit_is_reported_not_returned() {
        let task = TaskId("task-real-history-1".to_string());
        let script = format!(
            "printf '%s\\n' '{start}'\nprintf '%s\\n' '{end}'\ni=1\nwhile [ $i -le 600 ]; do echo \"report line $i\"; i=$((i+1)); done\nprintf '%s\\n' '{token}'\nsleep 60\n",
            start = start_marker(&task),
            end = prompt_end_marker(&task),
            token = completion_token(TEST_SENTINEL, &task),
        );
        let scratch = ScratchDir::new();
        let command = scratch.script("history.sh", &script);
        let Some(server) = PrivateTmux::start(Some(100), &command) else {
            return;
        };
        assert!(server.wait_for_capture(&completion_token(TEST_SENTINEL, &task)));

        let (wait, task) = real_config(&task);
        let error = wait_until_idle(&server.tmux(), &server.session, wait, TEST_SENTINEL, &task)
            .unwrap_err();
        assert!(matches!(error, Error::OutputTruncated { .. }), "{error}");
        assert!(error.to_string().contains("history-limit 100"), "{error}");
    }

    /// M-04 positive control with real tmux: a long reply inside the history limit is complete.
    #[test]
    fn real_tmux_reply_within_history_limit_is_complete() {
        let task = TaskId("task-real-complete-1".to_string());
        let script = format!(
            "printf '%s\\n' '{start}'\nprintf '%s\\n' '{end}'\ni=1\nwhile [ $i -le 1500 ]; do echo \"report line $i\"; i=$((i+1)); done\nprintf '%s\\n' '{token}'\nsleep 60\n",
            start = start_marker(&task),
            end = prompt_end_marker(&task),
            token = completion_token(TEST_SENTINEL, &task),
        );
        let scratch = ScratchDir::new();
        let command = scratch.script("complete.sh", &script);
        let Some(server) = PrivateTmux::start(None, &command) else {
            return;
        };
        assert!(server.wait_for_capture(&completion_token(TEST_SENTINEL, &task)));

        let (wait, task) = real_config(&task);
        let response = wait_until_idle(&server.tmux(), &server.session, wait, TEST_SENTINEL, &task)
            .expect("reply within the history limit must complete");
        let expected: Vec<String> = (1..=1500).map(|i| format!("report line {i}")).collect();
        assert_eq!(response.report, expected.join("\n"));
        assert_eq!(response.capture.history_limit, 2000);
    }

    /// M-05 with real tmux: the submission arrives as one bracketed paste framed by the
    /// terminal's paste markers, followed by the single Enter.
    #[test]
    fn real_tmux_bracketed_paste_delivers_one_intact_submission() {
        real_paste_delivery(true);
    }

    /// Fallback path with real tmux: an application without bracketed paste receives LF
    /// characters unchanged (no CR conversion), then the single Enter.
    #[test]
    fn real_tmux_plain_paste_keeps_line_feeds_and_single_enter() {
        real_paste_delivery(false);
    }

    fn real_paste_delivery(bracketed: bool) {
        let scratch = ScratchDir::new();
        let out_path = scratch.0.join("received.bin");
        let mode_line = if bracketed {
            "printf '\\033[?2004h'\n"
        } else {
            ""
        };
        let script = format!(
            "{mode_line}stty raw -echo\nprintf 'READY-MARKER'\ndd bs=1 count=RECEIVE_COUNT of={out} 2>/dev/null\nsleep 60\n",
            out = out_path.display()
        );
        let task = TaskId::new();
        let submission = build_submission("alpha\nbeta", &task, TEST_SENTINEL);
        let (paste_head, paste_tail) = if bracketed {
            ("\x1b[200~", "\x1b[201~")
        } else {
            ("", "")
        };
        let expected = format!("\x15{paste_head}{submission}{paste_tail}\r");
        let script = script.replace("RECEIVE_COUNT", &expected.len().to_string());
        let command = scratch.script("receive.sh", &script);
        let Some(server) = PrivateTmux::start(None, &command) else {
            return;
        };
        assert!(server.wait_for_capture("READY-MARKER"));

        send_prompt(
            &server.tmux(),
            &server.session,
            "alpha\nbeta",
            &task,
            TEST_SENTINEL,
        )
        .expect("delivery to a real pane");

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline
            && fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0) < expected.len() as u64
        {
            thread::sleep(Duration::from_millis(20));
        }
        let received = fs::read(&out_path).unwrap_or_default();
        assert_eq!(
            String::from_utf8_lossy(&received),
            expected,
            "bracketed={bracketed}"
        );
    }
}
