use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

const MAX_PIPE_BYTES: usize = 4 * 1024 * 1024;
const MAX_OUTPUT_CHARS: usize = 30_000;
const SIGKILL_GRACE_MS: u64 = 500;

/// Outcome returned by executing a workspace shell command.
#[derive(Debug)]
pub struct BashExecutionOutcome {
    pub is_error: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub rendered_text: String,
}

/// Resolve an optional relative subdirectory while strictly confining it inside `workspace_dir`.
pub fn resolve_safe_workspace_dir(
    workspace_dir: &Path,
    subdir: Option<&str>,
) -> Result<PathBuf, String> {
    let Some(raw_subdir) = subdir.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(workspace_dir.to_path_buf());
    };

    // Normalize lexical components first so `../` cannot escape even if target does not exist.
    let candidate = if Path::new(raw_subdir).is_absolute() {
        PathBuf::from(raw_subdir)
    } else {
        workspace_dir.join(raw_subdir)
    };
    let normalized = normalize_lexical_path(&candidate);
    let canonical_root =
        std::fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());

    if !normalized.starts_with(&canonical_root) {
        return Err("subdir must stay inside WORKSPACE_DIR".to_string());
    }

    // Re-check canonicalized path when it exists to block symlink escapes out of workspace.
    if let Ok(real_target) = std::fs::canonicalize(&normalized) {
        if !real_target.starts_with(&canonical_root) {
            return Err("subdir must stay inside WORKSPACE_DIR".to_string());
        }
        return Ok(real_target);
    }

    Ok(normalized)
}

/// Execute `bash -c <command>` inside its own process group so timeouts terminate grandchildren too.
pub async fn execute_workspace_bash(
    command_text: &str,
    working_dir: &Path,
    timeout_ms: u64,
) -> BashExecutionOutcome {
    let mut child_cmd = Command::new("bash");
    child_cmd
        .arg("-c")
        .arg(command_text)
        .current_dir(working_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Put the shell in its own session/process group so we can signal `-pgid` on timeout.
    unsafe {
        child_cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child_proc = match child_cmd.spawn() {
        Ok(proc_handle) => proc_handle,
        Err(spawn_err) => {
            return BashExecutionOutcome {
                is_error: true,
                exit_code: None,
                timed_out: false,
                rendered_text: format!("Failed to spawn bash: {spawn_err}"),
            };
        }
    };

    let child_pid = child_proc.id().map(|pid| pid as i32);
    let stdout_pipe = child_proc.stdout.take();
    let stderr_pipe = child_proc.stderr.take();

    // Drain stdout and stderr concurrently with a hard byte cap to avoid pipe deadlock or OOM.
    let stdout_task = tokio::spawn(async move { read_bounded_pipe(stdout_pipe, MAX_PIPE_BYTES).await });
    let stderr_task = tokio::spawn(async move { read_bounded_pipe(stderr_pipe, MAX_PIPE_BYTES).await });

    let timeout_duration = Duration::from_millis(timeout_ms);
    let wait_outcome = tokio::time::timeout(timeout_duration, child_proc.wait()).await;

    let (timed_out, exit_status) = match wait_outcome {
        Ok(Ok(status)) => (false, Some(status)),
        Ok(Err(_)) => (false, None),
        Err(_) => {
            // Escalate SIGTERM -> SIGKILL across the entire process group so grandchildren release pipes.
            if let Some(pgid) = child_pid {
                terminate_process_group(pgid).await;
            }
            let _ = child_proc.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(300), child_proc.wait()).await;
            (true, None)
        }
    };

    // Guard pipe joins with a brief timeout in case a detached daemon somehow kept an fd open.
    let stdout_text = tokio::time::timeout(Duration::from_millis(300), stdout_task)
        .await
        .ok()
        .and_then(|res| res.ok())
        .unwrap_or_default();
    let stderr_text = tokio::time::timeout(Duration::from_millis(300), stderr_task)
        .await
        .ok()
        .and_then(|res| res.ok())
        .unwrap_or_default();

    let exit_code = exit_status.and_then(|status| status.code());
    let succeeded = !timed_out && exit_status.is_some_and(|status| status.success());

    if succeeded {
        let mut sections = Vec::new();
        if !stdout_text.is_empty() {
            sections.push(format!("STDOUT:\n{stdout_text}"));
        }
        if !stderr_text.is_empty() {
            sections.push(format!("STDERR:\n{stderr_text}"));
        }
        let combined = if sections.is_empty() {
            "(no output)".to_string()
        } else {
            sections.join("\n\n")
        };
        return BashExecutionOutcome {
            is_error: false,
            exit_code,
            timed_out: false,
            rendered_text: truncate_output(&combined),
        };
    }

    let mut error_sections = Vec::new();
    if timed_out {
        error_sections.push(format!("Command timed out after {timeout_ms}ms."));
    }
    let code_label = exit_code
        .map(|code| code.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    error_sections.push(format!("Exit code: {code_label}"));
    if !stdout_text.is_empty() {
        error_sections.push(format!("STDOUT:\n{stdout_text}"));
    }
    if !stderr_text.is_empty() {
        error_sections.push(format!("STDERR:\n{stderr_text}"));
    }

    BashExecutionOutcome {
        is_error: true,
        exit_code,
        timed_out,
        rendered_text: truncate_output(&error_sections.join("\n\n")),
    }
}

async fn terminate_process_group(pgid: i32) {
    // Negative PID targets the entire process group created by `setsid()`.
    unsafe {
        libc::kill(-pgid, libc::SIGTERM);
    }
    tokio::time::sleep(Duration::from_millis(SIGKILL_GRACE_MS)).await;
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    max_bytes: usize,
) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut collected = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(bytes_read) => {
                if collected.len() < max_bytes {
                    let remaining = max_bytes - collected.len();
                    let keep = bytes_read.min(remaining);
                    collected.extend_from_slice(&chunk[..keep]);
                    if keep < bytes_read {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let mut text = String::from_utf8_lossy(&collected).into_owned();
    if truncated {
        text.push_str("\n...[pipe buffer truncated at 4 MiB]");
    }
    text
}

/// Truncate long tool output at UTF-8 char boundaries to stay within MCP response budgets.
pub fn truncate_output(text: &str) -> String {
    let char_count = text.chars().count();
    if char_count <= MAX_OUTPUT_CHARS {
        return text.to_string();
    }
    let kept: String = text.chars().take(MAX_OUTPUT_CHARS).collect();
    format!(
        "{kept}\n\n...[truncated {} chars]",
        char_count - MAX_OUTPUT_CHARS
    )
}

fn normalize_lexical_path(raw: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_traversal_outside_workspace() {
        let root = Path::new("/tmp");
        assert!(resolve_safe_workspace_dir(root, Some("../etc")).is_err());
        assert!(resolve_safe_workspace_dir(root, Some("/etc")).is_err());
        assert!(resolve_safe_workspace_dir(root, None).is_ok());
    }

    #[tokio::test]
    async fn timeout_kills_background_grandchild_group() {
        let outcome = execute_workspace_bash("sleep 30 & wait", Path::new("/tmp"), 250).await;
        assert!(outcome.is_error);
        assert!(outcome.timed_out);
    }
}
