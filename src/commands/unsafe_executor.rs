//! Unsafe command executor for raw command execution without restrictions

use super::{command_program, create_response, CommandResponse, UnsafeCommandRequest};
use crate::os_detection::get_os_info;
use anyhow::{Result, Context};
use log::{warn, error, debug};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::path::PathBuf;

/// Decode raw process output bytes to UTF-8.
///
/// Fast path: valid UTF-8 (all Linux output + PowerShell with UTF-8 output encoding)
/// is returned directly without allocation overhead from transcoding.
///
/// Windows fallback: `cmd.exe` and legacy Win32 console utilities emit OEM codepage
/// bytes (e.g. CP850 on Spanish Windows, CP437 on US Windows) or ANSI codepage
/// bytes (e.g. CP1252). Rather than mangling accented characters into U+FFFD (``)
/// via `String::from_utf8_lossy`, we decode via Win32 `MultiByteToWideChar`
/// trying `CP_OEMCP` -> `CP_ACP` -> permissive `CP_OEMCP` -> `from_utf8_lossy`.
fn decode_windows_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }

    #[cfg(target_os = "windows")]
    {
        const CP_ACP: u32 = 0;
        const CP_OEMCP: u32 = 1;
        const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

        if let Some(decoded) = decode_windows_codepage(bytes, CP_OEMCP, MB_ERR_INVALID_CHARS) {
            return decoded;
        }
        if let Some(decoded) = decode_windows_codepage(bytes, CP_ACP, MB_ERR_INVALID_CHARS) {
            return decoded;
        }
        if let Some(decoded) = decode_windows_codepage(bytes, CP_OEMCP, 0) {
            return decoded;
        }
    }

    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(target_os = "windows")]
fn decode_windows_codepage(bytes: &[u8], codepage: u32, flags: u32) -> Option<String> {
    use std::ffi::c_int;

    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: c_int,
            lp_wide_char_str: *mut u16,
            cch_wide_char: c_int,
        ) -> c_int;
    }

    let len = c_int::try_from(bytes.len()).ok()?;
    if len == 0 {
        return Some(String::new());
    }

    // SAFETY: `bytes` points to `len` readable bytes; passing null/0 queries required UTF-16 length.
    let needed = unsafe {
        MultiByteToWideChar(
            codepage,
            flags,
            bytes.as_ptr(),
            len,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return None;
    }

    let mut wide = vec![0u16; needed as usize];
    // SAFETY: `wide` has length `needed` matching the sizing query above.
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            flags,
            bytes.as_ptr(),
            len,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return None;
    }

    String::from_utf16(&wide[..written as usize]).ok()
}

/// Executor for unsafe, raw commands - NO RESTRICTIONS
pub struct UnsafeCommandExecutor {
    os_info: &'static crate::os_detection::OsInfo,
}

impl UnsafeCommandExecutor {
    /// Create a new unsafe command executor
    pub fn new() -> Self {
        Self {
            os_info: get_os_info(),
        }
    }
    
    /// Escape a string for use in shell single quotes
    /// Uses the standard shell escaping technique: replace ' with '\''
    fn escape_for_shell(s: &str) -> String {
        s.replace("'", "'\\''")
    }

    /// Format a redacted summary of a raw command for `warn!` audit logs
    /// (program name + byte length only; never logs full command arguments/secrets).
    pub(crate) fn redacted_command_summary(raw_command: &str) -> String {
        format!(
            "program={}, len={} bytes",
            command_program(raw_command),
            raw_command.len()
        )
    }

    /// Validate a `run_as` username: rejects leading `-` (prevents `su` option injection)
    /// and restricts characters to ASCII alphanumeric, `_`, and `-`.
    pub(crate) fn validate_run_as_username(user: &str) -> Result<(), String> {
        if user.starts_with('-') {
            return Err(format!(
                "Invalid username: {}. Username must not start with '-'.",
                user
            ));
        }
        if !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                "Invalid username: {}. Username can only contain ASCII alphanumeric characters, underscores, and hyphens.",
                user
            ));
        }
        Ok(())
    }

    /// Build the `su` command for Unix user switching with `--` argument separation
    /// before the username.
    pub(crate) fn build_su_command(
        shell_cmd: &str,
        shell_args: &[&str],
        raw_command: &str,
        user: &str,
    ) -> Command {
        let escaped_command = Self::escape_for_shell(raw_command);
        let full_cmd = format!(
            "{} {} '{}'",
            shell_cmd,
            shell_args.join(" "),
            escaped_command
        );
        let mut su_cmd = Command::new("su");
        su_cmd.arg("-c");
        su_cmd.arg(&full_cmd);
        su_cmd.arg("--");
        su_cmd.arg(user);
        su_cmd
    }

    /// Execute an unsafe command request
    /// WARNING: This executes raw commands without any validation or sanitization
    pub async fn execute(&self, request: UnsafeCommandRequest) -> Result<CommandResponse> {
        let start_time = Instant::now();

        warn!("⚠️ UNSAFE COMMAND EXECUTION STARTED");
        warn!("⚠️ Command ID: {}", request.id);
        warn!(
            "⚠️ Raw command: {}",
            Self::redacted_command_summary(&request.raw_command)
        );
        warn!("⚠️ Shell: {:?}", request.shell);
        warn!("⚠️ Working directory: {:?}", request.working_dir);
        warn!("⚠️ Run as user: {:?}", request.run_as);

        // Get shell command based on OS and request
        let (shell_cmd, shell_args) = self.os_info.get_shell_command(request.shell.as_deref());

        debug!("Using shell: {} with args: {:?}", shell_cmd, shell_args);

        // Build the command - with user switching if run_as is specified
        let mut cmd = if let Some(ref user) = request.run_as {
            // Check if we need to switch users (not root/system)
            if user != "root" && user != "system" && !user.is_empty() {
                warn!("⚠️ Running command as user: {}", user);

                if let Err(err_msg) = Self::validate_run_as_username(user) {
                    return Ok(create_response(
                        request.id,
                        false,
                        String::new(),
                        err_msg,
                        Some(1),
                        "unsafe",
                        start_time.elapsed(),
                        None,
                    ));
                }

                #[cfg(target_os = "windows")]
                {
                    return Ok(create_response(
                        request.id,
                        false,
                        String::new(),
                        format!(
                            "run_as user switching ('{}') is not supported on Windows",
                            user
                        ),
                        Some(1),
                        "unsafe",
                        start_time.elapsed(),
                        None,
                    ));
                }

                #[cfg(not(target_os = "windows"))]
                {
                    debug!("Constructed su command: su -c <redacted> -- {}", user);
                    Self::build_su_command(shell_cmd, &shell_args, &request.raw_command, user)
                }
            } else {
                // root/system - execute directly without su
                let mut c = Command::new(shell_cmd);
                for arg in shell_args {
                    c.arg(arg);
                }
                c.arg(&request.raw_command);
                c
            }
        } else {
            // No user specified - execute as service user (root)
            let mut c = Command::new(shell_cmd);
            for arg in shell_args {
                c.arg(arg);
            }
            c.arg(&request.raw_command);
            c
        };

        // Never leak the agent's HMAC shared secret to spawned commands.
        cmd.env_remove("INFINISERVICE_SHARED_SECRET");
        
        // Set working directory if specified
        if let Some(working_dir) = &request.working_dir {
            let path = PathBuf::from(working_dir);
            if path.exists() && path.is_dir() {
                cmd.current_dir(path);
                debug!("Set working directory to: {}", working_dir);
            } else {
                warn!("Working directory does not exist or is not a directory: {}", working_dir);
            }
        }
        
        // Set environment variables if specified
        if let Some(env_vars) = &request.env_vars {
            for (key, value) in env_vars {
                cmd.env(key, value);
                debug!("Set environment variable: {} (len={})", key, value.len());
            }
        }
        
        // Configure stdio
        cmd.stdin(Stdio::null())
           .stdout(Stdio::piped())
           .stderr(Stdio::piped());
        
        // Execute the command with timeout if specified
        let result = if let Some(timeout_secs) = request.timeout {
            self.execute_with_timeout(cmd, Duration::from_secs(timeout_secs as u64)).await
        } else {
            self.execute_without_timeout(cmd).await
        };
        
        // Build response
        match result {
            Ok((stdout, stderr, exit_code)) => {
                let success = exit_code == 0;
                
                if success {
                    warn!("⚠️ UNSAFE COMMAND COMPLETED SUCCESSFULLY");
                } else {
                    warn!("⚠️ UNSAFE COMMAND FAILED WITH EXIT CODE: {}", exit_code);
                }
                
                Ok(create_response(
                    request.id,
                    success,
                    stdout,
                    stderr,
                    Some(exit_code),
                    "unsafe",
                    start_time.elapsed(),
                    None,
                ))
            },
            Err(e) => {
                error!("⚠️ UNSAFE COMMAND EXECUTION ERROR: {}", e);
                
                Ok(create_response(
                    request.id,
                    false,
                    String::new(),
                    format!("Command execution failed: {}", e),
                    Some(1),
                    "unsafe",
                    start_time.elapsed(),
                    None,
                ))
            }
        }
    }
    
    /// Execute command without timeout
    async fn execute_without_timeout(&self, cmd: Command) -> Result<(String, String, i32)> {
        debug!("Executing command without timeout");

        let mut tokio_cmd = tokio::process::Command::from(cmd);
        tokio_cmd.kill_on_drop(true);
        let output = tokio_cmd
            .output()
            .await
            .context("Failed to execute command")?;
        
        let stdout = decode_windows_output(&output.stdout);
        let stderr = decode_windows_output(&output.stderr);
        let exit_code = output.status.code().unwrap_or(-1);
        
        debug!("Command completed with exit code: {}", exit_code);
        debug!("Stdout length: {} bytes", stdout.len());
        debug!("Stderr length: {} bytes", stderr.len());
        
        Ok((stdout, stderr, exit_code))
    }
    
    /// Execute command with timeout
    async fn execute_with_timeout(&self, mut cmd: Command, timeout: Duration) -> Result<(String, String, i32)> {
        debug!("Executing command with timeout: {:?}", timeout);
        
        // Configure the command to capture output
        cmd.stdout(Stdio::piped())
           .stderr(Stdio::piped())
           .stdin(Stdio::null());
        
        // Spawn the child process using tokio with kill_on_drop and process-group isolation
        let mut tokio_cmd = tokio::process::Command::from(cmd);
        tokio_cmd.kill_on_drop(true);
        #[cfg(unix)]
        {
            tokio_cmd.process_group(0);
        }
        let child = tokio_cmd
            .spawn()
            .context("Failed to spawn command")?;
        
        // Get the PID before moving child
        let pid = child.id().unwrap_or(0);
        
        // Use tokio for async timeout
        let result = tokio::time::timeout(timeout, async {
            let output = child.wait_with_output().await
                .context("Failed to wait for command")?;
            
            let stdout = decode_windows_output(&output.stdout);
            let stderr = decode_windows_output(&output.stderr);
            let exit_code = output.status.code().unwrap_or(-1);
            
            Ok::<_, anyhow::Error>((stdout, stderr, exit_code))
        }).await;
        
        match result {
            Ok(Ok((stdout, stderr, exit_code))) => {
                debug!("Command completed within timeout with exit code: {}", exit_code);
                Ok((stdout, stderr, exit_code))
            },
            Ok(Err(e)) => {
                error!("Command execution error: {}", e);
                Err(e)
            },
            Err(_) => {
                // Timeout occurred: `child` was dropped with `kill_on_drop(true)`.
                // Also terminate the entire process group / tree so grandchildren never leak.
                warn!("Command timed out after {:?}, terminating process group PID {}", timeout, pid);
                
                if pid > 0 {
                    #[cfg(unix)]
                    {
                        let pgid = -(pid as libc::pid_t);
                        unsafe {
                            libc::kill(pgid, libc::SIGTERM);
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        unsafe {
                            libc::kill(pgid, libc::SIGKILL);
                        }
                    }
                    
                    #[cfg(windows)]
                    {
                        // /T terminates the child process tree as well as the root PID
                        let _ = std::process::Command::new("taskkill")
                            .args(["/PID", &pid.to_string(), "/T", "/F"])
                            .output();
                    }
                }
                
                Err(anyhow::anyhow!("Command timed out after {:?}", timeout))
            }
        }
    }
}

/// Audit log for unsafe commands (can be extended to write to file)
#[allow(dead_code)]
pub fn audit_unsafe_command(request: &UnsafeCommandRequest) {
    warn!("===== UNSAFE COMMAND AUDIT LOG =====");
    warn!("Timestamp: {}", chrono::Utc::now().to_rfc3339());
    warn!("Command ID: {}", request.id);
    warn!(
        "Raw Command: {}",
        UnsafeCommandExecutor::redacted_command_summary(&request.raw_command)
    );
    warn!("Shell: {:?}", request.shell);
    warn!("Working Dir: {:?}", request.working_dir);
    warn!("Timeout: {:?} seconds", request.timeout);
    warn!("Environment Variables: {} variables set", request.env_vars.as_ref().map(|e| e.len()).unwrap_or(0));
    warn!("=====================================");
    
    // TODO: Write to audit log file if configured
    // This could be extended to write to a separate audit log file
    // with rotation and retention policies
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_decode_windows_output_preserves_utf8_accents() {
        let sample = "El término 'foo' no se reconoce como nombre de un cmdlet, función — línea: 1 Carácter: 1 (áéíóúñÁÉÍÓÚÑ)";
        assert_eq!(decode_windows_output(sample.as_bytes()), sample);
        assert_eq!(decode_windows_output(b""), "");
    }

    #[tokio::test]
    async fn test_unsafe_executor_creation() {
        let executor = UnsafeCommandExecutor::new();
        // Just verify it can be created
        assert!(executor.os_info.os_type != crate::os_detection::OsType::Unknown);
    }
    
    #[tokio::test]
    async fn test_unsafe_command_echo() {
        let executor = UnsafeCommandExecutor::new();
        
        let request = UnsafeCommandRequest {
            id: "test-echo".to_string(),
            raw_command: "echo 'Hello from unsafe command'".to_string(),
            shell: Some("sh".to_string()),
            timeout: Some(5),
            working_dir: None,
            env_vars: None,
            run_as: None,
        };
        
        let result = executor.execute(request).await;
        assert!(result.is_ok());
        
        let response = result.unwrap();
        assert!(response.success);
        assert!(response.stdout.contains("Hello from unsafe command"));
        assert_eq!(response.command_type, "unsafe");
    }
    
    #[tokio::test]
    async fn test_unsafe_command_with_env_vars() {
        let executor = UnsafeCommandExecutor::new();
        
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("TEST_VAR".to_string(), "test_value".to_string());
        
        #[cfg(unix)]
        let cmd = "echo $TEST_VAR";
        #[cfg(windows)]
        let cmd = "echo %TEST_VAR%";
        
        let request = UnsafeCommandRequest {
            id: "test-env".to_string(),
            raw_command: cmd.to_string(),
            shell: None,
            timeout: Some(5),
            working_dir: None,
            env_vars: Some(env_vars),
            run_as: None,
        };
        
        let result = executor.execute(request).await;
        assert!(result.is_ok());
        
        let response = result.unwrap();
        assert!(response.stdout.contains("test_value"));
    }
    
    #[tokio::test]
    async fn test_unsafe_command_timeout() {
        let executor = UnsafeCommandExecutor::new();
        
        // Use a command that definitely takes longer than timeout
        // Use a simple infinite loop that will definitely not complete
        #[cfg(unix)]
        let cmd = "while true; do sleep 0.1; done";
        #[cfg(windows)]
        let cmd = "ping -t 127.0.0.1"; // continuous ping on Windows
        
        let request = UnsafeCommandRequest {
            id: "test-timeout".to_string(),
            raw_command: cmd.to_string(),
            shell: Some("bash".to_string()), // Explicit shell
            timeout: Some(1), // 1 second timeout
            working_dir: None,
            env_vars: None,
            run_as: None,
        };
        
        let start = std::time::Instant::now();
        let result = executor.execute(request).await;
        let elapsed = start.elapsed();
        
        println!("Test result: {:?}", result);
        println!("Elapsed time: {:?}", elapsed);
        
        assert!(result.is_ok(), "Command execution should return Ok even on timeout");
        
        let response = result.unwrap();
        println!("Response success: {}", response.success);
        println!("Response stdout: {}", response.stdout);
        println!("Response stderr: {}", response.stderr);
        println!("Response exit_code: {:?}", response.exit_code);
        
        // The command should fail due to timeout
        assert!(
            !response.success || response.stderr.contains("timed out"),
            "Command should either fail or have timeout message. Success: {}, stderr: {}",
            response.success,
            response.stderr
        );
        
        // Check that it actually timed out (should complete in ~1-2 seconds, not more)
        assert!(
            elapsed.as_secs() <= 2,
            "Command should timeout in ~1 second, but took {:?}",
            elapsed
        );
    }

    #[test]
    fn run_as_rejects_leading_hyphen_and_builds_su_with_double_dash() {
        assert!(UnsafeCommandExecutor::validate_run_as_username("-s").is_err());
        assert!(UnsafeCommandExecutor::validate_run_as_username("--login").is_err());
        assert!(UnsafeCommandExecutor::validate_run_as_username("bad user").is_err());
        assert!(UnsafeCommandExecutor::validate_run_as_username("alice_01").is_ok());
        assert!(UnsafeCommandExecutor::validate_run_as_username("dev-user").is_ok());

        let su = UnsafeCommandExecutor::build_su_command("sh", &["-c"], "echo hi", "alice");
        let args: Vec<String> = su
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(su.get_program().to_string_lossy(), "su");
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-c");
        assert_eq!(args[2], "--");
        assert_eq!(args[3], "alice");
    }

    #[test]
    fn redacted_command_summary_omits_arguments_and_secrets() {
        let raw = "mysql -u root -pSuperSecretPass123 --host 10.0.0.1";
        let summary = UnsafeCommandExecutor::redacted_command_summary(raw);
        assert!(summary.contains("program=mysql"));
        assert!(summary.contains(&format!("len={} bytes", raw.len())));
        assert!(!summary.contains("SuperSecretPass123"));
        assert!(!summary.contains("10.0.0.1"));
    }

    #[tokio::test]
    async fn run_as_leading_hyphen_is_rejected_by_execute() {
        let executor = UnsafeCommandExecutor::new();
        let req = UnsafeCommandRequest {
            id: "test-run-as-flag".to_string(),
            raw_command: "whoami".to_string(),
            shell: Some("sh".to_string()),
            timeout: Some(5),
            working_dir: None,
            env_vars: None,
            run_as: Some("-s".to_string()),
        };
        let resp = executor.execute(req).await.unwrap();
        assert!(!resp.success);
        assert!(resp.stderr.contains("must not start with '-'"));
    }
}
