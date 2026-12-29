//! Active Directory domain join for Windows guests.
//!
//! Uses the built-in `Add-Computer` PowerShell cmdlet (the modern
//! equivalent of `netdom join`). Credentials and parameters are passed
//! strictly via child process environment variables (`cmd.env(...)`) and read
//! as `$env:...` inside a static PowerShell script so the plaintext password
//! is NEVER embedded in `-Command` CLI arguments or written to disk. A reboot
//! is required for the join to take effect; the host decides whether to
//! restart the VM based on `restart_after`.

use anyhow::{Context, Result};
use log::{info, warn};
use std::process::Command;

const ENV_JOIN_DOMAIN: &str = "INFINIBAY_JOIN_DOMAIN";
const ENV_JOIN_USERNAME: &str = "INFINIBAY_JOIN_USERNAME";
const ENV_JOIN_PASSWORD: &str = "INFINIBAY_JOIN_PASSWORD";
const ENV_JOIN_OU: &str = "INFINIBAY_JOIN_OU";
const ENV_JOIN_COMPUTER_NAME: &str = "INFINIBAY_JOIN_COMPUTER_NAME";

/// Static PowerShell script with zero interpolated parameters or credentials.
const DOMAIN_JOIN_SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'; \
$sec = ConvertTo-SecureString $env:INFINIBAY_JOIN_PASSWORD -AsPlainText -Force; \
$cred = New-Object System.Management.Automation.PSCredential($env:INFINIBAY_JOIN_USERNAME, $sec); \
$params = @{ DomainName = $env:INFINIBAY_JOIN_DOMAIN; Credential = $cred; Force = $true }; \
if ($env:INFINIBAY_JOIN_OU) { $params['OUPath'] = $env:INFINIBAY_JOIN_OU }; \
if ($env:INFINIBAY_JOIN_COMPUTER_NAME) { $params['NewName'] = $env:INFINIBAY_JOIN_COMPUTER_NAME }; \
Add-Computer @params; \
Write-Output 'JOIN_OK'";

/// Build the `powershell.exe` command with all parameters passed strictly via
/// environment variables (never on `-Command` CLI).
pub(crate) fn build_domain_join_command(
    domain: &str,
    username: &str,
    password: &str,
    ou: Option<&str>,
    computer_name: Option<&str>,
) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        DOMAIN_JOIN_SCRIPT,
    ])
    .env_remove("INFINISERVICE_SHARED_SECRET")
    .env(ENV_JOIN_DOMAIN, domain)
    .env(ENV_JOIN_USERNAME, username)
    .env(ENV_JOIN_PASSWORD, password);

    if let Some(ou_dn) = ou.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env(ENV_JOIN_OU, ou_dn);
    } else {
        cmd.env_remove(ENV_JOIN_OU);
    }
    if let Some(name) = computer_name.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env(ENV_JOIN_COMPUTER_NAME, name);
    } else {
        cmd.env_remove(ENV_JOIN_COMPUTER_NAME);
    }
    cmd
}

#[allow(dead_code)]
pub async fn join(
    domain: &str,
    username: &str,
    password: &str,
    ou: Option<&str>,
    computer_name: Option<&str>,
    restart_after: bool,
) -> Result<(String, String, Option<serde_json::Value>)> {
    let mut log = String::new();
    let mut warnings = String::new();

    info!("[domain-join] joining Windows guest to domain '{}'", domain);
    log.push_str(&format!("=== Joining domain: {} ===\n", domain));

    let cmd = build_domain_join_command(domain, username, password, ou, computer_name);
    match run_command(cmd) {
        Ok(out) => log.push_str(&out),
        Err(e) => {
            let msg = format!("domain join failed: {}", e);
            warn!("[domain-join] {}", msg);
            return Err(anyhow::anyhow!(msg));
        }
    }

    if restart_after {
        log.push_str("\n=== Restarting guest ===\n");
        let mut restart_cmd = Command::new("powershell.exe");
        restart_cmd
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "Restart-Computer -Force",
            ])
            .env_remove("INFINISERVICE_SHARED_SECRET");
        match run_command(restart_cmd) {
            Ok(_) => log.push_str("restart scheduled\n"),
            Err(e) => {
                let msg = format!("[warn] restart after join failed: {}\n", e);
                warn!("{}", msg.trim());
                warnings.push_str(&msg);
            }
        }
    }

    let data = serde_json::json!({
        "os": "windows",
        "domain": domain,
        "ou": ou,
        "computerName": computer_name,
        "status": "joined",
        "rebootRequired": true,
        "restartScheduled": restart_after,
    });

    Ok((log, warnings, Some(data)))
}

fn run_command(mut cmd: Command) -> Result<String> {
    let output = cmd
        .output()
        .with_context(|| "failed to spawn powershell.exe")?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        anyhow::bail!(
            "powershell exited {}: {}",
            output.status.code().unwrap_or(-1),
            stderr.trim()
        );
    }
    let mut combined = stdout;
    if !stderr.trim().is_empty() {
        combined.push_str("\n[stderr]\n");
        combined.push_str(&stderr);
    }
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn domain_join_passes_credentials_via_env_never_cli_args() {
        let secret_pw = "S3cr3t'P@ss$with`quotes!";
        let cmd = build_domain_join_command(
            "corp.example.com",
            "admin@corp.example.com",
            secret_pw,
            Some("OU=Workstations,DC=corp,DC=example,DC=com"),
            Some("WS-01"),
        );

        // Verify CLI args contain ONLY the static script and NEVER any secret or parameter
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let joined_args = args.join(" ");
        assert!(!joined_args.contains(secret_pw));
        assert!(!joined_args.contains("corp.example.com"));
        assert!(!joined_args.contains("admin@corp.example.com"));
        assert!(!joined_args.contains("OU=Workstations"));
        assert!(!joined_args.contains("WS-01"));
        assert!(joined_args.contains("$env:INFINIBAY_JOIN_PASSWORD"));

        // Verify all parameters are passed via environment variables and agent secret is removed
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        assert!(envs.contains(&(OsStr::new(ENV_JOIN_DOMAIN), Some(OsStr::new("corp.example.com")))));
        assert!(envs.contains(&(OsStr::new(ENV_JOIN_USERNAME), Some(OsStr::new("admin@corp.example.com")))));
        assert!(envs.contains(&(OsStr::new(ENV_JOIN_PASSWORD), Some(OsStr::new(secret_pw)))));
        assert!(envs.contains(&(
            OsStr::new(ENV_JOIN_OU),
            Some(OsStr::new("OU=Workstations,DC=corp,DC=example,DC=com"))
        )));
        assert!(envs.contains(&(OsStr::new(ENV_JOIN_COMPUTER_NAME), Some(OsStr::new("WS-01")))));
        assert!(envs.contains(&(OsStr::new("INFINISERVICE_SHARED_SECRET"), None)));
    }

    #[test]
    fn domain_join_clears_blank_optional_ou_and_computer_name() {
        let cmd = build_domain_join_command(
            "corp.local",
            "CORP\\svc",
            "pw",
            Some("   "),
            None,
        );
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        assert!(envs.contains(&(OsStr::new(ENV_JOIN_OU), None)));
        assert!(envs.contains(&(OsStr::new(ENV_JOIN_COMPUTER_NAME), None)));
    }
}
