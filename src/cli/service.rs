use crate::core::config::resolve_profile_home;
use crate::core::types::{CliLang, ProfileSlug};
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::process::Command;

pub const LINUX_MARKER: &str = "# Managed by hostmcp\n";
pub const WIN_MARKER: &str = "@rem Managed by hostmcp";
pub const MAC_MARKER: &str = "# Managed by hostmcp";
const SYSTEM_SID: &str = "S-1-5-18";

pub fn resolve_windows_task_name(profile: &ProfileSlug) -> String {
    if profile.is_empty() {
        "HostMCP".to_string()
    } else {
        format!("HostMCP-{}", profile.as_str())
    }
}

pub fn resolve_mac_label(profile: &ProfileSlug) -> String {
    if profile.is_empty() {
        "io.hostmcp.daemon".to_string()
    } else {
        format!("io.hostmcp.daemon.{}", profile.as_str())
    }
}

pub fn resolve_linux_unit_name(profile: &ProfileSlug) -> String {
    if profile.is_empty() {
        "hostmcp.service".to_string()
    } else {
        format!("hostmcp-{}.service", profile.as_str())
    }
}

fn escape_cmd(value: &str) -> String {
    value.replace('%', "%%").replace('"', "")
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_linux_unit(exe_path: &Path, profile: &ProfileSlug, lang: CliLang) -> String {
    let quote = |s: &str| {
        format!(
            "\"{}\"",
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
                .replace('$', "$$")
        )
    };
    let mut exec_start = format!("{} --resume --foreground --lang {}", quote(&exe_path.display().to_string()), lang.as_str());
    if !profile.is_empty() {
        exec_start.push_str(&format!(" --profile {}", quote(profile.as_str())));
    }
    format!(
        "{LINUX_MARKER}[Unit]\nDescription=HostMCP Daemon\n[Service]\nExecStart={exec_start}\nRestart=on-failure\nRestartSec=3\n[Install]\nWantedBy=default.target\n"
    )
}

pub fn build_windows_launcher_script(
    exe_path: &Path,
    user_home: &Path,
    profile_home: &Path,
    profile: &ProfileSlug,
    lang: CliLang,
    log_path: &Path,
) -> String {
    let profile_arg = if profile.is_empty() {
        String::new()
    } else {
        format!(" --profile \"{}\"", escape_cmd(profile.as_str()))
    };
    let lines = [
        "@echo off",
        WIN_MARKER,
        "setlocal",
        &format!("set \"USERPROFILE={}\"", escape_cmd(&user_home.display().to_string())),
        &format!("set \"HOME={}\"", escape_cmd(&user_home.display().to_string())),
        &format!("set \"HOSTMCP_RUNTIME_DIR={}\"", escape_cmd(&profile_home.display().to_string())),
        &format!("set \"HOSTMCP_BIN={}\"", escape_cmd(&exe_path.display().to_string())),
        &format!("set \"LOG_FILE={}\"", escape_cmd(&log_path.display().to_string())),
        "set \"HOSTMCP_PRELOGIN_HEADLESS=1\"",
        "set \"ALLOW_GUI=0\"",
        "set \"ALLOW_SCREENSHOT=0\"",
        "set \"ALLOW_OPEN=0\"",
        "cd /d \"%HOSTMCP_RUNTIME_DIR%\"",
        "setlocal EnableDelayedExpansion",
        "set /a FAIL_COUNT=0",
        ":run_loop",
        "if exist \"%LOG_FILE%\" (",
        "  for %%F in (\"%LOG_FILE%\") do if %%~zF GTR 5242880 (",
        "    if exist \"%LOG_FILE%.1\" del /f /q \"%LOG_FILE%.1\" >nul 2>&1",
        "    move /y \"%LOG_FILE%\" \"%LOG_FILE%.1\" >nul 2>&1",
        "  )",
        ")",
        "echo [%DATE% %TIME%] [service] starting HostMCP headless runtime >> \"%LOG_FILE%\"",
        &format!("\"%HOSTMCP_BIN%\" --resume --foreground{profile_arg} --lang {} >> \"%LOG_FILE%\" 2>&1", lang.as_str()),
        "set EXIT_CODE=!ERRORLEVEL!",
        "if !EXIT_CODE! EQU 0 (set /a FAIL_COUNT=0) else (set /a FAIL_COUNT+=1)",
        "set WAIT_SEC=15",
        "if !FAIL_COUNT! LEQ 1 set WAIT_SEC=2",
        "if !FAIL_COUNT! EQU 2 set WAIT_SEC=4",
        "if !FAIL_COUNT! EQU 3 set WAIT_SEC=8",
        "set /a PING_COUNT=WAIT_SEC+1",
        "echo [%DATE% %TIME%] [service] exited code=!EXIT_CODE! fail_count=!FAIL_COUNT!, restarting in !WAIT_SEC!s >> \"%LOG_FILE%\"",
        "ping -n !PING_COUNT! 127.0.0.1 >nul",
        "goto run_loop",
        "endlocal",
        "endlocal",
        "",
    ];
    lines.join("\r\n")
}

pub fn build_windows_task_xml(task_name: &str, script_path: &Path, working_dir: &Path) -> String {
    let args = format!("/d /c \"{}\"", script_path.display());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>HostMCP headless pre-login runtime ({})</Description>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <BootTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <Delay>PT5S</Delay>\r\n\
    </BootTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <UserId>{SYSTEM_SID}</UserId>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>true</AllowHardTerminate>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>true</Hidden>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
    <RestartOnFailure>\r\n\
      <Interval>PT1M</Interval>\r\n\
      <Count>999</Count>\r\n\
    </RestartOnFailure>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>cmd.exe</Command>\r\n\
      <Arguments>{}</Arguments>\r\n\
      <WorkingDirectory>{}</WorkingDirectory>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n",
        escape_xml(task_name),
        escape_xml(&args),
        escape_xml(&working_dir.display().to_string()),
    )
}

pub fn build_mac_plist(label: &str, script_path: &Path, working_dir: &Path, log_path: &Path) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!-- {MAC_MARKER} -->\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key><string>{}</string>\n\
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>{}</string></array>\n\
  <key>WorkingDirectory</key><string>{}</string>\n\
  <key>RunAtLoad</key><true/>\n\
  <key>KeepAlive</key><true/>\n\
  <key>StandardOutPath</key><string>{}</string>\n\
  <key>StandardErrorPath</key><string>{}</string>\n\
</dict>\n\
</plist>\n",
        escape_xml(label),
        escape_xml(&script_path.display().to_string()),
        escape_xml(&working_dir.display().to_string()),
        escape_xml(&log_path.display().to_string()),
        escape_xml(&log_path.display().to_string()),
    )
}

pub fn build_mac_launcher_script(exe_path: &Path, profile_home: &Path, profile: &ProfileSlug, lang: CliLang) -> String {
    let profile_arg = if profile.is_empty() {
        String::new()
    } else {
        format!(" --profile \"{}\"", profile.as_str())
    };
    format!(
        "#!/bin/sh\n{MAC_MARKER}\nexport HOSTMCP_PRELOGIN_HEADLESS=1\ncd \"{}\"\nexec \"{}\" --resume --foreground{profile_arg} --lang {}\n",
        profile_home.display(),
        exe_path.display(),
        lang.as_str()
    )
}

#[cfg(any(windows, test))]
fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

pub fn ensure_managed_file(path: &Path, marker: &str) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    if !content.contains(marker) {
        return Err(format!("Refusing to modify unmanaged file: {}", path.display()));
    }
    Ok(())
}

pub fn manage_service(install: bool, profile: &ProfileSlug, lang: CliLang) -> Result<(), String> {
    let profile_home = resolve_profile_home(profile);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg_attr(target_os = "macos", allow(unused_variables))]
    let user_home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);

    if install && !profile_home.join("cli.json").is_file() {
        return Err(lang
            .t(
                "Start HostMCP once first",
                "请先启动一次 HostMCP",
                "先に HostMCP を一度起動してください",
            )
            .to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let unit = resolve_linux_unit_name(profile);
        let config_dir = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| user_home.join(".config"))
            .join("systemd")
            .join("user");
        let target = config_dir.join(&unit);
        ensure_managed_file(&target, "# Managed by hostmcp")?;
        if install {
            fs::create_dir_all(&config_dir).map_err(|e| e.to_string())?;
            fs::write(&target, build_linux_unit(&exe, profile, lang)).map_err(|e| e.to_string())?;
            let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
            let status = Command::new("systemctl").args(["--user", "enable", &unit]).status().map_err(|e| e.to_string())?;
            if !status.success() {
                return Err("systemctl --user enable failed".into());
            }
        } else if target.exists() {
            let _ = Command::new("systemctl").args(["--user", "disable", "--now", &unit]).status();
            let _ = fs::remove_file(&target);
            let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let task_name = resolve_windows_task_name(profile);
        let script_path = profile_home.join("run-service.cmd");
        let xml_path = profile_home.join("hostmcp-service-task.xml");
        let log_path = profile_home.join("service.log");
        ensure_managed_file(&script_path, WIN_MARKER)?;

        if !install {
            let out = Command::new("schtasks")
                .args(["/Delete", "/TN", &task_name, "/F"])
                .creation_flags(0x0800_0000)
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                let msg = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).to_ascii_lowercase();
                if msg.contains("access is denied") || msg.contains("拒绝访问") {
                    return Err(format!("Administrator privileges required to remove {task_name}."));
                }
                if !msg.contains("cannot find") && !msg.contains("找不到") && !msg.contains("does not exist") {
                    return Err(format!("schtasks /Delete failed: {msg}"));
                }
            }
            let _ = fs::remove_file(&script_path);
            let _ = fs::remove_file(&xml_path);
            return Ok(());
        }

        fs::create_dir_all(&profile_home).map_err(|e| e.to_string())?;
        fs::write(&script_path, build_windows_launcher_script(&exe, &user_home, &profile_home, profile, lang, &log_path))
            .map_err(|e| e.to_string())?;
        fs::write(&xml_path, encode_utf16le_bom(&build_windows_task_xml(&task_name, &script_path, &profile_home)))
            .map_err(|e| e.to_string())?;
        let out = Command::new("schtasks")
            .args(["/Create", "/TN", &task_name, "/XML", &xml_path.display().to_string(), "/F"])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            let msg = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            if msg.to_ascii_lowercase().contains("access is denied") || msg.contains("拒绝访问") {
                return Err(format!("Administrator privileges required to register {task_name}."));
            }
            return Err(format!("schtasks /Create failed: {msg}"));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let label = resolve_mac_label(profile);
        let plist_path = PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist"));
        let script_path = profile_home.join("run-service.sh");
        let log_path = profile_home.join("service.log");
        ensure_managed_file(&script_path, MAC_MARKER)?;
        ensure_managed_file(&plist_path, MAC_MARKER)?;
        if !install {
            let _ = Command::new("launchctl").args(["bootout", &format!("system/{label}")]).status();
            let _ = fs::remove_file(&plist_path);
            let _ = fs::remove_file(&script_path);
            return Ok(());
        }
        fs::create_dir_all(&profile_home).map_err(|e| e.to_string())?;
        fs::write(&script_path, build_mac_launcher_script(&exe, &profile_home, profile, lang)).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700));
        }
        let plist = build_mac_plist(&label, &script_path, &profile_home, &log_path);
        fs::write(&plist_path, plist).map_err(|e| e.to_string())?;
        let _ = Command::new("launchctl").args(["bootstrap", "system", &plist_path.display().to_string()]).status();
        let _ = Command::new("launchctl").args(["enable", &format!("system/{label}")]).status();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_marked_service_artifacts_and_protects_unmanaged() {
        let p = ProfileSlug::parse("work");
        assert_eq!(resolve_windows_task_name(&p), "HostMCP-work");
        assert_eq!(resolve_linux_unit_name(&p), "hostmcp-work.service");
        assert_eq!(resolve_mac_label(&p), "io.hostmcp.daemon.work");

        let unit = build_linux_unit(Path::new("/usr/local/bin/hostmcp"), &p, CliLang::Zh);
        assert!(unit.starts_with(LINUX_MARKER));
        assert!(unit.contains("--resume --foreground"));

        let cmd = build_windows_launcher_script(
            Path::new(r"C:\bin\hostmcp.exe"),
            Path::new(r"C:\Users\u"),
            Path::new(r"C:\Users\u\.hostmcp\profiles\work"),
            &p,
            CliLang::En,
            Path::new(r"C:\Users\u\.hostmcp\profiles\work\service.log"),
        );
        assert!(cmd.contains(WIN_MARKER));
        assert!(cmd.contains("HOSTMCP_PRELOGIN_HEADLESS=1"));
        assert!(!cmd.contains("node"));

        let xml = build_windows_task_xml("HostMCP-work", Path::new(r"C:\a\run-service.cmd"), Path::new(r"C:\a"));
        assert!(xml.contains("S-1-5-18"));
        assert!(encode_utf16le_bom(&xml).starts_with(&[0xFF, 0xFE]));

        let plist = build_mac_plist("io.hostmcp.daemon.work", Path::new("/a/run.sh"), Path::new("/a"), Path::new("/a/s.log"));
        assert!(plist.contains(MAC_MARKER));

        let tmp = std::env::temp_dir().join(format!("hostmcp-svc-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let foreign = tmp.join("run-service.cmd");
        fs::write(&foreign, "@echo off\necho user script\n").unwrap();
        assert!(ensure_managed_file(&foreign, WIN_MARKER).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }
}
