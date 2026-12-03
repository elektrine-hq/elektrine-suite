use crate::client::validate_server_url;
use crate::config::url_uses_privacy_host;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const LAUNCHD_LABEL: &str = "com.elektrine.elektrined";

pub fn validate_service_server_url(server_url: &str, tor_enabled: bool) -> Result<(), String> {
    if server_url.is_empty() {
        return Err("server_url must not be empty".to_string());
    }
    if server_url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '$' | '%'))
    {
        return Err(
            "unsafe_service_server_url: whitespace, quotes, backslashes, variable expansions, and control characters are forbidden"
                .to_string(),
        );
    }
    let allow_privacy_http = tor_enabled || url_uses_privacy_host(server_url);
    let _ = validate_server_url(server_url, allow_privacy_http)?;
    Ok(())
}

pub fn ensure_secure_log_file(elektrine_dir: &Path) -> Result<PathBuf, String> {
    crate::keychain::ensure_secure_dir(elektrine_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let log_path = elektrine_dir.join("elektrined.log");
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(crate::keychain::unix_o_nofollow())
            .open(&log_path)
            .map_err(|e| format!("Failed to initialize {}: {e}", log_path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed to stat {}: {e}", log_path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "Refusing to use non-regular log file {}",
                log_path.display()
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 on {}: {e}", log_path.display()))?;
        Ok(log_path)
    }

    #[cfg(not(unix))]
    {
        let log_path = elektrine_dir.join("elektrined.log");
        if let Ok(meta) = fs::symlink_metadata(&log_path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(format!(
                "Refusing to follow symlink or non-regular log file {}",
                log_path.display()
            ));
        }
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("Failed to initialize {}: {e}", log_path.display()))?;
        #[cfg(target_os = "windows")]
        crate::keychain::apply_windows_owner_only_acl(&log_path, false)?;
        Ok(log_path)
    }
}

pub fn install_and_start_service_with_tor(
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> Result<String, String> {
    if let Some(url) = server_url {
        validate_service_server_url(url, tor_enabled)?;
    }

    let exe = env::current_exe().map_err(|e| format!("Failed to locate elektrined binary: {e}"))?;

    #[cfg(target_os = "macos")]
    {
        install_macos_launch_agent(&exe, server_url, tor_enabled, tor_proxy)
    }

    #[cfg(target_os = "linux")]
    {
        install_linux_user_service(&exe, server_url, tor_enabled, tor_proxy)
    }

    #[cfg(target_os = "windows")]
    {
        install_windows_startup(&exe, server_url, tor_enabled, tor_proxy)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (&exe, server_url, tor_enabled, tor_proxy);
        Err("Automatic login service installation is not supported on this OS.".to_string())
    }
}

pub fn uninstall_service() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        uninstall_macos_launch_agent()
    }

    #[cfg(target_os = "linux")]
    {
        uninstall_linux_user_service()
    }

    #[cfg(target_os = "windows")]
    {
        uninstall_windows_startup()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Err("Automatic login service removal is not supported on this OS.".to_string())
    }
}

pub fn service_status() -> String {
    #[cfg(target_os = "macos")]
    {
        let plist = macos_plist_path();
        if plist.exists() {
            return format!("Installed (LaunchAgent: {})", plist.display());
        }
        "Not installed".to_string()
    }

    #[cfg(target_os = "linux")]
    {
        let unit = linux_systemd_unit_path();
        if unit.exists() {
            return format!("Installed (systemd user service: {})", unit.display());
        }
        let autostart = linux_autostart_desktop_path();
        if autostart.exists() {
            return format!("Installed (XDG autostart: {})", autostart.display());
        }
        "Not installed".to_string()
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "Elektrined",
            ])
            .output()
            && out.status.success()
        {
            return r"Installed (HKCU\...\CurrentVersion\Run\Elektrined)".to_string();
        }
        "Not installed".to_string()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "Unsupported platform".to_string()
    }
}

pub fn is_safe_browser_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let lower_prefix: String = trimmed
        .chars()
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    lower_prefix.starts_with("https://") || lower_prefix.starts_with("http://")
}

pub fn open_browser_url(url: &str) {
    let trimmed = url.trim();
    if !is_safe_browser_url(trimmed) {
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/open")
            .arg(trimmed)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    #[cfg(target_os = "linux")]
    {
        if env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some() {
            for candidate in [
                "/usr/bin/xdg-open",
                "/bin/xdg-open",
                "/usr/local/bin/xdg-open",
            ] {
                if Path::new(candidate).is_file() {
                    let _ = Command::new(candidate)
                        .arg(trimmed)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                    break;
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let sys_root = env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let rundll = sys_root.join("System32").join("rundll32.exe");
        let _ = Command::new(rundll)
            .args(["url.dll,FileProtocolHandler", trimmed])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

pub fn render_launchd_plist(
    exe: &Path,
    log_path: &Path,
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> String {
    let exe_escaped = xml_escape(&exe.to_string_lossy());
    let log_escaped = xml_escape(&log_path.to_string_lossy());
    let mut args_xml =
        format!("    <string>{exe_escaped}</string>\n    <string>--no-open</string>\n");
    if tor_enabled {
        args_xml.push_str("    <string>--tor</string>\n");
        if let Some(proxy) = tor_proxy {
            args_xml.push_str("    <string>--tor-proxy</string>\n");
            args_xml.push_str(&format!("    <string>{proxy}</string>\n"));
        }
    }
    if let Some(url) = server_url.filter(|s| !s.trim().is_empty()) {
        args_xml.push_str("    <string>--server-url</string>\n");
        args_xml.push_str(&format!(
            "    <string>{}</string>\n",
            xml_escape(url.trim())
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{log_escaped}</string>
  <key>StandardErrorPath</key>
  <string>{log_escaped}</string>
</dict>
</plist>
"#
    )
}

pub fn escape_systemd_exec_arg(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("systemd ExecStart argument must not be empty".to_string());
    }
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\' | '$'))
    {
        return Err(
            "unsafe systemd ExecStart argument: quotes, backslashes, dollar signs, and control characters are forbidden"
                .to_string(),
        );
    }
    Ok(format!("\"{}\"", raw.replace('%', "%%")))
}

pub fn render_systemd_unit(
    exe: &Path,
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> Result<String, String> {
    let exe_arg = escape_systemd_exec_arg(&exe.to_string_lossy())?;
    let mut exec_line = format!("{exe_arg} --no-open");
    if tor_enabled {
        exec_line.push_str(" --tor");
        if let Some(proxy) = tor_proxy {
            exec_line.push_str(&format!(" --tor-proxy \"{proxy}\""));
        }
    }
    if let Some(url) = server_url.filter(|s| !s.trim().is_empty()) {
        let url_arg = escape_systemd_exec_arg(url.trim())?;
        exec_line.push_str(&format!(" --server-url {url_arg}"));
    }

    Ok(format!(
        "[Unit]\n\
Description=Elektrined Local Bridge (IMAP/SMTP/CalDAV/CardDAV/WebDAV)\n\
After=network-online.target\n\n\
[Service]\n\
Type=simple\n\
ExecStart={exec_line}\n\
Restart=on-failure\n\
RestartSec=3\n\n\
[Install]\n\
WantedBy=default.target\n"
    ))
}

pub fn escape_desktop_exec_arg(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    let pct_escaped = cleaned.replace('%', "%%");
    let needs_quotes = cleaned.is_empty()
        || cleaned.chars().any(|c| {
            !matches!(
                c,
                'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '.' | '/' | ':' | '@' | '+' | '-' | '%'
            )
        });
    if !needs_quotes {
        return pct_escaped;
    }

    let mut out = String::with_capacity(pct_escaped.len() + 8);
    out.push('"');
    for ch in pct_escaped.chars() {
        match ch {
            '\\' => out.push_str("\\\\\\\\"),
            '"' => out.push_str("\\\\\""),
            '`' => out.push_str("\\\\`"),
            '$' => out.push_str("\\\\$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub fn render_xdg_autostart(
    exe: &Path,
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> String {
    let escaped_exe = escape_desktop_exec_arg(&exe.to_string_lossy());
    let mut exec_line = format!("{escaped_exe} --no-open");
    if tor_enabled {
        exec_line.push_str(" --tor");
        if let Some(proxy) = tor_proxy {
            exec_line.push_str(&format!(" --tor-proxy {proxy}"));
        }
    }
    if let Some(url) = server_url.filter(|s| !s.trim().is_empty()) {
        exec_line.push_str(&format!(
            " --server-url {}",
            escape_desktop_exec_arg(url.trim())
        ));
    }

    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Name=Elektrined\n\
Comment=Local encrypted bridge for Elektrine Mail, Calendar, Contacts, and Drive\n\
Exec={exec_line}\n\
Terminal=false\n\
X-GNOME-Autostart-enabled=true\n"
    )
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "macos")]
fn macos_plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

#[cfg(target_os = "macos")]
fn install_macos_launch_agent(
    exe: &Path,
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> Result<String, String> {
    let plist_path = macos_plist_path();
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create LaunchAgents dir: {e}"))?;
    }
    let log_dir = home_dir().join(".elektrine");
    let log_path = ensure_secure_log_file(&log_dir)?;

    let plist = render_launchd_plist(exe, &log_path, server_url, tor_enabled, tor_proxy);
    fs::write(&plist_path, plist)
        .map_err(|e| format!("Failed to write {}: {e}", plist_path.display()))?;

    let _ = Command::new("/bin/launchctl")
        .args(["stop", LAUNCHD_LABEL])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let _ = Command::new("/bin/launchctl")
        .args(["unload", "-w"])
        .arg(&plist_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let status = Command::new("/bin/launchctl")
        .args(["load", "-w"])
        .arg(&plist_path)
        .status()
        .map_err(|e| format!("Failed to run launchctl: {e}"))?;

    if !status.success() {
        return Err("launchctl load returned a non-zero exit code".to_string());
    }

    Ok(format!(
        "Installed and started macOS LaunchAgent at {}",
        plist_path.display()
    ))
}

#[cfg(target_os = "macos")]
fn uninstall_macos_launch_agent() -> Result<String, String> {
    let plist_path = macos_plist_path();
    if plist_path.exists() {
        let _ = Command::new("/bin/launchctl")
            .args(["unload", "-w"])
            .arg(&plist_path)
            .status();
        fs::remove_file(&plist_path)
            .map_err(|e| format!("Failed to remove {}: {e}", plist_path.display()))?;
        Ok(format!("Removed LaunchAgent {}", plist_path.display()))
    } else {
        Ok("LaunchAgent was not installed".to_string())
    }
}

#[cfg(target_os = "linux")]
fn linux_systemd_unit_path() -> PathBuf {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("systemd")
        .join("user")
        .join("elektrined.service")
}

#[cfg(target_os = "linux")]
fn linux_autostart_desktop_path() -> PathBuf {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("autostart")
        .join("elektrined.desktop")
}

#[cfg(target_os = "linux")]
fn install_linux_user_service(
    exe: &Path,
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> Result<String, String> {
    let log_dir = home_dir().join(".elektrine");
    let _ = ensure_secure_log_file(&log_dir);

    let unit_path = linux_systemd_unit_path();
    if let Some(parent) = unit_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let unit_body = render_systemd_unit(exe, server_url, tor_enabled, tor_proxy)?;

    if fs::write(&unit_path, &unit_body).is_ok() {
        let reload_ok = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if reload_ok {
            let enable_ok = Command::new("systemctl")
                .args(["--user", "enable", "--now", "elektrined.service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if enable_ok {
                return Ok(format!(
                    "Installed and started systemd user service at {}",
                    unit_path.display()
                ));
            }
        }
        let _ = fs::remove_file(&unit_path);
    }

    let desktop_path = linux_autostart_desktop_path();
    if let Some(parent) = desktop_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create autostart dir: {e}"))?;
    }
    fs::write(
        &desktop_path,
        render_xdg_autostart(exe, server_url, tor_enabled, tor_proxy),
    )
    .map_err(|e| format!("Failed to write {}: {e}", desktop_path.display()))?;

    let mut cmd = Command::new(exe);
    cmd.arg("--no-open");
    if tor_enabled {
        cmd.arg("--tor");
        if let Some(proxy) = tor_proxy {
            cmd.args(["--tor-proxy", &proxy.to_string()]);
        }
    }
    if let Some(url) = server_url.filter(|s| !s.trim().is_empty()) {
        cmd.args(["--server-url", url.trim()]);
    }
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    Ok(format!(
        "Installed XDG autostart entry at {} and launched elektrined in background",
        desktop_path.display()
    ))
}

#[cfg(target_os = "linux")]
fn uninstall_linux_user_service() -> Result<String, String> {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "elektrined.service"])
        .status();
    let unit = linux_systemd_unit_path();
    if unit.exists() {
        let _ = fs::remove_file(&unit);
    }
    let desktop = linux_autostart_desktop_path();
    if desktop.exists() {
        let _ = fs::remove_file(&desktop);
    }
    Ok("Removed Linux user service / autostart configuration".to_string())
}

#[cfg(target_os = "windows")]
fn install_windows_startup(
    exe: &Path,
    server_url: Option<&str>,
    tor_enabled: bool,
    tor_proxy: Option<SocketAddr>,
) -> Result<String, String> {
    let mut cmd_value = format!("\"{}\" --no-open", exe.to_string_lossy());
    if tor_enabled {
        cmd_value.push_str(" --tor");
        if let Some(proxy) = tor_proxy {
            cmd_value.push_str(&format!(" --tor-proxy \"{proxy}\""));
        }
    }
    if let Some(url) = server_url.filter(|s| !s.trim().is_empty()) {
        cmd_value.push_str(&format!(" --server-url \"{}\"", url.trim()));
    }

    let status = Command::new("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "Elektrined",
            "/t",
            "REG_SZ",
            "/d",
            &cmd_value,
            "/f",
        ])
        .status()
        .map_err(|e| format!("Failed to register startup entry: {e}"))?;

    if !status.success() {
        return Err("reg add returned non-zero status".to_string());
    }

    let mut bg = Command::new(exe);
    bg.arg("--no-open");
    if tor_enabled {
        bg.arg("--tor");
        if let Some(proxy) = tor_proxy {
            bg.args(["--tor-proxy", &proxy.to_string()]);
        }
    }
    if let Some(url) = server_url.filter(|s| !s.trim().is_empty()) {
        bg.args(["--server-url", url.trim()]);
    }
    let _ = bg
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    Ok("Registered Elektrined in Windows user startup and launched background daemon".to_string())
}

#[cfg(target_os = "windows")]
mod windows_webclient {
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::thread;
    use std::time::Duration;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct EventDescriptor {
        id: u16,
        version: u8,
        channel: u8,
        level: u8,
        opcode: u8,
        task: u16,
        keyword: u64,
    }

    const WEBCLIENT_TRIGGER_GUID: Guid = Guid {
        data1: 0x22b6_d684,
        data2: 0xfa63,
        data3: 0x4578,
        data4: [0x87, 0xc9, 0xef, 0xfc, 0xbe, 0x66, 0x43, 0xc7],
    };

    #[link(name = "advapi32")]
    // SAFETY: Win32 ETW API declarations from `advapi32.dll`.
    unsafe extern "system" {
        fn EventRegister(
            provider_id: *const Guid,
            enable_callback: *const c_void,
            callback_context: *const c_void,
            reg_handle: *mut u64,
        ) -> u32;

        fn EventWrite(
            reg_handle: u64,
            event_descriptor: *const EventDescriptor,
            user_data_count: u32,
            user_data: *const c_void,
        ) -> u32;

        fn EventUnregister(reg_handle: u64) -> u32;
    }

    pub fn trigger_webclient_service() {
        let mut handle: u64 = 0;
        let desc = EventDescriptor {
            id: 1,
            version: 0,
            channel: 0,
            level: 0,
            opcode: 0,
            task: 0,
            keyword: 0,
        };
        // SAFETY: `WEBCLIENT_TRIGGER_GUID` and `desc` are valid static/stack structs and `handle` is
        // valid writable storage; any registered handle is unregistered before return.
        unsafe {
            if EventRegister(
                &WEBCLIENT_TRIGGER_GUID,
                ptr::null(),
                ptr::null(),
                &mut handle,
            ) == 0
                && handle != 0
            {
                let _ = EventWrite(handle, &desc, 0, ptr::null());
                let _ = EventUnregister(handle);
            }
        }
    }

    enum WebClientState {
        Running,
        Stopped,
        Missing,
    }

    fn query_webclient_state() -> WebClientState {
        let Ok(out) = Command::new("sc.exe")
            .args(["query", "WebClient"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return WebClientState::Stopped;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        if text.contains("RUNNING") {
            WebClientState::Running
        } else if out.status.code() == Some(1060) || text.contains("1060") {
            WebClientState::Missing
        } else {
            WebClientState::Stopped
        }
    }

    fn ensure_webclient_running() -> Result<(), String> {
        if matches!(query_webclient_state(), WebClientState::Running) {
            return Ok(());
        }
        trigger_webclient_service();
        for _ in 0..15 {
            thread::sleep(Duration::from_millis(200));
            match query_webclient_state() {
                WebClientState::Running => return Ok(()),
                WebClientState::Missing => {
                    return Err(
                        "Windows WebClient service is not installed on this edition of Windows. Connect using Cyberduck, WinSCP, or Mountain Duck instead."
                            .to_string(),
                    );
                }
                WebClientState::Stopped => {}
            }
        }
        Err(
            "Windows WebClient service is disabled or stopped. Open Administrator PowerShell once and run: Set-Service WebClient -StartupType Automatic; Start-Service WebClient"
                .to_string(),
        )
    }

    #[repr(C)]
    struct NetResourceW {
        dw_scope: u32,
        dw_type: u32,
        dw_display_type: u32,
        dw_usage: u32,
        lp_local_name: *mut u16,
        lp_remote_name: *mut u16,
        lp_comment: *mut u16,
        lp_provider: *mut u16,
    }

    const RESOURCETYPE_DISK: u32 = 0x0000_0001;
    const NO_ERROR: u32 = 0;
    const ERROR_ALREADY_ASSIGNED: u32 = 85;
    const ERROR_DEVICE_ALREADY_REMEMBERED: u32 = 1202;

    #[link(name = "mpr")]
    // SAFETY: Win32 Multiple Provider Router (`mpr.dll`) WebDAV drive mount declarations.
    unsafe extern "system" {
        fn WNetAddConnection2W(
            lp_net_resource: *const NetResourceW,
            lp_password: *const u16,
            lp_user_name: *const u16,
            dw_flags: u32,
        ) -> u32;

        fn WNetCancelConnection2W(lp_name: *const u16, dw_flags: u32, f_force: i32) -> u32;
    }

    #[link(name = "kernel32")]
    // SAFETY: Win32 `GetLogicalDrives` declaration from `kernel32.dll`.
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
    }

    fn encode_utf16_nul(s: &str) -> zeroize::Zeroizing<Vec<u16>> {
        let mut wide: Vec<u16> = s.encode_utf16().collect();
        wide.push(0);
        zeroize::Zeroizing::new(wide)
    }

    fn find_existing_drive_letter(port: u16, cap_token: &str) -> Option<String> {
        let out = Command::new("net.exe")
            .arg("use")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let needle =
            zeroize::Zeroizing::new(format!("\\dav-{cap_token}\\files").to_ascii_lowercase());
        let port_tag = format!("@{port}").to_ascii_lowercase();
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.contains(needle.as_str()) && (lower.contains(&port_tag) || port == 80) {
                for tok in line.split_whitespace() {
                    if tok.len() == 2
                        && tok.as_bytes()[0].is_ascii_alphabetic()
                        && tok.as_bytes()[1] == b':'
                    {
                        return Some(tok.to_ascii_uppercase());
                    }
                }
            }
        }
        None
    }

    pub fn mount_drive(port: u16, cap_token: &str) -> Result<String, String> {
        ensure_webclient_running()?;

        if let Some(existing_drive) = find_existing_drive_letter(port, cap_token) {
            let _ = Command::new("explorer.exe")
                .arg(format!("{existing_drive}\\"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            return Ok(format!(
                "Encrypted Drive is already mounted at {existing_drive} (opened in File Explorer)"
            ));
        }

        let url = zeroize::Zeroizing::new(format!("http://localhost:{port}/dav-{cap_token}/files"));
        let mut remote_wide = encode_utf16_nul(&url);
        // SAFETY: Win32 `GetLogicalDrives` returns a drive bitmask with no pointer arguments.
        let used_mask = unsafe { GetLogicalDrives() };
        let mut mounted_drive: Option<String> = None;
        let mut last_err: u32 = 0;

        for letter_idx in (3u32..26u32).rev() {
            if (used_mask & (1u32 << letter_idx)) != 0 {
                continue;
            }
            let letter = (b'A' + (letter_idx as u8)) as char;
            let drive_label = format!("{letter}:");
            let mut local_wide = encode_utf16_nul(&drive_label);
            let nr = NetResourceW {
                dw_scope: 0,
                dw_type: RESOURCETYPE_DISK,
                dw_display_type: 0,
                dw_usage: 0,
                lp_local_name: local_wide.as_mut_ptr(),
                lp_remote_name: remote_wide.as_mut_ptr(),
                lp_comment: ptr::null_mut(),
                lp_provider: ptr::null_mut(),
            };
            // SAFETY: `nr` and its NUL-terminated UTF-16 `local_wide`/`remote_wide` buffers stay alive across `WNetAddConnection2W`.
            let rc = unsafe { WNetAddConnection2W(&nr, ptr::null(), ptr::null(), 0) };
            if rc == NO_ERROR {
                mounted_drive = Some(drive_label);
                break;
            }
            if rc == ERROR_ALREADY_ASSIGNED || rc == ERROR_DEVICE_ALREADY_REMEMBERED {
                continue;
            }
            last_err = rc;
            break;
        }

        let Some(drive) = mounted_drive else {
            return Err(format!(
                "Windows WebDAV drive mount failed (Win32 error code {last_err})"
            ));
        };

        let _ = Command::new("explorer.exe")
            .arg(format!("{drive}\\"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();

        Ok(format!(
            "Mounted Encrypted Drive at {drive} in Windows File Explorer"
        ))
    }

    pub fn unmount_drive(port: u16, cap_token: &str) -> Result<String, String> {
        if let Some(drive) = find_existing_drive_letter(port, cap_token) {
            let local_wide = encode_utf16_nul(&drive);
            // SAFETY: `local_wide` is a NUL-terminated UTF-16 buffer kept alive across `WNetCancelConnection2W`.
            let rc = unsafe { WNetCancelConnection2W(local_wide.as_ptr(), 0, 1) };
            if rc == NO_ERROR {
                return Ok(format!("Disconnected Encrypted Drive ({drive})"));
            }
        }
        let url = zeroize::Zeroizing::new(format!("http://localhost:{port}/dav-{cap_token}/files"));
        let remote_wide = encode_utf16_nul(&url);
        // SAFETY: `remote_wide` is a NUL-terminated UTF-16 buffer kept alive across `WNetCancelConnection2W`.
        let rc = unsafe { WNetCancelConnection2W(remote_wide.as_ptr(), 0, 1) };
        if rc == NO_ERROR {
            Ok("Disconnected Encrypted Drive".to_string())
        } else {
            Ok("No mounted Encrypted Drive found to disconnect".to_string())
        }
    }
}

pub fn wake_windows_webclient() {
    #[cfg(target_os = "windows")]
    {
        windows_webclient::trigger_webclient_service();
    }
}

pub fn mount_windows_webdav_drive(port: u16, cap_token: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        return windows_webclient::mount_drive(port, cap_token);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (port, cap_token);
        Err(
            "Automatic Windows drive letter mounting is only used on Windows. On macOS, press Cmd + K in Finder and paste the Drive URL."
                .to_string(),
        )
    }
}

pub fn unmount_windows_webdav_drive(port: u16, cap_token: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        return windows_webclient::unmount_drive(port, cap_token);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (port, cap_token);
        Err("Windows drive unmount is only supported on Windows.".to_string())
    }
}

#[cfg(target_os = "windows")]
fn uninstall_windows_startup() -> Result<String, String> {
    let _ = Command::new("reg")
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "Elektrined",
            "/f",
        ])
        .status();
    Ok("Removed Elektrined from Windows user startup".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_autostart_quotes_spaces_and_escapes_desktop_entry_specials() {
        let simple = render_xdg_autostart(
            Path::new("/home/alice/.local/bin/elektrined"),
            None,
            false,
            None,
        );
        assert!(simple.contains("Exec=/home/alice/.local/bin/elektrined --no-open\n"));

        let spaced = render_xdg_autostart(
            Path::new("/home/alice/My Apps/elektrine$bin/100%dir/elektrined"),
            None,
            false,
            None,
        );
        assert!(
            spaced.contains(
                "Exec=\"/home/alice/My Apps/elektrine\\\\$bin/100%%dir/elektrined\" --no-open\n"
            ),
            "unexpected Exec line: {spaced}"
        );

        let newline_inj = render_xdg_autostart(
            Path::new("/tmp/elek\nExec=/bin/sh/elektrined"),
            None,
            false,
            None,
        );
        assert_eq!(
            newline_inj.matches("\nExec=").count(),
            1,
            "newline injection into Desktop Entry keys must be stripped: {newline_inj}"
        );
    }
}
