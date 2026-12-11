//! Cross-Platform OS System Proxy Controller (macOS, Windows, Linux).
//!
//! Zero external native/FFI dependencies so static Linux musl, Windows x64/ARM64 MSVC,
//! and macOS Apple Silicon/Intel builds cross-compile cleanly in CI.

use anyhow::{Result, bail};
use std::net::SocketAddr;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use std::process::Command;

/// Result summary returned when toggling OS-level proxy settings.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SystemProxyStatus {
    pub supported: bool,
    pub enabled: bool,
    pub platform: &'static str,
    pub listen_addr: Option<String>,
    pub detail: String,
}

pub fn platform_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macOS"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        "Other"
    }
}

/// Enable OS system proxy pointing HTTP, HTTPS, and SOCKS5 to `listen_addr`.
pub fn enable_system_proxy(listen_addr: SocketAddr) -> Result<SystemProxyStatus> {
    let host = listen_addr.ip().to_string();
    let port = listen_addr.port();

    #[cfg(target_os = "macos")]
    {
        let services = detect_macos_active_services()?;
        if services.is_empty() {
            bail!("no active macOS network services found via networksetup");
        }
        let port_s = port.to_string();
        for svc in &services {
            run_cmd("networksetup", &["-setwebproxy", svc, &host, &port_s])?;
            run_cmd("networksetup", &["-setsecurewebproxy", svc, &host, &port_s])?;
            run_cmd(
                "networksetup",
                &["-setsocksfirewallproxy", svc, &host, &port_s],
            )?;
            run_cmd("networksetup", &["-setwebproxystate", svc, "on"])?;
            run_cmd("networksetup", &["-setsecurewebproxystate", svc, "on"])?;
            run_cmd("networksetup", &["-setsocksfirewallproxystate", svc, "on"])?;
        }
        Ok(SystemProxyStatus {
            supported: true,
            enabled: true,
            platform: platform_name(),
            listen_addr: Some(listen_addr.to_string()),
            detail: format!(
                "Enabled HTTP/HTTPS/SOCKS5 proxy on: {}",
                services.join(", ")
            ),
        })
    }

    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let server = format!("{host}:{port}");
        run_cmd(
            "reg",
            &[
                "add",
                key,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ],
        )?;
        run_cmd(
            "reg",
            &[
                "add",
                key,
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                &server,
                "/f",
            ],
        )?;
        run_cmd(
            "reg",
            &[
                "add",
                key,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                "localhost;127.*;10.*;172.16.*;192.168.*;<local>",
                "/f",
            ],
        )?;
        Ok(SystemProxyStatus {
            supported: true,
            enabled: true,
            platform: platform_name(),
            listen_addr: Some(listen_addr.to_string()),
            detail: format!("Enabled Windows Internet Settings proxy -> {server}"),
        })
    }

    #[cfg(target_os = "linux")]
    {
        if Command::new("gsettings").arg("--version").output().is_ok() {
            let port_s = port.to_string();
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy", "mode", "manual"],
            );
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy.http", "host", &host],
            );
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy.http", "port", &port_s],
            );
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy.https", "host", &host],
            );
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy.https", "port", &port_s],
            );
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "host", &host],
            );
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy.socks", "port", &port_s],
            );
            return Ok(SystemProxyStatus {
                supported: true,
                enabled: true,
                platform: platform_name(),
                listen_addr: Some(listen_addr.to_string()),
                detail: format!("Enabled GNOME system proxy -> {host}:{port}"),
            });
        }
        Ok(SystemProxyStatus {
            supported: false,
            enabled: false,
            platform: platform_name(),
            listen_addr: Some(listen_addr.to_string()),
            detail: format!(
                "gsettings unavailable; set ALL_PROXY=socks5h://{host}:{port} HTTPS_PROXY=http://{host}:{port}"
            ),
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (host, port);
        bail!("system proxy toggle is unsupported on this OS")
    }
}

/// Disable OS system proxy cleanly.
pub fn disable_system_proxy() -> Result<SystemProxyStatus> {
    #[cfg(target_os = "macos")]
    {
        let services = detect_macos_active_services()?;
        for svc in &services {
            let _ = run_cmd("networksetup", &["-setwebproxystate", svc, "off"]);
            let _ = run_cmd("networksetup", &["-setsecurewebproxystate", svc, "off"]);
            let _ = run_cmd("networksetup", &["-setsocksfirewallproxystate", svc, "off"]);
        }
        Ok(SystemProxyStatus {
            supported: true,
            enabled: false,
            platform: platform_name(),
            listen_addr: None,
            detail: format!("Disabled system proxy on: {}", services.join(", ")),
        })
    }

    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        run_cmd(
            "reg",
            &[
                "add",
                key,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ],
        )?;
        Ok(SystemProxyStatus {
            supported: true,
            enabled: false,
            platform: platform_name(),
            listen_addr: None,
            detail: "Disabled Windows Internet Settings proxy".to_string(),
        })
    }

    #[cfg(target_os = "linux")]
    {
        if Command::new("gsettings").arg("--version").output().is_ok() {
            let _ = run_cmd(
                "gsettings",
                &["set", "org.gnome.system.proxy", "mode", "none"],
            );
        }
        Ok(SystemProxyStatus {
            supported: true,
            enabled: false,
            platform: platform_name(),
            listen_addr: None,
            detail: "Disabled GNOME system proxy".to_string(),
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        bail!("system proxy toggle is unsupported on this OS")
    }
}

/// Open a URL in the user's default OS browser (best-effort).
pub fn open_browser_url(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = url;
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn run_cmd(bin: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(bin).args(args).output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("{bin} {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn detect_macos_active_services() -> Result<Vec<String>> {
    let out = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()?;
    if !out.status.success() {
        bail!("networksetup -listallnetworkservices failed");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut services = Vec::new();
    for line in text.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        // Only apply to standard Wi-Fi / Ethernet / USB LAN interfaces (skip VPN/Thunderbolt Bridge)
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("wi-fi")
            || lower.contains("wifi")
            || lower.contains("ethernet")
            || lower.contains("lan")
        {
            services.push(trimmed.to_string());
        }
    }
    if services.is_empty() {
        for line in text.lines().skip(1) {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('*') {
                services.push(trimmed.to_string());
                break;
            }
        }
    }
    Ok(services)
}
