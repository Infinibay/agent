//! OS Window Geometry & App Icon Collector for Privacy-Obfuscated VM Previews over HyperBus.
//!
//! Collects only top-level window bounding boxes, semantic window kind (`app`, `dock`,
//! `desktop`), and deduplicated `32x32` PNG application icons keyed by executable basename —
//! intentionally omitting window titles and document paths — so the host (`infinigpu-host`)
//! can render sleek privacy window cards with each application's real icon centered inside
//! while keeping the desktop wallpaper and taskbar crisp.
//!
//! ## Fail-Closed Privacy Invariant
//! `WindowGeometrySnapshot::reliable` is set to `true` **only** when the OS enumerator has
//! verified visibility into the active interactive desktop session. Whenever reliable window
//! enumeration is unavailable (e.g. Wayland without compositor window-list IPC, Windows
//! Session 0 service isolation, or headless/missing tools), `reliable` MUST be `false` so
//! the host falls back to full-screen blur instead of leaking unblurred windows.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Semantic role of a top-level window for server-side privacy masking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    /// Normal user application window — MUST be obfuscated by privacy mode `windows`.
    #[default]
    App,
    /// Taskbar, panel, or dock — kept crisp in privacy mode `windows`.
    Dock,
    /// Desktop wallpaper / shell background surface — kept crisp.
    Desktop,
    /// Unclassified window — treated conservatively as `App` by the host renderer.
    Unknown,
}

/// Minimal bounding box for a visible top-level window (no title/PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub kind: WindowKind,
    /// Optional deduplicated application icon key (e.g. `explorer.exe`) referencing
    /// `WindowGeometrySnapshot::icons`. Never contains window titles or document names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_id: Option<String>,
}

/// Complete snapshot of visible top-level window geometry and deduplicated app icons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowGeometrySnapshot {
    pub screen_width: u32,
    pub screen_height: u32,
    /// `true` iff the enumerator observed the interactive session reliably.
    /// When `false`, the host MUST fail closed (full-frame blur).
    pub reliable: bool,
    pub source: String,
    pub captured_at_ns: u64,
    pub rects: Vec<WindowRect>,
    /// Deduplicated `icon_id -> base64(32x32 RGBA PNG)` map (max 16 entries, <= 8 KiB each).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub icons: HashMap<String, String>,
}

/// Maximum stdout bytes captured from the Windows Session-1 window-geometry helper.
/// Sized to comfortably hold 16 base64 PNG icons (up to ~128 KiB) + 64 window rects (~10 KiB)
/// without truncating JSON mid-payload while keeping memory strictly bounded.
pub const SESSION_HELPER_MAX_STDOUT_BYTES: usize = 256 * 1024;

impl WindowGeometrySnapshot {
    /// Construct a fail-closed snapshot indicating reliable geometry is unavailable.
    pub fn unreliable(source: impl Into<String>, captured_at_ns: u64) -> Self {
        Self {
            screen_width: 0,
            screen_height: 0,
            reliable: false,
            source: source.into(),
            captured_at_ns,
            rects: Vec::new(),
            icons: HashMap::new(),
        }
    }

    /// Return a copy with all base64 PNG icons stripped while preserving `reliable`
    /// and all window bounding boxes (used as a fallback when a transport has a 64 KiB cap).
    pub fn without_icons(&self) -> Self {
        let mut copy = self.clone();
        copy.icons.clear();
        for rect in &mut copy.rects {
            rect.icon_id = None;
        }
        copy
    }

    /// Cap and sanitize rects and icons so payloads stay compact inside one HyperBus slot.
    pub fn sanitize(&mut self) {
        const MAX_RECTS: usize = 64;
        const MAX_ICONS: usize = 16;
        const MAX_ICON_B64_BYTES: usize = 8192;

        self.rects.retain(|r| r.width > 0 && r.height > 0);
        if self.rects.len() > MAX_RECTS {
            self.rects.truncate(MAX_RECTS);
        }

        // Keep only icons referenced by surviving rects and within safe size limits.
        let mut kept = HashMap::new();
        for rect in &self.rects {
            if kept.len() >= MAX_ICONS {
                break;
            }
            if let Some(ref id) = rect.icon_id {
                if !kept.contains_key(id) {
                    if let Some(b64) = self.icons.get(id) {
                        if !b64.is_empty() && b64.len() <= MAX_ICON_B64_BYTES {
                            kept.insert(id.clone(), b64.clone());
                        }
                    }
                }
            }
        }
        self.icons = kept;
    }
}

/// Returns true if an environment variable name holds agent/service secrets and
/// must NEVER be passed into an unprivileged interactive user-session helper process.
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper == "INFINISERVICE_SHARED_SECRET"
        || upper == "INFINIBAY_AGENT_HMAC_SECRET"
        || upper == "INFINISERVICE_HMAC_MASTER_SECRET"
        || (upper.starts_with("INFINISERVICE_") && upper.contains("SECRET"))
        || (upper.starts_with("INFINIBAY_") && upper.contains("SECRET"))
}

/// Build a Windows `CREATE_UNICODE_ENVIRONMENT` double-NUL-terminated UTF-16 environment
/// block from `(key, value)` pairs, explicitly omitting sensitive service variables such as
/// `INFINISERVICE_SHARED_SECRET` and sorting keys case-insensitively as required by Win32.
pub fn build_sanitized_unicode_env_block<I>(vars: I) -> Vec<u16>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut entries: Vec<(String, String)> = vars
        .into_iter()
        .filter(|(k, v)| !k.is_empty() && !k.contains('=') && !k.contains('\0') && !v.contains('\0'))
        .filter(|(k, _)| !is_sensitive_env_key(k))
        .collect();
    entries.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0u16);
    }
    if block.is_empty() {
        block.push(0u16);
    }
    block.push(0u16);
    block
}

/// Decode a Windows double-NUL-terminated UTF-16 environment block into `(key, value)` pairs.
pub fn decode_unicode_env_block(units: &[u16]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < units.len() {
        let end = units[start..]
            .iter()
            .position(|&u| u == 0)
            .map(|p| start + p)
            .unwrap_or(units.len());
        if end == start {
            break;
        }
        let entry = String::from_utf16_lossy(&units[start..end]);
        if let Some((k, v)) = entry.split_once('=') {
            if !k.is_empty() {
                out.push((k.to_string(), v.to_string()));
            }
        }
        start = end + 1;
    }
    out
}

/// Generic bounded pipe-drain loop used to drain child stdout BEFORE waiting for exit,
/// preventing deadlocks when JSON + base64 icon output exceeds the OS pipe buffer (~4 KiB).
#[allow(dead_code)]
pub(crate) fn drain_pipe_before_exit<FRead, FExited>(
    max_store_bytes: usize,
    timeout: std::time::Duration,
    mut try_read_chunk: FRead,
    mut poll_exited: FExited,
) -> Option<Vec<u8>>
where
    FRead: FnMut(&mut [u8]) -> std::io::Result<usize>,
    FExited: FnMut() -> bool,
{
    let deadline = std::time::Instant::now() + timeout;
    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];

    loop {
        let mut drained_any = false;
        loop {
            match try_read_chunk(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    drained_any = true;
                    if raw.len() < max_store_bytes {
                        let keep = n.min(max_store_bytes - raw.len());
                        raw.extend_from_slice(&chunk[..keep]);
                    }
                }
                Err(_) => break,
            }
        }

        if poll_exited() {
            // Final non-blocking drain after child exit to collect any trailing bytes.
            while let Ok(n) = try_read_chunk(&mut chunk) {
                if n == 0 {
                    break;
                }
                if raw.len() < max_store_bytes {
                    let keep = n.min(max_store_bytes - raw.len());
                    raw.extend_from_slice(&chunk[..keep]);
                }
            }
            return Some(raw);
        }

        if std::time::Instant::now() >= deadline {
            return None;
        }

        if !drained_any {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// Compact pure-Rust standard Base64 encoder (avoids extra crate dependencies).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Classify a Win32 window class name into a `WindowKind`.
/// Returns `None` for non-content shell overlays that should be ignored.
pub fn classify_win32_window_class_opt(class_name: &str) -> Option<WindowKind> {
    match class_name {
        "Shell_TrayWnd"
        | "Shell_SecondaryTrayWnd"
        | "NotifyIconOverflowWindow"
        | "TaskListThumbnailWnd" => Some(WindowKind::Dock),
        "Progman" | "WorkerW" => Some(WindowKind::Desktop),
        "Windows.UI.Core.CoreWindow"
        | "Windows.UI.Input.InputSite.WindowClass"
        | "Shell_InputSwitchTopLevelWindow"
        | "EdgeUiInputTopWndClass"
        | "ForegroundStaging"
        | "ApplicationManager_ImmersiveShellWindow"
        | "Shell_LightDismissOverlay" => None,
        _ => Some(WindowKind::App),
    }
}

/// Classify a Win32 window class name into a `WindowKind`.
pub fn classify_win32_window_class(class_name: &str) -> WindowKind {
    classify_win32_window_class_opt(class_name).unwrap_or(WindowKind::Desktop)
}

/// Classify an X11 `_NET_WM_WINDOW_TYPE` property value into a `WindowKind`.
pub fn classify_x11_window_type(prop_output: &str) -> WindowKind {
    if prop_output.contains("_NET_WM_WINDOW_TYPE_DOCK") {
        WindowKind::Dock
    } else if prop_output.contains("_NET_WM_WINDOW_TYPE_DESKTOP") {
        WindowKind::Desktop
    } else {
        WindowKind::App
    }
}

/// Parse `xwininfo -root` output for `(width, height)`.
pub fn parse_xwininfo_root(output: &str) -> Option<(u32, u32)> {
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Width:") {
            width = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("Height:") {
            height = rest.trim().parse::<u32>().ok();
        }
    }
    match (width, height) {
        (Some(w), Some(h)) if w > 0 && h > 0 => Some((w, h)),
        _ => None,
    }
}

/// Parse `xprop -root _NET_CLIENT_LIST_STACKING` window IDs (`0x...`).
pub fn parse_xprop_client_list(output: &str) -> Option<Vec<String>> {
    let (_, rhs) = output.split_once('#')?;
    let ids: Vec<String> = rhs
        .split(',')
        .map(str::trim)
        .filter(|s| s.starts_with("0x") && s.len() > 2)
        .map(ToOwned::to_owned)
        .collect();
    Some(ids)
}

/// Parse `xwininfo -id <wid>` geometry and map state.
/// Returns `None` if the window is not `IsViewable` (e.g. minimized/unmapped) or has 0 area.
pub fn parse_xwininfo_window(output: &str) -> Option<(i32, i32, u32, u32)> {
    let mut x: Option<i32> = None;
    let mut y: Option<i32> = None;
    let mut w: Option<u32> = None;
    let mut h: Option<u32> = None;
    let mut viewable = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Absolute upper-left X:") {
            x = rest.trim().parse::<i32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("Absolute upper-left Y:") {
            y = rest.trim().parse::<i32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("Width:") {
            w = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("Height:") {
            h = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("Map State:") {
            viewable = rest.trim() == "IsViewable";
        }
    }

    if !viewable {
        return None;
    }
    match (x, y, w, h) {
        (Some(x), Some(y), Some(w), Some(h)) if w > 0 && h > 0 => Some((x, y, w, h)),
        _ => None,
    }
}

/// Parse `wmctrl -lG` lines: `<wid> <desktop> <x> <y> <w> <h> <host> <title...>`
/// Returns `(window_id_hex, desktop_idx, rect_with_default_kind)`.
pub fn parse_wmctrl_geometry(output: &str) -> Vec<(String, i32, WindowRect)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(wid) = parts.next() else { continue };
        let Some(desktop_s) = parts.next() else { continue };
        let Some(x_s) = parts.next() else { continue };
        let Some(y_s) = parts.next() else { continue };
        let Some(w_s) = parts.next() else { continue };
        let Some(h_s) = parts.next() else { continue };

        let (Ok(desktop), Ok(x), Ok(y), Ok(w), Ok(h)) = (
            desktop_s.parse::<i32>(),
            x_s.parse::<i32>(),
            y_s.parse::<i32>(),
            w_s.parse::<u32>(),
            h_s.parse::<u32>(),
        ) else {
            continue;
        };
        if w == 0 || h == 0 {
            continue;
        }
        let kind = if desktop == -1 {
            WindowKind::Dock
        } else {
            WindowKind::App
        };
        out.push((
            wid.to_string(),
            desktop,
            WindowRect {
                x,
                y,
                width: w,
                height: h,
                kind,
                icon_id: None,
            },
        ));
    }
    out
}

/// Encode an RGBA8 image resized to `32x32` into a compact Base64 PNG string.
pub fn rgba_to_icon_png_b64(width: u32, height: u32, rgba: Vec<u8>) -> Option<String> {
    use image::codecs::png::PngEncoder;
    use image::imageops::FilterType;
    use image::{ColorType, ImageEncoder, RgbaImage};

    if width == 0 || height == 0 || width > 512 || height > 512 {
        return None;
    }
    let img = RgbaImage::from_raw(width, height, rgba)?;
    let resized = if width == 32 && height == 32 {
        img
    } else {
        image::imageops::resize(&img, 32, 32, FilterType::Lanczos3)
    };
    let mut png_bytes = Vec::with_capacity(2048);
    let enc = PngEncoder::new(&mut png_bytes);
    enc.write_image(resized.as_raw(), 32, 32, ColorType::Rgba8.into())
        .ok()?;
    if png_bytes.is_empty() || png_bytes.len() > 6000 {
        return None;
    }
    Some(encode_base64(&png_bytes))
}

/// Collect current OS top-level window geometry and app icons for server-side privacy cards.
/// Never panics; returns `reliable: false` whenever visibility is uncertain.
pub fn collect_window_geometry_snapshot(now_ns: u64) -> WindowGeometrySnapshot {
    #[cfg(target_os = "linux")]
    {
        collect_linux_window_geometry(now_ns)
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows_window_geometry(now_ns)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        WindowGeometrySnapshot::unreliable("unsupported-os", now_ns)
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_window_geometry(now_ns: u64) -> WindowGeometrySnapshot {
    use std::process::Command;

    let session_type = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        || session_type.eq_ignore_ascii_case("wayland")
    {
        return WindowGeometrySnapshot::unreliable("wayland-fail-closed", now_ns);
    }

    let display = std::env::var("DISPLAY").ok().filter(|d| !d.is_empty());
    let Some(display) = display else {
        return WindowGeometrySnapshot::unreliable("linux-no-display", now_ns);
    };

    let root_out = match Command::new("xwininfo")
        .arg("-root")
        .env("DISPLAY", &display)
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return WindowGeometrySnapshot::unreliable("x11-xwininfo-unavailable", now_ns),
    };
    let Some((screen_w, screen_h)) = parse_xwininfo_root(&root_out) else {
        return WindowGeometrySnapshot::unreliable("x11-root-parse-failed", now_ns);
    };

    if let Ok(prop_out) = Command::new("xprop")
        .args(["-root", "_NET_CLIENT_LIST_STACKING"])
        .env("DISPLAY", &display)
        .output()
    {
        if prop_out.status.success() {
            let stdout = String::from_utf8_lossy(&prop_out.stdout);
            if let Some(ids) = parse_xprop_client_list(&stdout) {
                let mut rects = Vec::with_capacity(ids.len().min(64));
                // `_NET_CLIENT_LIST_STACKING` is bottom-to-top; reverse to match Win32 front-to-back.
                for wid in ids.into_iter().rev().take(64) {
                    let Ok(info_out) = Command::new("xwininfo")
                        .args(["-id", &wid])
                        .env("DISPLAY", &display)
                        .output()
                    else {
                        continue;
                    };
                    if !info_out.status.success() {
                        continue;
                    }
                    let Some((x, y, width, height)) =
                        parse_xwininfo_window(&String::from_utf8_lossy(&info_out.stdout))
                    else {
                        continue;
                    };
                    let kind = Command::new("xprop")
                        .args(["-id", &wid, "_NET_WM_WINDOW_TYPE"])
                        .env("DISPLAY", &display)
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .map(|o| classify_x11_window_type(&String::from_utf8_lossy(&o.stdout)))
                        .unwrap_or(WindowKind::App);
                    rects.push(WindowRect {
                        x,
                        y,
                        width,
                        height,
                        kind,
                        icon_id: None,
                    });
                }
                let mut snap = WindowGeometrySnapshot {
                    screen_width: screen_w,
                    screen_height: screen_h,
                    reliable: true,
                    source: "x11".to_string(),
                    captured_at_ns: now_ns,
                    rects,
                    icons: HashMap::new(),
                };
                snap.sanitize();
                return snap;
            }
        }
    }

    if let Ok(wm_out) = Command::new("wmctrl")
        .arg("-lG")
        .env("DISPLAY", &display)
        .output()
    {
        if wm_out.status.success() {
            let parsed = parse_wmctrl_geometry(&String::from_utf8_lossy(&wm_out.stdout));
            let rects = parsed.into_iter().map(|(_, _, r)| r).collect();
            let mut snap = WindowGeometrySnapshot {
                screen_width: screen_w,
                screen_height: screen_h,
                reliable: true,
                source: "x11-wmctrl".to_string(),
                captured_at_ns: now_ns,
                rects,
                icons: HashMap::new(),
            };
            snap.sanitize();
            return snap;
        }
    }

    WindowGeometrySnapshot::unreliable("x11-no-client-list", now_ns)
}

#[cfg(target_os = "windows")]
mod win_icons {
    use super::rgba_to_icon_png_b64;
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use winapi::shared::minwindef::{DWORD, LPARAM, WPARAM};
    use winapi::shared::windef::{HICON, HWND};
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::processthreadsapi::OpenProcess;
    use winapi::um::shellapi::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
    use winapi::um::winbase::QueryFullProcessImageNameW;
    use winapi::um::wingdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use winapi::um::winnt::PROCESS_QUERY_LIMITED_INFORMATION;
    use winapi::um::winuser::{
        DestroyIcon, FindWindowExW, GetClassLongPtrW, GetIconInfo, GetWindowThreadProcessId,
        SendMessageTimeoutW, GCLP_HICON, GCLP_HICONSM, ICONINFO, ICON_BIG, ICON_SMALL,
        SMTO_ABORTIFHUNG, WM_GETICON,
    };

    fn icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
        static CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn process_exe_path(pid: u32) -> Option<PathBuf> {
        if pid == 0 {
            return None;
        }
        // SAFETY: Standard Win32 `OpenProcess` + `QueryFullProcessImageNameW`.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 512];
            let mut size = buf.len() as DWORD;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
            let _ = CloseHandle(h);
            if ok == 0 || size == 0 {
                return None;
            }
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..size as usize])))
        }
    }

    /// Resolve `(icon_id, exe_path)` for `hwnd`, unwrapping Windows 10/11 UWP
    /// `ApplicationFrameHost.exe` wrappers to the real child `CoreWindow` process.
    pub fn resolve_window_app(hwnd: HWND) -> (Option<String>, Option<PathBuf>) {
        let mut pid: DWORD = 0;
        // SAFETY: `hwnd` is a valid top-level window handle.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        let mut exe_path = process_exe_path(pid);
        let is_uwp_frame = exe_path
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .map(|s| s.eq_ignore_ascii_case("applicationframehost.exe"))
            .unwrap_or(false);

        if is_uwp_frame {
            // Find the hosted UWP `Windows.UI.Core.CoreWindow` child to get the real UWP PID.
            let cls: Vec<u16> = OsStr::new("Windows.UI.Core.CoreWindow")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `hwnd` is valid; `cls` is NUL-terminated UTF-16.
            let child = unsafe {
                FindWindowExW(hwnd, std::ptr::null_mut(), cls.as_ptr(), std::ptr::null())
            };
            if !child.is_null() {
                let mut child_pid: DWORD = 0;
                unsafe {
                    GetWindowThreadProcessId(child, &mut child_pid);
                }
                if child_pid != 0 && child_pid != pid {
                    if let Some(child_exe) = process_exe_path(child_pid) {
                        exe_path = Some(child_exe);
                    }
                }
            }
        }

        let icon_id = exe_path
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .map(|s| {
                s.to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    .take(48)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty());

        (icon_id, exe_path)
    }

    /// Try to load a crisp native PNG icon from a UWP / MSIX package's `Assets` or `Images`
    /// directory tree (up to depth 2, covering Microsoft Store `Assets\AppTiles\StoreAppList*`,
    /// Windows Terminal, Photos, Settings, Calculator, etc.).
    fn load_uwp_package_icon(exe_path: &Path) -> Option<String> {
        let mut dir = exe_path.parent()?;
        for _ in 0..3 {
            let mut scan_dirs: Vec<(PathBuf, u8)> = Vec::new();
            for root_name in ["Assets", "Images"] {
                let candidate_dir = dir.join(root_name);
                if candidate_dir.is_dir() {
                    scan_dirs.push((candidate_dir, 0));
                }
            }
            if !scan_dirs.is_empty() {
                let mut candidates: Vec<(i32, PathBuf)> = Vec::new();
                let mut files_scanned: usize = 0;
                while let Some((cur_dir, depth)) = scan_dirs.pop() {
                    let Ok(entries) = std::fs::read_dir(&cur_dir) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            if depth < 2 && scan_dirs.len() < 32 {
                                scan_dirs.push((p, depth + 1));
                            }
                            continue;
                        }
                        if !p.is_file() {
                            continue;
                        }
                        files_scanned += 1;
                        if files_scanned > 256 {
                            break;
                        }
                        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
                            continue;
                        };
                        if !ext.eq_ignore_ascii_case("png") {
                            continue;
                        }
                        let name = p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        // Skip splash screens / wide tiles / monochrome contrast / badge variants.
                        if name.contains("splash")
                            || name.contains("wide")
                            || name.contains("badge")
                            || name.contains("contrast-white")
                            || name.contains("contrast-black")
                            || name.contains("contrast_white")
                            || name.contains("contrast_black")
                        {
                            continue;
                        }
                        let mut score = 0;
                        if name.contains("square44x44logo")
                            || name.contains("applist")
                            || name.contains("appicon")
                        {
                            score += 100;
                        } else if name.contains("storelogo")
                            || name.contains("square150x150logo")
                            || name.contains("medtile")
                        {
                            score += 70;
                        } else if name.contains("logo") || name.contains("icon") {
                            score += 40;
                        } else {
                            continue;
                        }
                        if name.contains("targetsize-48") || name.contains("targetsize-32") {
                            score += 35;
                        } else if name.contains("targetsize-64") || name.contains("targetsize-96") {
                            score += 28;
                        } else if name.contains("scale-200") || name.contains("scale-150") {
                            score += 20;
                        } else if name.contains("scale-100") {
                            score += 15;
                        }
                        if name.contains("altform-unplated") {
                            score += 25;
                        }
                        // Slightly prefer dark-theme or neutral icons on Harbor dark cards.
                        if name.contains("theme-light") || name.contains("lightunplated") {
                            score -= 5;
                        }
                        candidates.push((score, p));
                    }
                    if files_scanned > 256 {
                        break;
                    }
                }
                candidates.sort_by(|a, b| b.0.cmp(&a.0));
                for (_, path) in candidates.into_iter().take(6) {
                    if let Ok(dyn_img) = image::open(&path) {
                        let rgba = dyn_img.to_rgba8();
                        let (w, h) = rgba.dimensions();
                        if let Some(b64) = rgba_to_icon_png_b64(w, h, rgba.into_raw()) {
                            return Some(b64);
                        }
                    }
                }
            }
            dir = dir.parent()?;
        }
        None
    }

    fn hicon_to_png_b64(hicon: HICON) -> Option<String> {
        if hicon.is_null() {
            return None;
        }
        // SAFETY: Standard Win32 GDI icon bitmap readback with deterministic handle cleanup.
        unsafe {
            let mut ii: ICONINFO = std::mem::zeroed();
            if GetIconInfo(hicon, &mut ii) == 0 {
                return None;
            }
            let color_bmp = ii.hbmColor;
            let mask_bmp = ii.hbmMask;

            let result = (|| -> Option<String> {
                if color_bmp.is_null() {
                    return None;
                }
                let mut bm: BITMAP = std::mem::zeroed();
                if GetObjectW(
                    color_bmp.cast(),
                    std::mem::size_of::<BITMAP>() as i32,
                    (&mut bm as *mut BITMAP).cast(),
                ) == 0
                {
                    return None;
                }
                let w = bm.bmWidth;
                let h = bm.bmHeight;
                if w <= 0 || h <= 0 || w > 256 || h > 256 {
                    return None;
                }
                let hdc = CreateCompatibleDC(std::ptr::null_mut());
                if hdc.is_null() {
                    return None;
                }

                let mut bi: BITMAPINFO = std::mem::zeroed();
                bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as DWORD;
                bi.bmiHeader.biWidth = w;
                bi.bmiHeader.biHeight = -h; // top-down
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB;

                let pixel_count = (w as usize) * (h as usize);
                let mut bgra = vec![0u8; pixel_count * 4];
                let lines = GetDIBits(
                    hdc,
                    color_bmp,
                    0,
                    h as u32,
                    bgra.as_mut_ptr().cast(),
                    &mut bi,
                    DIB_RGB_COLORS,
                );
                if lines == 0 {
                    let _ = DeleteDC(hdc);
                    return None;
                }

                // Some legacy Win32 icons leave all alpha bytes at 0 and encode transparency
                // in `hbmMask` (black=opaque, white=transparent).
                let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
                if !has_alpha && !mask_bmp.is_null() {
                    let mut mask_bgra = vec![0u8; pixel_count * 4];
                    let mlines = GetDIBits(
                        hdc,
                        mask_bmp,
                        0,
                        h as u32,
                        mask_bgra.as_mut_ptr().cast(),
                        &mut bi,
                        DIB_RGB_COLORS,
                    );
                    if mlines > 0 {
                        for (px, mpx) in bgra.chunks_exact_mut(4).zip(mask_bgra.chunks_exact(4)) {
                            px[3] = if mpx[0] == 0 { 255 } else { 0 };
                        }
                    } else {
                        for px in bgra.chunks_exact_mut(4) {
                            px[3] = 255;
                        }
                    }
                }
                let _ = DeleteDC(hdc);

                // BGRA -> RGBA in place
                for px in bgra.chunks_exact_mut(4) {
                    px.swap(0, 2);
                }
                rgba_to_icon_png_b64(w as u32, h as u32, bgra)
            })();

            if !color_bmp.is_null() {
                let _ = DeleteObject(color_bmp.cast());
            }
            if !mask_bmp.is_null() {
                let _ = DeleteObject(mask_bmp.cast());
            }
            result
        }
    }

    fn extract_exe_shell_icon(exe_path: &Path) -> Option<String> {
        let wide: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; `SHGetFileInfoW` owns `hIcon` which we destroy.
        unsafe {
            let mut shfi: SHFILEINFOW = std::mem::zeroed();
            let rc = SHGetFileInfoW(
                wide.as_ptr(),
                0,
                &mut shfi,
                std::mem::size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            );
            if rc == 0 || shfi.hIcon.is_null() {
                return None;
            }
            let out = hicon_to_png_b64(shfi.hIcon);
            let _ = DestroyIcon(shfi.hIcon);
            out
        }
    }

    fn extract_hwnd_icon(hwnd: HWND) -> Option<String> {
        // SAFETY: Bounded 50ms `SendMessageTimeoutW` prevents hanging on unresponsive windows.
        unsafe {
            for icon_kind in [ICON_BIG as WPARAM, ICON_SMALL as WPARAM] {
                let mut res: usize = 0;
                let ok = SendMessageTimeoutW(
                    hwnd,
                    WM_GETICON,
                    icon_kind,
                    0 as LPARAM,
                    SMTO_ABORTIFHUNG,
                    50,
                    &mut res,
                );
                if ok != 0 && res != 0 {
                    if let Some(b64) = hicon_to_png_b64(res as HICON) {
                        return Some(b64);
                    }
                }
            }
            for idx in [GCLP_HICON, GCLP_HICONSM] {
                let h = GetClassLongPtrW(hwnd, idx) as HICON;
                if !h.is_null() {
                    if let Some(b64) = hicon_to_png_b64(h) {
                        return Some(b64);
                    }
                }
            }
        }
        None
    }

    /// Return cached or freshly extracted `32x32` PNG Base64 icon for `(hwnd, icon_id, exe_path)`.
    pub fn get_or_extract_icon(
        hwnd: HWND,
        icon_id: &str,
        exe_path: Option<&Path>,
    ) -> Option<String> {
        if let Ok(cache) = icon_cache().lock() {
            if let Some(cached) = cache.get(icon_id) {
                return cached.clone();
            }
        }

        // Prefer native UWP package PNG assets for MSIX/Store apps (e.g. Microsoft Store,
        // Windows Terminal), then live window HICON, then shell executable icon.
        let extracted = exe_path
            .and_then(load_uwp_package_icon)
            .or_else(|| extract_hwnd_icon(hwnd))
            .or_else(|| exe_path.and_then(extract_exe_shell_icon));

        if let Ok(mut cache) = icon_cache().lock() {
            if cache.len() >= 128 {
                cache.clear();
            }
            cache.insert(icon_id.to_string(), extracted.clone());
        }
        extracted
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_window_geometry(now_ns: u64) -> WindowGeometrySnapshot {
    use std::sync::{Once, OnceLock};
    use winapi::shared::minwindef::{BOOL, DWORD, LPARAM, TRUE};
    use winapi::shared::windef::{HWND, RECT};
    use winapi::um::libloaderapi::{FreeLibrary, GetProcAddress, LoadLibraryA};
    use winapi::um::processthreadsapi::{GetCurrentProcessId, ProcessIdToSessionId};
    use winapi::um::winbase::WTSGetActiveConsoleSessionId;
    use winapi::um::winuser::{
        EnumWindows, GetClassNameW, GetSystemMetrics, GetWindowLongW, GetWindowRect, IsIconic,
        IsWindowVisible, GWL_EXSTYLE, SM_CXSCREEN, SM_CYSCREEN, WS_EX_TOOLWINDOW,
    };

    // Enable per-monitor DPI awareness (v2) once per process so coordinates match physical
    // framebuffer pixels (e.g. 1920x1080) even under 125%/150% Windows DPI scaling,
    // without leaking `user32.dll` loader reference counts on every poll.
    static DPI_AWARENESS_INIT: Once = Once::new();
    DPI_AWARENESS_INIT.call_once(|| unsafe {
        let user32 = LoadLibraryA(b"user32.dll\0".as_ptr() as *const i8);
        if !user32.is_null() {
            let sym = GetProcAddress(
                user32,
                b"SetProcessDpiAwarenessContext\0".as_ptr() as *const i8,
            );
            if !sym.is_null() {
                type SetDpiFn = unsafe extern "system" fn(isize) -> BOOL;
                let f: SetDpiFn = std::mem::transmute(sym);
                let _ = f(-4isize);
            }
            let _ = FreeLibrary(user32);
        }
    });

    let mut my_session: DWORD = 0;
    let pid_ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut my_session) };
    let active_console = unsafe { WTSGetActiveConsoleSessionId() };
    if pid_ok != 0 && my_session == 0 && active_console != 0 && active_console != 0xFFFF_FFFF {
        if let Some(snap) = collect_via_interactive_user_session(active_console, now_ns) {
            return snap;
        }
        return WindowGeometrySnapshot::unreliable("win32-session0-isolated", now_ns);
    }

    let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    if screen_w <= 0 || screen_h <= 0 {
        return WindowGeometrySnapshot::unreliable("win32-no-screen", now_ns);
    }

    type DwmGetWindowAttributeFn =
        unsafe extern "system" fn(HWND, DWORD, *mut std::ffi::c_void, DWORD) -> i32;
    // Resolve `DwmGetWindowAttribute` once per process (keeping one module ref only if resolved).
    static DWM_GET_ATTR: OnceLock<Option<DwmGetWindowAttributeFn>> = OnceLock::new();
    let dwm_get_attr: Option<DwmGetWindowAttributeFn> = *DWM_GET_ATTR.get_or_init(|| unsafe {
        let dwm = LoadLibraryA(b"dwmapi.dll\0".as_ptr() as *const i8);
        if dwm.is_null() {
            None
        } else {
            let sym = GetProcAddress(dwm, b"DwmGetWindowAttribute\0".as_ptr() as *const i8);
            if sym.is_null() {
                let _ = FreeLibrary(dwm);
                None
            } else {
                Some(std::mem::transmute(sym))
            }
        }
    });

    struct EnumCtx {
        rects: Vec<WindowRect>,
        icons: HashMap<String, String>,
        dwm_get_attr: Option<DwmGetWindowAttributeFn>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam == 0 {
            return TRUE;
        }
        let ctx = unsafe { &mut *(lparam as *mut EnumCtx) };
        if ctx.rects.len() >= 64 {
            return TRUE;
        }
        if unsafe { IsWindowVisible(hwnd) } == 0 || unsafe { IsIconic(hwnd) } != 0 {
            return TRUE;
        }

        let mut class_buf = [0u16; 128];
        let class_len =
            unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
        let class_name = if class_len > 0 {
            String::from_utf16_lossy(&class_buf[..class_len as usize])
        } else {
            String::new()
        };
        let Some(kind) = classify_win32_window_class_opt(&class_name) else {
            return TRUE;
        };

        if kind == WindowKind::App {
            if let Some(dwm_fn) = ctx.dwm_get_attr {
                let mut cloaked: DWORD = 0;
                let hr = unsafe {
                    dwm_fn(
                        hwnd,
                        14, // DWMWA_CLOAKED
                        (&mut cloaked as *mut DWORD).cast(),
                        std::mem::size_of::<DWORD>() as DWORD,
                    )
                };
                if hr == 0 && cloaked != 0 {
                    return TRUE;
                }
            }
            let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
            if (ex_style & WS_EX_TOOLWINDOW) != 0 {
                return TRUE;
            }
        }

        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let got_dwm = if kind == WindowKind::App {
            if let Some(dwm_fn) = ctx.dwm_get_attr {
                unsafe {
                    dwm_fn(
                        hwnd,
                        9, // DWMWA_EXTENDED_FRAME_BOUNDS
                        (&mut rect as *mut RECT).cast(),
                        std::mem::size_of::<RECT>() as DWORD,
                    ) == 0
                }
            } else {
                false
            }
        } else {
            false
        };
        if !got_dwm && unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
            return TRUE;
        }
        let w = rect.right.saturating_sub(rect.left);
        let h = rect.bottom.saturating_sub(rect.top);
        if w < 16 || h < 16 {
            return TRUE;
        }

        let mut icon_id = None;
        if kind == WindowKind::App {
            let (resolved_id, exe_path) = win_icons::resolve_window_app(hwnd);
            if let Some(ref id) = resolved_id {
                if !ctx.icons.contains_key(id) && ctx.icons.len() < 16 {
                    if let Some(b64) =
                        win_icons::get_or_extract_icon(hwnd, id, exe_path.as_deref())
                    {
                        ctx.icons.insert(id.clone(), b64);
                    }
                }
                if ctx.icons.contains_key(id) {
                    icon_id = resolved_id;
                }
            }
        }

        ctx.rects.push(WindowRect {
            x: rect.left,
            y: rect.top,
            width: w as u32,
            height: h as u32,
            kind,
            icon_id,
        });
        TRUE
    }

    let mut ctx = EnumCtx {
        rects: Vec::with_capacity(16),
        icons: HashMap::new(),
        dwm_get_attr,
    };
    let ok = unsafe { EnumWindows(Some(enum_cb), (&mut ctx as *mut EnumCtx) as LPARAM) };
    if ok == 0 {
        return WindowGeometrySnapshot::unreliable("win32-enum-failed", now_ns);
    }

    let mut snap = WindowGeometrySnapshot {
        screen_width: screen_w as u32,
        screen_height: screen_h as u32,
        reliable: true,
        source: "win32".to_string(),
        captured_at_ns: now_ns,
        rects: ctx.rects,
        icons: ctx.icons,
    };
    snap.sanitize();
    snap
}

#[cfg(target_os = "windows")]
fn collect_via_interactive_user_session(
    session_id: u32,
    now_ns: u64,
) -> Option<WindowGeometrySnapshot> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use winapi::shared::minwindef::{BOOL, DWORD, FALSE, LPVOID, TRUE};
    use winapi::shared::ntdef::HANDLE;
    use winapi::um::fileapi::{CreateFileA, ReadFile, OPEN_EXISTING};
    use winapi::um::handleapi::{CloseHandle, SetHandleInformation, INVALID_HANDLE_VALUE};
    use winapi::um::libloaderapi::{FreeLibrary, GetProcAddress, LoadLibraryA};
    use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
    use winapi::um::namedpipeapi::{CreatePipe, PeekNamedPipe};
    use winapi::um::processthreadsapi::{
        CreateProcessAsUserW, TerminateProcess, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use winapi::um::synchapi::WaitForSingleObject;
    use winapi::um::winbase::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, HANDLE_FLAG_INHERIT, STARTF_USESTDHANDLES,
        WAIT_OBJECT_0,
    };
    use winapi::um::winnt::{FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_WRITE};

    let exe = std::env::current_exe().ok()?;
    let cmd_str = format!("\"{}\" --collect-window-geometry", exe.display());
    let mut cmd_wide: Vec<u16> = OsStr::new(&cmd_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut desktop_wide: Vec<u16> = OsStr::new("winsta0\\default")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let wts = LoadLibraryA(b"wtsapi32.dll\0".as_ptr() as *const i8);
        if wts.is_null() {
            return None;
        }
        let sym = GetProcAddress(wts, b"WTSQueryUserToken\0".as_ptr() as *const i8);
        if sym.is_null() {
            let _ = FreeLibrary(wts);
            return None;
        }
        type WtsQueryUserTokenFn = unsafe extern "system" fn(DWORD, *mut HANDLE) -> BOOL;
        let wts_query: WtsQueryUserTokenFn = std::mem::transmute(sym);

        let mut user_token: HANDLE = std::ptr::null_mut();
        let got_token = wts_query(session_id, &mut user_token) != 0 && !user_token.is_null();
        let _ = FreeLibrary(wts);
        if !got_token {
            return None;
        }

        // Build a sanitized Unicode environment block for `user_token` (preferring
        // `CreateEnvironmentBlock(user_token, FALSE)` and ALWAYS stripping
        // `INFINISERVICE_SHARED_SECRET` and related service secrets before spawning
        // into the untrusted interactive user session).
        let user_vars = query_user_env_vars(user_token)
            .unwrap_or_else(|| std::env::vars().collect());
        let mut env_block = build_sanitized_unicode_env_block(user_vars);

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: TRUE,
        };
        let mut read_pipe: HANDLE = std::ptr::null_mut();
        let mut write_pipe: HANDLE = std::ptr::null_mut();
        if CreatePipe(&mut read_pipe, &mut write_pipe, &mut sa, 0) == 0 {
            let _ = CloseHandle(user_token);
            return None;
        }
        let _ = SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

        // Isolate child stderr to NUL so warnings/CRT messages NEVER corrupt the stdout JSON pipe.
        let nul_stderr = CreateFileA(
            b"NUL\0".as_ptr() as *const i8,
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &mut sa,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        let stderr_handle = if nul_stderr == INVALID_HANDLE_VALUE {
            std::ptr::null_mut()
        } else {
            nul_stderr
        };

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as DWORD;
        si.lpDesktop = desktop_wide.as_mut_ptr();
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = write_pipe;
        si.hStdError = stderr_handle;

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessAsUserW(
            user_token,
            std::ptr::null(),
            cmd_wide.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            TRUE,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_mut_ptr() as LPVOID,
            std::ptr::null(),
            &mut si,
            &mut pi,
        );
        let _ = CloseHandle(user_token);
        let _ = CloseHandle(write_pipe);
        if !stderr_handle.is_null() {
            let _ = CloseHandle(stderr_handle);
        }

        if created == FALSE {
            let _ = CloseHandle(read_pipe);
            return None;
        }

        // Drain `read_pipe` continuously BEFORE waiting for child exit so payloads
        // larger than the 4 KiB Win32 anonymous pipe buffer (JSON + base64 icons)
        // never deadlock `WriteFile` against `WaitForSingleObject`.
        let raw_opt = drain_pipe_before_exit(
            SESSION_HELPER_MAX_STDOUT_BYTES,
            std::time::Duration::from_millis(2500),
            |buf| {
                let mut avail: DWORD = 0;
                let peek_ok = PeekNamedPipe(
                    read_pipe,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut avail,
                    std::ptr::null_mut(),
                );
                if peek_ok == 0 || avail == 0 {
                    return Ok(0);
                }
                let to_read = (avail as usize).min(buf.len()) as DWORD;
                let mut n_read: DWORD = 0;
                let ok = ReadFile(
                    read_pipe,
                    buf.as_mut_ptr().cast(),
                    to_read,
                    &mut n_read,
                    std::ptr::null_mut(),
                );
                if ok == 0 {
                    Ok(0)
                } else {
                    Ok(n_read as usize)
                }
            },
            || WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0,
        );

        let raw = match raw_opt {
            Some(bytes) => bytes,
            None => {
                let _ = TerminateProcess(pi.hProcess, 1);
                let _ = WaitForSingleObject(pi.hProcess, 250);
                let _ = CloseHandle(pi.hThread);
                let _ = CloseHandle(pi.hProcess);
                let _ = CloseHandle(read_pipe);
                return None;
            }
        };

        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        let _ = CloseHandle(read_pipe);

        let mut snap: WindowGeometrySnapshot = serde_json::from_slice(&raw).ok()?;
        snap.captured_at_ns = now_ns;
        snap.sanitize();
        if snap.reliable {
            Some(snap)
        } else {
            None
        }
    }
}

#[cfg(target_os = "windows")]
unsafe fn query_user_env_vars(
    user_token: winapi::shared::ntdef::HANDLE,
) -> Option<Vec<(String, String)>> {
    use winapi::shared::minwindef::{BOOL, FALSE, LPVOID};
    use winapi::shared::ntdef::HANDLE;
    use winapi::um::libloaderapi::{FreeLibrary, GetProcAddress, LoadLibraryA};

    let userenv = LoadLibraryA(b"userenv.dll\0".as_ptr() as *const i8);
    if userenv.is_null() {
        return None;
    }
    let create_sym = GetProcAddress(userenv, b"CreateEnvironmentBlock\0".as_ptr() as *const i8);
    let destroy_sym = GetProcAddress(userenv, b"DestroyEnvironmentBlock\0".as_ptr() as *const i8);
    if create_sym.is_null() || destroy_sym.is_null() {
        let _ = FreeLibrary(userenv);
        return None;
    }

    type CreateEnvBlockFn = unsafe extern "system" fn(*mut LPVOID, HANDLE, BOOL) -> BOOL;
    type DestroyEnvBlockFn = unsafe extern "system" fn(LPVOID) -> BOOL;
    let create_env: CreateEnvBlockFn = std::mem::transmute(create_sym);
    let destroy_env: DestroyEnvBlockFn = std::mem::transmute(destroy_sym);

    let mut env_ptr: LPVOID = std::ptr::null_mut();
    if create_env(&mut env_ptr, user_token, FALSE) == 0 || env_ptr.is_null() {
        let _ = FreeLibrary(userenv);
        return None;
    }

    // Walk double-NUL-terminated UTF-16 block (capped at 64 KiB of u16 units defensively).
    let base = env_ptr as *const u16;
    let mut len = 0usize;
    const MAX_UNITS: usize = 65536;
    while len + 1 < MAX_UNITS {
        let cur = *base.add(len);
        let next = *base.add(len + 1);
        len += 1;
        if cur == 0 && next == 0 {
            len += 1;
            break;
        }
    }
    let slice = std::slice::from_raw_parts(base, len);
    let vars = decode_unicode_env_block(slice);
    let _ = destroy_env(env_ptr);
    let _ = FreeLibrary(userenv);
    Some(vars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_base64_and_rgba_png_icon() {
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        let rgba = vec![200u8; 16 * 16 * 4];
        let b64 = rgba_to_icon_png_b64(16, 16, rgba).expect("valid PNG b64");
        assert!(b64.starts_with("iVBORw0KGgo"));
    }

    #[test]
    fn parses_xwininfo_root_dimensions() {
        let sample = r#"
  Width: 1920
  Height: 1080
"#;
        assert_eq!(parse_xwininfo_root(sample), Some((1920, 1080)));
        assert_eq!(parse_xwininfo_root("Width: 0\nHeight: 1080"), None);
    }

    #[test]
    fn parses_xprop_client_list_and_window_types() {
        let list = "_NET_CLIENT_LIST_STACKING(WINDOW): window id # 0x1600003, 0x2200007\n";
        assert_eq!(
            parse_xprop_client_list(list),
            Some(vec!["0x1600003".to_string(), "0x2200007".to_string()])
        );
        assert_eq!(
            classify_x11_window_type("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DOCK"),
            WindowKind::Dock
        );
        assert_eq!(
            classify_x11_window_type("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DESKTOP"),
            WindowKind::Desktop
        );
        assert_eq!(
            classify_x11_window_type("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_NORMAL"),
            WindowKind::App
        );
    }

    #[test]
    fn parses_wmctrl_geometry_and_classifies_docks() {
        let out = "\
0x01200003 -1 0    1040 1920 40   host Top Panel\n\
0x02400007  0 100  80   1024 768  host Firefox\n";
        let rows = parse_wmctrl_geometry(out);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].2.kind, WindowKind::Dock);
        assert_eq!(rows[1].2.kind, WindowKind::App);
    }

    #[test]
    fn classifies_win32_shell_classes() {
        assert_eq!(classify_win32_window_class("Shell_TrayWnd"), WindowKind::Dock);
        assert_eq!(classify_win32_window_class("Progman"), WindowKind::Desktop);
        assert_eq!(classify_win32_window_class("Chrome_WidgetWin_1"), WindowKind::App);
        assert_eq!(classify_win32_window_class_opt("Windows.UI.Core.CoreWindow"), None);
    }

    #[test]
    fn snapshot_sanitize_drops_unreferenced_icons_and_caps_rects() {
        let mut icons = HashMap::new();
        icons.insert("explorer.exe".to_string(), "iVBORw0KGgo=".to_string());
        icons.insert("unused.exe".to_string(), "iVBORw0KGgo=".to_string());

        let mut snap = WindowGeometrySnapshot {
            screen_width: 1920,
            screen_height: 1080,
            reliable: true,
            source: "win32".to_string(),
            captured_at_ns: 42,
            rects: vec![WindowRect {
                x: 10,
                y: 20,
                width: 800,
                height: 600,
                kind: WindowKind::App,
                icon_id: Some("explorer.exe".to_string()),
            }],
            icons,
        };
        snap.sanitize();
        assert_eq!(snap.icons.len(), 1);
        assert!(snap.icons.contains_key("explorer.exe"));
    }

    #[test]
    fn sanitized_env_block_strips_shared_secret_and_preserves_safe_vars() {
        let block = build_sanitized_unicode_env_block(vec![
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
            (
                "INFINISERVICE_SHARED_SECRET".to_string(),
                "top-secret-hmac-key".to_string(),
            ),
            (
                "infiniservice_shared_secret".to_string(),
                "lower-case-secret".to_string(),
            ),
            (
                "INFINIBAY_AGENT_HMAC_SECRET".to_string(),
                "master-secret".to_string(),
            ),
            ("USERNAME".to_string(), "alice".to_string()),
        ]);
        // Must be double-NUL terminated for Win32 CREATE_UNICODE_ENVIRONMENT
        assert!(block.ends_with(&[0, 0]));
        let decoded = decode_unicode_env_block(&block);
        assert_eq!(decoded.len(), 2);
        assert!(decoded.iter().all(|(k, _)| !k.to_ascii_uppercase().contains("SECRET")));
        assert!(decoded.iter().any(|(k, v)| k == "SystemRoot" && v == r"C:\Windows"));
        assert!(decoded.iter().any(|(k, v)| k == "USERNAME" && v == "alice"));
    }

    #[test]
    fn drain_pipe_before_exit_handles_payloads_larger_than_4k_without_deadlock() {
        // Simulate a child that cannot exit until all 16 KiB (> 4 KiB OS pipe buffer)
        // have been drained from the pipe.
        let payload = vec![b'X'; 16 * 1024];
        let cursor = std::cell::Cell::new(0usize);
        let drained = drain_pipe_before_exit(
            64 * 1024,
            std::time::Duration::from_millis(500),
            |buf| {
                let pos = cursor.get();
                if pos >= payload.len() {
                    return Ok(0);
                }
                let n = (payload.len() - pos).min(2048).min(buf.len());
                buf[..n].copy_from_slice(&payload[pos..pos + n]);
                cursor.set(pos + n);
                Ok(n)
            },
            || cursor.get() >= payload.len(),
        )
        .expect("pipe drain should complete before timeout");
        assert_eq!(drained.len(), 16 * 1024);
        assert_eq!(drained, payload);
    }

    #[test]
    fn session_helper_stdout_cap_handles_16_large_icons_and_64_rects_without_truncation() {
        let mut icons = HashMap::new();
        let mut rects = Vec::with_capacity(64);
        for i in 0..16 {
            let id = format!("app{}.exe", i);
            // 6 KiB base64 PNG per icon -> ~96 KiB total (> old 64 KiB cap)
            icons.insert(id, "A".repeat(6144));
        }
        for i in 0..64 {
            rects.push(WindowRect {
                x: (i * 10) as i32,
                y: (i * 5) as i32,
                width: 640,
                height: 480,
                kind: WindowKind::App,
                icon_id: Some(format!("app{}.exe", i % 16)),
            });
        }
        let snap = WindowGeometrySnapshot {
            screen_width: 1920,
            screen_height: 1080,
            reliable: true,
            source: "win32".to_string(),
            captured_at_ns: 12345,
            rects,
            icons,
        };
        let encoded = serde_json::to_vec(&snap).unwrap();
        assert!(
            encoded.len() > 64 * 1024,
            "test fixture should exceed legacy 64 KiB cap (got {} B)",
            encoded.len()
        );
        assert!(encoded.len() <= SESSION_HELPER_MAX_STDOUT_BYTES);

        let cursor = std::cell::Cell::new(0usize);
        let drained = drain_pipe_before_exit(
            SESSION_HELPER_MAX_STDOUT_BYTES,
            std::time::Duration::from_millis(500),
            |buf| {
                let pos = cursor.get();
                if pos >= encoded.len() {
                    return Ok(0);
                }
                let n = (encoded.len() - pos).min(4096).min(buf.len());
                buf[..n].copy_from_slice(&encoded[pos..pos + n]);
                cursor.set(pos + n);
                Ok(n)
            },
            || cursor.get() >= encoded.len(),
        )
        .expect("pipe drain must complete without truncation");

        let decoded: WindowGeometrySnapshot =
            serde_json::from_slice(&drained).expect("full >64 KiB JSON must parse cleanly");
        assert!(decoded.reliable);
        assert_eq!(decoded.rects.len(), 64);
        assert_eq!(decoded.icons.len(), 16);

        let stripped = decoded.without_icons();
        assert!(stripped.reliable);
        assert_eq!(stripped.rects.len(), 64);
        assert!(stripped.icons.is_empty());
        assert!(stripped.rects.iter().all(|r| r.icon_id.is_none()));
    }
}
