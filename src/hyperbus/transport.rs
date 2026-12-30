//! HyperBus Dual Transport: Mode 1 (PCIe BAR2 SHM zero-copy) & Mode 2 (`AF_VSOCK` port 4859 fallback)
//!
//! Automatic detection at startup:
//! 1. Probe PCIe device `0x4859:0x0300` (or explicit `INFINISERVICE_HBUS_SHM_PATH` / `/dev/helios_shm*` / `/dev/uio*`).
//! 2. If PCIe BAR2 SHM is unavailable (first boot, generic Linux, Confidential VM), cleanly degrade
//!    to `AF_VSOCK` port `4859` (`VMADDR_CID_HOST = 2`) using the **exact same 32-byte binary
//!    `HBusRpcHeader` + payload framing**.
//!
//! Legacy `virtio-serial` (`org.infinibay.agent`), Red Hat `vioserial`, and QGA (`org.qemu.guest_agent.0`)
//! are completely removed.

use crate::hyperbus::abi::*;
use crate::hyperbus::shm::{ExtendedTelemetry, LiveHBusRegion, TelemetryPage, TelemetrySnapshot};
use anyhow::{anyhow, Result};
use log::{debug, info, warn};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Mode 1: Direct PCIe BAR2 / `helios_shm` / `memfd` 3-plane zero-copy fabric
    PcieShm,
    /// Mode 2: Automatic binary `AF_VSOCK` port 4859 fallback (same 32 B framing)
    VsockFallback,
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportMode::PcieShm => write!(f, "pcie-shm"),
            TransportMode::VsockFallback => write!(f, "vsock-fallback"),
        }
    }
}

/// Discovered PCIe HyperBus (`0x4859:0x0300`) device metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcieHBusDevice {
    pub bdf: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsys_vendor: u16,
    pub subsys_device: u16,
    pub shm_path: PathBuf,
}

/// Configuration for HyperBus transport auto-detection and connection.
#[derive(Debug, Clone)]
pub struct HyperBusTransportConfig {
    /// Optional explicit SHM device/file path (overrides PCIe sysfs auto-detection)
    pub shm_path_override: Option<PathBuf>,
    /// Target `AF_VSOCK` CID (default: `HBUS_HOST_VSOCK_CID` = 2)
    pub vsock_cid: u32,
    /// Target `AF_VSOCK` port (default: `HBUS_DEFAULT_VSOCK_PORT` = 4859)
    pub vsock_port: u32,
    /// Initial session epoch (must be >= 1)
    pub initial_session_epoch: u64,
    /// Initial granted capability bitmask (deny-by-default; explicit opt-in per channel)
    pub granted_caps: u64,
    /// Initial RPC flow-control credits
    pub initial_credits: u64,
    /// Read timeout in milliseconds for non-blocking stream reads
    pub read_timeout_ms: u64,
    /// Shared memory geometry layout
    pub layout: HBusMemfdLayout,
}

impl Default for HyperBusTransportConfig {
    fn default() -> Self {
        let epoch = 1;
        Self {
            shm_path_override: None,
            vsock_cid: HBUS_HOST_VSOCK_CID,
            vsock_port: HBUS_DEFAULT_VSOCK_PORT,
            initial_session_epoch: epoch,
            // Deny-by-default: only CONTROL + INTROSPECT + SYS_EXEC enabled by default for agent ops;
            // PORT_HINT, SECRET_SIGN, MOUNT_RW, COMPUTER_USE require explicit host/config opt-in.
            granted_caps: HBUS_CAP_CONTROL | HBUS_CAP_INTROSPECT | HBUS_CAP_SYS_EXEC | HBUS_CAP_QUIESCE,
            initial_credits: 256,
            read_timeout_ms: 200,
            layout: HBusMemfdLayout::default_with_epoch(epoch),
        }
    }
}

// ============================================================================
// PCIe Device Auto-Detection (`0x4859:0x0300`)
// ============================================================================

/// Scan Linux sysfs `/sys/bus/pci/devices/*` and `/dev/helios_shm*` for HyperBus `0x4859:0x0300`.
pub fn detect_pcie_hbus_device() -> Option<PcieHBusDevice> {
    #[cfg(target_os = "linux")]
    {
        // 1. Check unified micro-driver char device first (`/dev/helios_shm_hbus` or `/dev/helios_shm0`)
        for dev_path in ["/dev/helios_shm_hbus", "/dev/helios_shm0", "/dev/infinibay_bus"] {
            let p = Path::new(dev_path);
            if p.exists() {
                return Some(PcieHBusDevice {
                    bdf: dev_path.to_string(),
                    vendor_id: HBUS_VENDOR_ID,
                    device_id: HBUS_DEVICE_ID,
                    subsys_vendor: HBUS_SUBSYS_VENDOR,
                    subsys_device: HBUS_SUBSYS_DEVICE,
                    shm_path: p.to_path_buf(),
                });
            }
        }

        // 2. Scan `/sys/bus/pci/devices/*` for Vendor `0x4859` & Device `0x0300`
        let pci_root = Path::new("/sys/bus/pci/devices");
        if let Ok(entries) = std::fs::read_dir(pci_root) {
            for entry in entries.flatten() {
                let dir = entry.path();
                let vendor = read_hex_u16(&dir.join("vendor"));
                let device = read_hex_u16(&dir.join("device"));
                if vendor == Some(HBUS_VENDOR_ID) && device == Some(HBUS_DEVICE_ID) {
                    let subsys_vendor = read_hex_u16(&dir.join("subsystem_vendor"))
                        .unwrap_or(HBUS_SUBSYS_VENDOR);
                    let subsys_device = read_hex_u16(&dir.join("subsystem_device"))
                        .unwrap_or(HBUS_SUBSYS_DEVICE);
                    let bdf = entry.file_name().to_string_lossy().to_string();

                    // Prefer UIO device if bound, otherwise BAR2 `resource2`
                    let shm_path = find_uio_device_for_pci(&dir)
                        .unwrap_or_else(|| dir.join("resource2"));

                    return Some(PcieHBusDevice {
                        bdf,
                        vendor_id: HBUS_VENDOR_ID,
                        device_id: HBUS_DEVICE_ID,
                        subsys_vendor,
                        subsys_device,
                        shm_path,
                    });
                }
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        // Unified micro-driver device node exposed by `infinibay_bus.sys` / `helios_shm.sys`
        let dev_path = Path::new(r"\\.\infinibay_bus");
        if dev_path.exists() {
            return Some(PcieHBusDevice {
                bdf: "PCI\\VEN_4859&DEV_0300".to_string(),
                vendor_id: HBUS_VENDOR_ID,
                device_id: HBUS_DEVICE_ID,
                subsys_vendor: HBUS_SUBSYS_VENDOR,
                subsys_device: HBUS_SUBSYS_DEVICE,
                shm_path: dev_path.to_path_buf(),
            });
        }
        None
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn read_hex_u16(path: &Path) -> Option<u16> {
    let txt = std::fs::read_to_string(path).ok()?;
    let trimmed = txt.trim().trim_start_matches("0x").trim_start_matches("0X");
    u16::from_str_radix(trimmed, 16).ok()
}

#[cfg(target_os = "linux")]
fn find_uio_device_for_pci(pci_dir: &Path) -> Option<PathBuf> {
    let uio_dir = pci_dir.join("uio");
    let entries = std::fs::read_dir(uio_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("uio") {
            let dev = PathBuf::from(format!("/dev/{}", name));
            if dev.exists() {
                return Some(dev);
            }
        }
    }
    None
}

// ============================================================================
// Raw Linux `AF_VSOCK` Stream (`SOCK_STREAM`, port 4859)
// ============================================================================

#[cfg(target_os = "linux")]
pub struct VsockStream {
    fd: i32,
    peer_cid: u32,
    peer_port: u32,
}

#[cfg(target_os = "linux")]
impl VsockStream {
    /// Connect to `(cid, port)` over Linux `AF_VSOCK` (`libc::AF_VSOCK = 40`).
    pub fn connect(cid: u32, port: u32, read_timeout_ms: u64) -> Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(anyhow!(
                "socket(AF_VSOCK) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = cid;

        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!(
                "connect(AF_VSOCK cid={}, port={}) failed: {}",
                cid,
                port,
                err
            ));
        }

        let stream = Self {
            fd,
            peer_cid: cid,
            peer_port: port,
        };
        stream.set_read_timeout_ms(read_timeout_ms)?;
        Ok(stream)
    }

    pub fn from_raw_fd(fd: i32, peer_cid: u32, peer_port: u32, read_timeout_ms: u64) -> Result<Self> {
        let stream = Self {
            fd,
            peer_cid,
            peer_port,
        };
        stream.set_read_timeout_ms(read_timeout_ms)?;
        Ok(stream)
    }

    pub fn peer_cid(&self) -> u32 {
        self.peer_cid
    }

    pub fn peer_port(&self) -> u32 {
        self.peer_port
    }

    pub fn set_read_timeout_ms(&self, ms: u64) -> Result<()> {
        let tv = libc::timeval {
            tv_sec: (ms / 1000) as libc::time_t,
            tv_usec: ((ms % 1000) * 1000) as libc::suseconds_t,
        };
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(anyhow!(
                "setsockopt(SO_RCVTIMEO) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn write_all_bytes(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = unsafe {
                libc::send(
                    self.fd,
                    buf.as_ptr() as *const libc::c_void,
                    buf.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("AF_VSOCK send failed: {}", err));
            }
            if n == 0 {
                return Err(anyhow!("AF_VSOCK peer closed during send"));
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }

    /// Read exact bytes; returns `Ok(false)` on read timeout (no frame pending), `Ok(true)` when filled.
    pub fn read_exact_or_timeout(&mut self, buf: &mut [u8]) -> Result<bool> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = unsafe {
                libc::recv(
                    self.fd,
                    buf[offset..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - offset,
                    0,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut
                {
                    if offset == 0 {
                        return Ok(false);
                    }
                    return Err(anyhow!("AF_VSOCK timed out mid-frame ({}/{})", offset, buf.len()));
                }
                return Err(anyhow!("AF_VSOCK recv failed: {}", err));
            }
            if n == 0 {
                return Err(anyhow!("AF_VSOCK peer closed connection"));
            }
            offset += n as usize;
        }
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
impl Drop for VsockStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

/// Linux `AF_VSOCK` listener (used for live `VMADDR_CID_LOCAL` loopback integration tests).
#[cfg(target_os = "linux")]
pub struct VsockListener {
    fd: i32,
    port: u32,
}

#[cfg(target_os = "linux")]
impl VsockListener {
    pub fn bind(cid: u32, port: u32) -> Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(anyhow!(
                "socket(AF_VSOCK) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = cid;

        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!("bind(AF_VSOCK cid={}, port={}) failed: {}", cid, port, err));
        }

        let lrc = unsafe { libc::listen(fd, 8) };
        if lrc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!("listen(AF_VSOCK) failed: {}", err));
        }

        // Retrieve ephemeral port if port == VMADDR_PORT_ANY
        let mut bound_addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        let bound_port = if unsafe {
            libc::getsockname(
                fd,
                &mut bound_addr as *mut libc::sockaddr_vm as *mut libc::sockaddr,
                &mut len,
            )
        } == 0
        {
            bound_addr.svm_port
        } else {
            port
        };

        Ok(Self {
            fd,
            port: bound_port,
        })
    }

    pub fn local_port(&self) -> u32 {
        self.port
    }

    pub fn accept(&self, read_timeout_ms: u64) -> Result<VsockStream> {
        let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        let cfd = unsafe {
            libc::accept4(
                self.fd,
                &mut peer as *mut libc::sockaddr_vm as *mut libc::sockaddr,
                &mut len,
                libc::SOCK_CLOEXEC,
            )
        };
        if cfd < 0 {
            return Err(anyhow!(
                "accept4(AF_VSOCK) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        VsockStream::from_raw_fd(cfd, peer.svm_cid, peer.svm_port, read_timeout_ms)
    }
}

#[cfg(target_os = "linux")]
impl Drop for VsockListener {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

// ============================================================================
// Winsock2 Catalog Refresh State Machine (cross-platform testable for Win32)
// ============================================================================

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) mod winsock_catalog {
    use anyhow::{anyhow, Result};
    use std::sync::Mutex;

    pub const WSAEAFNOSUPPORT: i32 = 10047;
    pub const WSAEINVAL: i32 = 10022;

    /// Returns `true` when Winsock2 `socket(af, SOCK_STREAM, 0)` failed because the
    /// per-process Winsock2 protocol catalog was cached before `VirtioSocketWSP`
    /// registered `viosocklib.dll` (`WSAEAFNOSUPPORT` / `WSAEINVAL`, virtio-win #1073).
    pub fn is_stale_catalog_error(wsa_err: i32) -> bool {
        wsa_err == WSAEAFNOSUPPORT || wsa_err == WSAEINVAL
    }

    /// Mutex-guarded Winsock2 initialization state supporting `WSACleanup()` +
    /// `WSAStartup(0x0202)` catalog refresh without wedging the process forever.
    pub struct WinsockState {
        initialized: Mutex<bool>,
    }

    impl WinsockState {
        pub const fn new() -> Self {
            Self {
                initialized: Mutex::new(false),
            }
        }

        pub fn ensure_init<FStartup>(&self, mut startup: FStartup) -> i32
        where
            FStartup: FnMut() -> i32,
        {
            let mut guard = self.initialized.lock().unwrap_or_else(|e| e.into_inner());
            if !*guard {
                let rc = startup();
                if rc == 0 {
                    *guard = true;
                }
                return rc;
            }
            0
        }

        pub fn reinit<FCleanup, FStartup>(
            &self,
            mut cleanup: FCleanup,
            mut startup: FStartup,
        ) -> i32
        where
            FCleanup: FnMut() -> i32,
            FStartup: FnMut() -> i32,
        {
            let mut guard = self.initialized.lock().unwrap_or_else(|e| e.into_inner());
            if *guard {
                let _ = cleanup();
                *guard = false;
            }
            let rc = startup();
            if rc == 0 {
                *guard = true;
            }
            rc
        }

        #[cfg(test)]
        pub fn is_initialized(&self) -> bool {
            *self.initialized.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// Open a Winsock2 `AF_VSOCK` socket; if `socket()` fails with `WSAEAFNOSUPPORT`
        /// or `WSAEINVAL`, refresh the Winsock2 catalog via `WSACleanup()` + `WSAStartup()`,
        /// re-query the address family, and retry once.
        pub fn open_socket_with_reinit<S, FStartup, FCleanup, FResolveAf, FOpen>(
            &self,
            mut startup: FStartup,
            mut cleanup: FCleanup,
            mut resolve_af: FResolveAf,
            mut open_sock: FOpen,
        ) -> Result<(S, i32)>
        where
            FStartup: FnMut() -> i32,
            FCleanup: FnMut() -> i32,
            FResolveAf: FnMut() -> i32,
            FOpen: FnMut(i32) -> std::result::Result<S, i32>,
        {
            let init_rc = self.ensure_init(&mut startup);
            if init_rc != 0 {
                return Err(anyhow!(
                    "Win32 WSAStartup(0x0202) failed (WSA error {})",
                    init_rc
                ));
            }
            let af = resolve_af();
            match open_sock(af) {
                Ok(s) => Ok((s, af)),
                Err(code) if is_stale_catalog_error(code) => {
                    log::warn!(
                        "Win32 viosock socket(af={}) failed with WSA error {}; refreshing Winsock2 catalog via WSACleanup + WSAStartup and retrying",
                        af,
                        code
                    );
                    let reinit_rc = self.reinit(&mut cleanup, &mut startup);
                    if reinit_rc != 0 {
                        return Err(anyhow!(
                            "Win32 viosock socket(af={}) failed (WSA error {}) and Winsock2 reinit failed (WSA error {})",
                            af,
                            code,
                            reinit_rc
                        ));
                    }
                    let retry_af = resolve_af();
                    match open_sock(retry_af) {
                        Ok(s) => Ok((s, retry_af)),
                        Err(retry_code) => Err(anyhow!(
                            "Win32 viosock socket(af={}) failed after Winsock2 catalog refresh (initial WSA error {}, retry WSA error {})",
                            retry_af,
                            code,
                            retry_code
                        )),
                    }
                }
                Err(code) => Err(anyhow!(
                    "Win32 viosock socket(af={}) failed (WSA error {})",
                    af,
                    code
                )),
            }
        }
    }
}

// ============================================================================
// Raw Windows `AF_VSOCK` (`viosock.sys`) Stream via Winsock2 FFI (port 4859)
// ============================================================================

#[cfg(target_os = "windows")]
mod win_vsock {
    use super::winsock_catalog::WinsockState;
    use anyhow::{anyhow, Result};

    const AF_VSOCK_DEFAULT: i32 = 40;
    const SOCK_STREAM: i32 = 1;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDTIMEO: i32 = 0x1005;
    const SO_RCVTIMEO: i32 = 0x1006;
    const INVALID_SOCKET: usize = usize::MAX;
    const SOCKET_ERROR: i32 = -1;
    const WSAETIMEDOUT: i32 = 10060;
    const WSAEWOULDBLOCK: i32 = 10035;
    // Canonical virtio-win viosock.sys IOCTL_GET_AF (`vio_sockets.h`).
    const IOCTL_GET_AF: u32 = 0x0801_300C;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;

    static WINSOCK_STATE: WinsockState = WinsockState::new();

    #[repr(C)]
    struct WsaData {
        data: [u8; 512],
    }

    #[repr(C)]
    struct SockAddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(w_version_requested: u16, lp_wsa_data: *mut WsaData) -> i32;
        fn WSACleanup() -> i32;
        fn socket(af: i32, ty: i32, protocol: i32) -> usize;
        fn connect(s: usize, name: *const SockAddrVm, namelen: i32) -> i32;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
        fn send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32;
        fn closesocket(s: usize) -> i32;
        fn WSAGetLastError() -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileA(
            lp_file_name: *const u8,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut std::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn DeviceIoControl(
            h_device: isize,
            dw_io_control_code: u32,
            lp_in_buffer: *mut std::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut std::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    fn query_viosock_af() -> Option<i32> {
        let dev_path = b"\\\\.\\Viosock\0";
        // SAFETY: Standard Win32 `CreateFileA` + `DeviceIoControl(IOCTL_GET_AF)` on `\\.\Viosock`.
        unsafe {
            let h = CreateFileA(
                dev_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                0,
            );
            if h == INVALID_HANDLE_VALUE || h == 0 {
                return None;
            }
            let mut af: u32 = 0;
            let mut bytes_ret: u32 = 0;
            let ok = DeviceIoControl(
                h,
                IOCTL_GET_AF,
                std::ptr::null_mut(),
                0,
                (&mut af as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            );
            let _ = CloseHandle(h);
            if ok != 0 && bytes_ret as usize >= std::mem::size_of::<u32>() && af > 0 {
                Some(af as i32)
            } else {
                None
            }
        }
    }

    fn wsa_startup_22() -> i32 {
        let mut wsa = WsaData { data: [0u8; 512] };
        // SAFETY: Standard Winsock 2.2 process initialization.
        unsafe { WSAStartup(0x0202, &mut wsa) }
    }

    fn wsa_cleanup() -> i32 {
        // SAFETY: Paired with a prior successful `WSAStartup` guarded by `WINSOCK_STATE`.
        unsafe { WSACleanup() }
    }

    #[allow(dead_code)]
    fn ensure_winsock_init() -> i32 {
        WINSOCK_STATE.ensure_init(wsa_startup_22)
    }

    #[allow(dead_code)]
    fn reinit_winsock() -> i32 {
        WINSOCK_STATE.reinit(wsa_cleanup, wsa_startup_22)
    }

    fn resolve_viosock_af() -> i32 {
        std::env::var("INFINISERVICE_VSOCK_AF")
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
            .or_else(query_viosock_af)
            .unwrap_or(AF_VSOCK_DEFAULT)
    }

    pub struct WinVsockStream {
        sock: usize,
    }

    impl WinVsockStream {
        pub fn connect(cid: u32, port: u32, read_timeout_ms: u64) -> Result<Self> {
            let (s, af) = WINSOCK_STATE.open_socket_with_reinit(
                wsa_startup_22,
                wsa_cleanup,
                resolve_viosock_af,
                |af_candidate| {
                    // SAFETY: Standard Winsock2 `socket` call after `WSAStartup`.
                    let sock = unsafe { socket(af_candidate, SOCK_STREAM, 0) };
                    if sock == INVALID_SOCKET {
                        Err(unsafe { WSAGetLastError() })
                    } else {
                        Ok(sock)
                    }
                },
            )?;

            // SAFETY: `s` is a valid open Winsock2 socket created with `af`.
            unsafe {
                let addr = SockAddrVm {
                    svm_family: af as u16,
                    svm_reserved1: 0,
                    svm_port: port,
                    svm_cid: cid,
                };
                if connect(s, &addr, std::mem::size_of::<SockAddrVm>() as i32) == SOCKET_ERROR {
                    let code = WSAGetLastError();
                    let _ = closesocket(s);
                    return Err(anyhow!(
                        "Win32 viosock connect(af={}, cid={}, port={}) failed (WSA error {})",
                        af,
                        cid,
                        port,
                        code
                    ));
                }
                let rcv_ms: u32 = read_timeout_ms.clamp(1, u32::MAX as u64) as u32;
                let snd_ms: u32 = 10_000;
                let _ = setsockopt(
                    s,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    (&rcv_ms as *const u32).cast(),
                    std::mem::size_of::<u32>() as i32,
                );
                let _ = setsockopt(
                    s,
                    SOL_SOCKET,
                    SO_SNDTIMEO,
                    (&snd_ms as *const u32).cast(),
                    std::mem::size_of::<u32>() as i32,
                );
                Ok(Self { sock: s })
            }
        }

        pub fn write_all_bytes(&mut self, mut buf: &[u8]) -> Result<()> {
            while !buf.is_empty() {
                let cap = buf.len().min(i32::MAX as usize) as i32;
                // SAFETY: `self.sock` is an open Winsock2 socket and `buf` is valid for `cap` bytes.
                let n = unsafe { send(self.sock, buf.as_ptr(), cap, 0) };
                if n < 0 {
                    let code = unsafe { WSAGetLastError() };
                    return Err(anyhow!("Win32 viosock send failed (WSA error {})", code));
                }
                if n == 0 {
                    return Err(anyhow!("Win32 viosock peer closed during send"));
                }
                buf = &buf[n as usize..];
            }
            Ok(())
        }

        pub fn read_exact_or_timeout(&mut self, buf: &mut [u8]) -> Result<bool> {
            let mut offset = 0usize;
            while offset < buf.len() {
                let cap = (buf.len() - offset).min(i32::MAX as usize) as i32;
                // SAFETY: `self.sock` is open and `buf[offset..]` has `cap` writable bytes.
                let n = unsafe { recv(self.sock, buf[offset..].as_mut_ptr(), cap, 0) };
                if n < 0 {
                    let code = unsafe { WSAGetLastError() };
                    if code == WSAETIMEDOUT || code == WSAEWOULDBLOCK {
                        if offset == 0 {
                            return Ok(false);
                        }
                        return Err(anyhow!(
                            "Win32 viosock timed out mid-frame ({}/{})",
                            offset,
                            buf.len()
                        ));
                    }
                    return Err(anyhow!("Win32 viosock recv failed (WSA error {})", code));
                }
                if n == 0 {
                    return Err(anyhow!("Win32 viosock peer closed connection"));
                }
                offset += n as usize;
            }
            Ok(true)
        }
    }

    impl Drop for WinVsockStream {
        fn drop(&mut self) {
            if self.sock != INVALID_SOCKET {
                // SAFETY: `self.sock` is owned exclusively by this struct.
                unsafe {
                    let _ = closesocket(self.sock);
                }
                self.sock = INVALID_SOCKET;
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use win_vsock::WinVsockStream;

// ============================================================================
// Unified HyperBus Transport Backend (Mode 1 SHM + Mode 2 AF_VSOCK / Stream)
// ============================================================================

/// Generic binary stream transport backend (used by `AF_VSOCK` fallback or `UnixStream` loopback).
pub enum BinaryStream {
    #[cfg(target_os = "linux")]
    Vsock(VsockStream),
    #[cfg(target_os = "windows")]
    WinVsock(WinVsockStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl BinaryStream {
    pub fn write_frame(&mut self, frame: &HBusRpcFrame) -> Result<usize> {
        let wire = frame.encode_wire();
        match self {
            #[cfg(target_os = "linux")]
            BinaryStream::Vsock(s) => {
                s.write_all_bytes(&wire)?;
                Ok(wire.len())
            }
            #[cfg(target_os = "windows")]
            BinaryStream::WinVsock(s) => {
                s.write_all_bytes(&wire)?;
                Ok(wire.len())
            }
            #[cfg(unix)]
            BinaryStream::Unix(s) => {
                s.write_all(&wire)?;
                Ok(wire.len())
            }
        }
    }

    pub fn read_frame_validated(
        &mut self,
        expected_epoch: u64,
        granted_caps: u64,
        credits: &mut u64,
        credit_cost: u64,
    ) -> Result<Option<HBusRpcFrame>> {
        let mut hdr_buf = [0u8; HBUS_HEADER_BYTES];
        let got_hdr = match self {
            #[cfg(target_os = "linux")]
            BinaryStream::Vsock(s) => s.read_exact_or_timeout(&mut hdr_buf)?,
            #[cfg(target_os = "windows")]
            BinaryStream::WinVsock(s) => s.read_exact_or_timeout(&mut hdr_buf)?,
            #[cfg(unix)]
            BinaryStream::Unix(s) => read_exact_unix_or_timeout(s, &mut hdr_buf)?,
        };
        if !got_hdr {
            return Ok(None);
        }

        let hdr = HBusRpcHeader::decode(&hdr_buf)?;
        let req_cap = required_capability_for_channel(hdr.channel_id, hdr.opcode);

        // Drain payload before returning error if payload_len is within max bounds so stream stays aligned
        let plen = hdr.payload_len as usize;
        if hdr.payload_len > HBUS_VSOCK_MAX_PAYLOAD_BYTES {
            return Err(anyhow!(
                "binary stream frame payload_len {} exceeds HBUS_VSOCK_MAX_PAYLOAD_BYTES ({})",
                hdr.payload_len,
                HBUS_VSOCK_MAX_PAYLOAD_BYTES
            ));
        }

        let mut payload = vec![0u8; plen];
        if plen > 0 {
            let got_pay = match self {
                #[cfg(target_os = "linux")]
                BinaryStream::Vsock(s) => s.read_exact_or_timeout(&mut payload)?,
                #[cfg(target_os = "windows")]
                BinaryStream::WinVsock(s) => s.read_exact_or_timeout(&mut payload)?,
                #[cfg(unix)]
                BinaryStream::Unix(s) => read_exact_unix_or_timeout(s, &mut payload)?,
            };
            if !got_pay {
                return Err(anyhow!("binary stream timed out reading {} payload bytes", plen));
            }
        }

        let valid = hbus_validate_rpc_frame(
            hdr.magic,
            hdr.version,
            hdr.session_epoch,
            expected_epoch,
            hdr.payload_len,
            HBUS_VSOCK_MAX_PAYLOAD_BYTES,
            granted_caps,
            req_cap,
            *credits,
            credit_cost,
        );
        if !valid {
            return Err(anyhow!(
                "binary stream RPC frame rejected (magic=0x{:08x}, ver=0x{:04x}, epoch={}/{}, chan={}, op={}, caps=0x{:x}, req=0x{:x}, credits={})",
                hdr.magic,
                hdr.version,
                hdr.session_epoch,
                expected_epoch,
                hdr.channel_id,
                hdr.opcode,
                granted_caps,
                req_cap,
                *credits
            ));
        }

        *credits = hbus_credit_consume(*credits, credit_cost)
            .ok_or_else(|| anyhow!("insufficient credits"))?;
        Ok(Some(HBusRpcFrame {
            header: hdr,
            payload,
        }))
    }
}

#[cfg(unix)]
fn read_exact_unix_or_timeout(
    s: &mut std::os::unix::net::UnixStream,
    buf: &mut [u8],
) -> Result<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match s.read(&mut buf[offset..]) {
            Ok(0) => return Err(anyhow!("Unix stream peer closed")),
            Ok(n) => offset += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(anyhow!("Unix stream timed out mid-frame"));
            }
            Err(e) => return Err(anyhow!("Unix stream read failed: {}", e)),
        }
    }
    Ok(true)
}

enum TransportBackend {
    Shm(LiveHBusRegion),
    Stream(BinaryStream),
}

/// Unified HyperBus Transport with automatic Mode 1 (PCIe SHM) -> Mode 2 (`AF_VSOCK` 4859) fallback.
pub struct HyperBusTransport {
    mode: TransportMode,
    fallback_reason: String,
    session_epoch: u64,
    granted_caps: u64,
    credits: u64,
    max_credits: u64,
    next_req_id: AtomicU64,
    backend: TransportBackend,
    /// Local fallback telemetry page when running in `VsockFallback` mode (no BAR2)
    fallback_telemetry: TelemetryPage,
}

impl HyperBusTransport {
    /// Automatically detect PCIe `0x4859:0x0300` SHM or degrade cleanly to `AF_VSOCK` port `4859`.
    pub fn connect_auto(cfg: &HyperBusTransportConfig) -> Result<Self> {
        // Mode 1: Try explicit SHM path override or PCIe `0x4859:0x0300` auto-detection
        #[cfg(target_os = "linux")]
        {
            let candidate_path = if let Some(ref p) = cfg.shm_path_override {
                Some(p.clone())
            } else {
                detect_pcie_hbus_device().map(|d| {
                    info!(
                        "HyperBus Mode 1: detected PCIe {:04x}:{:04x} ({}) at {:?}",
                        d.vendor_id, d.device_id, d.bdf, d.shm_path
                    );
                    d.shm_path
                })
            };

            if let Some(shm_path) = candidate_path {
                match LiveHBusRegion::open_path(
                    &shm_path,
                    cfg.layout,
                    cfg.granted_caps,
                    cfg.initial_credits,
                ) {
                    Ok(region) => {
                        info!(
                            "HyperBus Mode 1 (PCIe SHM zero-copy) active on {:?} (epoch={})",
                            shm_path, cfg.initial_session_epoch
                        );
                        return Ok(Self::from_shm_region(region));
                    }
                    Err(e) => {
                        warn!(
                            "HyperBus PCIe SHM open failed on {:?} ({}), falling back to AF_VSOCK port {}",
                            shm_path, e, cfg.vsock_port
                        );
                    }
                }
            } else {
                debug!(
                    "HyperBus PCIe {:04x}:{:04x} not present, activating AF_VSOCK port {} fallback",
                    HBUS_VENDOR_ID, HBUS_DEVICE_ID, cfg.vsock_port
                );
            }

            // Mode 2: Automatic binary `AF_VSOCK` fallback (port 4859)
            let vsock = VsockStream::connect(cfg.vsock_cid, cfg.vsock_port, cfg.read_timeout_ms)?;
            info!(
                "HyperBus Mode 2 (AF_VSOCK binary fallback) connected to cid={}, port={} (epoch={})",
                cfg.vsock_cid, cfg.vsock_port, cfg.initial_session_epoch
            );
            Ok(Self {
                mode: TransportMode::VsockFallback,
                fallback_reason: "pcie_bar_unavailable".to_string(),
                session_epoch: cfg.initial_session_epoch,
                granted_caps: cfg.granted_caps,
                credits: cfg.initial_credits,
                max_credits: cfg.initial_credits.max(1),
                next_req_id: AtomicU64::new(1),
                backend: TransportBackend::Stream(BinaryStream::Vsock(vsock)),
                fallback_telemetry: TelemetryPage::new(cfg.initial_session_epoch),
            })
        }

        #[cfg(target_os = "windows")]
        {
            let vsock =
                WinVsockStream::connect(cfg.vsock_cid, cfg.vsock_port, cfg.read_timeout_ms)?;
            info!(
                "HyperBus Mode 2 (Windows viosock AF_VSOCK) connected to cid={}, port={} (epoch={})",
                cfg.vsock_cid, cfg.vsock_port, cfg.initial_session_epoch
            );
            Ok(Self {
                mode: TransportMode::VsockFallback,
                fallback_reason: "win32_viosock".to_string(),
                session_epoch: cfg.initial_session_epoch,
                granted_caps: cfg.granted_caps,
                credits: cfg.initial_credits,
                max_credits: cfg.initial_credits.max(1),
                next_req_id: AtomicU64::new(1),
                backend: TransportBackend::Stream(BinaryStream::WinVsock(vsock)),
                fallback_telemetry: TelemetryPage::new(cfg.initial_session_epoch),
            })
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(anyhow!(
                "HyperBus auto-connect requires Linux PCIe/AF_VSOCK or Windows viosock"
            ))
        }
    }

    /// Construct a Mode 1 transport directly from a mapped `LiveHBusRegion` (used for memfd / PCIe tests).
    pub fn from_shm_region(region: LiveHBusRegion) -> Self {
        let epoch = region.session_epoch();
        let caps = region.granted_caps();
        let credits = region.available_credits();
        Self {
            mode: TransportMode::PcieShm,
            fallback_reason: String::new(),
            session_epoch: epoch,
            granted_caps: caps,
            credits,
            max_credits: credits.max(1),
            next_req_id: AtomicU64::new(1),
            backend: TransportBackend::Shm(region),
            fallback_telemetry: TelemetryPage::new(epoch),
        }
    }

    /// Construct a Mode 2 transport directly from a `BinaryStream` (`AF_VSOCK` or `UnixStream` loopback).
    pub fn from_binary_stream(
        stream: BinaryStream,
        session_epoch: u64,
        granted_caps: u64,
        initial_credits: u64,
        reason: &str,
    ) -> Self {
        Self {
            mode: TransportMode::VsockFallback,
            fallback_reason: reason.to_string(),
            session_epoch,
            granted_caps,
            credits: initial_credits,
            max_credits: initial_credits.max(1),
            next_req_id: AtomicU64::new(1),
            backend: TransportBackend::Stream(stream),
            fallback_telemetry: TelemetryPage::new(session_epoch),
        }
    }

    pub fn mode(&self) -> TransportMode {
        self.mode
    }

    pub fn is_pcie_shm(&self) -> bool {
        self.mode == TransportMode::PcieShm
    }

    pub fn is_vsock_fallback(&self) -> bool {
        self.mode == TransportMode::VsockFallback
    }

    pub fn fallback_reason(&self) -> &str {
        &self.fallback_reason
    }

    pub fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    pub fn granted_caps(&self) -> u64 {
        self.granted_caps
    }

    pub fn set_granted_caps(&mut self, caps: u64) {
        self.granted_caps = caps;
        if let TransportBackend::Shm(ref mut region) = self.backend {
            region.set_granted_caps(caps);
        }
    }

    pub fn available_credits(&self) -> u64 {
        match &self.backend {
            TransportBackend::Shm(r) => r.available_credits(),
            TransportBackend::Stream(_) => self.credits,
        }
    }

    /// Replenish flow-control credits after an inbound frame has been consumed/dispatched,
    /// capped at `max_credits`.
    pub fn replenish_credits(&mut self, delta: u64) {
        match &mut self.backend {
            TransportBackend::Shm(r) => {
                let current = r.available_credits();
                let room = self.max_credits.saturating_sub(current);
                let grant = delta.min(room);
                if grant > 0 {
                    r.replenish_credits(grant);
                }
                self.credits = r.available_credits();
            }
            TransportBackend::Stream(_) => {
                self.credits = self.credits.saturating_add(delta).min(self.max_credits);
            }
        }
    }

    pub fn next_req_id(&self) -> u64 {
        self.next_req_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Handle `vm.fork()` / Hitless VMM Live-Upgrade:
    /// Checks for a shared `session_epoch` bump (in SHM mode) or applies an explicit new epoch,
    /// resetting ring cursors & credits cleanly without hanging.
    pub fn sync_or_bump_epoch(&mut self, explicit_new_epoch: Option<u64>) -> Option<u64> {
        match &mut self.backend {
            TransportBackend::Shm(region) => {
                let bumped = if let Some(ep) = explicit_new_epoch {
                    if ep > self.session_epoch {
                        region.apply_local_epoch_bump(ep)
                    } else {
                        region.sync_session_epoch()
                    }
                } else {
                    region.sync_session_epoch()
                };
                if let Some(new_ep) = bumped {
                    self.session_epoch = new_ep;
                    self.granted_caps = region.granted_caps();
                    self.credits = region.available_credits();
                    return Some(new_ep);
                }
                None
            }
            TransportBackend::Stream(_) => {
                if let Some(ep) = explicit_new_epoch {
                    if ep > self.session_epoch {
                        self.session_epoch = ep;
                        self.credits = 256;
                        return Some(ep);
                    }
                }
                None
            }
        }
    }

    /// Plane 1: Publish live telemetry via Release-fenced seqlock (0 VM-exits in SHM mode).
    /// In `VsockFallback` mode, updates the local telemetry page AND emits a compact binary
    /// `HBUS_CHAN_INTROSPECTION / INTRO_OP_PSI_SNAPSHOT` frame over vsock.
    pub fn publish_telemetry(
        &mut self,
        snap: &TelemetrySnapshot,
        ext: Option<&ExtendedTelemetry>,
    ) -> Result<u64> {
        let mut s = *snap;
        s.session_epoch = self.session_epoch;
        s.vsock_fallback_active = self.is_vsock_fallback();

        match &mut self.backend {
            TransportBackend::Shm(region) => region.publish_telemetry(&s, ext),
            TransportBackend::Stream(_) => {
                self.fallback_telemetry.publish(&s, ext);
                Ok(self.fallback_telemetry.current_seq())
            }
        }
    }

    /// Plane 1: Read consistent telemetry snapshot.
    pub fn read_telemetry(&mut self) -> Result<(TelemetrySnapshot, ExtendedTelemetry)> {
        match &self.backend {
            TransportBackend::Shm(region) => region.read_telemetry_consistent(),
            TransportBackend::Stream(_) => self.fallback_telemetry.read_consistent(),
        }
    }

    /// Plane 2: Send a binary RPC frame (SHM TX SPSC ring or `AF_VSOCK` binary stream).
    pub fn send_frame(&mut self, frame: &HBusRpcFrame) -> Result<u64> {
        match &mut self.backend {
            TransportBackend::Shm(region) => region.push_tx_rpc(frame),
            TransportBackend::Stream(stream) => stream.write_frame(frame).map(|n| n as u64),
        }
    }

    /// Plane 2: Receive and validate next binary RPC frame (single-fetch anti-TOCTOU in SHM mode).
    pub fn recv_frame(&mut self, credit_cost: u64) -> Result<Option<HBusRpcFrame>> {
        match &mut self.backend {
            TransportBackend::Shm(region) => {
                // First check if host bumped session_epoch (e.g., vm.fork / live-upgrade)
                if let Some(new_ep) = region.sync_session_epoch() {
                    self.session_epoch = new_ep;
                    self.granted_caps = region.granted_caps();
                    self.credits = region.available_credits();
                    info!("HyperBus SHM detected session_epoch bump -> {}", new_ep);
                }
                region.pop_rx_rpc_validated(None, credit_cost)
            }
            TransportBackend::Stream(stream) => {
                let frame = stream.read_frame_validated(
                    self.session_epoch,
                    self.granted_caps,
                    &mut self.credits,
                    credit_cost,
                )?;
                // Stream transports (AF_VSOCK / UnixStream) rely on kernel socket backpressure
                // and have no separate credit-grant wire frame; replenish credits once a frame
                // is consumed so long-lived sessions never disconnect after `initial_credits` frames.
                if frame.is_some() {
                    self.credits = self
                        .credits
                        .saturating_add(credit_cost)
                        .min(self.max_credits);
                }
                Ok(frame)
            }
        }
    }

    /// Plane 3: Write bulk zero-copy payload into shared Slab Arena (returns CRC32C descriptor).
    pub fn write_slab_shared(
        &self,
        slab_id: u32,
        offset: u64,
        data: &[u8],
        flags: u32,
    ) -> Result<SlabDescriptor> {
        match &self.backend {
            TransportBackend::Shm(region) => region.write_slab_shared(slab_id, offset, data, flags),
            TransportBackend::Stream(_) => {
                Err(anyhow!("Plane 3 Slab Arena requires Mode 1 (PCIe SHM)"))
            }
        }
    }

    /// Plane 3: Read & verify CRC32C bulk zero-copy payload from shared Slab Arena.
    pub fn read_slab_shared(&self, desc: &SlabDescriptor) -> Result<Vec<u8>> {
        match &self.backend {
            TransportBackend::Shm(region) => region.read_slab_shared(desc),
            TransportBackend::Stream(_) => {
                Err(anyhow!("Plane 3 Slab Arena requires Mode 1 (PCIe SHM)"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_mode_display_and_default_config() {
        assert_eq!(TransportMode::PcieShm.to_string(), "pcie-shm");
        assert_eq!(TransportMode::VsockFallback.to_string(), "vsock-fallback");

        let cfg = HyperBusTransportConfig::default();
        assert_eq!(cfg.vsock_cid, HBUS_HOST_VSOCK_CID);
        assert_eq!(cfg.vsock_port, HBUS_DEFAULT_VSOCK_PORT);
        assert_eq!(cfg.initial_session_epoch, 1);
        assert_eq!(cfg.initial_credits, 256);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shm_transport_round_trip_credits_epoch_and_slabs() {
        let layout = HBusMemfdLayout::compute(1, 8, 512, 2, 4096).unwrap();
        let caps = HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC;
        let host_region = LiveHBusRegion::create_memfd(layout, caps, 10).unwrap();
        let guest_region =
            LiveHBusRegion::attach_fd(host_region.raw_fd(), false, layout, caps, 10).unwrap();

        let mut transport = HyperBusTransport::from_shm_region(guest_region);
        assert!(transport.is_pcie_shm());
        assert!(!transport.is_vsock_fallback());
        assert_eq!(transport.fallback_reason(), "");
        assert_eq!(transport.next_req_id(), 1);
        assert_eq!(transport.next_req_id(), 2);

        // Telemetry publish & read
        let snap = TelemetrySnapshot::empty(1);
        assert_eq!(transport.publish_telemetry(&snap, None).unwrap(), 2);
        let (read_snap, _) = transport.read_telemetry().unwrap();
        assert_eq!(read_snap.session_epoch, 1);
        assert!(!read_snap.vsock_fallback_active);

        // RX frame receive + credit consumption + replenishment capped at max_credits
        let rx_frame = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 9, 1, b"ping".to_vec(), 0);
        host_region.push_rx_rpc(&rx_frame).unwrap();
        let got = transport.recv_frame(3).unwrap().unwrap();
        assert_eq!(got.payload, b"ping");
        assert_eq!(transport.available_credits(), 7);
        transport.replenish_credits(100);
        assert_eq!(transport.available_credits(), 10);

        // Plane 3 slab read/write over SHM transport
        let desc = transport.write_slab_shared(0, 0, b"slab-data", 1).unwrap();
        assert_eq!(transport.read_slab_shared(&desc).unwrap(), b"slab-data");

        // Explicit local epoch bump in SHM mode updates transport epoch & returns Some(4)
        assert_eq!(transport.sync_or_bump_epoch(Some(4)), Some(4));
        assert_eq!(transport.session_epoch(), 4);
        assert_eq!(transport.sync_or_bump_epoch(Some(4)), None);
    }

    #[cfg(unix)]
    #[test]
    fn unix_stream_transport_framing_timeout_and_rejection() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
        b.set_read_timeout(Some(Duration::from_millis(30))).unwrap();

        let mut peer = BinaryStream::Unix(a);
        let mut transport = HyperBusTransport::from_binary_stream(
            BinaryStream::Unix(b),
            2,
            HBUS_CAP_CONTROL,
            8,
            "test_unix_loopback",
        );

        assert!(transport.is_vsock_fallback());
        assert_eq!(transport.fallback_reason(), "test_unix_loopback");
        assert!(transport.write_slab_shared(0, 0, b"x", 0).is_err());

        // Timeout on empty stream returns Ok(None)
        assert!(transport.recv_frame(1).unwrap().is_none());

        // Valid frame round-trip replenishes credits on stream
        let f = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HELLO, 7, 2, b"hi".to_vec(), 0);
        peer.write_frame(&f).unwrap();
        let got = transport.recv_frame(1).unwrap().unwrap();
        assert_eq!(got.payload, b"hi");
        assert_eq!(transport.available_credits(), 8);

        // Unauthorized channel rejected
        let bad_cap = HBusRpcFrame::new(HBUS_CHAN_SYS_EXEC, EXEC_OP_RUN, 8, 2, b"cmd".to_vec(), 0);
        peer.write_frame(&bad_cap).unwrap();
        assert!(transport.recv_frame(1).is_err());

        // Stale epoch rejected, then explicit bump accepts new epoch
        let bumped = transport.sync_or_bump_epoch(Some(5));
        assert_eq!(bumped, Some(5));
        let stale = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 9, 2, vec![], 0);
        peer.write_frame(&stale).unwrap();
        assert!(transport.recv_frame(1).is_err());

        let fresh = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 10, 5, b"ok".to_vec(), 0);
        peer.write_frame(&fresh).unwrap();
        assert_eq!(transport.recv_frame(1).unwrap().unwrap().payload, b"ok");

        // Fallback telemetry works without BAR2
        let snap = TelemetrySnapshot::empty(5);
        assert_eq!(transport.publish_telemetry(&snap, None).unwrap(), 2);
        let (ts, _) = transport.read_telemetry().unwrap();
        assert!(ts.vsock_fallback_active);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_hex_u16_parses_sysfs_pci_ids() {
        let dir = std::env::temp_dir().join(format!("hbus-hex-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("vendor");
        std::fs::write(&f, "0x4859\n").unwrap();
        assert_eq!(read_hex_u16(&f), Some(0x4859));
        std::fs::write(&f, "0X0300").unwrap();
        assert_eq!(read_hex_u16(&f), Some(0x0300));
        std::fs::write(&f, "not-hex").unwrap();
        assert_eq!(read_hex_u16(&f), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn winsock_reinit_recovers_from_eafnosupport_and_einval() {
        use winsock_catalog::{WinsockState, WSAEAFNOSUPPORT, WSAEINVAL};

        for err_code in [WSAEAFNOSUPPORT, WSAEINVAL] {
            let state = WinsockState::new();
            let mut startups = 0usize;
            let mut cleanups = 0usize;
            let mut af_calls = 0usize;
            let mut open_calls = 0usize;

            let (sock, af) = state
                .open_socket_with_reinit(
                    || {
                        startups += 1;
                        0
                    },
                    || {
                        cleanups += 1;
                        0
                    },
                    || {
                        af_calls += 1;
                        if af_calls == 1 { 40 } else { 41 }
                    },
                    |cand_af| {
                        open_calls += 1;
                        if open_calls == 1 {
                            assert_eq!(cand_af, 40);
                            Err(err_code)
                        } else {
                            assert_eq!(cand_af, 41);
                            Ok(99usize)
                        }
                    },
                )
                .expect("should recover after WSACleanup + WSAStartup catalog refresh");

            assert_eq!(sock, 99);
            assert_eq!(af, 41);
            assert_eq!(startups, 2, "expected initial startup + refresh startup");
            assert_eq!(cleanups, 1, "expected WSACleanup before refresh WSAStartup");
            assert_eq!(open_calls, 2, "expected socket retry after catalog refresh");
            assert!(state.is_initialized());
        }
    }

    #[test]
    fn winsock_does_not_reinit_on_non_catalog_error_and_propagates_retry_failure() {
        use winsock_catalog::{WinsockState, WSAEAFNOSUPPORT};

        let state = WinsockState::new();
        let mut startups = 0usize;
        let mut cleanups = 0usize;

        // Non-catalog error (e.g. WSAEACCES = 10013) must fail fast without WSACleanup.
        let err = state
            .open_socket_with_reinit::<usize, _, _, _, _>(
                || {
                    startups += 1;
                    0
                },
                || {
                    cleanups += 1;
                    0
                },
                || 40,
                |_| Err(10013),
            )
            .unwrap_err();
        assert!(err.to_string().contains("10013"));
        assert_eq!(startups, 1);
        assert_eq!(cleanups, 0);
        assert!(state.is_initialized());

        // Subsequent stale-catalog error refreshes once and reports both errors if retry still fails.
        let err2 = state
            .open_socket_with_reinit::<usize, _, _, _, _>(
                || {
                    startups += 1;
                    0
                },
                || {
                    cleanups += 1;
                    0
                },
                || 40,
                |_| Err(WSAEAFNOSUPPORT),
            )
            .unwrap_err();
        assert!(err2.to_string().contains("10047"));
        assert_eq!(startups, 2);
        assert_eq!(cleanups, 1);
        assert!(state.is_initialized());
    }
}
