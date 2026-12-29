//! HyperBus Host `AF_VSOCK` (port 4859) <-> Infinibay Backend NDJSON Unix Socket Bridge
//!
//! Accepts HyperBus v1.0 (`HBusRpcHeader` 32B + JSON payload) connections from guest
//! `infiniservice` agents over Linux `AF_VSOCK` (`VMADDR_CID_ANY`, port `4859`), resolves
//! the matching VM UUID in `--socket-dir` (e.g. `/var/lib/infinibay/sockets/<vmId>.socket`),
//! and bidirectionally translates HBus v1.0 binary frames <-> NDJSON for
//! `VirtioSocketWatcherService`.

use infiniservice::hyperbus::{
    CTRL_OP_HEARTBEAT, CTRL_OP_HELLO, EXEC_OP_PENDING_SCRIPTS, EXEC_OP_SAFE_CMD,
    EXEC_OP_SCRIPT_COMPLETE, HBUS_CHAN_CONTROL, HBUS_CHAN_INTROSPECTION, HBUS_CHAN_SYS_EXEC,
    HBUS_DEFAULT_VSOCK_PORT, HBUS_FLAG_NONE, HBUS_FLAG_RESPONSE, HBUS_HEADER_BYTES,
    HBUS_MAGIC, HBUS_VERSION, HBUS_VSOCK_MAX_PAYLOAD_BYTES, HBusRpcFrame, HBusRpcHeader,
    INTRO_OP_TELEMETRY_FULL, INTRO_OP_TELEMETRY_REQ, INTRO_OP_WINDOW_GEOMETRY,
};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const AF_VSOCK: libc::c_int = 40;
const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
const MAX_CLIENT_READ_BUF_BYTES: usize = HBUS_VSOCK_MAX_PAYLOAD_BYTES as usize;
const MAX_ACTIVE_GUEST_CONNECTIONS: usize = 256;
const MAX_HOST_CLIENTS_PER_VM: usize = 32;
const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(10);
const VSOCK_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[repr(C)]
struct SockAddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

fn bind_vsock_listener(port: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let opt: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &opt as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let addr = SockAddrVm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_ANY,
        svm_flags: 0,
        svm_zero: [0; 3],
    };

    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            &addr as *const SockAddrVm as *const libc::sockaddr,
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let rc = unsafe { libc::listen(owned.as_raw_fd(), 64) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

fn accept_vsock(listener: &OwnedFd) -> io::Result<(OwnedFd, u32)> {
    let mut peer = SockAddrVm {
        svm_family: 0,
        svm_reserved1: 0,
        svm_port: 0,
        svm_cid: 0,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let mut len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            &mut peer as *mut SockAddrVm as *mut libc::sockaddr,
            &mut len,
            libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((unsafe { OwnedFd::from_raw_fd(fd) }, peer.svm_cid))
}

fn read_exact_fd(fd: libc::c_int, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = unsafe {
            libc::read(
                fd,
                buf[done..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - done,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "vsock EOF"));
        }
        done += n as usize;
    }
    Ok(())
}

fn write_all_fd(fd: libc::c_int, buf: &[u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = unsafe {
            libc::write(
                fd,
                buf[done..].as_ptr() as *const libc::c_void,
                buf.len() - done,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "vsock write 0"));
        }
        done += n as usize;
    }
    Ok(())
}

fn read_hbus_frame(fd: libc::c_int) -> io::Result<HBusRpcFrame> {
    let mut hdr_buf = [0u8; HBUS_HEADER_BYTES];
    read_exact_fd(fd, &mut hdr_buf)?;
    let hdr = HBusRpcHeader::decode(&hdr_buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if hdr.magic != HBUS_MAGIC || hdr.version != HBUS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HBus magic/version: 0x{:08x}/0x{:04x}", hdr.magic, hdr.version),
        ));
    }
    if hdr.payload_len > HBUS_VSOCK_MAX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "HBus vsock payload too large: {} (max {})",
                hdr.payload_len, HBUS_VSOCK_MAX_PAYLOAD_BYTES
            ),
        ));
    }
    let mut payload = vec![0u8; hdr.payload_len as usize];
    if !payload.is_empty() {
        read_exact_fd(fd, &mut payload)?;
    }
    Ok(HBusRpcFrame { header: hdr, payload })
}

fn write_nonblocking_all(stream: &mut UnixStream, buf: &[u8]) -> io::Result<()> {
    let mut written = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while written < buf.len() {
        match stream.write(&buf[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "unix stream write 0",
                ));
            }
            Ok(n) => {
                written += n;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "unix stream write timed out on WouldBlock",
                    ));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn set_fd_timeout(fd: libc::c_int, opt: libc::c_int, timeout: Option<Duration>) -> io::Result<()> {
    let tv = match timeout {
        Some(d) => libc::timeval {
            tv_sec: d.as_secs() as libc::time_t,
            tv_usec: d.subsec_micros() as libc::suseconds_t,
        },
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn dup_fd_cloexec(fd: &OwnedFd) -> io::Result<OwnedFd> {
    let duped = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn write_hbus_frame_locked(fd: &Arc<Mutex<OwnedFd>>, frame: &HBusRpcFrame) -> io::Result<()> {
    let wire = frame.encode_wire();
    let guard = fd.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    write_all_fd(guard.as_raw_fd(), &wire)
}

/// Strictly validate `vm_id` so it can never contain path separators (`/` or `\`),
/// `..` traversal components, NUL bytes, or whitespace.
fn is_valid_vm_id(vm_id: &str) -> bool {
    !vm_id.is_empty()
        && vm_id.len() <= 128
        && vm_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn configured_pid_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("INFINIBAY_CORE_PID_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            dirs.push(PathBuf::from(trimmed));
        }
    }
    for default_dir in ["/var/lib/infinibay/pids", "/opt/infinibay/pids"] {
        let p = PathBuf::from(default_dir);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

/// Resolve a kernel-verified `AF_VSOCK` `peer_cid` strictly via hypervisor spec JSONs
/// under `pid_dirs` (`INFINIBAY_CORE_PID_DIR`, `/var/lib/infinibay/pids`, `/opt/infinibay/pids`).
///
/// SECURITY: Never trusts guest-supplied `vm_id`, `hex_hint` prefix matching, or `"unknown"`
/// socket creation. Any CID without a matching hypervisor spec and valid `vmId` is rejected.
fn resolve_verified_socket_path_in_dirs(
    socket_dir: &Path,
    peer_cid: u32,
    pid_dirs: &[PathBuf],
) -> io::Result<(String, PathBuf)> {
    for pid_dir in pid_dirs {
        let entries = match fs::read_dir(pid_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(spec) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let cid_match = spec
                .get("vsock")
                .and_then(|v| v.get("cid"))
                .and_then(|c| c.as_u64())
                == Some(peer_cid as u64);
            if cid_match {
                if let Some(vm_id) = spec.get("vmId").and_then(|v| v.as_str()) {
                    if is_valid_vm_id(vm_id) {
                        return Ok((
                            vm_id.to_string(),
                            socket_dir.join(format!("{}.socket", vm_id)),
                        ));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("hypervisor spec for CID={} has invalid vmId", peer_cid),
                    ));
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("no hypervisor spec found for peer CID={}", peer_cid),
    ))
}

fn resolve_verified_socket_path(socket_dir: &Path, peer_cid: u32) -> io::Result<(String, PathBuf)> {
    let pid_dirs = configured_pid_dirs();
    resolve_verified_socket_path_in_dirs(socket_dir, peer_cid, &pid_dirs)
}

fn bind_unix_socket_0600(sock_path: &Path) -> io::Result<(UnixListener, u64)> {
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    let ino = fs::metadata(sock_path)?.ino();
    Ok((listener, ino))
}

fn unlink_if_same_inode(sock_path: &Path, expected_ino: u64) {
    if let Ok(meta) = fs::metadata(sock_path) {
        if meta.ino() == expected_ino {
            let _ = fs::remove_file(sock_path);
        }
    }
}

fn hbus_frame_to_ndjson(frame: &HBusRpcFrame) -> Option<String> {
    let ch = frame.header.channel_id;
    let op = frame.header.opcode;
    let payload_str = std::str::from_utf8(&frame.payload).ok()?;

    if ch == HBUS_CHAN_INTROSPECTION && op == INTRO_OP_TELEMETRY_FULL {
        // Wrap SystemInfo (`{ timestamp: u64, metrics: { cpu, memory, disk, network, ... } }`)
        // into the `MetricsMessage` (`{ type: "metrics", timestamp: ISO8601, data: { system: ... } }`)
        // expected by `MessageRouter` / `MetricsHandler`.
        let parsed: Value = serde_json::from_str(payload_str).ok()?;
        let ts = match parsed.get("timestamp") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            Some(Value::Number(n)) => {
                if let Some(secs) = n.as_i64() {
                    let dt = if secs > 1_000_000_000_000 {
                        chrono::DateTime::from_timestamp_millis(secs)
                    } else {
                        chrono::DateTime::from_timestamp(secs, 0)
                    };
                    dt.unwrap_or_else(chrono::Utc::now).to_rfc3339()
                } else {
                    chrono::Utc::now().to_rfc3339()
                }
            }
            _ => chrono::Utc::now().to_rfc3339(),
        };
        let system = parsed
            .get("metrics")
            .cloned()
            .unwrap_or_else(|| parsed.clone());
        let wrapped = serde_json::json!({
            "type": "metrics",
            "timestamp": ts,
            "data": {
                "system": system,
            },
        });
        return Some(format!("{}\n", wrapped));
    }

    if ch == HBUS_CHAN_INTROSPECTION && op == INTRO_OP_WINDOW_GEOMETRY {
        let parsed: Value = serde_json::from_str(payload_str).ok()?;
        let wrapped = serde_json::json!({
            "type": "window_geometry",
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "data": parsed,
        });
        return Some(format!("{}\n", wrapped));
    }

    if ch == HBUS_CHAN_CONTROL && op == CTRL_OP_HEARTBEAT {
        // Only forward guest-initiated heartbeats (not response echoes) to backend
        if (frame.header.flags & HBUS_FLAG_RESPONSE) != 0 {
            return None;
        }
        let parsed: Value = serde_json::from_str(payload_str).unwrap_or(Value::Null);
        let seq = parsed
            .get("sequence_number")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let wrapped = serde_json::json!({
            "type": "keep_alive",
            "sequence_number": seq,
        });
        return Some(format!("{}\n", wrapped));
    }

    if ch == HBUS_CHAN_SYS_EXEC && (op == EXEC_OP_SAFE_CMD || op == EXEC_OP_SCRIPT_COMPLETE) {
        return Some(format!("{}\n", payload_str.trim()));
    }

    None
}

fn ndjson_to_hbus_frame(line: &str, req_id: u64, epoch: u64) -> Option<HBusRpcFrame> {
    if line.len() > HBUS_VSOCK_MAX_PAYLOAD_BYTES as usize {
        eprintln!(
            "[hyperbus-bridge] Dropping oversized host->guest NDJSON frame ({} bytes > {} max)",
            line.len(),
            HBUS_VSOCK_MAX_PAYLOAD_BYTES
        );
        return None;
    }

    let parsed: Value = serde_json::from_str(line).unwrap_or(Value::Null);
    let outer_type = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");

    // Peek at inner `payload` ONLY to select the target HyperBus channel/opcode while
    // forwarding the HMAC `SignedEnvelope` (`type: "signed"`) VERBATIM to the guest agent
    // so end-to-end HMAC + freshness + replay authentication is enforced inside the guest.
    let msg_type: String = if outer_type == "signed" {
        if let Some(inner_str) = parsed.get("payload").and_then(|v| v.as_str()) {
            let inner_val: Value = serde_json::from_str(inner_str).unwrap_or(Value::Null);
            inner_val
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        } else {
            outer_type.to_string()
        }
    } else {
        outer_type.to_string()
    };

    // Heartbeat acks are already sent directly to the guest upon receiving CTRL_OP_HEARTBEAT.
    if msg_type == "keep_alive_response" {
        return None;
    }

    let (ch, op) = match msg_type.as_str() {
        "keep_alive_request" | "keep_alive" => (HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT),
        "pending_scripts" | "pending_scripts_response" => {
            (HBUS_CHAN_SYS_EXEC, EXEC_OP_PENDING_SCRIPTS)
        }
        "metrics" => (HBUS_CHAN_INTROSPECTION, INTRO_OP_TELEMETRY_REQ),
        "window_geometry_request" => (HBUS_CHAN_INTROSPECTION, INTRO_OP_WINDOW_GEOMETRY),
        _ => (HBUS_CHAN_SYS_EXEC, EXEC_OP_SAFE_CMD),
    };
    eprintln!(
        "[hyperbus-bridge] TX ch={} op={} type='{}' signed={} len={}",
        ch,
        op,
        msg_type,
        outer_type == "signed",
        line.len()
    );
    Some(HBusRpcFrame::new(
        ch,
        op,
        req_id,
        epoch,
        line.as_bytes().to_vec(),
        HBUS_FLAG_NONE,
    ))
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_guest_connection(vsock_fd: OwnedFd, peer_cid: u32, socket_dir: PathBuf) {
    eprintln!("[hyperbus-bridge] Accepted AF_VSOCK connection from CID={}", peer_cid);

    // Enforce bounded timeouts on initial HELLO read and outbound writes.
    if let Err(e) = set_fd_timeout(vsock_fd.as_raw_fd(), libc::SO_RCVTIMEO, Some(HELLO_READ_TIMEOUT)) {
        eprintln!("[hyperbus-bridge] CID={} failed setting HELLO SO_RCVTIMEO: {}", peer_cid, e);
        return;
    }
    let _ = set_fd_timeout(vsock_fd.as_raw_fd(), libc::SO_SNDTIMEO, Some(VSOCK_WRITE_TIMEOUT));

    // 1. Read initial CTRL_OP_HELLO frame
    let hello_frame = match read_hbus_frame(vsock_fd.as_raw_fd()) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[hyperbus-bridge] CID={} failed reading HELLO: {}", peer_cid, e);
            return;
        }
    };
    if hello_frame.header.channel_id != HBUS_CHAN_CONTROL || hello_frame.header.opcode != CTRL_OP_HELLO {
        eprintln!(
            "[hyperbus-bridge] CID={} rejected: expected CTRL_OP_HELLO, got ch={} op={}",
            peer_cid, hello_frame.header.channel_id, hello_frame.header.opcode
        );
        return;
    }
    // Clear receive timeout now that HELLO completed so idle connections stay open.
    let _ = set_fd_timeout(vsock_fd.as_raw_fd(), libc::SO_RCVTIMEO, None);

    let session_epoch = hello_frame.header.session_epoch.max(1);

    // 2. Strictly require hypervisor-verified peer_cid -> vmId mapping (never trust guest_vm_id).
    let (verified_vm_id, sock_path) = match resolve_verified_socket_path(&socket_dir, peer_cid) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!(
                "[hyperbus-bridge] SECURITY REJECT CID={}: {} (refusing to bind socket)",
                peer_cid, e
            );
            return;
        }
    };

    // Split FD into dedicated reader + Arc<Mutex<OwnedFd>> writer so main-thread heartbeat acks
    // and unix_thread host->guest frames NEVER interleave writes and the FD is NEVER closed while
    // unix_thread is still running.
    let writer_owned = match dup_fd_cloexec(&vsock_fd) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("[hyperbus-bridge] CID={} failed to dup vsock fd: {}", peer_cid, e);
            return;
        }
    };
    let reader_fd = vsock_fd;
    let writer_fd = Arc::new(Mutex::new(writer_owned));

    // Send HELLO response ack
    let ack = HBusRpcFrame::new(
        HBUS_CHAN_CONTROL,
        CTRL_OP_HELLO,
        hello_frame.header.req_id,
        session_epoch,
        b"{\"ok\":true}".to_vec(),
        HBUS_FLAG_RESPONSE,
    );
    if let Err(e) = write_hbus_frame_locked(&writer_fd, &ack) {
        eprintln!("[hyperbus-bridge] CID={} failed sending HELLO ack: {}", peer_cid, e);
        return;
    }

    eprintln!(
        "[hyperbus-bridge] CID={} verified vm_id='{}' -> bridging on Unix socket {}",
        peer_cid,
        verified_vm_id,
        sock_path.display()
    );

    // Bind Unix socket with strict 0600 permissions so VirtioSocketWatcherService connects here.
    let (listener, bound_ino) = match bind_unix_socket_0600(&sock_path) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!(
                "[hyperbus-bridge] Failed to bind {}: {}",
                sock_path.display(),
                e
            );
            return;
        }
    };
    let _ = listener.set_nonblocking(true);

    let next_req = Arc::new(AtomicU64::new(100));
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    // Poll for backend/operator Unix socket connections and relay bidirectionally.
    // Supports multiple concurrent host-side clients (e.g. VirtioSocketWatcherService +
    // host ops CLI) with exact `req_id` response routing so CLI commands never interfere
    // with or disconnect the backend.
    let (tx_to_backend, rx_from_guest) = std::sync::mpsc::channel::<(u64, String)>();
    let writer_for_unix = Arc::clone(&writer_fd);
    let shutdown_for_unix = Arc::clone(&shutdown_flag);
    let sock_path_for_unix = sock_path.clone();

    struct HostClient {
        id: usize,
        stream: UnixStream,
        read_buf: Vec<u8>,
    }

    let unix_thread = thread::spawn(move || {
        let mut clients: Vec<HostClient> = Vec::new();
        let mut next_client_id: usize = 1;
        let mut pending_owners: HashMap<u64, usize> = HashMap::new();
        let mut tmp = [0u8; 8192];
        while !shutdown_for_unix.load(Ordering::Acquire) {
            // Accept any new host-side Unix socket clients (up to MAX_HOST_CLIENTS_PER_VM)
            while let Ok((stream, _)) = listener.accept() {
                if clients.len() >= MAX_HOST_CLIENTS_PER_VM {
                    eprintln!(
                        "[hyperbus-bridge] Rejecting host client on {}: active limit ({}) reached",
                        sock_path_for_unix.display(),
                        MAX_HOST_CLIENTS_PER_VM
                    );
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nonblocking(true);
                let cid = next_client_id;
                next_client_id += 1;
                eprintln!(
                    "[hyperbus-bridge] Host client #{} connected to {}",
                    cid,
                    sock_path_for_unix.display()
                );
                clients.push(HostClient {
                    id: cid,
                    stream,
                    read_buf: Vec::new(),
                });
            }

            let mut did_work = false;

            // Flush any queued guest->host NDJSON messages; exit cleanly when guest disconnects
            loop {
                match rx_from_guest.try_recv() {
                    Ok((resp_req_id, line)) => {
                        did_work = true;
                        let target_client = pending_owners.remove(&resp_req_id);
                        let mut dead_ids: Vec<usize> = Vec::new();
                        for c in &mut clients {
                            if let Some(owner) = target_client {
                                if c.id != owner {
                                    continue;
                                }
                            }
                            if let Err(e) = write_nonblocking_all(&mut c.stream, line.as_bytes()) {
                                eprintln!(
                                    "[hyperbus-bridge] Host client #{} Unix write failed ({} bytes): {}",
                                    c.id,
                                    line.len(),
                                    e
                                );
                                dead_ids.push(c.id);
                            }
                        }
                        if !dead_ids.is_empty() {
                            clients.retain(|c| !dead_ids.contains(&c.id));
                            pending_owners.retain(|_, owner| !dead_ids.contains(owner));
                        }
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        eprintln!(
                            "[hyperbus-bridge] Closing host Unix clients for {}",
                            sock_path_for_unix.display()
                        );
                        return;
                    }
                }
            }

            // Read any host->guest NDJSON commands across all connected clients
            let mut dead_ids: Vec<usize> = Vec::new();
            for c in &mut clients {
                match c.stream.read(&mut tmp) {
                    Ok(0) => {
                        dead_ids.push(c.id);
                    }
                    Ok(n) => {
                        did_work = true;
                        if c.read_buf.len().saturating_add(n) > MAX_CLIENT_READ_BUF_BYTES {
                            eprintln!(
                                "[hyperbus-bridge] Host client #{} exceeded {}B read buffer cap; disconnecting",
                                c.id, MAX_CLIENT_READ_BUF_BYTES
                            );
                            c.read_buf.clear();
                            dead_ids.push(c.id);
                            continue;
                        }
                        c.read_buf.extend_from_slice(&tmp[..n]);
                        while let Some(pos) = c.read_buf.iter().position(|&b| b == b'\n') {
                            let raw_line: Vec<u8> = c.read_buf.drain(..=pos).collect();
                            let line = String::from_utf8_lossy(&raw_line[..raw_line.len() - 1])
                                .trim()
                                .to_string();
                            if !line.is_empty() {
                                let rid = next_req.fetch_add(1, Ordering::Relaxed);
                                if let Some(frame) = ndjson_to_hbus_frame(&line, rid, session_epoch) {
                                    if pending_owners.len() > 2048 {
                                        pending_owners.clear();
                                    }
                                    pending_owners.insert(rid, c.id);
                                    if write_hbus_frame_locked(&writer_for_unix, &frame).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        dead_ids.push(c.id);
                    }
                }
            }
            if !dead_ids.is_empty() {
                clients.retain(|c| !dead_ids.contains(&c.id));
                pending_owners.retain(|_, owner| !dead_ids.contains(owner));
            }

            if !did_work {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    // Main loop for this VM: read HBus frames from guest vsock and forward as NDJSON
    loop {
        match read_hbus_frame(reader_fd.as_raw_fd()) {
            Ok(frame) => {
                eprintln!(
                    "[hyperbus-bridge] CID={} RX ch={} op={} flags=0x{:x} len={}",
                    peer_cid,
                    frame.header.channel_id,
                    frame.header.opcode,
                    frame.header.flags,
                    frame.payload.len()
                );
                if frame.header.channel_id == HBUS_CHAN_CONTROL
                    && frame.header.opcode == CTRL_OP_HEARTBEAT
                    && (frame.header.flags & HBUS_FLAG_RESPONSE) == 0
                {
                    let ack = HBusRpcFrame::new(
                        HBUS_CHAN_CONTROL,
                        CTRL_OP_HEARTBEAT,
                        frame.header.req_id,
                        session_epoch,
                        frame.payload.clone(),
                        HBUS_FLAG_RESPONSE,
                    );
                    let _ = write_hbus_frame_locked(&writer_fd, &ack);
                }
                if let Some(ndjson) = hbus_frame_to_ndjson(&frame) {
                    if tx_to_backend.send((frame.header.req_id, ndjson)).is_err() {
                        break;
                    }
                }
            }
            Err(e) => {
                eprintln!("[hyperbus-bridge] CID={} disconnected: {}", peer_cid, e);
                break;
            }
        }
    }

    // Explicit, race-free shutdown order:
    // 1. Signal unix_thread and close the mpsc channel + half-close the socket so any
    //    blocked write unblocks without closing the underlying FD yet.
    shutdown_flag.store(true, Ordering::Release);
    drop(tx_to_backend);
    unsafe {
        libc::shutdown(reader_fd.as_raw_fd(), libc::SHUT_RDWR);
    }
    // 2. Join unix_thread BEFORE closing the vsock FDs and unlinking sock_path.
    let _ = unix_thread.join();
    drop(writer_fd);
    drop(reader_fd);
    unlink_if_same_inode(&sock_path, bound_ino);
}

fn main() {
    // Ensure newly created Unix sockets are never world/group accessible even transiently.
    unsafe {
        libc::umask(0o177);
    }

    let args: Vec<String> = std::env::args().collect();
    let mut socket_dir = PathBuf::from("/var/lib/infinibay/sockets");
    let mut port: u32 = HBUS_DEFAULT_VSOCK_PORT;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket-dir" if i + 1 < args.len() => {
                socket_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(HBUS_DEFAULT_VSOCK_PORT);
                i += 2;
            }
            _ => i += 1,
        }
    }

    let listener = match bind_vsock_listener(port) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "[hyperbus-bridge] FATAL: failed to bind AF_VSOCK port {}: {}",
                port, e
            );
            std::process::exit(1);
        }
    };

    eprintln!(
        "[hyperbus-bridge] Listening on AF_VSOCK port {} (socket-dir={}, max-conns={})",
        port,
        socket_dir.display(),
        MAX_ACTIVE_GUEST_CONNECTIONS
    );

    let active_conns = Arc::new(AtomicUsize::new(0));

    loop {
        match accept_vsock(&listener) {
            Ok((fd, cid)) => {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_ACTIVE_GUEST_CONNECTIONS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    eprintln!(
                        "[hyperbus-bridge] Rejecting AF_VSOCK CID={}: active connection cap ({}) reached",
                        cid, MAX_ACTIVE_GUEST_CONNECTIONS
                    );
                    drop(fd);
                    continue;
                }
                let dir = socket_dir.clone();
                let guard = ActiveConnGuard(Arc::clone(&active_conns));
                thread::spawn(move || {
                    let _guard = guard;
                    handle_guest_connection(fd, cid, dir);
                });
            }
            Err(e) => {
                eprintln!("[hyperbus-bridge] accept error: {}", e);
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::IntoRawFd;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hb-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn vm_id_validation_rejects_traversal_and_special_chars() {
        assert!(is_valid_vm_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_valid_vm_id("vm_prod-01"));
        assert!(!is_valid_vm_id(""));
        assert!(!is_valid_vm_id(".."));
        assert!(!is_valid_vm_id("../etc/passwd"));
        assert!(!is_valid_vm_id("foo/bar"));
        assert!(!is_valid_vm_id("foo\\bar"));
        assert!(!is_valid_vm_id("vm.name"));
        assert!(!is_valid_vm_id("vm name"));
        assert!(!is_valid_vm_id(&"a".repeat(129)));
    }

    #[test]
    fn resolve_verified_socket_path_uses_hypervisor_spec_and_rejects_untrusted_cid() {
        let root = make_temp_dir("cid-lookup");
        let pid_dir = root.join("pids");
        let sock_dir = root.join("sockets");
        fs::create_dir_all(&pid_dir).unwrap();
        fs::create_dir_all(&sock_dir).unwrap();

        let vm_uuid = "05d8a580-c9f8-41d4-a716-446655440000";
        fs::write(
            pid_dir.join(format!("{}.spec.json", vm_uuid)),
            serde_json::json!({
                "vmId": vm_uuid,
                "vsock": { "cid": 42 }
            })
            .to_string(),
        )
        .unwrap();

        // Malicious traversal vmId in spec must also be rejected.
        fs::write(
            pid_dir.join("evil.spec.json"),
            serde_json::json!({
                "vmId": "../hijack",
                "vsock": { "cid": 99 }
            })
            .to_string(),
        )
        .unwrap();

        let (resolved_id, resolved_path) =
            resolve_verified_socket_path_in_dirs(&sock_dir, 42, std::slice::from_ref(&pid_dir))
                .expect("verified CID should resolve");
        assert_eq!(resolved_id, vm_uuid);
        assert_eq!(resolved_path, sock_dir.join(format!("{}.socket", vm_uuid)));

        // Unknown CID must fail closed (never falls back to guest_vm_id, hex_hint, or "unknown").
        let err = resolve_verified_socket_path_in_dirs(&sock_dir, 777, std::slice::from_ref(&pid_dir))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Invalid/traversal vmId in spec must fail closed.
        let err_evil =
            resolve_verified_socket_path_in_dirs(&sock_dir, 99, std::slice::from_ref(&pid_dir))
                .unwrap_err();
        assert_eq!(err_evil.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ndjson_to_hbus_frame_preserves_signed_envelope_verbatim_and_caps_4mib() {
        let inner = r#"{"type":"SafeCommand","id":"cmd-1","command_type":{"action":"SystemInfo"}}"#;
        let signed = serde_json::json!({
            "type": "signed",
            "v": 1,
            "ts": 1_700_000_000_000u64,
            "nonce": "550e8400-e29b-41d4-a716-446655440000",
            "payload": inner,
            "sig": "deadbeef"
        })
        .to_string();

        let frame = ndjson_to_hbus_frame(&signed, 101, 2).expect("signed frame should route");
        assert_eq!(frame.header.channel_id, HBUS_CHAN_SYS_EXEC);
        assert_eq!(frame.header.opcode, EXEC_OP_SAFE_CMD);
        assert_eq!(
            String::from_utf8(frame.payload).unwrap(),
            signed,
            "SignedEnvelope must be forwarded verbatim, never stripped"
        );

        // Signed pending_scripts_response routes to EXEC_OP_PENDING_SCRIPTS verbatim
        let pending_signed = serde_json::json!({
            "type": "signed",
            "v": 1,
            "ts": 1_700_000_000_000u64,
            "nonce": "nonce-2",
            "payload": r#"{"type":"pending_scripts_response","timestamp":"t","scripts":[]}"#,
            "sig": "abcd"
        })
        .to_string();
        let pending_frame = ndjson_to_hbus_frame(&pending_signed, 102, 2).unwrap();
        assert_eq!(pending_frame.header.channel_id, HBUS_CHAN_SYS_EXEC);
        assert_eq!(pending_frame.header.opcode, EXEC_OP_PENDING_SCRIPTS);
        assert_eq!(String::from_utf8(pending_frame.payload).unwrap(), pending_signed);

        // Signed keep_alive_response is still dropped (handled by bridge directly)
        let ka_signed = serde_json::json!({
            "type": "signed",
            "v": 1,
            "ts": 1_700_000_000_000u64,
            "nonce": "nonce-3",
            "payload": r#"{"type":"keep_alive_response","sequence_number":1,"timestamp":"t"}"#,
            "sig": "abcd"
        })
        .to_string();
        assert!(ndjson_to_hbus_frame(&ka_signed, 103, 2).is_none());

        // Oversized (> 4 MiB) NDJSON line is dropped
        let huge = "a".repeat((HBUS_VSOCK_MAX_PAYLOAD_BYTES as usize) + 1);
        assert!(ndjson_to_hbus_frame(&huge, 104, 2).is_none());
    }

    #[test]
    fn unix_socket_binds_with_0600_permissions_and_inode_guarded_unlink() {
        let root = make_temp_dir("perms");
        let sock_path = root.join("550e8400-e29b-41d4-a716-446655440000.socket");
        let (_listener, ino) = bind_unix_socket_0600(&sock_path).unwrap();
        let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "socket permissions must be strictly 0600");

        // Wrong inode must NOT unlink the socket
        unlink_if_same_inode(&sock_path, ino.wrapping_add(1));
        assert!(sock_path.exists());

        // Matching inode cleanly unlinks
        unlink_if_same_inode(&sock_path, ino);
        assert!(!sock_path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_locked_writes_never_interleave_frames() {
        let (rx_stream, tx_stream) = UnixStream::pair().unwrap();
        let rx_fd = unsafe { OwnedFd::from_raw_fd(rx_stream.into_raw_fd()) };
        let tx_fd = Arc::new(Mutex::new(unsafe {
            OwnedFd::from_raw_fd(tx_stream.into_raw_fd())
        }));

        let tx1 = Arc::clone(&tx_fd);
        let tx2 = Arc::clone(&tx_fd);
        let t1 = thread::spawn(move || {
            for i in 0..40u64 {
                let f = HBusRpcFrame::new(
                    HBUS_CHAN_CONTROL,
                    CTRL_OP_HEARTBEAT,
                    i,
                    1,
                    vec![b'A'; 4096],
                    HBUS_FLAG_RESPONSE,
                );
                write_hbus_frame_locked(&tx1, &f).unwrap();
            }
        });
        let t2 = thread::spawn(move || {
            for i in 100..140u64 {
                let f = HBusRpcFrame::new(
                    HBUS_CHAN_SYS_EXEC,
                    EXEC_OP_SAFE_CMD,
                    i,
                    1,
                    vec![b'B'; 4096],
                    HBUS_FLAG_NONE,
                );
                write_hbus_frame_locked(&tx2, &f).unwrap();
            }
        });

        let mut got = 0usize;
        while got < 80 {
            let f = read_hbus_frame(rx_fd.as_raw_fd()).expect("frames must stay uncorrupted");
            assert_eq!(f.payload.len(), 4096);
            if f.header.channel_id == HBUS_CHAN_CONTROL {
                assert!(f.payload.iter().all(|&b| b == b'A'));
            } else {
                assert!(f.payload.iter().all(|&b| b == b'B'));
            }
            got += 1;
        }
        t1.join().unwrap();
        t2.join().unwrap();
    }

    #[test]
    fn hello_read_times_out_when_so_rcvtimeo_is_set() {
        let (rx_stream, _tx_stream) = UnixStream::pair().unwrap();
        let rx_fd = unsafe { OwnedFd::from_raw_fd(rx_stream.into_raw_fd()) };
        set_fd_timeout(
            rx_fd.as_raw_fd(),
            libc::SO_RCVTIMEO,
            Some(Duration::from_millis(80)),
        )
        .unwrap();
        let start = Instant::now();
        let err = read_hbus_frame(rx_fd.as_raw_fd()).unwrap_err();
        assert!(
            matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
            "expected timeout error, got {:?}",
            err
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn handle_guest_connection_joins_unix_thread_and_unlinks_socket_on_disconnect() {
        let root = make_temp_dir("lifecycle");
        let pid_dir = root.join("pids");
        let sock_dir = root.join("sockets");
        fs::create_dir_all(&pid_dir).unwrap();
        fs::create_dir_all(&sock_dir).unwrap();

        let vm_uuid = "11111111-2222-3333-4444-555555555555";
        fs::write(
            pid_dir.join(format!("{}.spec.json", vm_uuid)),
            serde_json::json!({
                "vmId": vm_uuid,
                "vsock": { "cid": 31337 }
            })
            .to_string(),
        )
        .unwrap();

        // Point INFINIBAY_CORE_PID_DIR to our temporary spec directory
        std::env::set_var("INFINIBAY_CORE_PID_DIR", &pid_dir);

        let (guest_side, bridge_side) = UnixStream::pair().unwrap();
        let guest_fd = unsafe { OwnedFd::from_raw_fd(guest_side.into_raw_fd()) };
        let bridge_fd = unsafe { OwnedFd::from_raw_fd(bridge_side.into_raw_fd()) };

        let sock_dir_clone = sock_dir.clone();
        let handle = thread::spawn(move || {
            handle_guest_connection(bridge_fd, 31337, sock_dir_clone);
        });

        // Send valid HELLO from simulated guest
        let hello = HBusRpcFrame::new(
            HBUS_CHAN_CONTROL,
            CTRL_OP_HELLO,
            1,
            1,
            br#"{"vm_id":"ignored-untrusted-name"}"#.to_vec(),
            HBUS_FLAG_NONE,
        );
        write_all_fd(guest_fd.as_raw_fd(), &hello.encode_wire()).unwrap();

        // Read HELLO ack
        let ack = read_hbus_frame(guest_fd.as_raw_fd()).unwrap();
        assert_eq!(ack.header.opcode, CTRL_OP_HELLO);
        assert_ne!(ack.header.flags & HBUS_FLAG_RESPONSE, 0);

        // Wait briefly for socket creation and verify 0600 permissions + verified UUID name
        let expected_sock = sock_dir.join(format!("{}.socket", vm_uuid));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !expected_sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(expected_sock.exists(), "verified UUID socket must be created");
        assert!(
            !sock_dir.join("ignored-untrusted-name.socket").exists(),
            "untrusted guest_vm_id socket must never be created"
        );
        let mode = fs::metadata(&expected_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Connect a host client and send a signed envelope -> guest must receive it verbatim
        let mut host_client = UnixStream::connect(&expected_sock).unwrap();
        let signed_line = serde_json::json!({
            "type": "signed",
            "v": 1,
            "ts": 1_700_000_000_000u64,
            "nonce": "bridge-e2e-nonce-1",
            "payload": r#"{"type":"SafeCommand","id":"c1","command_type":{"action":"SystemInfo"}}"#,
            "sig": "00112233"
        })
        .to_string();
        host_client
            .write_all(format!("{}\n", signed_line).as_bytes())
            .unwrap();

        let forwarded = read_hbus_frame(guest_fd.as_raw_fd()).unwrap();
        assert_eq!(forwarded.header.channel_id, HBUS_CHAN_SYS_EXEC);
        assert_eq!(String::from_utf8(forwarded.payload).unwrap(), signed_line);

        // Disconnect guest -> handle_guest_connection must join unix_thread and remove socket
        drop(guest_fd);
        handle.join().expect("bridge handler must exit cleanly");
        assert!(
            !expected_sock.exists(),
            "socket must be unlinked after unix_thread joins on disconnect"
        );
        drop(host_client);
        let _ = fs::remove_dir_all(&root);
    }
}
