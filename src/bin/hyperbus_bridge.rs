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
    HBUS_MAGIC, HBUS_VERSION, HBusRpcFrame, HBusRpcHeader,
    INTRO_OP_TELEMETRY_FULL, INTRO_OP_TELEMETRY_REQ, INTRO_OP_WINDOW_GEOMETRY,
};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const AF_VSOCK: libc::c_int = 40;
const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
/// AF_VSOCK stream payload bound (4 MiB, aligned with backend MessageRouter MAX_MESSAGE_BYTES).
/// Unlike Plane 2 PCIe SHM SPSC ring slots (64 KiB), AF_VSOCK streams carry full command
/// outputs (e.g. `dir C:\Windows\system32`, Windows Event Logs, package inventories).
const HBUS_VSOCK_MAX_PAYLOAD_BYTES: u32 = 4 * 1024 * 1024;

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

fn write_hbus_frame(fd: libc::c_int, frame: &HBusRpcFrame) -> io::Result<()> {
    let wire = frame.encode_wire();
    write_all_fd(fd, &wire)
}

/// Resolve a guest `vm_id` (or kernel-verified `AF_VSOCK` `peer_cid` via Hyperion spec
/// JSONs under `/var/lib/infinibay/pids/*.spec.json`) to the target `<vmId>.socket` path
/// inside `socket_dir`.
fn resolve_socket_path(socket_dir: &Path, guest_vm_id: &str, peer_cid: u32) -> PathBuf {
    // 1. Prefer hypervisor-verified CID -> vmId lookup from Hyperion spec files so guests
    //    without `INFINIBAY_VM_ID` set (e.g. fresh Windows VMs) bind to the exact canonical UUID.
    for pid_dir in ["/var/lib/infinibay/pids", "/opt/infinibay/pids"] {
        if let Ok(entries) = fs::read_dir(pid_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Ok(spec) = serde_json::from_str::<Value>(&text) {
                        let cid_match = spec
                            .get("vsock")
                            .and_then(|v| v.get("cid"))
                            .and_then(|c| c.as_u64())
                            == Some(peer_cid as u64);
                        if cid_match {
                            if let Some(vm_id) = spec.get("vmId").and_then(|v| v.as_str()) {
                                if !vm_id.is_empty() {
                                    return socket_dir.join(format!("{}.socket", vm_id));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let direct = socket_dir.join(format!("{}.socket", guest_vm_id));
    if direct.exists() {
        return direct;
    }
    // Extract hex prefix after last '-' (e.g. "ubuntu-05d8a580c9f8" -> "05d8a580c9f8")
    let hex_hint = guest_vm_id
        .rsplit('-')
        .next()
        .unwrap_or(guest_vm_id)
        .to_lowercase();
    if hex_hint.len() >= 8 {
        if let Ok(entries) = fs::read_dir(socket_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(stem) = name.strip_suffix(".socket") {
                    let compact = stem.replace('-', "").to_lowercase();
                    if compact.starts_with(&hex_hint) {
                        return entry.path();
                    }
                }
            }
        }
    }
    direct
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
    let parsed: Value = serde_json::from_str(line).unwrap_or(Value::Null);
    let outer_type = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");

    // Unwrap HMAC signed envelopes (`{ type: "signed", v, ts, nonce, payload: "<json>", sig }`)
    // sent by `VirtioSocketWatcherService.sendMessage()` so `infiniservice` receives the inner
    // `IncomingMessage` directly over the hypervisor-isolated AF_VSOCK channel.
    let (effective_line, msg_type): (String, String) = if outer_type == "signed" {
        if let Some(inner_str) = parsed.get("payload").and_then(|v| v.as_str()) {
            let inner_val: Value = serde_json::from_str(inner_str).unwrap_or(Value::Null);
            let inner_type = inner_val
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (inner_str.to_string(), inner_type)
        } else {
            (line.to_string(), outer_type.to_string())
        }
    } else {
        (line.to_string(), outer_type.to_string())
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
        "[hyperbus-bridge] TX ch={} op={} type='{}' len={}",
        ch,
        op,
        msg_type,
        effective_line.len()
    );
    Some(HBusRpcFrame::new(
        ch,
        op,
        req_id,
        epoch,
        effective_line.into_bytes(),
        HBUS_FLAG_NONE,
    ))
}

fn handle_guest_connection(vsock_fd: OwnedFd, peer_cid: u32, socket_dir: PathBuf) {
    let raw_vsock = vsock_fd.as_raw_fd();
    eprintln!("[hyperbus-bridge] Accepted AF_VSOCK connection from CID={}", peer_cid);

    // 1. Read initial CTRL_OP_HELLO frame to identify VM
    let hello_frame = match read_hbus_frame(raw_vsock) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[hyperbus-bridge] CID={} failed reading HELLO: {}", peer_cid, e);
            return;
        }
    };
    let session_epoch = hello_frame.header.session_epoch.max(1);
    let hello_json: Value = serde_json::from_slice(&hello_frame.payload).unwrap_or(Value::Null);
    let guest_vm_id = hello_json
        .get("vm_id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    // Send HELLO response ack
    let ack = HBusRpcFrame::new(
        HBUS_CHAN_CONTROL,
        CTRL_OP_HELLO,
        hello_frame.header.req_id,
        session_epoch,
        b"{\"ok\":true}".to_vec(),
        HBUS_FLAG_RESPONSE,
    );
    let _ = write_hbus_frame(raw_vsock, &ack);

    let sock_path = resolve_socket_path(&socket_dir, &guest_vm_id, peer_cid);
    eprintln!(
        "[hyperbus-bridge] CID={} vm_id='{}' -> bridging on Unix socket {}",
        peer_cid,
        guest_vm_id,
        sock_path.display()
    );

    // Replace existing virtio-serial socket so VirtioSocketWatcherService connects here
    let _ = fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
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

    // Poll for backend/operator Unix socket connections and relay bidirectionally.
    // Supports multiple concurrent host-side clients (e.g. VirtioSocketWatcherService +
    // host ops CLI) with exact `req_id` response routing so CLI commands never interfere
    // with or disconnect the backend.
    let (tx_to_backend, rx_from_guest) = std::sync::mpsc::channel::<(u64, String)>();
    let vsock_for_writer = raw_vsock;

    struct HostClient {
        id: usize,
        stream: UnixStream,
        read_buf: String,
    }

    let unix_thread = thread::spawn(move || {
        let mut clients: Vec<HostClient> = Vec::new();
        let mut next_client_id: usize = 1;
        let mut pending_owners: HashMap<u64, usize> = HashMap::new();
        let mut tmp = [0u8; 8192];
        loop {
            // Accept any new host-side Unix socket clients
            while let Ok((stream, _)) = listener.accept() {
                let _ = stream.set_nonblocking(true);
                let cid = next_client_id;
                next_client_id += 1;
                eprintln!(
                    "[hyperbus-bridge] Host client #{} connected to {}",
                    cid,
                    sock_path.display()
                );
                clients.push(HostClient {
                    id: cid,
                    stream,
                    read_buf: String::new(),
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
                            sock_path.display()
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
                        c.read_buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                        while let Some(pos) = c.read_buf.find('\n') {
                            let line = c.read_buf[..pos].trim().to_string();
                            c.read_buf.drain(..=pos);
                            if !line.is_empty() {
                                let rid = next_req.fetch_add(1, Ordering::Relaxed);
                                if let Some(frame) = ndjson_to_hbus_frame(&line, rid, session_epoch) {
                                    if pending_owners.len() > 2048 {
                                        pending_owners.clear();
                                    }
                                    pending_owners.insert(rid, c.id);
                                    if write_hbus_frame(vsock_for_writer, &frame).is_err() {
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
        match read_hbus_frame(raw_vsock) {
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
                    let _ = write_hbus_frame(raw_vsock, &ack);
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

    drop(vsock_fd);
    let _ = unix_thread;
}

fn main() {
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
        "[hyperbus-bridge] Listening on AF_VSOCK port {} (socket-dir={})",
        port,
        socket_dir.display()
    );

    loop {
        match accept_vsock(&listener) {
            Ok((fd, cid)) => {
                let dir = socket_dir.clone();
                thread::spawn(move || handle_guest_connection(fd, cid, dir));
            }
            Err(e) => {
                eprintln!("[hyperbus-bridge] accept error: {}", e);
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}
