//! Real Unit & Live Integration Tests for InfiniService HyperBus (HBus v1.0)
//!
//! Verifies exact binary interoperability with `hyperion/src/hyperbus.dm` & `secret_broker.dm`:
//! - Exact 32-byte `HBusRpcHeader` layout & ABI constants
//! - Plane 1: 4 KiB seqlock TelemetryPage (clean read, bounded <=3 retry, livelock abort, live dual-mmap memfd)
//! - Plane 2: SPSC RPC rings (anti-TOCTOU single-fetch, capability denial, credit exhaustion, session_epoch bump/recovery)
//! - Plane 3: Bulk zero-copy Slab Arena (CRC32C, corruption detection, UAF/double-free, dual-mmap memfd)
//! - Mode 2: Binary `AF_VSOCK` (real `VMADDR_CID_LOCAL` loopback when loaded + `UnixStream` binary loopback)
//! - End-to-end `InfiniService` channel dispatch: `CONTROL`, `SYS_EXEC`, `INTROSPECTION` (PSI + sub-second quiesce),
//!   `CLIPBOARD`/DnD, `CAP_MOUNT`, `SECRET_BROKER` (`LockedSecret` volatile zeroize), `PORT_HINT` (opt-in loopback/UID).

use hmac::{Hmac, Mac};
use infiniservice::config::Config;
use infiniservice::hyperbus::*;
use infiniservice::InfiniService;
use sha2::Sha256;

const TEST_HMAC_SECRET: &str = "hyperbus-integration-test-shared-secret-0123456789abcdef";

fn sign_test_envelope(nonce: &str, payload: &str) -> Vec<u8> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let signing_input = format!("1\n{}\n{}\n{}", ts, nonce, payload);
    let mut mac = Hmac::<Sha256>::new_from_slice(TEST_HMAC_SECRET.as_bytes()).unwrap();
    mac.update(signing_input.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    serde_json::json!({
        "type": "signed",
        "v": 1,
        "ts": ts,
        "nonce": nonce,
        "payload": payload,
        "sig": sig,
    })
    .to_string()
    .into_bytes()
}

// ============================================================================
// 1. Exact ABI & Binary Wire Interoperability with `hyperion/src/hyperbus.dm`
// ============================================================================

#[test]
fn test_hyperbus_abi_constants_and_32_byte_header_layout() {
    assert_eq!(HBUS_VENDOR_ID, 0x4859);
    assert_eq!(HBUS_DEVICE_ID, 0x0300);
    assert_eq!(HBUS_SUBSYS_VENDOR, 0x4859);
    assert_eq!(HBUS_SUBSYS_DEVICE, 0x0301);
    assert_eq!(HBUS_MAGIC, 0x4842_5553);
    assert_eq!(HBUS_VERSION, 0x0100);
    assert_eq!(HBUS_HEADER_BYTES, 32);
    assert_eq!(HBUS_MAX_PAYLOAD_BYTES, 65536);
    assert_eq!(HBUS_DEFAULT_VSOCK_PORT, 4859);
    assert_eq!(std::mem::size_of::<HBusRpcHeader>(), 32);
    assert_eq!(std::mem::align_of::<HBusRpcHeader>(), 8);

    // Verify exact little-endian field offsets matching `hyperion/src/hyperbus.dm` lines 682-694
    let hdr = HBusRpcHeader::new(
        HBUS_CHAN_SYS_EXEC,
        0x0007,
        0x0102_0304_0506_0708,
        0x1122_3344_5566_7788,
        128,
        HBUS_FLAG_RESPONSE | HBUS_FLAG_SLAB_REF,
    );
    let raw = hdr.encode();
    assert_eq!(raw.len(), 32);
    assert_eq!(&raw[0..4], &0x4842_5553u32.to_le_bytes());
    assert_eq!(&raw[4..6], &0x0100u16.to_le_bytes());
    assert_eq!(&raw[6..8], &5u16.to_le_bytes());
    assert_eq!(&raw[8..10], &7u16.to_le_bytes());
    assert_eq!(&raw[10..12], &(HBUS_FLAG_RESPONSE | HBUS_FLAG_SLAB_REF).to_le_bytes());
    assert_eq!(&raw[12..16], &128u32.to_le_bytes());
    assert_eq!(&raw[16..24], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&raw[24..32], &0x1122_3344_5566_7788u64.to_le_bytes());

    let decoded = HBusRpcHeader::decode(&raw).unwrap();
    assert_eq!(decoded, hdr);
    assert!(HBusRpcHeader::decode(&raw[..31]).is_err());

    // Verify Castagnoli CRC32C standard test vector ("123456789" -> 0xE3069283)
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    // Verify HBusMemfdLayout exact math
    let layout = HBusMemfdLayout::compute(7, 64, 512, 8, 65536).unwrap();
    assert_eq!(layout.telemetry_offset, 0);
    assert_eq!(layout.telemetry_size, 4096);
    assert_eq!(layout.tx_ring_offset, 4096);
    assert_eq!(layout.rx_ring_offset, 4096 + 64 * 512);
    assert_eq!(layout.slab_arena_offset, 4096 + 2 * 64 * 512);
    assert_eq!(layout.total_bytes, 4096 + 2 * 64 * 512 + 8 * 65536);

    assert!(HBusMemfdLayout::compute(0, 64, 512, 8, 4096).is_err());
    assert!(HBusMemfdLayout::compute(1, 1, 512, 8, 4096).is_err());
}

// ============================================================================
// 2. Plane 1 Seqlock: Clean Read, Bounded <=3 Retries, Livelock Prevention
// ============================================================================

#[test]
fn test_telemetry_page_seqlock_clean_and_bounded_retries() {
    let mut page = TelemetryPage::new(3);
    assert_eq!(page.page_bytes(), 4096);

    let snap_in = TelemetrySnapshot {
        seq: 0,
        session_epoch: 3,
        host_monotonic_ns: 123_456_789,
        guest_uptime_ns: 99_000_000,
        cpu_pressure_avg10_ppm: 12_500,
        mem_pressure_avg10_ppm: 4_200,
        io_pressure_avg10_ppm: 800,
        active_windows: 4,
        vcpu_steal_ns: 55_000,
        guest_free_mem_kb: 2_097_152,
        quiesce_state: 0,
        vsock_fallback_active: false,
    };
    let ext_in = ExtendedTelemetry {
        cpu_usage_ppm: 275_000,
        active_users: 2,
        mem_total_kb: 8_388_608,
        mem_used_kb: 4_194_304,
        disk_total_mb: 102_400,
        disk_free_mb: 61_440,
        heartbeat_monotonic_ns: 42_000_000,
        primary_ipv4_be: u32::from(std::net::Ipv4Addr::new(10, 0, 2, 15)),
        net_ifaces_up: 2,
        process_count: 140,
        listening_ports: 5,
        vmgenid_counter: 1,
    };

    page.publish(&snap_in, Some(&ext_in));
    assert_eq!(page.current_seq(), 2);

    let (got, got_ext) = page.read_consistent().unwrap();
    assert_eq!(got.seq, 2);
    assert_eq!(got.session_epoch, 3);
    assert_eq!(got.cpu_pressure_avg10_ppm, 12_500);
    assert_eq!(got.active_windows, 4);
    assert_eq!(got_ext, ext_in);
    assert_eq!(page.total_retries, 0);

    // 2 torn reads -> recovers on 3rd attempt (attempt index 2 < 3)
    page.inject_torn_reads(2);
    assert!(page.read_consistent().is_ok());
    assert_eq!(page.total_retries, 2);

    // 3 torn reads -> aborts cleanly to prevent livelock
    page.inject_torn_reads(3);
    assert!(page.read_consistent().is_err());
    assert_eq!(page.total_retries, 5);
}

// ============================================================================
// 3. Plane 2 SPSC Ring: Single-Fetch Anti-TOCTOU, Capability, Credits, Epoch
// ============================================================================

#[test]
fn test_spsc_ring_toctou_capability_credits_and_epoch_mismatch() {
    // Capability denial (deny-by-default: granted=0)
    let mut unpriv = SpscRpcRing::create(4, 128, 1, 0, 10).unwrap();
    let f1 = HBusRpcFrame::new(HBUS_CHAN_SYS_EXEC, 1, 1, 1, b"id".to_vec(), HBUS_FLAG_NONE);
    unpriv.push(&f1).unwrap();
    assert!(unpriv.try_pop_validated(HBUS_CAP_SYS_EXEC, 1).is_err());

    // Credit exhaustion
    let mut low_cred = SpscRpcRing::create(4, 128, 1, HBUS_CAP_SYS_EXEC, 1).unwrap();
    low_cred.push(&f1).unwrap();
    assert!(low_cred.try_pop_validated(HBUS_CAP_SYS_EXEC, 5).is_err());

    // Stale session_epoch after bump
    let mut ep_ring = SpscRpcRing::create(4, 128, 1, HBUS_CAP_CONTROL, 10).unwrap();
    let f_ctrl = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 3, 1, b"ping".to_vec(), HBUS_FLAG_NONE);
    ep_ring.push(&f_ctrl).unwrap();
    ep_ring.bump_session_epoch(2).unwrap();
    assert!(ep_ring.try_pop_validated(HBUS_CAP_CONTROL, 1).is_err());

    // Reset ring cleanly for new epoch (vm.fork() / Hitless VMM Live-Upgrade)
    ep_ring.reset_for_new_epoch(3, 64).unwrap();
    assert_eq!(ep_ring.session_epoch(), 3);
    assert_eq!(ep_ring.available_credits(), 64);
    assert!(ep_ring.is_empty());

    // Anti-TOCTOU: adversarial mutation of payload_len in shared backing to 65536 (> 96)
    let mut toctou = SpscRpcRing::create(4, 128, 1, HBUS_CAP_CONTROL, 10).unwrap();
    let f4 = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 4, 1, b"ok".to_vec(), HBUS_FLAG_NONE);
    toctou.push(&f4).unwrap();
    toctou.raw_mutate_slot_byte(0, 14, 1); // payload_len |= 0x00010000
    assert!(toctou.try_pop_validated(HBUS_CAP_CONTROL, 1).is_err());
    assert_eq!(toctou.rejected_frames, 1);

    // Valid popped frame is isolated from subsequent shared-memory overwrite
    let f5 = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 5, 1, b"safe".to_vec(), HBUS_FLAG_NONE);
    toctou.push(&f5).unwrap();
    let popped = toctou.try_pop_validated(HBUS_CAP_CONTROL, 1).unwrap();
    toctou.raw_mutate_slot_byte(1, 32, 0xFF);
    assert_eq!(popped.payload, b"safe");
}

// ============================================================================
// 4. Plane 3 Slab Arena: CRC32C, Corruption Detection, Generation Anti-UAF
// ============================================================================

#[test]
fn test_slab_arena_crc32c_and_generation_anti_uaf() {
    let mut arena = SlabArena::create(2, 4096, 1).unwrap();
    let mut desc = arena.alloc_slab(16, 1).unwrap();
    assert_eq!(arena.available_slabs(), 1);

    arena.write_slab(&mut desc, b"zero-copy-slab!").unwrap();
    assert_eq!(desc.crc32c, crc32c(b"zero-copy-slab!"));

    // Wire round-trip of 40-byte SlabDescriptor
    let wire = desc.encode();
    let decoded = SlabDescriptor::decode(&wire).unwrap();
    assert_eq!(decoded, desc);

    let read_back = arena.read_slab(&decoded).unwrap();
    assert_eq!(read_back, b"zero-copy-slab!");

    // Tampered CRC32C rejected
    let mut bad_crc = decoded;
    bad_crc.crc32c ^= 0xDEAD_BEEF;
    assert!(arena.read_slab(&bad_crc).is_err());

    // Free increments generation -> UAF & double-free rejected
    arena.free_slab(&desc).unwrap();
    assert_eq!(arena.available_slabs(), 2);
    assert!(arena.read_slab(&desc).is_err());
    assert!(arena.free_slab(&desc).is_err());
}

// ============================================================================
// 5. LIVE KERNEL TEST: Dual-Mapped Linux `memfd_create` + `MAP_SHARED`
// ============================================================================

#[cfg(target_os = "linux")]
#[test]
fn test_live_memfd_dual_mapped_3_plane_fabric_and_epoch_recovery() {
    let layout = HBusMemfdLayout::compute(11, 16, 512, 4, 4096).unwrap();
    let caps = HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC | HBUS_CAP_CLIPBOARD;

    let mut host_view = LiveHBusRegion::create_memfd(layout, caps, 32).unwrap();
    let mut guest_view = LiveHBusRegion::attach_fd(host_view.raw_fd(), false, layout, caps, 32).unwrap();

    assert!(host_view.is_mapped());
    assert!(guest_view.is_mapped());
    assert_ne!(host_view.base_addr(), guest_view.base_addr());

    // Plane 1: Guest publishes TelemetrySnapshot -> Host reads via Acquire-fenced seqlock
    let snap = TelemetrySnapshot {
        seq: 0,
        session_epoch: 11,
        host_monotonic_ns: 777_000_000,
        guest_uptime_ns: 555_000_000,
        cpu_pressure_avg10_ppm: 9900,
        mem_pressure_avg10_ppm: 3300,
        io_pressure_avg10_ppm: 1100,
        active_windows: 3,
        vcpu_steal_ns: 4096,
        guest_free_mem_kb: 1_048_576,
        quiesce_state: 0,
        vsock_fallback_active: false,
    };
    let seq_out = guest_view.publish_telemetry(&snap, None).unwrap();
    assert_eq!(seq_out, 2);

    let (got, _) = host_view.read_telemetry_consistent().unwrap();
    assert_eq!(got.seq, 2);
    assert_eq!(got.session_epoch, 11);
    assert_eq!(got.cpu_pressure_avg10_ppm, 9900);
    assert_eq!(got.active_windows, 3);

    // Plane 2: Guest pushes TX RPC -> Host pops & validates single-fetch
    let tx = HBusRpcFrame::new(
        HBUS_CHAN_SYS_EXEC,
        EXEC_OP_RUN,
        1234,
        11,
        b"live-memfd-rpc".to_vec(),
        HBUS_FLAG_NONE,
    );
    assert_eq!(guest_view.push_tx_rpc(&tx).unwrap(), 0);
    let popped = host_view.pop_tx_rpc_validated(Some(HBUS_CAP_SYS_EXEC), 3).unwrap().unwrap();
    assert_eq!(popped.header.req_id, 1234);
    assert_eq!(popped.payload, b"live-memfd-rpc");
    assert_eq!(host_view.available_credits(), 29);

    // Plane 3: Guest writes zero-copy Bulk Slab -> Host reads & verifies CRC32C
    let payload = b"Zero-Copy Kernel memfd Slab Payload!";
    let desc = guest_view.write_slab_shared(2, 64, payload, 1).unwrap();
    let host_read = host_view.read_slab_shared(&desc).unwrap();
    assert_eq!(host_read, payload);

    // Simulate vm.fork() / Hitless VMM Live-Upgrade: Host bumps session_epoch 11 -> 12
    host_view.signal_epoch_bump(12).unwrap();
    let synced = guest_view.sync_session_epoch();
    assert_eq!(synced, Some(12));
    assert_eq!(guest_view.session_epoch(), 12);

    // Old epoch-11 frame is rejected on epoch-12 ring
    let stale_frame = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 99, 11, vec![], HBUS_FLAG_NONE);
    host_view.push_rx_rpc(&stale_frame).unwrap();
    assert!(guest_view.pop_rx_rpc_validated(Some(HBUS_CAP_CONTROL), 1).is_err());

    // New epoch-12 frame succeeds cleanly without hanging
    let fresh_frame = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 100, 12, b"alive".to_vec(), HBUS_FLAG_NONE);
    host_view.push_rx_rpc(&fresh_frame).unwrap();
    let got_fresh = guest_view.pop_rx_rpc_validated(Some(HBUS_CAP_CONTROL), 1).unwrap().unwrap();
    assert_eq!(got_fresh.header.req_id, 100);
    assert_eq!(got_fresh.payload, b"alive");
}

// ============================================================================
// 6. LIVE LOOPBACK TEST: Binary `AF_VSOCK` (or UnixStream fallback) + InfiniService
// ============================================================================

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_live_infiniservice_end_to_end_over_binary_fallback_stream() {
    std::env::set_var("INFINISERVICE_SHARED_SECRET", TEST_HMAC_SECRET);

    // Attempt real kernel AF_VSOCK loopback (VMADDR_CID_LOCAL = 1) first;
    // if `vsock_loopback` kernel module is not loaded on this host, use UnixStream pair
    // exercising the exact same `BinaryStream` 32-byte wire protocol.
    let (mut host_stream, guest_stream, used_real_vsock) = match VsockListener::bind(1, 0) {
        Ok(listener) => {
            let port = listener.local_port();
            let client_handle = std::thread::spawn(move || VsockStream::connect(1, port, 1000));
            let server = listener.accept(1000).unwrap();
            let client = client_handle.join().unwrap().unwrap();
            (BinaryStream::Vsock(server), BinaryStream::Vsock(client), true)
        }
        Err(_) => {
            let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
            a.set_read_timeout(Some(std::time::Duration::from_millis(500))).unwrap();
            b.set_read_timeout(Some(std::time::Duration::from_millis(500))).unwrap();
            (BinaryStream::Unix(a), BinaryStream::Unix(b), false)
        }
    };
    eprintln!(
        "[HyperBus live loopback] transport={}",
        if used_real_vsock { "AF_VSOCK (VMADDR_CID_LOCAL)" } else { "UnixStream binary wire (vsock_loopback module not loaded)" }
    );

    let full_caps = HBUS_CAP_CONTROL
        | HBUS_CAP_SYS_EXEC
        | HBUS_CAP_INTROSPECT
        | HBUS_CAP_QUIESCE
        | HBUS_CAP_NET_PORT_HINT
        | HBUS_CAP_SECRET_TOKEN;

    let mut cfg = Config::default();
    cfg.port_hint_enabled = true;
    cfg.port_hint_min_port = 3000;
    cfg.port_hint_max_port = 8999;
    cfg.port_hint_allowed_uid = 1000;
    cfg.hbus_granted_caps = full_caps;

    let mut svc = InfiniService::new(cfg, true);
    svc.communicator_mut().attach_transport(HyperBusTransport::from_binary_stream(
        guest_stream,
        5,
        full_caps,
        128,
        "pcie_bar_unavailable",
    ));
    svc.initialize().await.unwrap();

    // 1. Host receives binary CTRL_OP_HELLO handshake from InfiniService
    let mut host_credits = 128u64;
    let hello_frame = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_eq!(hello_frame.header.channel_id, HBUS_CHAN_CONTROL);
    assert_eq!(hello_frame.header.opcode, CTRL_OP_HELLO);
    assert_eq!(hello_frame.header.session_epoch, 5);

    // 2a. Unsigned SYS_EXEC frame MUST be rejected fail-closed by HMAC verification
    let exec_req = ExecRequest {
        exec_id: 77,
        command: "echo".to_string(),
        args: vec!["hello-hyperbus; echo NO_SHELL".to_string()],
        cwd: String::new(),
        timeout_ms: 5000,
    };
    let unsigned_exec_json = serde_json::to_string(&exec_req).unwrap();
    let unsigned_frame = HBusRpcFrame::new(
        HBUS_CHAN_SYS_EXEC,
        EXEC_OP_RUN,
        41,
        5,
        unsigned_exec_json.as_bytes().to_vec(),
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&unsigned_frame).unwrap();
    assert!(svc.poll_and_dispatch_once().await.is_err());
    let err_frame = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_ne!(err_frame.header.flags & HBUS_FLAG_ERROR, 0);

    // 2b. Signed SYS_EXEC (`echo "hello-hyperbus; echo NO_SHELL"`) executes directly without shell
    let signed_exec = sign_test_envelope("e2e-exec-nonce-1", &unsigned_exec_json);
    let exec_frame = HBusRpcFrame::new(
        HBUS_CHAN_SYS_EXEC,
        EXEC_OP_RUN,
        42,
        5,
        signed_exec.clone(),
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&exec_frame).unwrap();
    assert!(svc.poll_and_dispatch_once().await.unwrap());

    let chunk_frame = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_eq!(chunk_frame.header.channel_id, HBUS_CHAN_SYS_EXEC);
    assert_eq!(chunk_frame.header.opcode, EXEC_OP_CHUNK);
    let chunk = ExecChunk::decode_binary(&chunk_frame.payload).unwrap();
    assert_eq!(chunk.exec_id, 77);
    assert_eq!(chunk.stream_id, 1);
    assert_eq!(
        String::from_utf8_lossy(&chunk.data).trim(),
        "hello-hyperbus; echo NO_SHELL"
    );

    let exit_frame = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_eq!(exit_frame.header.opcode, EXEC_OP_EXIT);
    let exit = ExecExit::decode_binary(&exit_frame.payload).unwrap();
    assert_eq!(exit.exec_id, 77);
    assert_eq!(exit.exit_code, 0);

    // 2c. Replaying the exact same signed envelope (same nonce) MUST be rejected fail-closed
    let replay_frame = HBusRpcFrame::new(
        HBUS_CHAN_SYS_EXEC,
        EXEC_OP_RUN,
        43,
        5,
        signed_exec,
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&replay_frame).unwrap();
    assert!(svc.poll_and_dispatch_once().await.is_err());
    let replay_err = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_ne!(replay_err.header.flags & HBUS_FLAG_ERROR, 0);

    // 3. CTRL_OP_CAP_UPDATE MUST clamp granted_caps to local config.hbus_granted_caps
    //    (cannot escalate to HBUS_CAP_MOUNT_RW or HBUS_CAP_COMPUTER_USE)
    let escalate_frame = HBusRpcFrame::new(
        HBUS_CHAN_CONTROL,
        CTRL_OP_CAP_UPDATE,
        50,
        5,
        serde_json::json!({ "granted_caps": u64::MAX }).to_string().into_bytes(),
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&escalate_frame).unwrap();
    assert!(svc.poll_and_dispatch_once().await.unwrap());
    let _cap_ack = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_eq!(svc.communicator_mut().granted_caps(), full_caps);
    assert_eq!(svc.communicator_mut().granted_caps() & HBUS_CAP_MOUNT_RW, 0);
    assert_eq!(svc.communicator_mut().granted_caps() & HBUS_CAP_COMPUTER_USE, 0);

    // 4. Host sends sub-second Quiesce FREEZE with explicit payload `freeze_id` (5001) on req_id=88
    //    and THAW with DIFFERENT transport req_id=89 carrying the same `freeze_id` (5001)
    let freeze_frame = HBusRpcFrame::new(
        HBUS_CHAN_INTROSPECTION,
        INTRO_OP_QUIESCE_FREEZE,
        88,
        5,
        br#"{"freeze_id":5001,"timeout_ms":500,"mount_paths":[]}"#.to_vec(),
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&freeze_frame).unwrap();
    assert!(svc.poll_and_dispatch_once().await.unwrap());
    let freeze_ack = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_eq!(freeze_ack.header.req_id, 88);
    assert_eq!(svc.communicator_mut().quiesce.state_code(), 2); // Frozen

    // Mismatched freeze_id thaw must fail and leave state Frozen
    let bad_thaw = HBusRpcFrame::new(
        HBUS_CHAN_INTROSPECTION,
        INTRO_OP_QUIESCE_THAW,
        89,
        5,
        br#"{"freeze_id":9999}"#.to_vec(),
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&bad_thaw).unwrap();
    assert!(svc.poll_and_dispatch_once().await.is_err());
    assert_eq!(svc.communicator_mut().quiesce.state_code(), 2);

    // Matching freeze_id on a different req_id=90 succeeds and returns to Running
    let thaw_frame = HBusRpcFrame::new(
        HBUS_CHAN_INTROSPECTION,
        INTRO_OP_QUIESCE_THAW,
        90,
        5,
        br#"{"freeze_id":5001}"#.to_vec(),
        HBUS_FLAG_NONE,
    );
    host_stream.write_frame(&thaw_frame).unwrap();
    assert!(svc.poll_and_dispatch_once().await.unwrap());
    let thaw_ack = host_stream
        .read_frame_validated(5, full_caps, &mut host_credits, 1)
        .unwrap()
        .unwrap();
    assert_eq!(thaw_ack.header.req_id, 90);
    assert_eq!(svc.communicator_mut().quiesce.state_code(), 0); // Running
}

#[cfg(unix)]
#[test]
fn test_stream_credit_replenishment_exceeds_256_frames_and_supports_4mib_payload() {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    a.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    b.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    let mut host_stream = BinaryStream::Unix(a);
    let mut guest_transport = HyperBusTransport::from_binary_stream(
        BinaryStream::Unix(b),
        1,
        HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC,
        16, // Small initial credit window to prove continuous replenishment past 256+ frames
        "test-stream-credits",
    );

    // Send and consume 300 frames (> 256 default initial_credits and >> 16 configured credits)
    for i in 1..=300u64 {
        let f = HBusRpcFrame::new(
            HBUS_CHAN_CONTROL,
            CTRL_OP_HEARTBEAT,
            i,
            1,
            b"{}".to_vec(),
            HBUS_FLAG_NONE,
        );
        host_stream.write_frame(&f).unwrap();
        let got = guest_transport
            .recv_frame(1)
            .expect("credits must replenish so stream never disconnects")
            .expect("frame must arrive");
        assert_eq!(got.header.req_id, i);
    }
    assert_eq!(guest_transport.available_credits(), 16);

    // Verify BinaryStream accepts payloads > 64 KiB up to HBUS_VSOCK_MAX_PAYLOAD_BYTES (4 MiB)
    let large_payload = vec![b'Z'; 128 * 1024];
    let big_frame = HBusRpcFrame::new(
        HBUS_CHAN_SYS_EXEC,
        EXEC_OP_SAFE_CMD,
        999,
        1,
        large_payload.clone(),
        HBUS_FLAG_NONE,
    );
    let writer = std::thread::spawn(move || {
        host_stream.write_frame(&big_frame).unwrap();
        host_stream
    });
    let recvd = guest_transport
        .recv_frame(1)
        .expect("128 KiB frame must succeed under 4 MiB HBUS_VSOCK_MAX_PAYLOAD_BYTES")
        .unwrap();
    assert_eq!(recvd.payload.len(), large_payload.len());
    let _host_stream = writer.join().unwrap();
}

#[test]
fn test_quiesce_handshake_tracks_mounts_and_thaws_on_thaw_timeout_and_drop() {
    // 1. Thaw clears recorded frozen mounts and correlates by freeze_id
    let mut q = QuiesceHandshake::new();
    q.request_freeze(7001, 500, 1_000_000, HBUS_CAP_QUIESCE).unwrap();
    q.record_frozen_mount("/nonexistent/test/mount-a".to_string());
    q.record_frozen_mount("/nonexistent/test/mount-b".to_string());
    assert_eq!(q.frozen_mount_paths().len(), 2);
    q.ack_frozen(7001, 1_100_000).unwrap();
    assert_eq!(q.state_code(), 2); // Frozen
    assert!(q.request_thaw(7002).is_err()); // wrong freeze_id
    q.request_thaw(7001).unwrap();
    q.ack_thawed(7001).unwrap();
    assert_eq!(q.state_code(), 0); // Running
    assert!(q.frozen_mount_paths().is_empty());

    // 2. Timeout while Frozen automatically thaws/clears recorded mounts and marks Failed
    let mut q2 = QuiesceHandshake::new();
    q2.request_freeze(7002, 100, 1_000_000, HBUS_CAP_QUIESCE).unwrap();
    q2.record_frozen_mount("/nonexistent/test/mount-timeout".to_string());
    q2.ack_frozen(7002, 1_050_000).unwrap();
    assert_eq!(q2.state_code(), 2); // Frozen
    assert!(q2.check_timeout(1_000_000 + 200_000_000)); // 200ms > 100ms
    assert_eq!(q2.state_code(), 4); // Failed
    assert!(q2.frozen_mount_paths().is_empty());

    // 3. Drop with frozen mounts runs without panic and attempts thaw cleanup
    {
        let mut q3 = QuiesceHandshake::new();
        q3.request_freeze(7003, 500, 1_000_000, HBUS_CAP_QUIESCE).unwrap();
        q3.record_frozen_mount("/nonexistent/test/mount-drop".to_string());
        q3.ack_frozen(7003, 1_050_000).unwrap();
    }
}

// ============================================================================
// 7. Security & Channel Policy Tests: PORT_HINT, CAP_MOUNT, CLIPBOARD, SECRET_BROKER, PSI
// ============================================================================

#[test]
fn test_security_policies_port_hint_cap_mount_clipboard_secret_zeroize_and_psi() {
    // PORT_HINT: disabled by default; opt-in enforces loopback + port range + UID + cap
    let mut disabled = PortHintRegistry::disabled();
    assert!(disabled.register_hint("127.0.0.1", 3000, 1000, "dev", HBUS_CAP_NET_PORT_HINT).is_err());

    let mut reg = PortHintRegistry::opt_in(3000, 8999, 1000);
    assert!(reg.register_hint("127.0.0.1", 3000, 1000, "dev", 0).is_err()); // no cap
    assert!(reg.register_hint("0.0.0.0", 3000, 1000, "dev", HBUS_CAP_NET_PORT_HINT).is_err()); // non-loopback
    assert!(reg.register_hint("127.0.0.1", 22, 1000, "ssh", HBUS_CAP_NET_PORT_HINT).is_err()); // port out of range
    assert!(reg.register_hint("127.0.0.1", 3000, 0, "root", HBUS_CAP_NET_PORT_HINT).is_err()); // wrong UID
    assert!(reg.register_hint("127.0.0.1", 3000, 1000, "vite", HBUS_CAP_NET_PORT_HINT).is_ok());
    assert!(reg.register_hint("::1", 8080, 1000, "api", HBUS_CAP_NET_PORT_HINT).is_ok());
    assert_eq!(reg.entries().len(), 2);

    // CAP_MOUNT: path traversal vs benign double-dot, RO/RW, expiry, MAC
    let mut mgr = CapabilityMountManager::new(1, [0x42u8; 32]);
    assert!(mgr.issue_token("/mnt/../etc", "/srv/work", MountPolicy::ReadOnly, 100, 500, HBUS_CAP_MOUNT_RO).is_err());
    let ro = mgr.issue_token("/mnt/a..b.txt", "/srv/work/file..v2.bin", MountPolicy::ReadOnly, 100, 500, HBUS_CAP_MOUNT_RO).unwrap();
    assert_eq!(mgr.authorize_access(ro.token_id, &ro.scope_mac, false, 300).unwrap(), "/srv/work/file..v2.bin");
    assert!(mgr.authorize_access(ro.token_id, &ro.scope_mac, true, 300).is_err()); // write on RO
    assert!(mgr.authorize_access(ro.token_id, &ro.scope_mac, false, 600).is_err()); // expired
    assert!(mgr.authorize_access(ro.token_id, &[0x99u8; 32], false, 300).is_err()); // bad MAC

    // CLIPBOARD / DnD: SlabArena zero-copy + traversal guard + free-on-consume
    let mut arena = SlabArena::create(4, 4096, 1).unwrap();
    let mut clip = ClipboardSlabChannel::new();
    assert!(clip.publish_transfer(&mut arena, TransferDirection::HostToGuest, "text/plain", b"hi", false, "", 0).is_err());
    assert!(clip.publish_transfer(&mut arena, TransferDirection::HostToGuest, "application/octet-stream", b"x", true, "../evil.sh", HBUS_CAP_DND).is_err());
    let offer = clip.publish_transfer(&mut arena, TransferDirection::HostToGuest, "text/plain", b"HyperBus Clipboard!", false, "", HBUS_CAP_CLIPBOARD).unwrap();
    assert_eq!(arena.available_slabs(), 3);
    let recvd = clip.consume_transfer(&mut arena, offer.transfer_id).unwrap();
    assert_eq!(recvd, b"HyperBus Clipboard!");
    assert_eq!(arena.available_slabs(), 4);

    // SECRET_BROKER: LockedSecret volatile zeroize + blind-sign capability/bounds
    let mut secret = LockedSecret::new(b"ephemeral-oidc-jwt-secret".to_vec());
    assert!(!secret.is_all_zero());
    secret.zeroize();
    assert!(secret.is_all_zero());

    let mut sb = SecretBrokerClient::new(4);
    assert!(sb.build_blind_sign_frame(1, "k1", "git", b"digest".to_vec(), HBUS_CAP_SECRET_TOKEN).is_err());
    let sign_frame = sb.build_blind_sign_frame(1, "k1", "git", b"digest".to_vec(), HBUS_CAP_SECRET_SIGN).unwrap();
    assert_eq!(sign_frame.header.channel_id, HBUS_CHAN_SECRET_BROKER);
    assert_eq!(sign_frame.header.opcode, SECRET_OP_BLIND_SIGN);

    // PSI parser: Linux /proc/pressure/cpu format -> ppm
    let sample_psi = "some avg10=1.25 avg60=0.42 avg300=0.08 total=123456\nfull avg10=0.10 avg60=0.05 avg300=0.01 total=999\n";
    let parsed = parse_psi_content(sample_psi);
    assert_eq!(parsed.some_avg10_ppm, 12_500);
    assert_eq!(parsed.some_avg60_ppm, 4_200);
    assert_eq!(parsed.some_avg300_ppm, 800);
    assert_eq!(parsed.full_avg10_ppm, 1_000);
    assert_eq!(parsed.full_total_us, 999);
}
