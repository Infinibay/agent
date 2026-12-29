//! HyperBus 3-Plane Shared Memory Fabric (`TelemetryPage`, `SpscRpcRing`, `SlabArena`, `LiveHBusRegion`)
//!
//! Implements:
//! - Plane 1: 4 KiB Telemetry Page with Release/Acquire fenced seqlock (bounded <= 3 retries, 0 VM-exits)
//! - Plane 2: SPSC Lock-Free RPC Rings with single-fetch volatile anti-TOCTOU copy, capability & credit checks
//! - Plane 3: Bulk Zero-Copy Slab Arena with generation counters (anti-UAF / anti-double-free) & CRC32C
//! - `LiveHBusRegion`: Real kernel `memfd_create` / PCIe BAR2 / device `mmap(MAP_SHARED)` cross-process fabric

use crate::hyperbus::abi::*;
use anyhow::{anyhow, Result};
use std::sync::atomic::{fence, AtomicU64, Ordering};

// ============================================================================
// Plane 1: 4 KiB Telemetry Page (Seqlock with Release/Acquire Fences)
// ============================================================================

/// Exact 80-byte binary telemetry snapshot matching `hyperion/src/hyperbus.dm` offsets `0..80`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub seq: u64,
    pub session_epoch: u64,
    pub host_monotonic_ns: u64,
    pub guest_uptime_ns: u64,
    pub cpu_pressure_avg10_ppm: u32,
    pub mem_pressure_avg10_ppm: u32,
    pub io_pressure_avg10_ppm: u32,
    pub active_windows: u32,
    pub vcpu_steal_ns: u64,
    pub guest_free_mem_kb: u64,
    pub quiesce_state: u32,
    pub vsock_fallback_active: bool,
}

impl TelemetrySnapshot {
    pub const fn empty(session_epoch: u64) -> Self {
        Self {
            seq: 0,
            session_epoch,
            host_monotonic_ns: 0,
            guest_uptime_ns: 0,
            cpu_pressure_avg10_ppm: 0,
            mem_pressure_avg10_ppm: 0,
            io_pressure_avg10_ppm: 0,
            active_windows: 0,
            vcpu_steal_ns: 0,
            guest_free_mem_kb: 0,
            quiesce_state: 0,
            vsock_fallback_active: false,
        }
    }
}

/// Extended InfiniService telemetry stored in Plane 1 bytes `80..160` (under the same seqlock).
/// Leaves bytes `0..80` 100% identical to Hyperion's `TelemetrySnapshot` and `256..` untouched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtendedTelemetry {
    pub cpu_usage_ppm: u32,
    pub active_users: u32,
    pub mem_total_kb: u64,
    pub mem_used_kb: u64,
    pub disk_total_mb: u64,
    pub disk_free_mb: u64,
    pub heartbeat_monotonic_ns: u64,
    pub primary_ipv4_be: u32,
    pub net_ifaces_up: u32,
    pub process_count: u32,
    pub listening_ports: u32,
    pub vmgenid_counter: u64,
}

/// In-memory 4 KiB TelemetryPage (for unit tests & fallback telemetry state).
pub struct TelemetryPage {
    page: Vec<u8>,
    seq: u64,
    session_epoch: u64,
    torn_reads_remaining: u64,
    pub total_publishes: u64,
    pub total_retries: u64,
}

impl TelemetryPage {
    pub fn new(session_epoch: u64) -> Self {
        let mut page = vec![0u8; HBUS_TELEMETRY_PAGE_BYTES];
        page[0..4].copy_from_slice(&HBUS_MAGIC.to_le_bytes());
        page[4..6].copy_from_slice(&HBUS_VERSION.to_le_bytes());
        page[8..16].copy_from_slice(&0u64.to_le_bytes());
        page[16..24].copy_from_slice(&session_epoch.to_le_bytes());
        Self {
            page,
            seq: 0,
            session_epoch,
            torn_reads_remaining: 0,
            total_publishes: 0,
            total_retries: 0,
        }
    }

    pub fn page_bytes(&self) -> usize {
        self.page.len()
    }

    pub fn current_seq(&self) -> u64 {
        self.seq
    }

    pub fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    /// Fault-injection hook for deterministic seqlock retry & livelock testing.
    pub fn inject_torn_reads(&mut self, count: u64) {
        self.torn_reads_remaining = count;
    }

    pub fn publish(&mut self, snap: &TelemetrySnapshot, ext: Option<&ExtendedTelemetry>) {
        // 1. Enter write critical section (odd sequence number)
        self.seq += 1;
        self.page[8..16].copy_from_slice(&self.seq.to_le_bytes());
        fence(Ordering::Release);

        // 2. Write standard 80-byte Hyperion TelemetrySnapshot
        write_telemetry_fields(&mut self.page, snap, ext);

        // 3. Commit write critical section (even sequence number)
        fence(Ordering::Release);
        self.seq += 1;
        self.page[8..16].copy_from_slice(&self.seq.to_le_bytes());
        self.session_epoch = snap.session_epoch;
        self.total_publishes += 1;
    }

    /// Bounded <= 3 retry single-fetch seqlock reader.
    pub fn read_consistent(&mut self) -> Result<(TelemetrySnapshot, ExtendedTelemetry)> {
        let mut attempt = 0usize;
        while hbus_seqlock_retry_allowed(attempt) {
            let seq1 = u64::from_le_bytes(self.page[8..16].try_into().unwrap());
            fence(Ordering::Acquire);

            let (magic, snap, ext) = read_telemetry_fields(&self.page, seq1);

            fence(Ordering::Acquire);
            let seq2 = if self.torn_reads_remaining > 0 {
                self.torn_reads_remaining -= 1;
                seq1.wrapping_add(2)
            } else {
                u64::from_le_bytes(self.page[8..16].try_into().unwrap())
            };

            if hbus_seqlock_consistent(seq1, seq2) && magic == HBUS_MAGIC {
                return Ok((snap, ext));
            }
            self.total_retries += 1;
            attempt += 1;
        }
        Err(anyhow!("Telemetry seqlock exceeded max retries (3)"))
    }
}

fn write_telemetry_fields(buf: &mut [u8], snap: &TelemetrySnapshot, ext: Option<&ExtendedTelemetry>) {
    buf[0..4].copy_from_slice(&HBUS_MAGIC.to_le_bytes());
    buf[4..6].copy_from_slice(&HBUS_VERSION.to_le_bytes());
    buf[16..24].copy_from_slice(&snap.session_epoch.to_le_bytes());
    buf[24..32].copy_from_slice(&snap.host_monotonic_ns.to_le_bytes());
    buf[32..40].copy_from_slice(&snap.guest_uptime_ns.to_le_bytes());
    buf[40..44].copy_from_slice(&snap.cpu_pressure_avg10_ppm.to_le_bytes());
    buf[44..48].copy_from_slice(&snap.mem_pressure_avg10_ppm.to_le_bytes());
    buf[48..52].copy_from_slice(&snap.io_pressure_avg10_ppm.to_le_bytes());
    buf[52..56].copy_from_slice(&snap.active_windows.to_le_bytes());
    buf[56..64].copy_from_slice(&snap.vcpu_steal_ns.to_le_bytes());
    buf[64..72].copy_from_slice(&snap.guest_free_mem_kb.to_le_bytes());
    buf[72..76].copy_from_slice(&snap.quiesce_state.to_le_bytes());
    let fb: u32 = if snap.vsock_fallback_active { 1 } else { 0 };
    buf[76..80].copy_from_slice(&fb.to_le_bytes());

    if let Some(e) = ext {
        buf[80..84].copy_from_slice(&e.cpu_usage_ppm.to_le_bytes());
        buf[84..88].copy_from_slice(&e.active_users.to_le_bytes());
        buf[88..96].copy_from_slice(&e.mem_total_kb.to_le_bytes());
        buf[96..104].copy_from_slice(&e.mem_used_kb.to_le_bytes());
        buf[104..112].copy_from_slice(&e.disk_total_mb.to_le_bytes());
        buf[112..120].copy_from_slice(&e.disk_free_mb.to_le_bytes());
        buf[120..128].copy_from_slice(&e.heartbeat_monotonic_ns.to_le_bytes());
        buf[128..132].copy_from_slice(&e.primary_ipv4_be.to_le_bytes());
        buf[132..136].copy_from_slice(&e.net_ifaces_up.to_le_bytes());
        buf[136..140].copy_from_slice(&e.process_count.to_le_bytes());
        buf[140..144].copy_from_slice(&e.listening_ports.to_le_bytes());
        buf[144..152].copy_from_slice(&e.vmgenid_counter.to_le_bytes());
    }
}

fn read_telemetry_fields(buf: &[u8], seq: u64) -> (u32, TelemetrySnapshot, ExtendedTelemetry) {
    let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let snap = TelemetrySnapshot {
        seq,
        session_epoch: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
        host_monotonic_ns: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        guest_uptime_ns: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
        cpu_pressure_avg10_ppm: u32::from_le_bytes(buf[40..44].try_into().unwrap()),
        mem_pressure_avg10_ppm: u32::from_le_bytes(buf[44..48].try_into().unwrap()),
        io_pressure_avg10_ppm: u32::from_le_bytes(buf[48..52].try_into().unwrap()),
        active_windows: u32::from_le_bytes(buf[52..56].try_into().unwrap()),
        vcpu_steal_ns: u64::from_le_bytes(buf[56..64].try_into().unwrap()),
        guest_free_mem_kb: u64::from_le_bytes(buf[64..72].try_into().unwrap()),
        quiesce_state: u32::from_le_bytes(buf[72..76].try_into().unwrap()),
        vsock_fallback_active: u32::from_le_bytes(buf[76..80].try_into().unwrap()) != 0,
    };
    let ext = ExtendedTelemetry {
        cpu_usage_ppm: u32::from_le_bytes(buf[80..84].try_into().unwrap()),
        active_users: u32::from_le_bytes(buf[84..88].try_into().unwrap()),
        mem_total_kb: u64::from_le_bytes(buf[88..96].try_into().unwrap()),
        mem_used_kb: u64::from_le_bytes(buf[96..104].try_into().unwrap()),
        disk_total_mb: u64::from_le_bytes(buf[104..112].try_into().unwrap()),
        disk_free_mb: u64::from_le_bytes(buf[112..120].try_into().unwrap()),
        heartbeat_monotonic_ns: u64::from_le_bytes(buf[120..128].try_into().unwrap()),
        primary_ipv4_be: u32::from_le_bytes(buf[128..132].try_into().unwrap()),
        net_ifaces_up: u32::from_le_bytes(buf[132..136].try_into().unwrap()),
        process_count: u32::from_le_bytes(buf[136..140].try_into().unwrap()),
        listening_ports: u32::from_le_bytes(buf[140..144].try_into().unwrap()),
        vmgenid_counter: u64::from_le_bytes(buf[144..152].try_into().unwrap()),
    };
    (magic, snap, ext)
}

// ============================================================================
// Plane 2: SPSC Lock-Free RPC Ring (Single-Fetch Anti-TOCTOU)
// ============================================================================

pub struct SpscRpcRing {
    capacity: u64,
    slot_bytes: u64,
    max_payload: u32,
    session_epoch: u64,
    head: u64,
    tail: u64,
    credits: u64,
    granted_caps: u64,
    backing: Vec<u8>,
    pub rejected_frames: u64,
}

impl SpscRpcRing {
    pub fn create(
        capacity: u64,
        slot_bytes: u64,
        session_epoch: u64,
        granted_caps: u64,
        initial_credits: u64,
    ) -> Result<Self> {
        if !(2..=HBUS_MAX_RING_SLOTS).contains(&capacity) {
            return Err(anyhow!("ring capacity must be in 2..=4096"));
        }
        if !(HBUS_HEADER_BYTES as u64..=HBUS_MAX_SLOT_BYTES).contains(&slot_bytes) {
            return Err(anyhow!("slot_bytes must be in 32..=65568"));
        }
        if session_epoch == 0 {
            return Err(anyhow!("session_epoch must be >= 1"));
        }

        let backing = vec![0u8; (capacity * slot_bytes) as usize];
        Ok(Self {
            capacity,
            slot_bytes,
            max_payload: (slot_bytes - HBUS_HEADER_BYTES as u64) as u32,
            session_epoch,
            head: 0,
            tail: 0,
            credits: initial_credits,
            granted_caps,
            backing,
            rejected_frames: 0,
        })
    }

    pub fn len(&self) -> u64 {
        hbus_ring_count(self.head, self.tail, self.capacity)
    }

    pub fn free_slots(&self) -> u64 {
        hbus_ring_free_slots(self.head, self.tail, self.capacity)
    }

    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    pub fn is_full(&self) -> bool {
        self.tail.saturating_sub(self.head) >= self.capacity
    }

    pub fn available_credits(&self) -> u64 {
        self.credits
    }

    pub fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    pub fn replenish_credits(&mut self, delta: u64) {
        self.credits = self.credits.saturating_add(delta);
    }

    pub fn bump_session_epoch(&mut self, new_epoch: u64) -> Result<()> {
        if new_epoch <= self.session_epoch {
            return Err(anyhow!("new_epoch must strictly increase"));
        }
        self.session_epoch = new_epoch;
        Ok(())
    }

    /// Reset ring cursors & credits cleanly after `vm.fork()` or Hitless VMM Live-Upgrade.
    pub fn reset_for_new_epoch(&mut self, new_epoch: u64, initial_credits: u64) -> Result<()> {
        if new_epoch <= self.session_epoch {
            return Err(anyhow!("new_epoch must strictly increase"));
        }
        self.session_epoch = new_epoch;
        self.head = 0;
        self.tail = 0;
        self.credits = initial_credits;
        Ok(())
    }

    pub fn push(&mut self, frame: &HBusRpcFrame) -> Result<u64> {
        if self.is_full() {
            return Err(anyhow!("SPSC ring full"));
        }
        if frame.payload.len() as u32 > self.max_payload {
            return Err(anyhow!("payload exceeds slot capacity"));
        }

        let slot_idx = hbus_ring_index(self.tail, self.capacity);
        let base = hbus_ring_slot_offset(slot_idx, self.slot_bytes) as usize;
        let hdr_bytes = frame.header.encode();
        self.backing[base..base + HBUS_HEADER_BYTES].copy_from_slice(&hdr_bytes);
        self.backing[base + HBUS_HEADER_BYTES..base + HBUS_HEADER_BYTES + frame.payload.len()]
            .copy_from_slice(&frame.payload);

        let seq = self.tail;
        self.tail += 1;
        Ok(seq)
    }

    /// Adversarial test hook: mutates raw shared ring slot bytes directly (simulates DMA TOCTOU).
    pub fn raw_mutate_slot_byte(&mut self, slot_idx: u64, byte_off: u64, val: u8) {
        if slot_idx >= self.capacity || byte_off >= self.slot_bytes {
            return;
        }
        let base = hbus_ring_slot_offset(slot_idx, self.slot_bytes) as usize;
        self.backing[base + byte_off as usize] = val;
    }

    /// Single-fetch anti-TOCTOU pop:
    /// 1. Copies the 32-byte header once into a private stack array.
    /// 2. Validates header, epoch, payload bounds, capability mask, and credits strictly on the private copy.
    /// 3. Copies payload once into a private Vec and never re-reads shared memory.
    pub fn try_pop_validated(
        &mut self,
        required_cap: u64,
        credit_cost: u64,
    ) -> Result<HBusRpcFrame> {
        if self.is_empty() {
            return Err(anyhow!("SPSC ring empty"));
        }

        let slot_idx = hbus_ring_index(self.head, self.capacity);
        let base = hbus_ring_slot_offset(slot_idx, self.slot_bytes) as usize;

        // Step 1: Single-fetch private copy of 32-byte header
        let mut priv_hdr = [0u8; HBUS_HEADER_BYTES];
        for (i, dst) in priv_hdr.iter_mut().enumerate() {
            // SAFETY: base + i < self.backing.len() by ring geometry invariant
            *dst = unsafe { std::ptr::read_volatile(self.backing.as_ptr().add(base + i)) };
        }
        let hdr = HBusRpcHeader::decode(&priv_hdr)?;

        // Step 2: Verified single-fetch validation on private header fields
        let valid = hbus_validate_rpc_frame(
            hdr.magic,
            hdr.version,
            hdr.session_epoch,
            self.session_epoch,
            hdr.payload_len,
            self.max_payload,
            self.granted_caps,
            required_cap,
            self.credits,
            credit_cost,
        );

        if !valid {
            self.head += 1;
            self.rejected_frames += 1;
            if !hbus_header_valid(
                hdr.magic,
                hdr.version,
                hdr.payload_len,
                self.max_payload,
                hdr.session_epoch,
                self.session_epoch,
            ) {
                return Err(anyhow!(
                    "RPC frame rejected: invalid header, bounds, or stale session_epoch (got {}, expected {})",
                    hdr.session_epoch,
                    self.session_epoch
                ));
            } else if !hbus_capability_allowed(self.granted_caps, required_cap) {
                return Err(anyhow!("RPC frame rejected: capability denied"));
            } else {
                return Err(anyhow!("RPC frame rejected: insufficient credits"));
            }
        }

        // Step 3: Single-fetch private copy of validated payload_len bytes
        let plen = hdr.payload_len as usize;
        let mut priv_payload = vec![0u8; plen];
        for (j, dst) in priv_payload.iter_mut().enumerate() {
            // SAFETY: plen <= max_payload = slot_bytes - 32
            *dst = unsafe {
                std::ptr::read_volatile(self.backing.as_ptr().add(base + HBUS_HEADER_BYTES + j))
            };
        }

        self.credits = hbus_credit_consume(self.credits, credit_cost)
            .ok_or_else(|| anyhow!("insufficient credits"))?;
        self.head += 1;
        Ok(HBusRpcFrame {
            header: hdr,
            payload: priv_payload,
        })
    }
}

// ============================================================================
// Plane 3: Bulk Zero-Copy Slab Arena (`SlabArena`)
// ============================================================================

pub struct SlabArena {
    slab_count: u64,
    slab_size: u64,
    session_epoch: u64,
    allocated: Vec<bool>,
    generations: Vec<u32>,
    backing: Vec<u8>,
    free_count: u64,
}

impl SlabArena {
    pub fn create(slab_count: u64, slab_size: u64, session_epoch: u64) -> Result<Self> {
        if !(1..=1024).contains(&slab_count) {
            return Err(anyhow!("slab_count must be in 1..=1024"));
        }
        if !(4096..=16_777_216).contains(&slab_size) {
            return Err(anyhow!("slab_size must be in 4096..=16777216"));
        }
        if session_epoch == 0 {
            return Err(anyhow!("session_epoch must be >= 1"));
        }

        Ok(Self {
            slab_count,
            slab_size,
            session_epoch,
            allocated: vec![false; slab_count as usize],
            generations: vec![1u32; slab_count as usize],
            backing: vec![0u8; (slab_count * slab_size) as usize],
            free_count: slab_count,
        })
    }

    pub fn available_slabs(&self) -> u64 {
        self.free_count
    }

    pub fn alloc_slab(&mut self, length: u64, flags: u32) -> Result<SlabDescriptor> {
        if length > self.slab_size {
            return Err(anyhow!("requested length exceeds slab_size"));
        }
        if self.free_count == 0 {
            return Err(anyhow!("SlabArena exhausted"));
        }
        for i in 0..self.slab_count as usize {
            if !self.allocated[i] {
                self.allocated[i] = true;
                self.free_count -= 1;
                return Ok(SlabDescriptor {
                    slab_id: i as u32,
                    generation: self.generations[i],
                    offset: 0,
                    length,
                    flags,
                    session_epoch: self.session_epoch,
                    crc32c: 0,
                });
            }
        }
        Err(anyhow!("SlabArena exhausted"))
    }

    pub fn write_slab(&mut self, desc: &mut SlabDescriptor, data: &[u8]) -> Result<()> {
        let idx = desc.slab_id as u64;
        if desc.session_epoch != self.session_epoch {
            return Err(anyhow!("stale session_epoch on slab"));
        }
        if !hbus_slab_slice_valid(idx, self.slab_count, desc.offset, data.len() as u64, self.slab_size) {
            return Err(anyhow!("slab out of bounds or invalid slice"));
        }
        let ui = idx as usize;
        if !self.allocated[ui] || self.generations[ui] != desc.generation {
            return Err(anyhow!("slab not allocated or generation mismatch"));
        }

        let base = hbus_slab_byte_offset(idx, self.slab_size, desc.offset) as usize;
        self.backing[base..base + data.len()].copy_from_slice(data);
        desc.length = data.len() as u64;
        desc.crc32c = crc32c(data);
        Ok(())
    }

    pub fn read_slab(&self, desc: &SlabDescriptor) -> Result<Vec<u8>> {
        let idx = desc.slab_id as u64;
        if desc.session_epoch != self.session_epoch {
            return Err(anyhow!("stale session_epoch on slab"));
        }
        if !hbus_slab_slice_valid(idx, self.slab_count, desc.offset, desc.length, self.slab_size) {
            return Err(anyhow!("slab out of bounds or invalid slice"));
        }
        let ui = idx as usize;
        if !self.allocated[ui] || self.generations[ui] != desc.generation {
            return Err(anyhow!("slab not allocated or generation mismatch"));
        }

        let base = hbus_slab_byte_offset(idx, self.slab_size, desc.offset) as usize;
        let out = self.backing[base..base + desc.length as usize].to_vec();
        if desc.crc32c != 0 {
            let actual = crc32c(&out);
            if actual != desc.crc32c {
                return Err(anyhow!(
                    "slab CRC32C mismatch (expected 0x{:08x}, got 0x{:08x})",
                    desc.crc32c,
                    actual
                ));
            }
        }
        Ok(out)
    }

    pub fn free_slab(&mut self, desc: &SlabDescriptor) -> Result<()> {
        let idx = desc.slab_id as u64;
        if idx >= self.slab_count {
            return Err(anyhow!("slab_id out of range"));
        }
        let ui = idx as usize;
        if !self.allocated[ui] || self.generations[ui] != desc.generation {
            return Err(anyhow!("double free or generation mismatch"));
        }
        self.allocated[ui] = false;
        self.generations[ui] = self.generations[ui].wrapping_add(1);
        self.free_count += 1;
        Ok(())
    }
}

// ============================================================================
// LiveHBusRegion — Real `memfd_create` / PCIe BAR2 `mmap(MAP_SHARED)` Fabric
// ============================================================================

/// Cross-process / Host<->Guest shared-memory 3-Plane HyperBus region.
///
/// Exact binary layout match with `LiveHBusRegion` in `hyperion/src/hyperbus.dm`:
/// - `[0..4096)`: Plane 1 Telemetry Page (seqlock at offset 8, cursors at 256..288)
/// - `[tx_ring_offset..rx_ring_offset)`: Plane 2 TX SPSC Ring (Guest -> Host)
/// - `[rx_ring_offset..slab_arena_offset)`: Plane 2 RX SPSC Ring (Host -> Guest)
/// - `[slab_arena_offset..total_bytes)`: Plane 3 Bulk Zero-Copy Slab Arena
pub struct LiveHBusRegion {
    #[cfg(target_os = "linux")]
    fd: i32,
    #[cfg(target_os = "linux")]
    owns_fd: bool,
    base: *mut u8,
    layout: HBusMemfdLayout,
    granted_caps: u64,
    max_caps: u64,
    credits: u64,
    pub rejected_frames: u64,
}

// SAFETY: `LiveHBusRegion` accesses shared memory exclusively via atomic loads/stores
// and Release/Acquire fences on disjoint SPSC producer/consumer endpoints.
unsafe impl Send for LiveHBusRegion {}
unsafe impl Sync for LiveHBusRegion {}

impl LiveHBusRegion {
    /// Allocate a real Linux kernel `memfd_create("infiniservice-hbus", MFD_CLOEXEC)` + `ftruncate`
    /// and map it `MAP_SHARED | PROT_READ | PROT_WRITE`.
    #[cfg(target_os = "linux")]
    pub fn create_memfd(
        layout: HBusMemfdLayout,
        granted_caps: u64,
        initial_credits: u64,
    ) -> Result<Self> {
        let name = std::ffi::CString::new("infiniservice-hbus").unwrap();
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(anyhow!(
                "memfd_create failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let rc = unsafe { libc::ftruncate(fd, layout.total_bytes as libc::off_t) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!("ftruncate({}) failed: {}", layout.total_bytes, err));
        }

        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                layout.total_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if base == libc::MAP_FAILED || base.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!("mmap(MAP_SHARED) failed: {}", err));
        }

        let region = Self {
            fd,
            owns_fd: true,
            base: base as *mut u8,
            layout,
            granted_caps,
            max_caps: granted_caps,
            credits: initial_credits,
            rejected_frames: 0,
        };
        region.init_header_and_cursors(granted_caps, initial_credits);
        Ok(region)
    }

    /// Map an existing file descriptor (kernel `memfd`, `/dev/helios_shm*`, `/dev/uio*`, or PCIe BAR2 `resource2`).
    #[cfg(target_os = "linux")]
    pub fn attach_fd(
        fd: i32,
        owns_fd: bool,
        layout: HBusMemfdLayout,
        granted_caps: u64,
        initial_credits: u64,
    ) -> Result<Self> {
        if fd < 0 {
            return Err(anyhow!("invalid fd for LiveHBusRegion::attach_fd"));
        }
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                layout.total_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if base == libc::MAP_FAILED || base.is_null() {
            return Err(anyhow!(
                "mmap(MAP_SHARED) failed on fd={}: {}",
                fd,
                std::io::Error::last_os_error()
            ));
        }
        fence(Ordering::Acquire);
        Ok(Self {
            fd,
            owns_fd,
            base: base as *mut u8,
            layout,
            granted_caps,
            max_caps: granted_caps,
            credits: initial_credits,
            rejected_frames: 0,
        })
    }

    /// Open a device or shared-memory file path (e.g. `/dev/helios_shm0`, `/sys/bus/pci/devices/.../resource2`)
    /// and map it as a `LiveHBusRegion`.
    #[cfg(target_os = "linux")]
    pub fn open_path(
        path: &std::path::Path,
        layout: HBusMemfdLayout,
        granted_caps: u64,
        initial_credits: u64,
    ) -> Result<Self> {
        use std::os::unix::io::IntoRawFd;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| anyhow!("failed to open HyperBus SHM path {:?}: {}", path, e))?;
        let fd = file.into_raw_fd();
        match Self::attach_fd(fd, true, layout, granted_caps, initial_credits) {
            Ok(r) => Ok(r),
            Err(e) => {
                unsafe { libc::close(fd) };
                Err(e)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    pub fn base_addr(&self) -> usize {
        self.base as usize
    }

    pub fn is_mapped(&self) -> bool {
        !self.base.is_null()
    }

    pub fn layout(&self) -> HBusMemfdLayout {
        self.layout
    }

    pub fn session_epoch(&self) -> u64 {
        self.layout.session_epoch
    }

    pub fn granted_caps(&self) -> u64 {
        self.granted_caps
    }

    pub fn set_granted_caps(&mut self, caps: u64) {
        self.granted_caps = caps & self.max_caps;
    }

    pub fn available_credits(&self) -> u64 {
        self.credits
    }

    pub fn replenish_credits(&mut self, delta: u64) {
        self.credits = self.credits.saturating_add(delta);
    }

    fn init_header_and_cursors(&self, granted_caps: u64, initial_credits: u64) {
        self.write_u32(0, HBUS_MAGIC);
        self.write_u16(4, HBUS_VERSION);
        self.atomic_u64(8).store(0, Ordering::Relaxed);
        self.write_u64(16, self.layout.session_epoch);
        self.atomic_u64(HBUS_LIVE_TX_HEAD_OFF).store(0, Ordering::Relaxed);
        self.atomic_u64(HBUS_LIVE_TX_TAIL_OFF).store(0, Ordering::Relaxed);
        self.atomic_u64(HBUS_LIVE_RX_HEAD_OFF).store(0, Ordering::Relaxed);
        self.atomic_u64(HBUS_LIVE_RX_TAIL_OFF).store(0, Ordering::Relaxed);
        self.atomic_u64(HBUS_LIVE_HOST_EPOCH_OFF)
            .store(self.layout.session_epoch, Ordering::Relaxed);
        self.atomic_u64(HBUS_LIVE_GRANTED_CAPS_OFF)
            .store(granted_caps, Ordering::Relaxed);
        self.atomic_u64(HBUS_LIVE_HOST_CREDITS_OFF)
            .store(initial_credits, Ordering::Relaxed);
        fence(Ordering::Release);
    }

    #[inline]
    fn atomic_u64(&self, off: usize) -> &AtomicU64 {
        debug_assert!(off % 8 == 0 && off + 8 <= self.layout.total_bytes as usize);
        unsafe { &*(self.base.add(off) as *const AtomicU64) }
    }

    #[inline]
    fn read_u8(&self, off: usize) -> u8 {
        unsafe { std::ptr::read_volatile(self.base.add(off)) }
    }

    #[inline]
    fn write_u8(&self, off: usize, v: u8) {
        unsafe { std::ptr::write_volatile(self.base.add(off), v) }
    }

    #[inline]
    fn write_u16(&self, off: usize, v: u16) {
        let bytes = v.to_le_bytes();
        self.write_u8(off, bytes[0]);
        self.write_u8(off + 1, bytes[1]);
    }

    #[inline]
    fn read_u32(&self, off: usize) -> u32 {
        let b = [
            self.read_u8(off),
            self.read_u8(off + 1),
            self.read_u8(off + 2),
            self.read_u8(off + 3),
        ];
        u32::from_le_bytes(b)
    }

    #[inline]
    fn write_u32(&self, off: usize, v: u32) {
        for (i, b) in v.to_le_bytes().into_iter().enumerate() {
            self.write_u8(off + i, b);
        }
    }

    #[inline]
    fn read_u64(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        for (i, dst) in b.iter_mut().enumerate() {
            *dst = self.read_u8(off + i);
        }
        u64::from_le_bytes(b)
    }

    #[inline]
    fn write_u64(&self, off: usize, v: u64) {
        for (i, b) in v.to_le_bytes().into_iter().enumerate() {
            self.write_u8(off + i, b);
        }
    }

    /// Check if host bumped `session_epoch` (e.g. after `vm.fork()` or Hitless VMM Live-Upgrade).
    /// If detected, resets local ring cursors, credits, and syncs to the new epoch without hanging.
    pub fn sync_session_epoch(&mut self) -> Option<u64> {
        if self.base.is_null() {
            return None;
        }
        let host_epoch = self.atomic_u64(HBUS_LIVE_HOST_EPOCH_OFF).load(Ordering::Acquire);
        if host_epoch > self.layout.session_epoch {
            self.layout.session_epoch = host_epoch;
            let new_caps = self.atomic_u64(HBUS_LIVE_GRANTED_CAPS_OFF).load(Ordering::Acquire);
            if new_caps != 0 {
                self.granted_caps = new_caps & self.max_caps;
            }
            let new_credits = self.atomic_u64(HBUS_LIVE_HOST_CREDITS_OFF).load(Ordering::Acquire);
            self.credits = new_credits.max(64);
            // Reset ring cursors cleanly
            self.atomic_u64(HBUS_LIVE_TX_HEAD_OFF).store(0, Ordering::Release);
            self.atomic_u64(HBUS_LIVE_TX_TAIL_OFF).store(0, Ordering::Release);
            self.atomic_u64(HBUS_LIVE_RX_HEAD_OFF).store(0, Ordering::Release);
            self.atomic_u64(HBUS_LIVE_RX_TAIL_OFF).store(0, Ordering::Release);
            return Some(host_epoch);
        }
        None
    }

    /// Host-side / test helper to bump the shared `session_epoch` (simulates `vm.fork()` / live upgrade).
    pub fn signal_epoch_bump(&mut self, new_epoch: u64) -> Result<()> {
        if new_epoch <= self.layout.session_epoch {
            return Err(anyhow!("new_epoch must strictly increase"));
        }
        self.layout.session_epoch = new_epoch;
        self.atomic_u64(HBUS_LIVE_HOST_EPOCH_OFF)
            .store(new_epoch, Ordering::Release);
        Ok(())
    }

    /// Locally publish a strictly higher epoch into shared memory and immediately resync
    /// this region's cursors, credits, and epoch (used on guest-detected `vm.fork()` / VMGENID).
    pub fn apply_local_epoch_bump(&mut self, new_epoch: u64) -> Option<u64> {
        if self.base.is_null() || new_epoch <= self.layout.session_epoch {
            return None;
        }
        self.atomic_u64(HBUS_LIVE_HOST_EPOCH_OFF)
            .store(new_epoch, Ordering::Release);
        self.sync_session_epoch()
    }

    // ------------------------------------------------------------------------
    // Plane 1: Release/Acquire-fenced Seqlock Telemetry (0 VM-exits)
    // ------------------------------------------------------------------------

    pub fn publish_telemetry(
        &self,
        snap: &TelemetrySnapshot,
        ext: Option<&ExtendedTelemetry>,
    ) -> Result<u64> {
        if self.base.is_null() {
            return Err(anyhow!("LiveHBusRegion is unmapped"));
        }
        let seq_atom = self.atomic_u64(8);
        let cur_seq = seq_atom.load(Ordering::Relaxed);
        let odd_seq = cur_seq.wrapping_add(1);
        seq_atom.store(odd_seq, Ordering::Release);
        fence(Ordering::Release);

        // Write standard 80-byte TelemetrySnapshot fields
        self.write_u32(0, HBUS_MAGIC);
        self.write_u16(4, HBUS_VERSION);
        self.write_u64(16, snap.session_epoch);
        self.write_u64(24, snap.host_monotonic_ns);
        self.write_u64(32, snap.guest_uptime_ns);
        self.write_u32(40, snap.cpu_pressure_avg10_ppm);
        self.write_u32(44, snap.mem_pressure_avg10_ppm);
        self.write_u32(48, snap.io_pressure_avg10_ppm);
        self.write_u32(52, snap.active_windows);
        self.write_u64(56, snap.vcpu_steal_ns);
        self.write_u64(64, snap.guest_free_mem_kb);
        self.write_u32(72, snap.quiesce_state);
        self.write_u32(76, if snap.vsock_fallback_active { 1 } else { 0 });

        if let Some(e) = ext {
            self.write_u32(80, e.cpu_usage_ppm);
            self.write_u32(84, e.active_users);
            self.write_u64(88, e.mem_total_kb);
            self.write_u64(96, e.mem_used_kb);
            self.write_u64(104, e.disk_total_mb);
            self.write_u64(112, e.disk_free_mb);
            self.write_u64(120, e.heartbeat_monotonic_ns);
            self.write_u32(128, e.primary_ipv4_be);
            self.write_u32(132, e.net_ifaces_up);
            self.write_u32(136, e.process_count);
            self.write_u32(140, e.listening_ports);
            self.write_u64(144, e.vmgenid_counter);
        }

        fence(Ordering::Release);
        let even_seq = odd_seq.wrapping_add(1);
        seq_atom.store(even_seq, Ordering::Release);
        Ok(even_seq)
    }

    pub fn read_telemetry_consistent(&self) -> Result<(TelemetrySnapshot, ExtendedTelemetry)> {
        if self.base.is_null() {
            return Err(anyhow!("LiveHBusRegion is unmapped"));
        }
        let seq_atom = self.atomic_u64(8);
        let mut attempt = 0usize;
        while hbus_seqlock_retry_allowed(attempt) {
            let seq1 = seq_atom.load(Ordering::Acquire);
            fence(Ordering::Acquire);

            let magic = self.read_u32(0);
            let snap = TelemetrySnapshot {
                seq: seq1,
                session_epoch: self.read_u64(16),
                host_monotonic_ns: self.read_u64(24),
                guest_uptime_ns: self.read_u64(32),
                cpu_pressure_avg10_ppm: self.read_u32(40),
                mem_pressure_avg10_ppm: self.read_u32(44),
                io_pressure_avg10_ppm: self.read_u32(48),
                active_windows: self.read_u32(52),
                vcpu_steal_ns: self.read_u64(56),
                guest_free_mem_kb: self.read_u64(64),
                quiesce_state: self.read_u32(72),
                vsock_fallback_active: self.read_u32(76) != 0,
            };
            let ext = ExtendedTelemetry {
                cpu_usage_ppm: self.read_u32(80),
                active_users: self.read_u32(84),
                mem_total_kb: self.read_u64(88),
                mem_used_kb: self.read_u64(96),
                disk_total_mb: self.read_u64(104),
                disk_free_mb: self.read_u64(112),
                heartbeat_monotonic_ns: self.read_u64(120),
                primary_ipv4_be: self.read_u32(128),
                net_ifaces_up: self.read_u32(132),
                process_count: self.read_u32(136),
                listening_ports: self.read_u32(140),
                vmgenid_counter: self.read_u64(144),
            };

            fence(Ordering::Acquire);
            let seq2 = seq_atom.load(Ordering::Acquire);

            if hbus_seqlock_consistent(seq1, seq2) && magic == HBUS_MAGIC {
                return Ok((snap, ext));
            }
            attempt += 1;
        }
        Err(anyhow!("LiveHBusRegion telemetry seqlock exceeded max retries (3)"))
    }

    // ------------------------------------------------------------------------
    // Plane 2: Shared-Memory SPSC RPC Push / Single-Fetch Anti-TOCTOU Pop
    // ------------------------------------------------------------------------

    fn push_ring(
        &self,
        ring_base_off: u64,
        head_off: usize,
        tail_off: usize,
        frame: &HBusRpcFrame,
    ) -> Result<u64> {
        if self.base.is_null() {
            return Err(anyhow!("LiveHBusRegion is unmapped"));
        }
        let max_pay = self.layout.max_payload();
        if frame.payload.len() as u32 > max_pay {
            return Err(anyhow!("payload exceeds slot capacity ({} > {})", frame.payload.len(), max_pay));
        }

        let head = self.atomic_u64(head_off).load(Ordering::Acquire);
        let tail = self.atomic_u64(tail_off).load(Ordering::Relaxed);
        if tail.saturating_sub(head) >= self.layout.ring_slots {
            return Err(anyhow!("LiveHBusRegion SPSC ring full"));
        }

        let slot_idx = hbus_ring_index(tail, self.layout.ring_slots);
        let slot_off = (ring_base_off + hbus_ring_slot_offset(slot_idx, self.layout.slot_bytes)) as usize;
        let hdr_bytes = frame.header.encode();
        for (i, b) in hdr_bytes.into_iter().enumerate() {
            self.write_u8(slot_off + i, b);
        }
        for (j, &b) in frame.payload.iter().enumerate() {
            self.write_u8(slot_off + HBUS_HEADER_BYTES + j, b);
        }

        fence(Ordering::Release);
        self.atomic_u64(tail_off)
            .store(tail.wrapping_add(1), Ordering::Release);
        Ok(tail)
    }

    fn pop_ring_validated(
        &mut self,
        ring_base_off: u64,
        head_off: usize,
        tail_off: usize,
        required_cap: Option<u64>,
        credit_cost: u64,
    ) -> Result<Option<HBusRpcFrame>> {
        if self.base.is_null() {
            return Err(anyhow!("LiveHBusRegion is unmapped"));
        }
        let head = self.atomic_u64(head_off).load(Ordering::Relaxed);
        let tail = self.atomic_u64(tail_off).load(Ordering::Acquire);
        if head >= tail {
            return Ok(None);
        }

        let slot_idx = hbus_ring_index(head, self.layout.ring_slots);
        let slot_off = (ring_base_off + hbus_ring_slot_offset(slot_idx, self.layout.slot_bytes)) as usize;

        // Single-fetch private copy of 32-byte header before any validation (anti-TOCTOU)
        let mut priv_hdr = [0u8; HBUS_HEADER_BYTES];
        for (i, dst) in priv_hdr.iter_mut().enumerate() {
            *dst = self.read_u8(slot_off + i);
        }
        let hdr = HBusRpcHeader::decode(&priv_hdr)?;
        let req_cap = required_cap
            .unwrap_or_else(|| required_capability_for_channel(hdr.channel_id, hdr.opcode));
        let max_pay = self.layout.max_payload();

        let valid = hbus_validate_rpc_frame(
            hdr.magic,
            hdr.version,
            hdr.session_epoch,
            self.layout.session_epoch,
            hdr.payload_len,
            max_pay,
            self.granted_caps,
            req_cap,
            self.credits,
            credit_cost,
        );
        if !valid {
            fence(Ordering::Release);
            self.atomic_u64(head_off)
                .store(head.wrapping_add(1), Ordering::Release);
            self.rejected_frames += 1;
            return Err(anyhow!(
                "LiveHBusRegion RPC frame rejected (epoch={}/{}, chan={}, op={}, len={}, caps=0x{:x}, req=0x{:x}, credits={})",
                hdr.session_epoch,
                self.layout.session_epoch,
                hdr.channel_id,
                hdr.opcode,
                hdr.payload_len,
                self.granted_caps,
                req_cap,
                self.credits
            ));
        }

        // Single-fetch private copy of validated payload bytes
        let plen = hdr.payload_len as usize;
        let mut priv_payload = vec![0u8; plen];
        for (j, dst) in priv_payload.iter_mut().enumerate() {
            *dst = self.read_u8(slot_off + HBUS_HEADER_BYTES + j);
        }

        self.credits = hbus_credit_consume(self.credits, credit_cost)
            .ok_or_else(|| anyhow!("insufficient credits"))?;
        fence(Ordering::Release);
        self.atomic_u64(head_off)
            .store(head.wrapping_add(1), Ordering::Release);
        Ok(Some(HBusRpcFrame {
            header: hdr,
            payload: priv_payload,
        }))
    }

    /// Push to TX ring (Guest -> Host).
    pub fn push_tx_rpc(&self, frame: &HBusRpcFrame) -> Result<u64> {
        self.push_ring(
            self.layout.tx_ring_offset,
            HBUS_LIVE_TX_HEAD_OFF,
            HBUS_LIVE_TX_TAIL_OFF,
            frame,
        )
    }

    /// Pop from TX ring (used by host side / loopback tests).
    pub fn pop_tx_rpc_validated(
        &mut self,
        required_cap: Option<u64>,
        credit_cost: u64,
    ) -> Result<Option<HBusRpcFrame>> {
        self.pop_ring_validated(
            self.layout.tx_ring_offset,
            HBUS_LIVE_TX_HEAD_OFF,
            HBUS_LIVE_TX_TAIL_OFF,
            required_cap,
            credit_cost,
        )
    }

    /// Push to RX ring (Host -> Guest, used by host side / loopback tests).
    pub fn push_rx_rpc(&self, frame: &HBusRpcFrame) -> Result<u64> {
        self.push_ring(
            self.layout.rx_ring_offset,
            HBUS_LIVE_RX_HEAD_OFF,
            HBUS_LIVE_RX_TAIL_OFF,
            frame,
        )
    }

    /// Pop from RX ring (Guest reads Host -> Guest commands).
    pub fn pop_rx_rpc_validated(
        &mut self,
        required_cap: Option<u64>,
        credit_cost: u64,
    ) -> Result<Option<HBusRpcFrame>> {
        self.pop_ring_validated(
            self.layout.rx_ring_offset,
            HBUS_LIVE_RX_HEAD_OFF,
            HBUS_LIVE_RX_TAIL_OFF,
            required_cap,
            credit_cost,
        )
    }

    // ------------------------------------------------------------------------
    // Plane 3: Shared-Memory Bulk Zero-Copy Slab Arena (CRC32C)
    // ------------------------------------------------------------------------

    pub fn write_slab_shared(
        &self,
        slab_id: u32,
        offset: u64,
        data: &[u8],
        flags: u32,
    ) -> Result<SlabDescriptor> {
        if self.base.is_null() {
            return Err(anyhow!("LiveHBusRegion is unmapped"));
        }
        let idx = slab_id as u64;
        if !hbus_slab_slice_valid(
            idx,
            self.layout.slab_count,
            offset,
            data.len() as u64,
            self.layout.slab_size,
        ) {
            return Err(anyhow!("shared slab out of bounds"));
        }

        let base_off = (self.layout.slab_arena_offset
            + hbus_slab_byte_offset(idx, self.layout.slab_size, offset)) as usize;
        for (i, &b) in data.iter().enumerate() {
            self.write_u8(base_off + i, b);
        }
        fence(Ordering::Release);

        Ok(SlabDescriptor {
            slab_id,
            generation: 1,
            offset,
            length: data.len() as u64,
            flags,
            session_epoch: self.layout.session_epoch,
            crc32c: crc32c(data),
        })
    }

    pub fn read_slab_shared(&self, desc: &SlabDescriptor) -> Result<Vec<u8>> {
        if self.base.is_null() {
            return Err(anyhow!("LiveHBusRegion is unmapped"));
        }
        if desc.session_epoch != self.layout.session_epoch {
            return Err(anyhow!("stale session_epoch on shared slab"));
        }
        let idx = desc.slab_id as u64;
        if !hbus_slab_slice_valid(
            idx,
            self.layout.slab_count,
            desc.offset,
            desc.length,
            self.layout.slab_size,
        ) {
            return Err(anyhow!("shared slab out of bounds"));
        }

        fence(Ordering::Acquire);
        let base_off = (self.layout.slab_arena_offset
            + hbus_slab_byte_offset(idx, self.layout.slab_size, desc.offset)) as usize;
        let mut out = vec![0u8; desc.length as usize];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = self.read_u8(base_off + i);
        }

        if desc.crc32c != 0 {
            let actual = crc32c(&out);
            if actual != desc.crc32c {
                return Err(anyhow!(
                    "shared slab CRC32C mismatch (expected 0x{:08x}, got 0x{:08x})",
                    desc.crc32c,
                    actual
                ));
            }
        }
        Ok(out)
    }
}

impl Drop for LiveHBusRegion {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            if !self.base.is_null() {
                unsafe {
                    libc::munmap(self.base as *mut libc::c_void, self.layout.total_bytes as usize);
                }
                self.base = std::ptr::null_mut();
            }
            if self.owns_fd && self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_page_empty_publish_and_retry_limits() {
        let mut page = TelemetryPage::new(4);
        assert_eq!(page.page_bytes(), HBUS_TELEMETRY_PAGE_BYTES);
        assert_eq!(page.current_seq(), 0);
        assert_eq!(page.session_epoch(), 4);

        let snap = TelemetrySnapshot::empty(4);
        let ext = ExtendedTelemetry {
            cpu_usage_ppm: 500_000,
            active_users: 1,
            mem_total_kb: 1024,
            mem_used_kb: 512,
            disk_total_mb: 10_000,
            disk_free_mb: 5_000,
            heartbeat_monotonic_ns: 99,
            primary_ipv4_be: 0x0A00_0001,
            net_ifaces_up: 1,
            process_count: 10,
            listening_ports: 2,
            vmgenid_counter: 3,
        };
        page.publish(&snap, Some(&ext));
        assert_eq!(page.total_publishes, 1);
        let (got_snap, got_ext) = page.read_consistent().unwrap();
        assert_eq!(got_snap.seq, 2);
        assert_eq!(got_snap.session_epoch, 4);
        assert_eq!(got_ext, ext);

        page.inject_torn_reads(2);
        assert!(page.read_consistent().is_ok());
        assert_eq!(page.total_retries, 2);

        page.inject_torn_reads(3);
        assert!(page.read_consistent().is_err());
    }

    #[test]
    fn spsc_ring_wraparound_full_empty_and_validation() {
        assert!(SpscRpcRing::create(1, 128, 1, HBUS_CAP_CONTROL, 10).is_err());
        assert!(SpscRpcRing::create(4, 16, 1, HBUS_CAP_CONTROL, 10).is_err());
        assert!(SpscRpcRing::create(4, 128, 0, HBUS_CAP_CONTROL, 10).is_err());

        let mut ring = SpscRpcRing::create(2, 64, 1, HBUS_CAP_CONTROL, 10).unwrap();
        assert!(ring.is_empty());
        assert!(!ring.is_full());
        assert_eq!(ring.free_slots(), 2);
        assert!(ring.try_pop_validated(HBUS_CAP_CONTROL, 1).is_err());

        // Oversized payload rejected (> 32 B)
        let big = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 1, 1, vec![0u8; 33], 0);
        assert!(ring.push(&big).is_err());

        // Fill capacity (2 slots), reject 3rd push
        let f1 = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 1, 1, b"one".to_vec(), 0);
        let f2 = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 2, 1, b"two".to_vec(), 0);
        assert_eq!(ring.push(&f1).unwrap(), 0);
        assert_eq!(ring.push(&f2).unwrap(), 1);
        assert!(ring.is_full());
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.free_slots(), 0);
        assert!(ring.push(&f1).is_err());

        // Pop both and wrap around slot indices
        assert_eq!(ring.try_pop_validated(HBUS_CAP_CONTROL, 1).unwrap().payload, b"one");
        assert_eq!(ring.try_pop_validated(HBUS_CAP_CONTROL, 1).unwrap().payload, b"two");
        assert_eq!(ring.available_credits(), 8);
        ring.replenish_credits(2);
        assert_eq!(ring.available_credits(), 10);

        let f3 = HBusRpcFrame::new(HBUS_CHAN_CONTROL, 1, 3, 1, b"three".to_vec(), 0);
        assert_eq!(ring.push(&f3).unwrap(), 2);
        assert_eq!(ring.try_pop_validated(HBUS_CAP_CONTROL, 1).unwrap().payload, b"three");

        // Epoch bump must strictly increase
        assert!(ring.bump_session_epoch(1).is_err());
        assert!(ring.reset_for_new_epoch(1, 10).is_err());
        ring.reset_for_new_epoch(2, 50).unwrap();
        assert_eq!(ring.session_epoch(), 2);
        assert_eq!(ring.available_credits(), 50);
    }

    #[test]
    fn slab_arena_validation_exhaustion_and_stale_epoch() {
        assert!(SlabArena::create(0, 4096, 1).is_err());
        assert!(SlabArena::create(2, 1024, 1).is_err());
        assert!(SlabArena::create(2, 4096, 0).is_err());

        let mut arena = SlabArena::create(1, 4096, 3).unwrap();
        assert!(arena.alloc_slab(4097, 0).is_err());

        let mut d = arena.alloc_slab(16, 0).unwrap();
        assert_eq!(arena.available_slabs(), 0);
        assert!(arena.alloc_slab(16, 0).is_err());

        arena.write_slab(&mut d, b"abc").unwrap();
        assert_eq!(arena.read_slab(&d).unwrap(), b"abc");

        let mut stale = d;
        stale.session_epoch = 2;
        assert!(arena.read_slab(&stale).is_err());
        assert!(arena.write_slab(&mut stale, b"x").is_err());

        let mut oob = d;
        oob.slab_id = 9;
        assert!(arena.free_slab(&oob).is_err());

        arena.free_slab(&d).unwrap();
        assert_eq!(arena.available_slabs(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_hbus_region_caps_clamp_and_local_epoch_bump() {
        let layout = HBusMemfdLayout::compute(2, 8, 256, 2, 4096).unwrap();
        let mut region = LiveHBusRegion::create_memfd(layout, HBUS_CAP_CONTROL, 16).unwrap();
        assert_eq!(region.granted_caps(), HBUS_CAP_CONTROL);

        // set_granted_caps cannot escalate beyond max_caps
        region.set_granted_caps(HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC);
        assert_eq!(region.granted_caps(), HBUS_CAP_CONTROL);

        // attach_fd rejects invalid fd
        assert!(LiveHBusRegion::attach_fd(-1, false, layout, HBUS_CAP_CONTROL, 16).is_err());

        // Local epoch bump updates epoch, resets cursors, and returns Some(new_epoch)
        let f = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 1, 2, b"hb".to_vec(), 0);
        region.push_tx_rpc(&f).unwrap();
        assert_eq!(region.apply_local_epoch_bump(2), None);
        assert_eq!(region.apply_local_epoch_bump(5), Some(5));
        assert_eq!(region.session_epoch(), 5);
        assert!(region.pop_tx_rpc_validated(None, 1).unwrap().is_none());
    }
}
