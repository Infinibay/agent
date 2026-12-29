//! HyperBus (`HBus` v1.0) Binary ABI, Constants, CRC32C, and Verified Predicates
//!
//! Byte-for-byte compatible with Hyperion's formally verified reference implementation
//! in `hyperion/src/hyperbus.dm` and `hyperion/src/secret_broker.dm`.

use anyhow::{anyhow, Result};

// ============================================================================
// PCIe Unified Micro-Driver ABI & Fabric Constants (BUS-01)
// ============================================================================

/// PCIe Vendor ID: `"HY"` (Hyperion)
pub const HBUS_VENDOR_ID: u16 = 0x4859;
/// PCIe Device ID: HyperBus 3-Plane Fabric
pub const HBUS_DEVICE_ID: u16 = 0x0300;
/// PCIe Subsystem Vendor ID
pub const HBUS_SUBSYS_VENDOR: u16 = 0x4859;
/// PCIe Subsystem Device ID
pub const HBUS_SUBSYS_DEVICE: u16 = 0x0301;

/// Wire magic: `"HBUS"` (0x48425553 little-endian)
pub const HBUS_MAGIC: u32 = 0x4842_5553;
/// Wire protocol version: v1.0
pub const HBUS_VERSION: u16 = 0x0100;
/// Fixed RPC header size in bytes
pub const HBUS_HEADER_BYTES: usize = 32;

/// Plane 1 telemetry page size (4 KiB)
pub const HBUS_TELEMETRY_PAGE_BYTES: usize = 4096;
/// Bounded seqlock read retries (prevents livelock under adversarial writer)
pub const HBUS_SEQLOCK_MAX_RETRIES: usize = 3;

/// PCIe BAR0 control register + doorbell + MSI-X region size (16 KiB)
pub const HBUS_BAR0_CTRL_SIZE: u64 = 16384;
pub const HBUS_BAR0_DOORBELL_OFF: u64 = 0x1000;
pub const HBUS_BAR0_MSIX_TBL_OFF: u64 = 0x2000;
pub const HBUS_BAR0_MSIX_PBA_OFF: u64 = 0x3000;

/// SPSC ring geometry bounds
pub const HBUS_MAX_RING_SLOTS: u64 = 4096;
/// 32 B header + 64 KiB payload (Plane 2 PCIe SHM SPSC ring slot cap)
pub const HBUS_MAX_SLOT_BYTES: u64 = 65568;
pub const HBUS_MAX_PAYLOAD_BYTES: u32 = 65536;
/// Mode 2 AF_VSOCK binary stream payload cap (4 MiB, aligned with hyperbus_bridge & backend MessageRouter)
pub const HBUS_VSOCK_MAX_PAYLOAD_BYTES: u32 = 4 * 1024 * 1024;

/// Automatic fallback `AF_VSOCK` port (same binary framing as Plane 2)
pub const HBUS_DEFAULT_VSOCK_PORT: u32 = 4859;
/// Standard Linux `VMADDR_CID_HOST`
pub const HBUS_HOST_VSOCK_CID: u32 = 2;

/// Shared control offsets inside Plane 1 (4 KiB page, separate 64-byte cachelines
/// from TelemetrySnapshot bytes 0..80)
pub const HBUS_LIVE_TX_HEAD_OFF: usize = 256;
pub const HBUS_LIVE_TX_TAIL_OFF: usize = 264;
pub const HBUS_LIVE_RX_HEAD_OFF: usize = 272;
pub const HBUS_LIVE_RX_TAIL_OFF: usize = 280;
/// Extended host->guest control registers inside Plane 1 (cacheline at 320)
pub const HBUS_LIVE_HOST_EPOCH_OFF: usize = 320;
pub const HBUS_LIVE_GRANTED_CAPS_OFF: usize = 328;
pub const HBUS_LIVE_HOST_CREDITS_OFF: usize = 336;
pub const HBUS_LIVE_VMGENID_LO_OFF: usize = 344;
pub const HBUS_LIVE_VMGENID_HI_OFF: usize = 352;

// Feature bits advertised in BAR0 feature register
pub const HBUS_FEAT_TELEMETRY_SEQLOCK: u64 = 1 << 0;
pub const HBUS_FEAT_SPSC_RPC: u64 = 1 << 1;
pub const HBUS_FEAT_SLAB_ARENA: u64 = 1 << 2;
pub const HBUS_FEAT_VSOCK_FALLBACK: u64 = 1 << 3;
pub const HBUS_FEAT_SECRET_BROKER: u64 = 1 << 4;
pub const HBUS_FEAT_CAP_MOUNTS: u64 = 1 << 5;
pub const HBUS_FEAT_CLIPBOARD_SLAB: u64 = 1 << 6;
pub const HBUS_FEAT_COMPUTER_USE: u64 = 1 << 7;
pub const HBUS_FEAT_INTROSPECTION: u64 = 1 << 8;

// Channel IDs
pub const HBUS_CHAN_CONTROL: u16 = 0;
pub const HBUS_CHAN_SECRET_BROKER: u16 = 1;
pub const HBUS_CHAN_CAP_MOUNT: u16 = 2;
pub const HBUS_CHAN_CLIPBOARD: u16 = 3;
pub const HBUS_CHAN_COMPUTER_USE: u16 = 4;
pub const HBUS_CHAN_SYS_EXEC: u16 = 5;
pub const HBUS_CHAN_PORT_HINT: u16 = 6;
pub const HBUS_CHAN_INTROSPECTION: u16 = 7;

// Capability bitmask (deny-by-default; explicit opt-in required per channel)
pub const HBUS_CAP_CONTROL: u64 = 1 << 0;
pub const HBUS_CAP_SECRET_TOKEN: u64 = 1 << 1;
pub const HBUS_CAP_SECRET_SIGN: u64 = 1 << 2;
pub const HBUS_CAP_MOUNT_RO: u64 = 1 << 3;
pub const HBUS_CAP_MOUNT_RW: u64 = 1 << 4;
pub const HBUS_CAP_CLIPBOARD: u64 = 1 << 5;
pub const HBUS_CAP_DND: u64 = 1 << 6;
pub const HBUS_CAP_SYS_EXEC: u64 = 1 << 7;
pub const HBUS_CAP_COMPUTER_USE: u64 = 1 << 8;
pub const HBUS_CAP_NET_PORT_HINT: u64 = 1 << 9;
pub const HBUS_CAP_INTROSPECT: u64 = 1 << 10;
pub const HBUS_CAP_QUIESCE: u64 = 1 << 11;

// RPC Flags
pub const HBUS_FLAG_NONE: u16 = 0;
pub const HBUS_FLAG_RESPONSE: u16 = 1 << 0;
pub const HBUS_FLAG_ERROR: u16 = 1 << 1;
pub const HBUS_FLAG_SLAB_REF: u16 = 1 << 2;
pub const HBUS_FLAG_STREAM_EOF: u16 = 1 << 3;

// Secret Broker Opcodes & Limits (`hyperion/src/secret_broker.dm`)
pub const SECRET_OP_ISSUE_OIDC: u16 = 0x0001;
pub const SECRET_OP_ISSUE_MTLS: u16 = 0x0002;
pub const SECRET_OP_BLIND_SIGN: u16 = 0x0003;
pub const SECRET_OP_REVOKE_TOKEN: u16 = 0x0004;
pub const SECRET_MAX_TTL_SEC: u64 = 3600;
pub const SECRET_MAX_SIGN_PAYLOAD: usize = 4096;
pub const SECRET_NONCE_WINDOW: usize = 1024;

// Control Channel Opcodes
pub const CTRL_OP_HELLO: u16 = 0x0001;
pub const CTRL_OP_HEARTBEAT: u16 = 0x0002;
pub const CTRL_OP_EPOCH_SYNC: u16 = 0x0003;
pub const CTRL_OP_VMGENID_FORK: u16 = 0x0004;
pub const CTRL_OP_CAP_UPDATE: u16 = 0x0005;
pub const CTRL_OP_SHUTDOWN: u16 = 0x0006;

// SYS_EXEC Channel Opcodes
pub const EXEC_OP_RUN: u16 = 0x0001;
pub const EXEC_OP_CHUNK: u16 = 0x0002;
pub const EXEC_OP_EXIT: u16 = 0x0003;
pub const EXEC_OP_SAFE_CMD: u16 = 0x0004;
pub const EXEC_OP_PENDING_SCRIPTS: u16 = 0x0005;
pub const EXEC_OP_SCRIPT_COMPLETE: u16 = 0x0006;

// INTROSPECTION Channel Opcodes
pub const INTRO_OP_TELEMETRY_REQ: u16 = 0x0001;
pub const INTRO_OP_TELEMETRY_FULL: u16 = 0x0002;
pub const INTRO_OP_QUIESCE_FREEZE: u16 = 0x0003;
pub const INTRO_OP_QUIESCE_THAW: u16 = 0x0004;
pub const INTRO_OP_WINDOW_GEOMETRY: u16 = 0x0005;
pub const INTRO_OP_PSI_SNAPSHOT: u16 = 0x0006;

// CAP_MOUNT Channel Opcodes
pub const MOUNT_OP_ISSUE: u16 = 0x0001;
pub const MOUNT_OP_AUTHORIZE: u16 = 0x0002;
pub const MOUNT_OP_REVOKE: u16 = 0x0003;

// CLIPBOARD / DnD Channel Opcodes
pub const CLIP_OP_OFFER: u16 = 0x0001;
pub const CLIP_OP_CONSUME: u16 = 0x0002;

// COMPUTER_USE Channel Opcodes
pub const CU_OP_REGISTER_FRAME: u16 = 0x0001;
pub const CU_OP_SUBMIT_INPUT: u16 = 0x0002;

// PORT_HINT Channel Opcodes
pub const PORT_HINT_OP_REGISTER: u16 = 0x0001;
pub const PORT_HINT_OP_LIST: u16 = 0x0002;

// ============================================================================
// Verified Kernel Predicates (1:1 match with `hyperion/src/hyperbus.dm`)
// ============================================================================

#[inline]
pub const fn hbus_header_valid(
    magic: u32,
    version: u16,
    payload_len: u32,
    max_payload: u32,
    session_epoch: u64,
    expected_epoch: u64,
) -> bool {
    magic == HBUS_MAGIC
        && version == HBUS_VERSION
        && payload_len <= max_payload
        && session_epoch == expected_epoch
        && expected_epoch > 0
}

#[inline]
pub const fn hbus_capability_allowed(granted_mask: u64, required_mask: u64) -> bool {
    required_mask != 0 && (granted_mask & required_mask) == required_mask
}

#[inline]
pub const fn hbus_credit_available(credits: u64, cost: u64) -> bool {
    cost > 0 && credits >= cost
}

#[inline]
pub const fn hbus_credit_consume(credits: u64, cost: u64) -> Option<u64> {
    if cost > 0 && credits >= cost {
        Some(credits - cost)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub const fn hbus_validate_rpc_frame(
    magic: u32,
    version: u16,
    session_epoch: u64,
    expected_epoch: u64,
    payload_len: u32,
    max_payload: u32,
    granted_caps: u64,
    required_cap: u64,
    credits: u64,
    cost: u64,
) -> bool {
    hbus_header_valid(
        magic,
        version,
        payload_len,
        max_payload,
        session_epoch,
        expected_epoch,
    ) && hbus_capability_allowed(granted_caps, required_cap)
        && hbus_credit_available(credits, cost)
}

#[inline]
pub const fn hbus_ring_index(seq: u64, capacity: u64) -> u64 {
    seq % capacity
}

#[inline]
pub const fn hbus_ring_count(head: u64, tail: u64, _capacity: u64) -> u64 {
    tail.saturating_sub(head)
}

#[inline]
pub const fn hbus_ring_free_slots(head: u64, tail: u64, capacity: u64) -> u64 {
    capacity.saturating_sub(tail.saturating_sub(head))
}

#[inline]
pub const fn hbus_ring_slot_offset(slot_idx: u64, slot_bytes: u64) -> u64 {
    slot_idx * slot_bytes
}

#[inline]
pub const fn hbus_seqlock_even(seq: u64) -> bool {
    (seq & 1) == 0
}

#[inline]
pub const fn hbus_seqlock_consistent(seq_before: u64, seq_after: u64) -> bool {
    hbus_seqlock_even(seq_before) && seq_before == seq_after
}

#[inline]
pub const fn hbus_seqlock_retry_allowed(attempt: usize) -> bool {
    attempt < HBUS_SEQLOCK_MAX_RETRIES
}

#[inline]
pub const fn hbus_slab_slice_valid(
    slab_index: u64,
    slab_count: u64,
    offset: u64,
    length: u64,
    slab_size: u64,
) -> bool {
    slab_count > 0
        && slab_size > 0
        && slab_index < slab_count
        && offset <= slab_size
        && length <= slab_size - offset
}

#[inline]
pub const fn hbus_slab_byte_offset(slab_index: u64, slab_size: u64, offset: u64) -> u64 {
    slab_index * slab_size + offset
}

#[inline]
pub const fn hbus_memfd_total_bytes(
    ring_slots: u64,
    slot_bytes: u64,
    slab_count: u64,
    slab_size: u64,
) -> u64 {
    HBUS_TELEMETRY_PAGE_BYTES as u64 + 2 * ring_slots * slot_bytes + slab_count * slab_size
}

#[inline]
pub const fn hbus_mount_token_valid(
    now_ns: u64,
    expires_at_ns: u64,
    revoked: bool,
    write_requested: bool,
    allow_write: bool,
) -> bool {
    !revoked && now_ns < expires_at_ns && (!write_requested || allow_write)
}

#[inline]
pub const fn hbus_port_hint_allowed(
    is_loopback: bool,
    port: u16,
    min_port: u16,
    max_port: u16,
    uid: u32,
    allowed_uid: u32,
    cap_granted: bool,
) -> bool {
    cap_granted
        && is_loopback
        && min_port <= max_port
        && port >= min_port
        && port <= max_port
        && uid == allowed_uid
}

#[inline]
pub const fn hbus_quiesce_timeout_valid(timeout_ms: u64) -> bool {
    timeout_ms >= 10 && timeout_ms <= 1000
}

#[inline]
pub const fn hbus_vsock_cid_valid(cid: u32) -> bool {
    cid >= 3 && cid < 0xFFFF_FFFF
}

/// Map a channel ID + opcode to its required capability bit (deny-by-default).
#[inline]
pub const fn required_capability_for_channel(channel_id: u16, opcode: u16) -> u64 {
    match channel_id {
        HBUS_CHAN_CONTROL => HBUS_CAP_CONTROL,
        HBUS_CHAN_SECRET_BROKER => match opcode {
            SECRET_OP_BLIND_SIGN => HBUS_CAP_SECRET_SIGN,
            _ => HBUS_CAP_SECRET_TOKEN,
        },
        HBUS_CHAN_CAP_MOUNT => HBUS_CAP_MOUNT_RO,
        HBUS_CHAN_CLIPBOARD => HBUS_CAP_CLIPBOARD,
        HBUS_CHAN_COMPUTER_USE => HBUS_CAP_COMPUTER_USE,
        HBUS_CHAN_SYS_EXEC => HBUS_CAP_SYS_EXEC,
        HBUS_CHAN_PORT_HINT => HBUS_CAP_NET_PORT_HINT,
        HBUS_CHAN_INTROSPECTION => match opcode {
            INTRO_OP_QUIESCE_FREEZE | INTRO_OP_QUIESCE_THAW => HBUS_CAP_QUIESCE,
            _ => HBUS_CAP_INTROSPECT,
        },
        // Unknown channel -> 0 (always denied by `hbus_capability_allowed`)
        _ => 0,
    }
}

// ============================================================================
// Castagnoli CRC32C (0x82F63B78 reflected, matches Demantoid `checksum.crc32c`)
// ============================================================================

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Compute Castagnoli CRC32C checksum (standard check value for `"123456789"` = `0xE3069283`).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

// ============================================================================
// Fixed 32-Byte RPC Header (`#[repr(C, align(8))]`) & Frame
// ============================================================================

#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HBusRpcHeader {
    pub magic: u32,
    pub version: u16,
    pub channel_id: u16,
    pub opcode: u16,
    pub flags: u16,
    pub payload_len: u32,
    pub req_id: u64,
    pub session_epoch: u64,
}

const _: () = {
    assert!(std::mem::size_of::<HBusRpcHeader>() == HBUS_HEADER_BYTES);
    assert!(std::mem::align_of::<HBusRpcHeader>() == 8);
};

impl HBusRpcHeader {
    pub const fn new(
        channel_id: u16,
        opcode: u16,
        req_id: u64,
        session_epoch: u64,
        payload_len: u32,
        flags: u16,
    ) -> Self {
        Self {
            magic: HBUS_MAGIC,
            version: HBUS_VERSION,
            channel_id,
            opcode,
            flags,
            payload_len,
            req_id,
            session_epoch,
        }
    }

    pub fn encode(&self) -> [u8; HBUS_HEADER_BYTES] {
        let mut buf = [0u8; HBUS_HEADER_BYTES];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.channel_id.to_le_bytes());
        buf[8..10].copy_from_slice(&self.opcode.to_le_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.req_id.to_le_bytes());
        buf[24..32].copy_from_slice(&self.session_epoch.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < HBUS_HEADER_BYTES {
            return Err(anyhow!(
                "RPC header truncated ({} < {} bytes)",
                buf.len(),
                HBUS_HEADER_BYTES
            ));
        }
        Ok(Self {
            magic: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            version: u16::from_le_bytes(buf[4..6].try_into().unwrap()),
            channel_id: u16::from_le_bytes(buf[6..8].try_into().unwrap()),
            opcode: u16::from_le_bytes(buf[8..10].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[10..12].try_into().unwrap()),
            payload_len: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            req_id: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            session_epoch: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HBusRpcFrame {
    pub header: HBusRpcHeader,
    pub payload: Vec<u8>,
}

impl HBusRpcFrame {
    pub fn new(
        channel_id: u16,
        opcode: u16,
        req_id: u64,
        session_epoch: u64,
        payload: Vec<u8>,
        flags: u16,
    ) -> Self {
        let header = HBusRpcHeader::new(
            channel_id,
            opcode,
            req_id,
            session_epoch,
            payload.len() as u32,
            flags,
        );
        Self { header, payload }
    }

    pub fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HBUS_HEADER_BYTES + self.payload.len());
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode_wire(raw: &[u8]) -> Result<Self> {
        let header = HBusRpcHeader::decode(raw)?;
        let plen = header.payload_len as usize;
        if raw.len() < HBUS_HEADER_BYTES + plen {
            return Err(anyhow!(
                "RPC frame payload truncated (have {}, need {})",
                raw.len(),
                HBUS_HEADER_BYTES + plen
            ));
        }
        Ok(Self {
            header,
            payload: raw[HBUS_HEADER_BYTES..HBUS_HEADER_BYTES + plen].to_vec(),
        })
    }
}

// ============================================================================
// Plane 3 Bulk Slab Descriptor (40 bytes LE wire format)
// ============================================================================

pub const SLAB_DESC_WIRE_BYTES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabDescriptor {
    pub slab_id: u32,
    pub generation: u32,
    pub offset: u64,
    pub length: u64,
    pub flags: u32,
    pub session_epoch: u64,
    pub crc32c: u32,
}

impl SlabDescriptor {
    pub fn encode(&self) -> [u8; SLAB_DESC_WIRE_BYTES] {
        let mut buf = [0u8; SLAB_DESC_WIRE_BYTES];
        buf[0..4].copy_from_slice(&self.slab_id.to_le_bytes());
        buf[4..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&self.offset.to_le_bytes());
        buf[16..24].copy_from_slice(&self.length.to_le_bytes());
        buf[24..28].copy_from_slice(&self.flags.to_le_bytes());
        buf[28..36].copy_from_slice(&self.session_epoch.to_le_bytes());
        buf[36..40].copy_from_slice(&self.crc32c.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < SLAB_DESC_WIRE_BYTES {
            return Err(anyhow!(
                "SlabDescriptor truncated ({} < {} bytes)",
                buf.len(),
                SLAB_DESC_WIRE_BYTES
            ));
        }
        Ok(Self {
            slab_id: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            generation: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            offset: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            length: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            session_epoch: u64::from_le_bytes(buf[28..36].try_into().unwrap()),
            crc32c: u32::from_le_bytes(buf[36..40].try_into().unwrap()),
        })
    }
}

// ============================================================================
// Memfd / PCIe BAR2 Layout (`HBusMemfdLayout`)
// ============================================================================

pub fn next_pow2_min4k(n: u64) -> u64 {
    if n <= 4096 {
        return 4096;
    }
    let mut sz = 4096u64;
    while sz < n && sz < (1u64 << 62) {
        sz <<= 1;
    }
    sz
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HBusMemfdLayout {
    pub session_epoch: u64,
    pub telemetry_offset: u64,
    pub telemetry_size: u64,
    pub tx_ring_offset: u64,
    pub rx_ring_offset: u64,
    pub ring_region_size: u64,
    pub slab_arena_offset: u64,
    pub slab_arena_size: u64,
    pub ring_slots: u64,
    pub slot_bytes: u64,
    pub slab_count: u64,
    pub slab_size: u64,
    pub total_bytes: u64,
}

impl HBusMemfdLayout {
    pub fn compute(
        session_epoch: u64,
        ring_slots: u64,
        slot_bytes: u64,
        slab_count: u64,
        slab_size: u64,
    ) -> Result<Self> {
        if session_epoch == 0 {
            return Err(anyhow!("session_epoch must be >= 1"));
        }
        if !(2..=HBUS_MAX_RING_SLOTS).contains(&ring_slots) {
            return Err(anyhow!("ring_slots must be in 2..=4096"));
        }
        if !(HBUS_HEADER_BYTES as u64..=HBUS_MAX_SLOT_BYTES).contains(&slot_bytes) {
            return Err(anyhow!("slot_bytes must be in 32..=65568"));
        }
        if !(1..=1024).contains(&slab_count) {
            return Err(anyhow!("slab_count must be in 1..=1024"));
        }
        if !(4096..=16_777_216).contains(&slab_size) {
            return Err(anyhow!("slab_size must be in 4096..=16777216"));
        }

        let ring_bytes = ring_slots * slot_bytes;
        let tx_off = HBUS_TELEMETRY_PAGE_BYTES as u64;
        let rx_off = tx_off + ring_bytes;
        let slab_off = rx_off + ring_bytes;
        let slab_bytes = slab_count * slab_size;
        let total = hbus_memfd_total_bytes(ring_slots, slot_bytes, slab_count, slab_size);

        Ok(Self {
            session_epoch,
            telemetry_offset: 0,
            telemetry_size: HBUS_TELEMETRY_PAGE_BYTES as u64,
            tx_ring_offset: tx_off,
            rx_ring_offset: rx_off,
            ring_region_size: ring_bytes,
            slab_arena_offset: slab_off,
            slab_arena_size: slab_bytes,
            ring_slots,
            slot_bytes,
            slab_count,
            slab_size,
            total_bytes: total,
        })
    }

    /// Standard default layout matching Hyperion's guest fabric geometry:
    /// 64 slots x 4096 B per ring + 8 slabs x 64 KiB = 1 MiB + 4 KiB
    pub fn default_with_epoch(session_epoch: u64) -> Self {
        Self::compute(session_epoch.max(1), 64, 4096, 8, 65536)
            .expect("default HyperBus layout is valid")
    }

    pub fn bar2_size(&self) -> u64 {
        next_pow2_min4k(self.telemetry_size + 2 * self.ring_region_size)
    }

    pub fn bar4_size(&self) -> u64 {
        next_pow2_min4k(self.slab_arena_size)
    }

    pub fn max_payload(&self) -> u32 {
        (self.slot_bytes - HBUS_HEADER_BYTES as u64) as u32
    }
}

/// Safe path traversal check matching `hyperion/src/hyperbus.dm`:
/// Allows benign filenames with `..` inside a segment (e.g. `a..b.txt`),
/// strictly rejects empty paths, NUL bytes, and any `..` path segment.
pub fn path_traversal_unsafe(p: &str) -> bool {
    if p.is_empty() || p.as_bytes().contains(&0) {
        return true;
    }
    for seg in p.split(['/', '\\']) {
        if seg == ".." {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_valid_enforces_magic_version_bounds_and_epoch() {
        assert!(hbus_header_valid(HBUS_MAGIC, HBUS_VERSION, 0, 1024, 1, 1));
        assert!(hbus_header_valid(HBUS_MAGIC, HBUS_VERSION, 1024, 1024, 5, 5));
        assert!(!hbus_header_valid(0xDEAD_BEEF, HBUS_VERSION, 0, 1024, 1, 1));
        assert!(!hbus_header_valid(HBUS_MAGIC, 0x0200, 0, 1024, 1, 1));
        assert!(!hbus_header_valid(HBUS_MAGIC, HBUS_VERSION, 1025, 1024, 1, 1));
        assert!(!hbus_header_valid(HBUS_MAGIC, HBUS_VERSION, 0, 1024, 1, 2));
        assert!(!hbus_header_valid(HBUS_MAGIC, HBUS_VERSION, 0, 1024, 0, 0));
    }

    #[test]
    fn capability_and_credit_predicates() {
        assert!(!hbus_capability_allowed(u64::MAX, 0));
        assert!(hbus_capability_allowed(
            HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC,
            HBUS_CAP_SYS_EXEC
        ));
        assert!(hbus_capability_allowed(
            HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC,
            HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC
        ));
        assert!(!hbus_capability_allowed(
            HBUS_CAP_CONTROL,
            HBUS_CAP_CONTROL | HBUS_CAP_SYS_EXEC
        ));

        assert!(!hbus_credit_available(10, 0));
        assert!(hbus_credit_available(10, 10));
        assert!(!hbus_credit_available(9, 10));
        assert_eq!(hbus_credit_consume(10, 4), Some(6));
        assert_eq!(hbus_credit_consume(10, 0), None);
        assert_eq!(hbus_credit_consume(3, 4), None);

        assert!(hbus_validate_rpc_frame(
            HBUS_MAGIC,
            HBUS_VERSION,
            2,
            2,
            64,
            128,
            HBUS_CAP_CONTROL,
            HBUS_CAP_CONTROL,
            5,
            1
        ));
        assert!(!hbus_validate_rpc_frame(
            HBUS_MAGIC,
            HBUS_VERSION,
            2,
            2,
            64,
            128,
            0,
            HBUS_CAP_CONTROL,
            5,
            1
        ));
    }

    #[test]
    fn ring_seqlock_slab_mount_port_quiesce_vsock_predicates() {
        assert_eq!(hbus_ring_index(65, 64), 1);
        assert_eq!(hbus_ring_count(10, 15, 64), 5);
        assert_eq!(hbus_ring_count(15, 10, 64), 0);
        assert_eq!(hbus_ring_free_slots(10, 15, 64), 59);
        assert_eq!(hbus_ring_slot_offset(3, 4096), 12288);

        assert!(hbus_seqlock_even(0));
        assert!(!hbus_seqlock_even(1));
        assert!(hbus_seqlock_consistent(4, 4));
        assert!(!hbus_seqlock_consistent(3, 3));
        assert!(!hbus_seqlock_consistent(4, 6));
        assert!(hbus_seqlock_retry_allowed(0));
        assert!(hbus_seqlock_retry_allowed(2));
        assert!(!hbus_seqlock_retry_allowed(3));

        assert!(hbus_slab_slice_valid(0, 4, 100, 3996, 4096));
        assert!(!hbus_slab_slice_valid(0, 4, 100, 3997, 4096));
        assert!(!hbus_slab_slice_valid(4, 4, 0, 1, 4096));
        assert!(!hbus_slab_slice_valid(0, 0, 0, 0, 4096));
        assert!(!hbus_slab_slice_valid(0, 4, 0, 0, 0));
        assert_eq!(hbus_slab_byte_offset(2, 4096, 64), 8256);

        assert!(hbus_mount_token_valid(10, 20, false, false, false));
        assert!(!hbus_mount_token_valid(10, 20, false, true, false));
        assert!(hbus_mount_token_valid(10, 20, false, true, true));
        assert!(!hbus_mount_token_valid(20, 20, false, false, true));
        assert!(!hbus_mount_token_valid(10, 20, true, false, true));

        assert!(hbus_port_hint_allowed(true, 8080, 3000, 9999, 1000, 1000, true));
        assert!(!hbus_port_hint_allowed(false, 8080, 3000, 9999, 1000, 1000, true));
        assert!(!hbus_port_hint_allowed(true, 2999, 3000, 9999, 1000, 1000, true));
        assert!(!hbus_port_hint_allowed(true, 8080, 3000, 9999, 1001, 1000, true));
        assert!(!hbus_port_hint_allowed(true, 8080, 3000, 9999, 1000, 1000, false));

        assert!(hbus_quiesce_timeout_valid(10));
        assert!(hbus_quiesce_timeout_valid(1000));
        assert!(!hbus_quiesce_timeout_valid(9));
        assert!(!hbus_quiesce_timeout_valid(1001));

        assert!(hbus_vsock_cid_valid(3));
        assert!(!hbus_vsock_cid_valid(2));
        assert!(!hbus_vsock_cid_valid(u32::MAX));
    }

    #[test]
    fn required_capability_maps_all_channels_and_denies_unknown() {
        assert_eq!(required_capability_for_channel(HBUS_CHAN_CONTROL, CTRL_OP_HELLO), HBUS_CAP_CONTROL);
        assert_eq!(
            required_capability_for_channel(HBUS_CHAN_SECRET_BROKER, SECRET_OP_ISSUE_OIDC),
            HBUS_CAP_SECRET_TOKEN
        );
        assert_eq!(
            required_capability_for_channel(HBUS_CHAN_SECRET_BROKER, SECRET_OP_BLIND_SIGN),
            HBUS_CAP_SECRET_SIGN
        );
        assert_eq!(required_capability_for_channel(HBUS_CHAN_CAP_MOUNT, MOUNT_OP_ISSUE), HBUS_CAP_MOUNT_RO);
        assert_eq!(required_capability_for_channel(HBUS_CHAN_CLIPBOARD, CLIP_OP_OFFER), HBUS_CAP_CLIPBOARD);
        assert_eq!(required_capability_for_channel(HBUS_CHAN_COMPUTER_USE, CU_OP_SUBMIT_INPUT), HBUS_CAP_COMPUTER_USE);
        assert_eq!(required_capability_for_channel(HBUS_CHAN_SYS_EXEC, EXEC_OP_RUN), HBUS_CAP_SYS_EXEC);
        assert_eq!(required_capability_for_channel(HBUS_CHAN_PORT_HINT, PORT_HINT_OP_REGISTER), HBUS_CAP_NET_PORT_HINT);
        assert_eq!(
            required_capability_for_channel(HBUS_CHAN_INTROSPECTION, INTRO_OP_PSI_SNAPSHOT),
            HBUS_CAP_INTROSPECT
        );
        assert_eq!(
            required_capability_for_channel(HBUS_CHAN_INTROSPECTION, INTRO_OP_QUIESCE_FREEZE),
            HBUS_CAP_QUIESCE
        );
        assert_eq!(
            required_capability_for_channel(HBUS_CHAN_INTROSPECTION, INTRO_OP_QUIESCE_THAW),
            HBUS_CAP_QUIESCE
        );
        assert_eq!(required_capability_for_channel(99, 0), 0);
    }

    #[test]
    fn crc32c_frame_slab_descriptor_and_layout_round_trips() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        let frame = HBusRpcFrame::new(
            HBUS_CHAN_INTROSPECTION,
            INTRO_OP_WINDOW_GEOMETRY,
            42,
            9,
            b"hello-wire".to_vec(),
            HBUS_FLAG_RESPONSE,
        );
        let wire = frame.encode_wire();
        assert_eq!(wire.len(), HBUS_HEADER_BYTES + 10);
        let decoded = HBusRpcFrame::decode_wire(&wire).unwrap();
        assert_eq!(decoded, frame);
        assert!(HBusRpcFrame::decode_wire(&wire[..wire.len() - 1]).is_err());

        let sd = SlabDescriptor {
            slab_id: 3,
            generation: 5,
            offset: 128,
            length: 4096,
            flags: 2,
            session_epoch: 11,
            crc32c: 0x1234_5678,
        };
        let sd_wire = sd.encode();
        assert_eq!(SlabDescriptor::decode(&sd_wire).unwrap(), sd);
        assert!(SlabDescriptor::decode(&sd_wire[..39]).is_err());

        assert_eq!(next_pow2_min4k(0), 4096);
        assert_eq!(next_pow2_min4k(4096), 4096);
        assert_eq!(next_pow2_min4k(4097), 8192);

        let layout = HBusMemfdLayout::default_with_epoch(0);
        assert_eq!(layout.session_epoch, 1);
        assert_eq!(layout.max_payload(), 4096 - 32);
        assert_eq!(layout.bar2_size(), 1_048_576);
        assert_eq!(layout.bar4_size(), 524_288);

        assert!(HBusMemfdLayout::compute(1, 64, 31, 4, 4096).is_err());
        assert!(HBusMemfdLayout::compute(1, 64, 4096, 0, 4096).is_err());
        assert!(HBusMemfdLayout::compute(1, 64, 4096, 4, 1024).is_err());
    }

    #[test]
    fn path_traversal_unsafe_checks_segments_and_nul_bytes() {
        assert!(path_traversal_unsafe(""));
        assert!(path_traversal_unsafe("foo\0bar"));
        assert!(path_traversal_unsafe("../etc/passwd"));
        assert!(path_traversal_unsafe("a/b/../c"));
        assert!(path_traversal_unsafe(r"a\..\b"));
        assert!(!path_traversal_unsafe("a..b.txt"));
        assert!(!path_traversal_unsafe("/var/tmp/report..2026.log"));
    }
}
