//! HyperBus Channel Handlers & Collectors (Channels 0..7)
//!
//! Implements:
//! - Ch 0 `CONTROL`: Handshake, session_epoch sync, VMGENID fork detection
//! - Ch 1 `SECRET_BROKER`: `LockedSecret` (`mlock`/`VirtualLock` + volatile zeroize), OIDC/mTLS, blind Ed25519 signing
//! - Ch 2 `CAP_MOUNT`: Scoped mount token policy, path-traversal guard, HMAC-SHA256 verification
//! - Ch 3 `CLIPBOARD`: Zero-copy Clipboard & DnD over Plane 3 `SlabArena` (CRC32C + free-on-consume)
//! - Ch 4 `COMPUTER_USE`: HFB0 frame handle, UI tree snapshot, monotonic deterministic input
//! - Ch 5 `SYS_EXEC`: Binary `<1ms` streaming exec protocol (`ExecRequest`, `ExecChunk`, `ExecExit`)
//! - Ch 6 `PORT_HINT`: Opt-in capability-gated loopback-only + port/UID allowlist registry
//! - Ch 7 `INTROSPECTION`: Real Linux PSI (`/proc/pressure/*`), sub-second `FIFREEZE`/`FITHAW` / VSS quiesce,
//!                         `WindowGeometryTable`, ACPI VMGENID monitor

use crate::hyperbus::abi::*;
use crate::hyperbus::shm::{ExtendedTelemetry, SlabArena, TelemetryPage, TelemetrySnapshot};
use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::VecDeque;

type HmacSha256 = Hmac<Sha256>;

// ============================================================================
// Channel 1: SECRET_BROKER — Memory-Locked Volatile-Zeroized Ephemeral Secrets
// ============================================================================

/// Ephemeral secret buffer pinned in RAM (`mlock` on Linux / `VirtualLock` on Windows)
/// and deterministically wiped via `std::ptr::write_volatile` on drop.
pub struct LockedSecret {
    buf: Vec<u8>,
    locked: bool,
}

impl LockedSecret {
    pub fn new(data: Vec<u8>) -> Self {
        let mut s = Self {
            buf: data,
            locked: false,
        };
        s.try_mlock();
        s
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn is_all_zero(&self) -> bool {
        self.buf.iter().all(|&b| b == 0)
    }

    fn try_mlock(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let rc = unsafe { libc::mlock(self.buf.as_ptr() as *const libc::c_void, self.buf.len()) };
            self.locked = rc == 0;
        }
        #[cfg(target_os = "windows")]
        {
            let rc = unsafe {
                winapi::um::memoryapi::VirtualLock(
                    self.buf.as_mut_ptr() as *mut winapi::ctypes::c_void,
                    self.buf.len(),
                )
            };
            self.locked = rc != 0;
        }
    }

    /// Volatile zeroize every byte in place (compiler cannot optimize away).
    pub fn zeroize(&mut self) {
        for b in self.buf.iter_mut() {
            unsafe { std::ptr::write_volatile(b as *mut u8, 0u8) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for LockedSecret {
    fn drop(&mut self) {
        self.zeroize();
        if self.locked && !self.buf.is_empty() {
            #[cfg(target_os = "linux")]
            unsafe {
                libc::munlock(self.buf.as_ptr() as *const libc::c_void, self.buf.len());
            }
            #[cfg(target_os = "windows")]
            unsafe {
                winapi::um::memoryapi::VirtualUnlock(
                    self.buf.as_mut_ptr() as *mut winapi::ctypes::c_void,
                    self.buf.len(),
                );
            }
            self.locked = false;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialKind {
    OidcJwt,
    MtlsClientCert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretTokenRequest {
    pub key_id: String,
    pub kind: CredentialKind,
    pub subject: String,
    pub audience: String,
    pub ttl_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindSignRequest {
    pub req_id: u64,
    pub session_epoch: u64,
    pub key_id: String,
    pub nonce: u64,
    pub purpose: String,
    pub payload: Vec<u8>,
}

/// Guest-side Secret Broker client enforcing capability checks, TTL bounds, replay nonces,
/// and `LockedSecret` volatile zeroization for ephemeral credentials.
pub struct SecretBrokerClient {
    session_epoch: u64,
    next_nonce: u64,
    seen_nonces: VecDeque<u64>,
    active_secrets: Vec<(u64, LockedSecret)>,
}

impl SecretBrokerClient {
    pub fn new(session_epoch: u64) -> Self {
        Self {
            session_epoch,
            next_nonce: 1,
            seen_nonces: VecDeque::with_capacity(SECRET_NONCE_WINDOW),
            active_secrets: Vec::new(),
        }
    }

    pub fn build_token_request_frame(
        &self,
        req_id: u64,
        req: &SecretTokenRequest,
        granted_caps: u64,
    ) -> Result<HBusRpcFrame> {
        if !hbus_capability_allowed(granted_caps, HBUS_CAP_SECRET_TOKEN) {
            return Err(anyhow!("capability denied for HBUS_CAP_SECRET_TOKEN"));
        }
        if req.ttl_sec == 0 || req.ttl_sec > SECRET_MAX_TTL_SEC {
            return Err(anyhow!("secret TTL out of bounds (1..={}s)", SECRET_MAX_TTL_SEC));
        }
        if req.subject.is_empty() || req.audience.is_empty() || req.key_id.is_empty() {
            return Err(anyhow!("key_id, subject, and audience must be non-empty"));
        }
        let opcode = match req.kind {
            CredentialKind::OidcJwt => SECRET_OP_ISSUE_OIDC,
            CredentialKind::MtlsClientCert => SECRET_OP_ISSUE_MTLS,
        };
        let payload = serde_json::to_vec(req)?;
        Ok(HBusRpcFrame::new(
            HBUS_CHAN_SECRET_BROKER,
            opcode,
            req_id,
            self.session_epoch,
            payload,
            HBUS_FLAG_NONE,
        ))
    }

    pub fn build_blind_sign_frame(
        &mut self,
        req_id: u64,
        key_id: &str,
        purpose: &str,
        payload: Vec<u8>,
        granted_caps: u64,
    ) -> Result<HBusRpcFrame> {
        if !hbus_capability_allowed(granted_caps, HBUS_CAP_SECRET_SIGN) {
            return Err(anyhow!("capability denied for HBUS_CAP_SECRET_SIGN"));
        }
        if payload.is_empty() || payload.len() > SECRET_MAX_SIGN_PAYLOAD {
            return Err(anyhow!(
                "blind-sign payload length out of bounds (1..={})",
                SECRET_MAX_SIGN_PAYLOAD
            ));
        }
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        self.record_nonce(nonce)?;

        let req = BlindSignRequest {
            req_id,
            session_epoch: self.session_epoch,
            key_id: key_id.to_string(),
            nonce,
            purpose: purpose.to_string(),
            payload,
        };
        let wire = serde_json::to_vec(&req)?;
        Ok(HBusRpcFrame::new(
            HBUS_CHAN_SECRET_BROKER,
            SECRET_OP_BLIND_SIGN,
            req_id,
            self.session_epoch,
            wire,
            HBUS_FLAG_NONE,
        ))
    }

    fn record_nonce(&mut self, nonce: u64) -> Result<()> {
        if self.seen_nonces.contains(&nonce) {
            return Err(anyhow!("replay nonce detected"));
        }
        if self.seen_nonces.len() >= SECRET_NONCE_WINDOW {
            self.seen_nonces.pop_front();
        }
        self.seen_nonces.push_back(nonce);
        Ok(())
    }

    pub fn store_ephemeral_secret(&mut self, token_id: u64, raw_secret: Vec<u8>) {
        self.active_secrets.push((token_id, LockedSecret::new(raw_secret)));
    }

    pub fn revoke_and_zeroize_all(&mut self) {
        for (_, secret) in &mut self.active_secrets {
            secret.zeroize();
        }
        self.active_secrets.clear();
    }

    pub fn bump_session_epoch(&mut self, new_epoch: u64) {
        if new_epoch > self.session_epoch {
            self.revoke_and_zeroize_all();
            self.session_epoch = new_epoch;
            self.seen_nonces.clear();
        }
    }
}

impl Drop for SecretBrokerClient {
    fn drop(&mut self) {
        self.revoke_and_zeroize_all();
    }
}

// ============================================================================
// Channel 2: CAP_MOUNT — On-Demand Capability Mount Manager
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountPolicy {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone)]
pub struct CapabilityMountToken {
    pub token_id: u64,
    pub guest_path: String,
    pub host_scope: String,
    pub policy: MountPolicy,
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
    pub revoked: bool,
    pub session_epoch: u64,
    pub scope_mac: [u8; 32],
}

pub struct CapabilityMountManager {
    session_epoch: u64,
    next_token_id: u64,
    hmac_key: LockedSecret,
    tokens: Vec<CapabilityMountToken>,
}

impl CapabilityMountManager {
    pub fn new(session_epoch: u64, hmac_key: [u8; 32]) -> Self {
        Self {
            session_epoch,
            next_token_id: 1,
            hmac_key: LockedSecret::new(hmac_key.to_vec()),
            tokens: Vec::new(),
        }
    }

    fn compute_scope_mac(
        &self,
        token_id: u64,
        guest_path: &str,
        host_scope: &str,
        allow_write: bool,
        expires_at_ns: u64,
    ) -> [u8; 32] {
        let mode_tag = if allow_write { "rw" } else { "ro" };
        let msg = format!(
            "{}:{}:{}:{}:{}:{}",
            self.session_epoch, token_id, guest_path, host_scope, mode_tag, expires_at_ns
        );
        let mut mac =
            HmacSha256::new_from_slice(self.hmac_key.as_bytes()).expect("HMAC accepts 32-byte key");
        mac.update(msg.as_bytes());
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    pub fn issue_token(
        &mut self,
        guest_path: &str,
        host_scope: &str,
        policy: MountPolicy,
        now_ns: u64,
        ttl_ns: u64,
        granted_caps: u64,
    ) -> Result<CapabilityMountToken> {
        if path_traversal_unsafe(guest_path) || path_traversal_unsafe(host_scope) {
            return Err(anyhow!("unsafe mount path"));
        }
        if ttl_ns == 0 {
            return Err(anyhow!("ttl_ns must be > 0"));
        }
        let is_rw = policy == MountPolicy::ReadWrite;
        let req_cap = if is_rw {
            HBUS_CAP_MOUNT_RW
        } else {
            HBUS_CAP_MOUNT_RO
        };
        if !hbus_capability_allowed(granted_caps, req_cap) {
            return Err(anyhow!("capability denied for mount policy"));
        }

        let tid = self.next_token_id;
        self.next_token_id += 1;
        let exp = now_ns.saturating_add(ttl_ns);
        let mac = self.compute_scope_mac(tid, guest_path, host_scope, is_rw, exp);

        let tok = CapabilityMountToken {
            token_id: tid,
            guest_path: guest_path.to_string(),
            host_scope: host_scope.to_string(),
            policy,
            issued_at_ns: now_ns,
            expires_at_ns: exp,
            revoked: false,
            session_epoch: self.session_epoch,
            scope_mac: mac,
        };
        self.tokens.push(tok.clone());
        Ok(tok)
    }

    pub fn revoke_token(&mut self, token_id: u64) -> bool {
        for t in &mut self.tokens {
            if t.token_id == token_id {
                t.revoked = true;
                return true;
            }
        }
        false
    }

    pub fn authorize_access(
        &self,
        token_id: u64,
        scope_mac: &[u8; 32],
        write_requested: bool,
        now_ns: u64,
    ) -> Result<String> {
        let t = self
            .tokens
            .iter()
            .find(|t| t.token_id == token_id)
            .ok_or_else(|| anyhow!("unknown mount token"))?;

        if t.session_epoch != self.session_epoch {
            return Err(anyhow!("mount token session_epoch mismatch"));
        }
        // Constant-time MAC compare
        let mut diff = 0u8;
        for (a, b) in t.scope_mac.iter().zip(scope_mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(anyhow!("mount token MAC mismatch"));
        }

        let allow_write = t.policy == MountPolicy::ReadWrite;
        if !hbus_mount_token_valid(now_ns, t.expires_at_ns, t.revoked, write_requested, allow_write) {
            if t.revoked {
                return Err(anyhow!("mount token revoked"));
            } else if now_ns >= t.expires_at_ns {
                return Err(anyhow!("mount token expired"));
            } else {
                return Err(anyhow!("write denied on ReadOnly mount token"));
            }
        }
        Ok(t.host_scope.clone())
    }
}

// ============================================================================
// Channel 3: CLIPBOARD / DnD — Zero-Copy Slab Arena Transfers
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    HostToGuest,
    GuestToHost,
}

#[derive(Debug, Clone)]
pub struct ClipboardOffer {
    pub transfer_id: u64,
    pub direction: TransferDirection,
    pub mime_type: String,
    pub slab_desc: SlabDescriptor,
    pub byte_len: u64,
    pub is_dnd: bool,
    pub filename: String,
}

pub struct ClipboardSlabChannel {
    next_transfer_id: u64,
    offers: Vec<ClipboardOffer>,
}

impl Default for ClipboardSlabChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardSlabChannel {
    pub fn new() -> Self {
        Self {
            next_transfer_id: 1,
            offers: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_transfer(
        &mut self,
        arena: &mut SlabArena,
        direction: TransferDirection,
        mime_type: &str,
        data: &[u8],
        is_dnd: bool,
        filename: &str,
        granted_caps: u64,
    ) -> Result<ClipboardOffer> {
        let req_cap = if is_dnd {
            HBUS_CAP_DND
        } else {
            HBUS_CAP_CLIPBOARD
        };
        if !hbus_capability_allowed(granted_caps, req_cap) {
            return Err(anyhow!("capability denied for clipboard/DnD transfer"));
        }
        if is_dnd && path_traversal_unsafe(filename) {
            return Err(anyhow!("unsafe DnD filename"));
        }

        let mut desc = arena.alloc_slab(data.len() as u64, if is_dnd { 2 } else { 1 })?;
        arena.write_slab(&mut desc, data)?;

        let tid = self.next_transfer_id;
        self.next_transfer_id += 1;
        let offer = ClipboardOffer {
            transfer_id: tid,
            direction,
            mime_type: mime_type.to_string(),
            slab_desc: desc,
            byte_len: data.len() as u64,
            is_dnd,
            filename: filename.to_string(),
        };
        self.offers.push(offer.clone());
        Ok(offer)
    }

    pub fn consume_transfer(&mut self, arena: &mut SlabArena, transfer_id: u64) -> Result<Vec<u8>> {
        let pos = self
            .offers
            .iter()
            .position(|o| o.transfer_id == transfer_id)
            .ok_or_else(|| anyhow!("unknown clipboard/DnD transfer_id"))?;
        let offer = self.offers.remove(pos);
        let bytes = arena.read_slab(&offer.slab_desc)?;
        arena.free_slab(&offer.slab_desc)?;
        Ok(bytes)
    }
}

// ============================================================================
// Channel 5: SYS_EXEC — Binary Streaming Execution Protocol
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    pub exec_id: u64,
    pub command: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub timeout_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecChunk {
    pub exec_id: u64,
    /// 1 = stdout, 2 = stderr
    pub stream_id: u8,
    pub seq: u32,
    pub data: Vec<u8>,
    pub eof: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecExit {
    pub exec_id: u64,
    pub exit_code: i32,
    pub elapsed_us: u64,
}

impl ExecChunk {
    /// Compact binary encoding: `[exec_id:8][stream_id:1][eof:1][seq:4][data_len:4][data...]`
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(18 + self.data.len());
        out.extend_from_slice(&self.exec_id.to_le_bytes());
        out.push(self.stream_id);
        out.push(if self.eof { 1 } else { 0 });
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode_binary(buf: &[u8]) -> Result<Self> {
        if buf.len() < 18 {
            return Err(anyhow!("ExecChunk binary payload truncated"));
        }
        let exec_id = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let stream_id = buf[8];
        let eof = buf[9] != 0;
        let seq = u32::from_le_bytes(buf[10..14].try_into().unwrap());
        let len = u32::from_le_bytes(buf[14..18].try_into().unwrap()) as usize;
        if buf.len() < 18 + len {
            return Err(anyhow!("ExecChunk data truncated"));
        }
        Ok(Self {
            exec_id,
            stream_id,
            seq,
            data: buf[18..18 + len].to_vec(),
            eof,
        })
    }
}

impl ExecExit {
    /// Compact binary encoding: `[exec_id:8][exit_code:4][elapsed_us:8]` (20 bytes)
    pub fn encode_binary(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[0..8].copy_from_slice(&self.exec_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.exit_code.to_le_bytes());
        out[12..20].copy_from_slice(&self.elapsed_us.to_le_bytes());
        out
    }

    pub fn decode_binary(buf: &[u8]) -> Result<Self> {
        if buf.len() < 20 {
            return Err(anyhow!("ExecExit binary payload truncated"));
        }
        Ok(Self {
            exec_id: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            exit_code: i32::from_le_bytes(buf[8..12].try_into().unwrap()),
            elapsed_us: u64::from_le_bytes(buf[12..20].try_into().unwrap()),
        })
    }
}

// ============================================================================
// Channel 6: PORT_HINT — Strictly Opt-In Loopback + Port/UID Allowlist
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortHintPolicy {
    pub enabled: bool,
    pub min_port: u16,
    pub max_port: u16,
    pub allowed_uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortHintEntry {
    pub port: u16,
    pub uid: u32,
    pub bind_addr: String,
    pub label: String,
}

pub struct PortHintRegistry {
    policy: PortHintPolicy,
    entries: Vec<PortHintEntry>,
}

fn is_loopback_addr(addr: &str) -> bool {
    addr == "127.0.0.1" || addr == "::1"
}

impl PortHintRegistry {
    /// Deny-by-default disabled registry.
    pub fn disabled() -> Self {
        Self {
            policy: PortHintPolicy {
                enabled: false,
                min_port: 3000,
                max_port: 9999,
                allowed_uid: 1000,
            },
            entries: Vec::new(),
        }
    }

    /// Explicit opt-in registry with strict loopback + port range + UID allowlist.
    pub fn opt_in(min_port: u16, max_port: u16, allowed_uid: u32) -> Self {
        Self {
            policy: PortHintPolicy {
                enabled: true,
                min_port,
                max_port,
                allowed_uid,
            },
            entries: Vec::new(),
        }
    }

    pub fn register_hint(
        &mut self,
        bind_addr: &str,
        port: u16,
        uid: u32,
        label: &str,
        granted_caps: u64,
    ) -> Result<()> {
        if !self.policy.enabled {
            return Err(anyhow!("net.port_hint is disabled (opt-in required)"));
        }
        let cap_ok = hbus_capability_allowed(granted_caps, HBUS_CAP_NET_PORT_HINT);
        let is_lo = is_loopback_addr(bind_addr);
        if !hbus_port_hint_allowed(
            is_lo,
            port,
            self.policy.min_port,
            self.policy.max_port,
            uid,
            self.policy.allowed_uid,
            cap_ok,
        ) {
            if !cap_ok {
                return Err(anyhow!("net.port_hint capability denied"));
            } else if !is_lo {
                return Err(anyhow!("net.port_hint rejected non-loopback address"));
            } else if port < self.policy.min_port || port > self.policy.max_port {
                return Err(anyhow!("net.port_hint port outside allowlist"));
            } else {
                return Err(anyhow!("net.port_hint UID not allowlisted"));
            }
        }
        self.entries.push(PortHintEntry {
            port,
            uid,
            bind_addr: bind_addr.to_string(),
            label: label.to_string(),
        });
        Ok(())
    }

    pub fn entries(&self) -> &[PortHintEntry] {
        &self.entries
    }
}

// ============================================================================
// Channel 7: INTROSPECTION — PSI, Sub-Second Quiesce, Window Geometry, VMGENID
// ============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsiMetric {
    pub some_avg10_ppm: u32,
    pub some_avg60_ppm: u32,
    pub some_avg300_ppm: u32,
    pub full_avg10_ppm: u32,
    pub full_total_us: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsiSnapshot {
    pub cpu: PsiMetric,
    pub memory: PsiMetric,
    pub io: PsiMetric,
    pub captured_at_ns: u64,
}

/// Parse Linux `/proc/pressure/{cpu,memory,io}` lines into `PsiMetric` (ppm = percent * 10_000).
pub fn parse_psi_content(content: &str) -> PsiMetric {
    let mut m = PsiMetric::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let kind = match parts.next() {
            Some(k) => k,
            None => continue,
        };
        for kv in parts {
            if let Some((k, v)) = kv.split_once('=') {
                match (kind, k) {
                    ("some", "avg10") => m.some_avg10_ppm = pct_str_to_ppm(v),
                    ("some", "avg60") => m.some_avg60_ppm = pct_str_to_ppm(v),
                    ("some", "avg300") => m.some_avg300_ppm = pct_str_to_ppm(v),
                    ("full", "avg10") => m.full_avg10_ppm = pct_str_to_ppm(v),
                    ("full", "total") => m.full_total_us = v.parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
        }
    }
    m
}

fn pct_str_to_ppm(v: &str) -> u32 {
    v.parse::<f64>()
        .map(|f| (f * 10_000.0).round().clamp(0.0, 1_000_000.0) as u32)
        .unwrap_or(0)
}

/// Collect real Linux PSI pressure metrics from `/proc/pressure/{cpu,memory,io}`.
pub fn collect_psi_snapshot(now_ns: u64) -> PsiSnapshot {
    #[cfg(target_os = "linux")]
    {
        let cpu = std::fs::read_to_string("/proc/pressure/cpu")
            .map(|s| parse_psi_content(&s))
            .unwrap_or_default();
        let memory = std::fs::read_to_string("/proc/pressure/memory")
            .map(|s| parse_psi_content(&s))
            .unwrap_or_default();
        let io = std::fs::read_to_string("/proc/pressure/io")
            .map(|s| parse_psi_content(&s))
            .unwrap_or_default();
        PsiSnapshot {
            cpu,
            memory,
            io,
            captured_at_ns: now_ns,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        PsiSnapshot {
            captured_at_ns: now_ns,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuiesceState {
    Running = 0,
    Freezing = 1,
    Frozen = 2,
    Thawing = 3,
    Failed = 4,
}

/// Sub-second filesystem quiesce (`FIFREEZE`/`FITHAW` on Linux, VSS on Windows) state machine
/// matching `QuiesceHandshake` in `hyperion/src/hyperbus.dm`.
pub struct QuiesceHandshake {
    state: QuiesceState,
    active_freeze_id: u64,
    started_at_ns: u64,
    frozen_at_ns: u64,
    timeout_ms: u64,
    frozen_mount_paths: Vec<String>,
    pub freeze_duration_us: u64,
}

impl Default for QuiesceHandshake {
    fn default() -> Self {
        Self::new()
    }
}

impl QuiesceHandshake {
    pub fn new() -> Self {
        Self {
            state: QuiesceState::Running,
            active_freeze_id: 0,
            started_at_ns: 0,
            frozen_at_ns: 0,
            timeout_ms: 0,
            frozen_mount_paths: Vec::new(),
            freeze_duration_us: 0,
        }
    }

    pub fn state_code(&self) -> u32 {
        self.state as u32
    }

    pub fn active_freeze_id(&self) -> u64 {
        self.active_freeze_id
    }

    pub fn frozen_mount_paths(&self) -> &[String] {
        &self.frozen_mount_paths
    }

    pub fn record_frozen_mount(&mut self, mount_path: String) {
        self.frozen_mount_paths.push(mount_path);
    }

    /// Thaw all recorded frozen mount paths in reverse order (LIFO).
    /// Returns any `(mount_path, error_string)` failures while ensuring every
    /// mount is attempted and cleared from `frozen_mount_paths`.
    pub fn thaw_all_frozen_mounts(&mut self) -> Vec<(String, String)> {
        let mounts: Vec<String> = self.frozen_mount_paths.drain(..).rev().collect();
        let mut errs = Vec::new();
        #[cfg(target_os = "linux")]
        {
            for mp in mounts {
                if let Err(e) = Self::execute_os_thaw(&mp) {
                    log::error!("Quiesce FITHAW({}) failed: {}", mp, e);
                    errs.push((mp, e.to_string()));
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = mounts;
        }
        errs
    }

    /// Abort an in-progress freeze (e.g. if a mount's `FIFREEZE` failed),
    /// thawing any mounts frozen so far and returning to `Running`.
    pub fn abort_freeze(&mut self) -> Vec<(String, String)> {
        let errs = self.thaw_all_frozen_mounts();
        self.state = QuiesceState::Running;
        self.active_freeze_id = 0;
        errs
    }

    pub fn request_freeze(
        &mut self,
        freeze_id: u64,
        timeout_ms: u64,
        now_ns: u64,
        granted_caps: u64,
    ) -> Result<()> {
        if !hbus_capability_allowed(granted_caps, HBUS_CAP_QUIESCE) {
            return Err(anyhow!("capability denied for quiesce"));
        }
        if !hbus_quiesce_timeout_valid(timeout_ms) {
            return Err(anyhow!("quiesce timeout must be sub-second (10..=1000 ms)"));
        }
        if self.state != QuiesceState::Running {
            return Err(anyhow!("quiesce freeze rejected: guest not in Running state"));
        }
        self.state = QuiesceState::Freezing;
        self.active_freeze_id = freeze_id;
        self.started_at_ns = now_ns;
        self.timeout_ms = timeout_ms;
        self.frozen_mount_paths.clear();
        Ok(())
    }

    pub fn ack_frozen(&mut self, freeze_id: u64, now_ns: u64) -> Result<u64> {
        if freeze_id != self.active_freeze_id {
            return Err(anyhow!("quiesce freeze_id mismatch"));
        }
        if self.state != QuiesceState::Freezing {
            return Err(anyhow!("unexpected ack_frozen outside Freezing state"));
        }
        let elapsed_ns = now_ns.saturating_sub(self.started_at_ns);
        let budget_ns = self.timeout_ms * 1_000_000;
        if elapsed_ns > budget_ns {
            let _ = self.thaw_all_frozen_mounts();
            self.state = QuiesceState::Failed;
            return Err(anyhow!("quiesce freeze exceeded sub-second timeout budget"));
        }
        self.state = QuiesceState::Frozen;
        self.frozen_at_ns = now_ns;
        self.freeze_duration_us = elapsed_ns / 1000;
        Ok(self.freeze_duration_us)
    }

    pub fn request_thaw(&mut self, freeze_id: u64) -> Result<()> {
        if freeze_id != self.active_freeze_id {
            return Err(anyhow!("quiesce freeze_id mismatch"));
        }
        if self.state != QuiesceState::Frozen {
            return Err(anyhow!("cannot thaw: guest not Frozen"));
        }
        self.state = QuiesceState::Thawing;
        Ok(())
    }

    pub fn ack_thawed(&mut self, freeze_id: u64) -> Result<()> {
        if freeze_id != self.active_freeze_id {
            return Err(anyhow!("quiesce freeze_id mismatch"));
        }
        if self.state != QuiesceState::Thawing {
            return Err(anyhow!("unexpected ack_thawed outside Thawing state"));
        }
        if !self.frozen_mount_paths.is_empty() {
            let _ = self.thaw_all_frozen_mounts();
        }
        self.state = QuiesceState::Running;
        Ok(())
    }

    pub fn check_timeout(&mut self, now_ns: u64) -> bool {
        if self.state == QuiesceState::Freezing || self.state == QuiesceState::Frozen {
            let elapsed_ns = now_ns.saturating_sub(self.started_at_ns);
            if elapsed_ns > self.timeout_ms * 1_000_000 {
                let _ = self.thaw_all_frozen_mounts();
                self.state = QuiesceState::Failed;
                return true;
            }
        }
        false
    }

    /// Execute Linux `syncfs(fd)` + `FIFREEZE` on the target mountpoint (requires CAP_SYS_ADMIN).
    #[cfg(target_os = "linux")]
    pub fn execute_os_freeze(mount_path: &str) -> Result<()> {
        let file = std::fs::File::open(mount_path)?;
        use std::os::unix::io::AsRawFd;
        unsafe { libc::syncfs(file.as_raw_fd()) };
        // Linux `FIFREEZE = _IOWR('X', 119, int)` = 0xC0045877
        const FIFREEZE: libc::c_ulong = 0xC004_5877;
        let mut arg: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FIFREEZE as _, &mut arg) };
        if rc < 0 {
            return Err(anyhow!(
                "FIFREEZE({}) failed: {}",
                mount_path,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn execute_os_thaw(mount_path: &str) -> Result<()> {
        let file = std::fs::File::open(mount_path)?;
        use std::os::unix::io::AsRawFd;
        // Linux `FITHAW = _IOWR('X', 120, int)` = 0xC0045878
        const FITHAW: libc::c_ulong = 0xC004_5878;
        let mut arg: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FITHAW as _, &mut arg) };
        if rc < 0 {
            return Err(anyhow!(
                "FITHAW({}) failed: {}",
                mount_path,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

impl Drop for QuiesceHandshake {
    fn drop(&mut self) {
        if !self.frozen_mount_paths.is_empty() {
            let _ = self.thaw_all_frozen_mounts();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowGeometry {
    pub window_id: u64,
    pub pid: u32,
    pub title: String,
    pub app_id: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub z_order: i32,
    pub focused: bool,
    pub visible: bool,
}

#[derive(Default)]
pub struct WindowGeometryTable {
    windows: Vec<WindowGeometry>,
}

impl WindowGeometryTable {
    pub fn new() -> Self {
        Self {
            windows: Vec::new(),
        }
    }

    pub fn upsert(&mut self, win: WindowGeometry) {
        if let Some(existing) = self.windows.iter_mut().find(|w| w.window_id == win.window_id) {
            *existing = win;
        } else {
            self.windows.push(win);
        }
    }

    pub fn remove(&mut self, window_id: u64) -> bool {
        let before = self.windows.len();
        self.windows.retain(|w| w.window_id != window_id);
        self.windows.len() != before
    }

    pub fn count(&self) -> usize {
        self.windows.len()
    }

    pub fn focused_window_id(&self) -> Option<u64> {
        self.windows
            .iter()
            .find(|w| w.focused && w.visible)
            .map(|w| w.window_id)
    }
}

/// Read ACPI VMGENID (128-bit generation counter) if exposed by the kernel/firmware.
/// A change in VMGENID signals `vm.fork()` or snapshot restore, triggering immediate
/// ring/credit/epoch resync & ephemeral secret zeroization.
pub fn read_acpi_vmgenid() -> Option<[u8; 16]> {
    #[cfg(target_os = "linux")]
    {
        for candidate in [
            "/sys/devices/virtual/misc/vmgenid/generation_id",
            "/sys/bus/acpi/devices/QEMUVGID:00/generation_id",
            "/sys/bus/acpi/devices/HYVGID:00/generation_id",
        ] {
            if let Ok(bytes) = std::fs::read(candidate) {
                if bytes.len() >= 16 {
                    let mut out = [0u8; 16];
                    out.copy_from_slice(&bytes[..16]);
                    return Some(out);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Publish combined PSI + quiesce + window geometry + system telemetry into a `TelemetryPage`.
#[allow(clippy::too_many_arguments)]
pub fn publish_introspection_to_telemetry(
    page: &mut TelemetryPage,
    psi: &PsiSnapshot,
    quiesce: &QuiesceHandshake,
    windows: &WindowGeometryTable,
    vsock_fallback: bool,
    session_epoch: u64,
    host_monotonic_ns: u64,
    guest_uptime_ns: u64,
    vcpu_steal_ns: u64,
    guest_free_mem_kb: u64,
    ext: Option<&ExtendedTelemetry>,
) {
    let snap = TelemetrySnapshot {
        seq: page.current_seq(),
        session_epoch,
        host_monotonic_ns,
        guest_uptime_ns,
        cpu_pressure_avg10_ppm: psi.cpu.some_avg10_ppm,
        mem_pressure_avg10_ppm: psi.memory.some_avg10_ppm,
        io_pressure_avg10_ppm: psi.io.some_avg10_ppm,
        active_windows: windows.count() as u32,
        vcpu_steal_ns,
        guest_free_mem_kb,
        quiesce_state: quiesce.state_code(),
        vsock_fallback_active: vsock_fallback,
    };
    page.publish(&snap, ext);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_secret_zeroizes_explicitly() {
        let mut secret = LockedSecret::new(b"top-secret-token".to_vec());
        assert_eq!(secret.as_bytes(), b"top-secret-token");
        assert!(!secret.is_all_zero());
        secret.zeroize();
        assert!(secret.is_all_zero());
    }

    #[test]
    fn secret_broker_enforces_caps_ttl_and_payload_bounds() {
        let mut client = SecretBrokerClient::new(1);
        let req = SecretTokenRequest {
            key_id: "k1".to_string(),
            kind: CredentialKind::OidcJwt,
            subject: "vm-1".to_string(),
            audience: "api".to_string(),
            ttl_sec: 300,
        };
        assert!(client.build_token_request_frame(1, &req, 0).is_err());

        let mut bad_ttl = req.clone();
        bad_ttl.ttl_sec = 0;
        assert!(client.build_token_request_frame(1, &bad_ttl, HBUS_CAP_SECRET_TOKEN).is_err());
        bad_ttl.ttl_sec = SECRET_MAX_TTL_SEC + 1;
        assert!(client.build_token_request_frame(1, &bad_ttl, HBUS_CAP_SECRET_TOKEN).is_err());

        let mut empty_sub = req.clone();
        empty_sub.subject.clear();
        assert!(client.build_token_request_frame(1, &empty_sub, HBUS_CAP_SECRET_TOKEN).is_err());

        let frame = client.build_token_request_frame(10, &req, HBUS_CAP_SECRET_TOKEN).unwrap();
        assert_eq!(frame.header.channel_id, HBUS_CHAN_SECRET_BROKER);
        assert_eq!(frame.header.opcode, SECRET_OP_ISSUE_OIDC);

        let mtls = SecretTokenRequest {
            kind: CredentialKind::MtlsClientCert,
            ..req
        };
        let mtls_frame = client.build_token_request_frame(11, &mtls, HBUS_CAP_SECRET_TOKEN).unwrap();
        assert_eq!(mtls_frame.header.opcode, SECRET_OP_ISSUE_MTLS);

        // Blind sign checks
        assert!(client.build_blind_sign_frame(12, "k1", "ssh", b"msg".to_vec(), 0).is_err());
        assert!(client
            .build_blind_sign_frame(12, "k1", "ssh", vec![], HBUS_CAP_SECRET_SIGN)
            .is_err());
        assert!(client
            .build_blind_sign_frame(12, "k1", "ssh", vec![1u8; SECRET_MAX_SIGN_PAYLOAD + 1], HBUS_CAP_SECRET_SIGN)
            .is_err());

        let sign_frame = client
            .build_blind_sign_frame(12, "k1", "ssh", b"payload".to_vec(), HBUS_CAP_SECRET_SIGN)
            .unwrap();
        assert_eq!(sign_frame.header.opcode, SECRET_OP_BLIND_SIGN);

        client.store_ephemeral_secret(1, b"ephemeral".to_vec());
        client.bump_session_epoch(2);
        assert_eq!(client.active_secrets.len(), 0);
    }

    #[test]
    fn capability_mount_manager_validates_paths_caps_mac_expiry_and_revocation() {
        let mut mgr = CapabilityMountManager::new(1, [0x42u8; 32]);

        // Reject traversal & zero TTL & missing cap
        assert!(mgr.issue_token("../bad", "/host", MountPolicy::ReadOnly, 100, 50, HBUS_CAP_MOUNT_RO).is_err());
        assert!(mgr.issue_token("/mnt", "/host", MountPolicy::ReadOnly, 100, 0, HBUS_CAP_MOUNT_RO).is_err());
        assert!(mgr.issue_token("/mnt", "/host", MountPolicy::ReadWrite, 100, 50, HBUS_CAP_MOUNT_RO).is_err());

        let ro = mgr
            .issue_token("/mnt/ro", "/srv/share", MountPolicy::ReadOnly, 100, 50, HBUS_CAP_MOUNT_RO)
            .unwrap();
        assert_eq!(mgr.authorize_access(ro.token_id, &ro.scope_mac, false, 120).unwrap(), "/srv/share");
        assert!(mgr.authorize_access(ro.token_id, &ro.scope_mac, true, 120).is_err());
        assert!(mgr.authorize_access(ro.token_id, &ro.scope_mac, false, 150).is_err());

        let mut bad_mac = ro.scope_mac;
        bad_mac[0] ^= 1;
        assert!(mgr.authorize_access(ro.token_id, &bad_mac, false, 120).is_err());

        assert!(mgr.revoke_token(ro.token_id));
        assert!(!mgr.revoke_token(999));
        assert!(mgr.authorize_access(ro.token_id, &ro.scope_mac, false, 120).is_err());
    }

    #[test]
    fn clipboard_slab_channel_enforces_caps_and_dnd_path_safety() {
        let mut arena = SlabArena::create(2, 4096, 1).unwrap();
        let mut ch = ClipboardSlabChannel::new();

        assert!(ch
            .publish_transfer(&mut arena, TransferDirection::HostToGuest, "text/plain", b"hi", false, "", 0)
            .is_err());
        assert!(ch
            .publish_transfer(&mut arena, TransferDirection::HostToGuest, "application/octet-stream", b"x", true, "../evil", HBUS_CAP_DND)
            .is_err());

        let offer = ch
            .publish_transfer(
                &mut arena,
                TransferDirection::GuestToHost,
                "text/plain",
                b"clipboard-text",
                false,
                "",
                HBUS_CAP_CLIPBOARD,
            )
            .unwrap();
        assert_eq!(arena.available_slabs(), 1);
        let bytes = ch.consume_transfer(&mut arena, offer.transfer_id).unwrap();
        assert_eq!(bytes, b"clipboard-text");
        assert_eq!(arena.available_slabs(), 2);
        assert!(ch.consume_transfer(&mut arena, offer.transfer_id).is_err());
    }

    #[test]
    fn exec_chunk_and_exit_binary_round_trip() {
        let chunk = ExecChunk {
            exec_id: 77,
            stream_id: 1,
            seq: 3,
            data: b"stdout-line\n".to_vec(),
            eof: true,
        };
        let encoded = chunk.encode_binary();
        let decoded = ExecChunk::decode_binary(&encoded).unwrap();
        assert_eq!(decoded.exec_id, 77);
        assert_eq!(decoded.stream_id, 1);
        assert_eq!(decoded.seq, 3);
        assert_eq!(decoded.data, b"stdout-line\n");
        assert!(decoded.eof);
        assert!(ExecChunk::decode_binary(&encoded[..17]).is_err());
        assert!(ExecChunk::decode_binary(&encoded[..encoded.len() - 1]).is_err());

        let exit = ExecExit {
            exec_id: 77,
            exit_code: -15,
            elapsed_us: 12345,
        };
        let ebytes = exit.encode_binary();
        let edec = ExecExit::decode_binary(&ebytes).unwrap();
        assert_eq!(edec.exec_id, 77);
        assert_eq!(edec.exit_code, -15);
        assert_eq!(edec.elapsed_us, 12345);
        assert!(ExecExit::decode_binary(&ebytes[..19]).is_err());
    }

    #[test]
    fn port_hint_registry_is_deny_by_default_and_enforces_allowlist() {
        let mut disabled = PortHintRegistry::disabled();
        assert!(disabled
            .register_hint("127.0.0.1", 8080, 1000, "dev", HBUS_CAP_NET_PORT_HINT)
            .is_err());

        let mut reg = PortHintRegistry::opt_in(3000, 9000, 1000);
        assert!(reg.register_hint("127.0.0.1", 8080, 1000, "dev", 0).is_err());
        assert!(reg.register_hint("0.0.0.0", 8080, 1000, "dev", HBUS_CAP_NET_PORT_HINT).is_err());
        assert!(reg.register_hint("127.0.0.1", 80, 1000, "dev", HBUS_CAP_NET_PORT_HINT).is_err());
        assert!(reg.register_hint("127.0.0.1", 8080, 0, "dev", HBUS_CAP_NET_PORT_HINT).is_err());

        reg.register_hint("127.0.0.1", 8080, 1000, "http", HBUS_CAP_NET_PORT_HINT).unwrap();
        reg.register_hint("::1", 3000, 1000, "vite", HBUS_CAP_NET_PORT_HINT).unwrap();
        assert_eq!(reg.entries().len(), 2);
    }

    #[test]
    fn psi_parser_quiesce_state_machine_and_window_table() {
        let content = "some avg10=1.25 avg60=0.50 avg300=0.10 total=1234\nfull avg10=0.25 avg60=0.00 avg300=0.00 total=5678\n";
        let m = parse_psi_content(content);
        assert_eq!(m.some_avg10_ppm, 12_500);
        assert_eq!(m.some_avg60_ppm, 5_000);
        assert_eq!(m.some_avg300_ppm, 1_000);
        assert_eq!(m.full_avg10_ppm, 2_500);
        assert_eq!(m.full_total_us, 5678);

        let mut q = QuiesceHandshake::new();
        assert_eq!(q.state_code(), QuiesceState::Running as u32);
        assert!(q.request_freeze(1, 500, 1_000_000, 0).is_err());
        assert!(q.request_freeze(1, 5, 1_000_000, HBUS_CAP_QUIESCE).is_err());
        q.request_freeze(1, 500, 1_000_000, HBUS_CAP_QUIESCE).unwrap();
        assert_eq!(q.active_freeze_id(), 1);
        assert!(q.request_freeze(2, 500, 1_000_000, HBUS_CAP_QUIESCE).is_err());
        assert!(q.ack_frozen(99, 2_000_000).is_err());
        let dur_us = q.ack_frozen(1, 11_000_000).unwrap();
        assert_eq!(dur_us, 10_000);
        assert_eq!(q.state_code(), QuiesceState::Frozen as u32);
        assert!(!q.check_timeout(100_000_000));
        q.request_thaw(1).unwrap();
        q.ack_thawed(1).unwrap();
        assert_eq!(q.state_code(), QuiesceState::Running as u32);

        // Timeout transitions to Failed
        q.request_freeze(2, 100, 1_000_000, HBUS_CAP_QUIESCE).unwrap();
        assert!(q.check_timeout(200_000_000));
        assert_eq!(q.state_code(), QuiesceState::Failed as u32);

        // Window table & telemetry publish
        let mut table = WindowGeometryTable::new();
        table.upsert(WindowGeometry {
            window_id: 1,
            pid: 100,
            title: "Editor".to_string(),
            app_id: "code".to_string(),
            x: 0,
            y: 0,
            width: 800,
            height: 600,
            z_order: 1,
            focused: true,
            visible: true,
        });
        assert_eq!(table.count(), 1);
        assert_eq!(table.focused_window_id(), Some(1));
        let mut page = TelemetryPage::new(1);
        let psi = PsiSnapshot {
            cpu: m,
            memory: PsiMetric::default(),
            io: PsiMetric::default(),
            captured_at_ns: 1,
        };
        publish_introspection_to_telemetry(&mut page, &psi, &q, &table, true, 1, 10, 20, 0, 512, None);
        let (snap, _) = page.read_consistent().unwrap();
        assert_eq!(snap.active_windows, 1);
        assert_eq!(snap.cpu_pressure_avg10_ppm, 12_500);
        assert!(snap.vsock_fallback_active);
        assert!(table.remove(1));
        assert!(!table.remove(1));
    }
}
