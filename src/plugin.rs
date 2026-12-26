use proxy_wasm::traits::*;
use proxy_wasm::types::*;

use serde::Deserialize;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;
use std::time::UNIX_EPOCH;

use crate::config::{Config, LAPIConfig};
use crate::http::{encode_range, host_key, split_expiry, with_expiry};
use crate::http::{CrowdSecHttpContext, RangeCache};
use crate::http::{IP_DECISION_PREFIX, LIST_RANGES_V4_KEY, LIST_RANGES_V6_KEY};
use crate::http::{RANGES_V4_KEY, RANGES_V6_KEY};
use crate::http::{RANGE_V4_RECORD, RANGE_V6_RECORD};

#[derive(Deserialize)]
struct DecisionsResponse {
    #[serde(default)]
    new: Option<Vec<Addition>>,
    #[serde(default)]
    deleted: Option<Vec<Removal>>,
}

#[derive(Deserialize)]
struct Decision {
    origin: Option<String>,
    #[serde(rename = "type")]
    decision_type: String,
    scope: String,
    value: String,
    scenario: String,
    // Every decision carries its own lifetime ("3h59m57s", negative once elapsed).
    // Honouring it is what keeps a missed `deleted` notification from banning an
    // address permanently.
    #[serde(default)]
    duration: String,
}

enum Target {
    Host(String),
    Range(RangeTable, Vec<u8>),
    // A subnet under the Ip scope that did not come from a blocklist
    ScopeMismatch,
    Invalid,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RangeTable {
    V4,
    V6,
    ListV4,
    ListV6,
}

impl Decision {
    fn is_ban(&self) -> bool {
        self.decision_type.eq_ignore_ascii_case("ban")
    }

    fn target(&self) -> Target {
        let ip_scope = self.scope.eq_ignore_ascii_case("ip");
        if !ip_scope && !self.scope.eq_ignore_ascii_case("range") {
            return Target::Unsupported;
        }
        if ip_scope {
            if let Some(key) = host_key(&self.value) {
                return Target::Host(key);
            }
        }
        let Some((is_v6, cidr)) = encode_range(&self.value) else {
            return Target::Invalid;
        };
        // Only blocklists are known to ship whole networks under the Ip scope. Widening
        // any other Ip ban could block far more clients than its author meant to
        if ip_scope && self.origin.as_deref() != Some("lists") {
            return Target::ScopeMismatch;
        }
        let table = match (ip_scope, is_v6) {
            (false, false) => RangeTable::V4,
            (false, true) => RangeTable::V6,
            (true, false) => RangeTable::ListV4,
            (true, true) => RangeTable::ListV6,
        };
        Target::Range(table, cidr)
    }
}

// Serde converts each element before reading the next one. Stage only the
// fields used by the writer and never mutate shared data during deserialization
#[derive(Deserialize)]
#[serde(from = "Decision")]
enum Addition {
    // A ttl of None stands for DEFAULT_DECISION_TTL_MS
    IP {
        key: String,
        reason: String,
        ttl_ms: Option<u64>,
    },
    Range {
        table: RangeTable,
        cidr: Vec<u8>,
        ttl_ms: Option<u64>,
    },
    Expired,
    Invalid,
    ScopeMismatch,
    Unsupported,
}

impl From<Decision> for Addition {
    fn from(d: Decision) -> Self {
        // Only bans are enforceable here. A captcha has no challenge flow
        if !d.is_ban() {
            log::info!(
                "Ignoring unsupported decision type {} for {}",
                d.decision_type,
                d.value
            );
            return Self::Unsupported;
        }
        let ttl_ms = match parse_go_duration_ms(&d.duration) {
            Some(ms) if ms <= 0 => {
                log::debug!("Decision for {} has already elapsed, skipping", d.value);
                return Self::Expired;
            }
            Some(ms) => Some(ms as u64),
            None => {
                log::warn!(
                    "Decision for {} has an unparseable duration {:?}, using default TTL",
                    d.value,
                    d.duration
                );
                None
            }
        };
        match d.target() {
            Target::Host(key) => Self::IP {
                key,
                reason: format!("{}_{}", d.decision_type, d.scenario),
                ttl_ms,
            },
            Target::Range(table, cidr) => Self::Range {
                table,
                cidr,
                ttl_ms,
            },
            Target::ScopeMismatch => Self::ScopeMismatch,
            Target::Invalid => {
                log::warn!("Skipping unparseable IP or range decision: {}", d.value);
                Self::Invalid
            }
            Target::Unsupported => {
                log::info!(
                    "Ignoring decision with unsupported scope {} for {}",
                    d.scope,
                    d.value
                );
                Self::Unsupported
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(from = "Decision")]
enum Removal {
    IP(String),
    Range(RangeTable, Vec<u8>),
    Invalid,
    Unsupported,
}

impl From<Decision> for Removal {
    fn from(d: Decision) -> Self {
        // Only bans are stored, and LAPI tracks each type separately: the end of a
        // captcha must not lift a ban that is still active on the same address
        if !d.is_ban() {
            return Self::Unsupported;
        }
        match d.target() {
            Target::Host(key) => Self::IP(key),
            Target::Range(table, cidr) => Self::Range(table, cidr),
            Target::Invalid => Self::Invalid,
            Target::ScopeMismatch | Target::Unsupported => Self::Unsupported,
        }
    }
}

/// Hard cap on the LAPI decisions-stream response body read per sync tick.
/// Bounds memory against a slow/compromised/misrouted LAPI claiming a huge
/// body_size, while staying well above realistic blocklist sizes.
const MAX_LAPI_RESPONSE_BODY_SIZE: usize = 32 * 1024 * 1024;

/// Highest accepted lapi.max_range_decisions. There is no unlimited setting: without a
/// bound, one oversized blocklist would slow down every request on every worker.
const MAX_RANGE_DECISIONS_CEILING: u32 = 65_536;

/// Shared-data record of how complete the stored decisions are, see `Snapshot`.
///
/// It lives in shared data rather than a struct field because every worker thread runs
/// its own WASM VM with its own copy of those fields: a per-instance flag means each VM
/// independently believes it is the first and pulls the entire decision set, so an
/// 8-worker proxy does eight full syncs on every start. Only set once the sync actually
/// succeeds, so a failed pull is retried instead of leaving the bouncer empty.
///
/// The `_2` suffix makes an upgraded filter pull once more, to pick up list subnets that
/// older versions ignored. Bans already in shared data stay enforced in the meantime.
const STARTUP_DONE_KEY: &str = "crowdsec_startup_done_2";

const SNAPSHOT_COMPLETE: &[u8] = &[1];

/// Time between full pulls while recovery keeps failing. A list that no longer fits
/// lapi.max_body_size_kb would otherwise be requested on every tick, and new bans would
/// stop arriving altogether.
const RECOVERY_RETRY_MS: u64 = 600_000;

/// LAPI sends each change once and moves on as soon as the response is sent, even when it
/// never arrives or cannot be used. Any failed update can therefore hide bans for good,
/// and only a full pull brings them back.
#[derive(Debug, PartialEq)]
enum Snapshot {
    /// No full pull has succeeded yet, so each sync must be one
    Missing,
    Complete,
    /// An update may have been lost. Holds the time from which to try a full pull
    Incomplete(u64),
}

impl Snapshot {
    fn parse(value: Option<&[u8]>) -> Self {
        match value {
            None | Some([]) => Self::Missing,
            Some(value) => parse_lock_timestamp(value).map_or(Self::Complete, Self::Incomplete),
        }
    }
}

/// Applied when a decision's duration is missing or unparseable. Dropping the decision
/// would fail open, and treating it as permanent is the bug this replaces, so bound it.
const DEFAULT_DECISION_TTL_MS: u64 = 3_600_000;

fn lapi_request_headers(config: &LAPIConfig, startup: bool) -> Vec<(&str, &str)> {
    let path = if startup {
        "/v1/decisions/stream?startup=true"
    } else {
        "/v1/decisions/stream"
    };

    vec![
        (":method", "GET"),
        (":path", path),
        (":authority", config.host.as_str()),
        ("X-Api-Key", config.key.as_str()),
        (
            "user-agent",
            concat!("crowdsec-wasm-bouncer/v", env!("CARGO_PKG_VERSION")),
        ),
    ]
}

/// Parse a Go duration into milliseconds, as sent in a decision's `duration` field
/// ("3h59m57s", "29m57s", "1m30.5s", or negative like "-52m11s" once elapsed).
fn parse_go_duration_ms(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let (negative, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    if body.is_empty() {
        return None;
    }
    if body == "0" {
        return Some(0);
    }

    let bytes = body.as_bytes();
    let mut total_ms = 0f64;
    let mut i = 0;
    while i < bytes.len() {
        let number_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == number_start {
            return None;
        }
        let amount: f64 = body[number_start..i].parse().ok()?;

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        total_ms += match &body[unit_start..i] {
            "ns" => amount / 1_000_000.0,
            "us" | "\u{b5}s" | "\u{3bc}s" => amount / 1_000.0,
            "ms" => amount,
            "s" => amount * 1_000.0,
            "m" => amount * 60_000.0,
            "h" => amount * 3_600_000.0,
            _ => return None,
        };
    }

    let total = total_ms as i64;
    Some(if negative { -total } else { total })
}

/// How long a held sync lock may go unreleased before another worker steals it.
/// The lock is released in on_http_call_response, so it only outlives its holder when
/// that callback never arrives (VM recycled, worker torn down mid-flight). Without a
/// steal path the lock would persist in shared data forever and decision syncing would
/// stop permanently: bans go stale and `deleted` entries are never removed. Twice the
/// 60s LAPI dispatch timeout, so a genuinely in-flight sync is never interrupted.
const SYNC_LOCK_STALE_MS: u64 = 120_000;

/// Read the epoch-millis timestamp out of a sync lock value. Returns None for anything
/// that is not one (including the old fixed `b"locked"` value), which is treated as
/// stale so an upgrade cannot inherit a permanently wedged lock.
fn parse_lock_timestamp(data: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = data.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

const SYNC_LOCK_KEY: &str = "crowdsec_sync_lock";
const LAST_SUCCESS_KEY: &str = "crowdsec_lapi_last_success_ms";

#[derive(Default)]
struct Counts {
    ip4: usize,
    ip6: usize,
    range4: usize,
    range6: usize,
}

impl Counts {
    fn count_host(&mut self, key: &str) {
        if key[IP_DECISION_PREFIX.len()..].contains(':') {
            self.ip6 += 1;
        } else {
            self.ip4 += 1;
        }
    }

    fn count_range(&mut self, table: RangeTable) {
        match table {
            RangeTable::V4 | RangeTable::ListV4 => self.range4 += 1,
            RangeTable::V6 | RangeTable::ListV6 => self.range6 += 1,
        }
    }
}

#[derive(Default)]
struct SyncStats {
    bytes: usize,
    status: u32,
    new: Counts,
    deleted: Counts,
    applied: usize,
    expired: usize,
    invalid: usize,
    default_ttl: usize,
    unsupported: usize,
    capped: usize,
    write_errors: usize,
    cas_conflicts: usize,
}

impl SyncStats {
    fn partial(&self) -> bool {
        self.invalid + self.capped + self.write_errors + self.cas_conflicts > 0
    }

    fn expiry(&mut self, ttl_ms: Option<u64>, now: u64) -> u64 {
        if ttl_ms.is_none() {
            self.default_ttl += 1;
        }
        now.saturating_add(ttl_ms.unwrap_or(DEFAULT_DECISION_TTL_MS))
    }

    fn record_write(&mut self, result: Result<(), Status>) -> bool {
        match result {
            Ok(()) => return true,
            Err(Status::CasMismatch) => self.cas_conflicts += 1,
            Err(_) => self.write_errors += 1,
        }
        false
    }
}

pub struct CrowdSecPlugin {
    pending_since: u64,
    config: Option<Config>,
    /// Whether the sync currently in flight from this VM is the startup pull
    pending_startup: bool,
    /// Whether success of the sync in flight leaves no earlier update missing
    pending_complete: bool,
    ranges: Rc<RefCell<RangeCache>>,
}

struct RangeUpdate {
    blob: Vec<u8>,
    dropped: usize,
    accepted: usize,
    // New ranges left out because the table was full
    capped: usize,
}

// Keep the original order in the vector. The indexes borrow normalized CIDRs
// from the input buffers, so refreshing a lifetime never changes the key
fn merge_range_records(
    existing: &[u8],
    record_size: usize,
    add: &[Vec<u8>],
    remove: &[Vec<u8>],
    now: u64,
    limit: usize,
) -> RangeUpdate {
    let removals: HashSet<_> = remove.iter().map(Vec::as_slice).collect();
    let mut records = Vec::with_capacity(existing.len() / record_size);
    for record in existing.chunks_exact(record_size) {
        if let Some((expiry, cidr)) = split_expiry(record) {
            if expiry > now && !removals.contains(cidr) {
                records.push(record);
            }
        }
    }
    drop(removals);
    let dropped = existing.len() / record_size - records.len();
    let mut accepted = 0;
    let mut capped = 0;
    if !add.is_empty() {
        let mut positions = HashMap::with_capacity((records.len() + add.len()).min(limit));
        for (index, record) in records.iter().enumerate() {
            if let Some((_, cidr)) = split_expiry(record) {
                positions.entry(cidr).or_insert(index);
            }
        }
        for record in add {
            let Some((_, cidr)) = split_expiry(record) else {
                continue;
            };
            if let Some(&position) = positions.get(cidr) {
                records[position] = record.as_slice();
            } else if records.len() >= limit {
                // Keep going: a later entry may refresh a ban that is already stored
                capped += 1;
                continue;
            } else {
                positions.insert(cidr, records.len());
                records.push(record.as_slice());
            }
            accepted += 1;
        }
    }
    RangeUpdate {
        blob: records.concat(),
        dropped,
        accepted,
        capped,
    }
}

impl CrowdSecPlugin {
    pub fn new() -> Self {
        Self {
            config: None,
            pending_startup: false,
            pending_complete: false,
            pending_since: 0,
            ranges: Rc::default(),
        }
    }

    fn response_limit(&self) -> usize {
        self.config
            .as_ref()
            .map(|c| (c.crowdsec.lapi.max_body_size_kb as usize).saturating_mul(1024))
            .unwrap_or(MAX_LAPI_RESPONSE_BODY_SIZE)
    }

    fn report_sync(&self, mut stats: SyncStats, failure: Option<&str>) {
        let now = self
            .get_current_time()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let (previous, cas) = self.get_shared_data(LAST_SUCCESS_KEY);
        let mut last = previous
            .as_deref()
            .and_then(parse_lock_timestamp)
            .unwrap_or(0);
        if failure.is_none() && !stats.partial() && now > last {
            if stats.record_write(self.set_shared_data(
                LAST_SUCCESS_KEY,
                Some(&now.to_be_bytes()),
                cas,
            )) {
                last = now;
            } else {
                last = self
                    .get_shared_data(LAST_SUCCESS_KEY)
                    .0
                    .as_deref()
                    .and_then(parse_lock_timestamp)
                    .unwrap_or(last);
            }
        }
        let (outcome, level) = if failure.is_some() {
            ("failed", log::Level::Error)
        } else if stats.partial() {
            ("partial", log::Level::Warn)
        } else {
            ("success", log::Level::Info)
        };
        let mode = if self.pending_startup {
            "full"
        } else {
            "incremental"
        };
        log::log!(level,
            "LAPI sync mode={} outcome={} error={} status={} bytes={} limit_bytes={} duration_ms={} \
             new_ip4={} new_ip6={} new_range4={} new_range6={} \
             deleted_ip4={} deleted_ip6={} deleted_range4={} deleted_range6={} \
             applied={} expired={} invalid={} default_ttl={} unsupported={} capped={} \
             write_errors={} cas_conflicts={} last_success_ms={}",
            mode, outcome, failure.unwrap_or("none"), stats.status, stats.bytes, self.response_limit(),
            now.saturating_sub(self.pending_since),
            stats.new.ip4, stats.new.ip6, stats.new.range4, stats.new.range6,
            stats.deleted.ip4, stats.deleted.ip6, stats.deleted.range4, stats.deleted.range6,
            stats.applied, stats.expired, stats.invalid, stats.default_ttl, stats.unsupported,
            stats.capped, stats.write_errors, stats.cas_conflicts, last
        );
    }

    // Shared data has no "create if absent": a write to a missing key always succeeds, so
    // several workers could take the first lock at once. Creating the key while loading,
    // before any tick, gives every later attempt a version to compare against
    fn create_sync_lock(&self) {
        if self.get_shared_data(SYNC_LOCK_KEY).0.is_none() {
            let _ = self.set_shared_data(SYNC_LOCK_KEY, Some(&[]), None);
        }
    }

    fn sync_decisions(&mut self) {
        let config = match &self.config {
            Some(c) => c,
            None => return,
        };

        if !config.crowdsec.lapi.enabled {
            return;
        }

        // Use SharedData CAS to prevent multiple threads syncing simultaneously
        // Try to acquire lock atomically
        let (lock_data, cas) = self.get_shared_data(SYNC_LOCK_KEY);
        let now = self
            .get_current_time()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Some(data) = lock_data {
            if !data.is_empty() {
                match parse_lock_timestamp(&data) {
                    Some(held_since) if now.saturating_sub(held_since) < SYNC_LOCK_STALE_MS => {
                        log::debug!("Sync already in progress, skipping");
                        return;
                    }
                    Some(held_since) => log::warn!(
                        "Sync lock held for {}ms with no release, stealing it",
                        now.saturating_sub(held_since)
                    ),
                    None => log::warn!("Sync lock value is not a timestamp, stealing it"),
                }
            }
        }

        // Try to set lock with CAS - only one thread will succeed. The CAS also settles
        // the race when several workers spot the same stale lock at once.
        if self
            .set_shared_data(SYNC_LOCK_KEY, Some(&now.to_be_bytes()), cas)
            .is_err()
        {
            log::debug!("Failed to acquire sync lock, another thread won");
            return;
        }

        // Decided here, under the lock, from shared state rather than a per-VM field, so
        // only one worker's VM performs the full pull
        let snapshot = Snapshot::parse(self.get_shared_data(STARTUP_DONE_KEY).0.as_deref());
        // Recorded before the call: if this worker never handles the response, the next one
        // to sync still knows that an update may be lost
        let (startup, retry_at) = match snapshot {
            Snapshot::Missing => (true, None),
            Snapshot::Complete => (false, Some(now)),
            Snapshot::Incomplete(retry_at) if now >= retry_at => {
                log::warn!("An earlier LAPI update may be lost, requesting all decisions again");
                (true, Some(now.saturating_add(RECOVERY_RETRY_MS)))
            }
            Snapshot::Incomplete(_) => (false, None),
        };
        if let Some(retry_at) = retry_at {
            let _ = self.set_shared_data(STARTUP_DONE_KEY, Some(&retry_at.to_be_bytes()), None);
        }
        self.pending_startup = startup;
        self.pending_complete = startup || snapshot == Snapshot::Complete;
        self.pending_since = now;

        log::info!("Lock acquired, starting sync (startup={})", startup);

        let headers = lapi_request_headers(&config.crowdsec.lapi, startup);

        match self.dispatch_http_call(
            &config.crowdsec.lapi.cluster,
            headers,
            None,
            vec![],
            Duration::from_secs(60),
        ) {
            Ok(_) => {}
            Err(e) => {
                log::error!("failed to dispatch LAPI call: {:?}", e);
                // Release lock on error
                let mut stats = SyncStats::default();
                stats.record_write(self.set_shared_data(SYNC_LOCK_KEY, None, None));
                self.report_sync(stats, Some("dispatch"));
            }
        }
    }

    // Store the decisions of a completed LAPI call, or return why nothing was applied
    fn apply_response(&self, body_size: usize, stats: &mut SyncStats) -> Option<&'static str> {
        let status = self
            .get_http_call_response_header(":status")
            .unwrap_or_else(|| "503".to_string())
            .parse::<u32>()
            .unwrap_or(503);

        stats.status = status;
        if status != 200 {
            log::error!(
                "LAPI decision endpoint returned unexpected status: {}",
                status
            );
            return Some("http");
        }

        let max_body = self.response_limit();
        if body_size > max_body {
            // The startup flag is only set on success, so this is retried on the next
            // tick rather than leaving the bouncer permanently without decisions
            log::error!(
                "LAPI decisions response body too large ({} bytes, max {}); no decisions \
                 applied and IP blocking is inactive until this succeeds. Raise \
                 lapi.max_body_size_kb if the VM has headroom, or reduce the blocklist",
                body_size,
                max_body
            );
            return Some("oversize");
        }

        let body = if body_size > 0 {
            self.get_http_call_response_body(0, body_size)
        } else {
            None
        };

        let body = match body {
            Some(b) => b,
            None => {
                log::error!("failed to get LAPI decisions response body");
                return Some("body");
            }
        };

        let resp: DecisionsResponse = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                log::error!("failed to parse LAPI decisions response: {:?}", e);
                return Some("json");
            }
        };

        drop(body);
        let new = resp.new.unwrap_or_default();
        let deleted = resp.deleted.unwrap_or_default();
        let new_count = new.len();
        let deleted_count = deleted.len();

        let now = self
            .get_current_time()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        // Indexed by RangeTable
        let mut range_add: [Vec<Vec<u8>>; 4] = Default::default();
        let mut range_remove: [Vec<Vec<u8>>; 4] = Default::default();
        let mut mismatched = 0;

        // Deletions go first so that a replacement in the same update survives
        for decision in deleted {
            match decision {
                Removal::IP(key) => {
                    stats.deleted.count_host(&key);
                    stats.record_write(self.set_shared_data(&key, None, None));
                }
                Removal::Range(table, cidr) => {
                    stats.deleted.count_range(table);
                    range_remove[table as usize].push(cidr);
                }
                Removal::Invalid => stats.invalid += 1,
                Removal::Unsupported => stats.unsupported += 1,
            }
        }
        for decision in new {
            match decision {
                Addition::IP {
                    key,
                    reason,
                    ttl_ms,
                } => {
                    let value = with_expiry(stats.expiry(ttl_ms, now), reason.as_bytes());
                    stats.new.count_host(&key);
                    if stats.record_write(self.set_shared_data(&key, Some(&value), None)) {
                        stats.applied += 1;
                    }
                }
                Addition::Range {
                    table,
                    cidr,
                    ttl_ms,
                } => {
                    let record = with_expiry(stats.expiry(ttl_ms, now), &cidr);
                    stats.new.count_range(table);
                    range_add[table as usize].push(record);
                }
                Addition::Expired => stats.expired += 1,
                Addition::Invalid => stats.invalid += 1,
                Addition::ScopeMismatch => mismatched += 1,
                Addition::Unsupported => stats.unsupported += 1,
            }
        }
        stats.unsupported += mismatched;
        if mismatched > 0 {
            log::warn!(
                "Skipped {} subnet decisions with scope Ip that are not from a blocklist, use scope Range",
                mismatched
            );
        }

        for (table, key, record_size) in [
            (RangeTable::V4, RANGES_V4_KEY, RANGE_V4_RECORD),
            (RangeTable::V6, RANGES_V6_KEY, RANGE_V6_RECORD),
            (RangeTable::ListV4, LIST_RANGES_V4_KEY, RANGE_V4_RECORD),
            (RangeTable::ListV6, LIST_RANGES_V6_KEY, RANGE_V6_RECORD),
        ] {
            let (add, remove) = (&range_add[table as usize], &range_remove[table as usize]);
            self.update_range_blob(key, record_size, add, remove, now, stats);
        }

        // Invalid or capped entries would come back the same in a full pull, but a failed
        // write is worth another try
        if self.pending_complete
            && stats.write_errors + stats.cas_conflicts == 0
            && stats.record_write(self.set_shared_data(
                STARTUP_DONE_KEY,
                Some(SNAPSHOT_COMPLETE),
                None,
            ))
            && self.pending_startup
        {
            log::info!("Startup decision pull complete; other workers will sync incrementally");
        }

        log::info!(
            "Synced decisions: +{} new ({} applied), -{} deleted",
            new_count,
            stats.applied,
            deleted_count
        );
        None
    }

    // An empty delta must leave both the blob and its CAS untouched
    fn update_range_blob(
        &self,
        key: &str,
        record_size: usize,
        add: &[Vec<u8>],
        remove: &[Vec<u8>],
        now: u64,
        stats: &mut SyncStats,
    ) {
        if add.is_empty() && remove.is_empty() {
            return;
        }
        let limit = self
            .config
            .as_ref()
            .map(|c| c.crowdsec.lapi.max_range_decisions as usize)
            .unwrap_or_default();
        let (existing, cas) = self.get_shared_data(key);
        let RangeUpdate {
            blob,
            dropped,
            accepted,
            capped,
        } = merge_range_records(
            existing.as_deref().unwrap_or_default(),
            record_size,
            add,
            remove,
            now,
            limit,
        );
        stats.capped += capped;
        if capped > 0 {
            log::error!(
                "Range decision cap ({}) reached for {}, {} ranges are not enforced. Raise lapi.max_range_decisions (at most {}) or reduce the blocklist",
                limit,
                key,
                capped,
                MAX_RANGE_DECISIONS_CEILING
            );
        }
        let count = blob.len() / record_size;
        if !stats.record_write(self.set_shared_data(key, Some(&blob), cas)) {
            log::error!("Failed to update range blob {} (CAS conflict)", key);
        } else {
            stats.applied += accepted;
            log::info!(
                "Range blob {} now holds {} entries ({} expired or removed)",
                key,
                count,
                dropped
            );
        }
    }
}

impl Context for CrowdSecPlugin {
    fn on_http_call_response(
        &mut self,
        _token_id: u32,
        _num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        let mut stats = SyncStats {
            bytes: body_size,
            ..SyncStats::default()
        };
        let failure = self.apply_response(body_size, &mut stats);

        // Always release the sync lock, but only once the decisions are stored. Another
        // worker syncing in between could overwrite them or repeat the startup pull
        let release_result = self.set_shared_data(SYNC_LOCK_KEY, None, None);
        if stats.record_write(release_result) {
            log::info!("Released sync lock");
        } else {
            log::error!("Failed to release sync lock: {:?}", release_result);
        }

        self.report_sync(stats, failure);
        if failure.is_none() {
            self.pending_startup = false;
        }
    }
}

impl RootContext for CrowdSecPlugin {
    fn on_configure(&mut self, _configuration_size: usize) -> bool {
        match self.get_plugin_configuration() {
            Some(config_bytes) => {
                match serde_json::from_slice::<Config>(&config_bytes) {
                    Ok(mut config) => {
                        config.apply_environment(|name| std::env::var(name).ok());

                        // Drop unusable trusted_ips entries rather than carrying them
                        // into the trust check: an empty or unparseable entry can match
                        // an odd source address and hand X-Forwarded-For control to an
                        // untrusted peer. Dropping one only means XFF stops being
                        // honoured for that proxy, which fails closed.
                        config.crowdsec.trusted_ips.retain(|entry| {
                            let valid = encode_range(entry).is_some();
                            if !valid {
                                log::error!("Ignoring invalid trusted_ips entry: {:?}", entry);
                            }
                            valid
                        });

                        // Refuse to load on a configuration that cannot work. Left to run,
                        // an enabled feature with no cluster or key fails every dispatch,
                        // which means either a total outage (fail_open: false) or a
                        // silently disabled WAF (fail_open: true) - both discovered in
                        // production rather than at deploy time.
                        if config.crowdsec.lapi.enabled {
                            if config.crowdsec.lapi.cluster.is_empty() {
                                log::error!("lapi.enabled is true but lapi.cluster is empty");
                                return false;
                            }
                            if config.crowdsec.lapi.key.is_empty() {
                                log::error!(
                                    "lapi.enabled is true but no API key was given in config or CROWDSEC_LAPI_KEY"
                                );
                                return false;
                            }
                            if config.crowdsec.lapi.sync_freq == 0 {
                                // set_tick_period(0) disables the tick outright, so the
                                // plugin would load, log success and never sync a decision
                                log::error!("lapi.sync_freq must be greater than 0");
                                return false;
                            }
                            if !(1..=MAX_RANGE_DECISIONS_CEILING)
                                .contains(&config.crowdsec.lapi.max_range_decisions)
                            {
                                log::error!(
                                    "lapi.max_range_decisions must be between 1 and {}",
                                    MAX_RANGE_DECISIONS_CEILING
                                );
                                return false;
                            }
                        }
                        if config.crowdsec.appsec.enabled {
                            if config.crowdsec.appsec.cluster.is_empty() {
                                log::error!("appsec.enabled is true but appsec.cluster is empty");
                                return false;
                            }
                            if config.crowdsec.appsec.key.is_empty() {
                                log::error!(
                                    "appsec.enabled is true but no API key was given in config or CROWDSEC_APPSEC_KEY"
                                );
                                return false;
                            }
                            if config.crowdsec.appsec.forward_body
                                && config.crowdsec.appsec.max_body_size_kb == 0
                            {
                                // Would dispatch immediately with an empty body, i.e.
                                // forward_body silently does nothing
                                log::error!(
                                    "appsec.forward_body is true but appsec.max_body_size_kb is 0"
                                );
                                return false;
                            }
                        }

                        log::warn!(
                            "CrowdSec Plugin loading:\n\
                            \tLAPI cluster: {}\n\
                            \tLAPI enabled: {}\n\
                            \tLAPI sync_freq: {}\n\
                            \tAppSec cluster: {}\n\
                            \tAppsec enabled: {}\n\
                            \tAppsec FailOpen: {}\n\
                            \tAppsec ForwardBody: {}\n\
                            \tAppsec MaxBodySizeKB: {}\n\
                            \tTrustedIPs: {}\n",
                            config.crowdsec.lapi.cluster,
                            config.crowdsec.lapi.enabled,
                            config.crowdsec.lapi.sync_freq,
                            config.crowdsec.appsec.cluster,
                            config.crowdsec.appsec.enabled,
                            config.crowdsec.appsec.fail_open,
                            config.crowdsec.appsec.forward_body,
                            config.crowdsec.appsec.max_body_size_kb,
                            config.crowdsec.trusted_ips.join(", "),
                        );

                        // Schedule periodic sync
                        let sync_millis = (config.crowdsec.lapi.sync_freq as u64) * 1000;
                        self.create_sync_lock();
                        self.set_tick_period(Duration::from_millis(sync_millis));

                        self.config = Some(config);
                        true
                    }
                    Err(e) => {
                        log::error!("failed to parse config: {:?}", e);
                        false
                    }
                }
            }
            None => {
                log::error!("failed to get config");
                false
            }
        }
    }

    fn on_tick(&mut self) {
        self.sync_decisions();
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(CrowdSecHttpContext::new(
            self.config.as_ref()?.clone(),
            Rc::clone(&self.ranges),
        )))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    const LIMIT: usize = 4096;

    fn range_record(width: usize, id: usize, expiry: u64) -> Vec<u8> {
        let text = if width == RANGE_V4_RECORD {
            format!("10.{}.{}.1/24", id / 256, id % 256)
        } else {
            format!("2001:db8:{id:x}::1/48")
        };
        with_expiry(expiry, &encode_range(&text).unwrap().1)
    }

    // Retain the pre-index algorithm as an independent oracle for behavior and timing
    fn linear_merge(
        existing: &[u8],
        width: usize,
        add: &[Vec<u8>],
        remove: &[Vec<u8>],
        now: u64,
        limit: usize,
    ) -> RangeUpdate {
        let mut records: Vec<_> = existing.chunks_exact(width).collect();
        let before = records.len();
        records.retain(|record| {
            let (expires, cidr) = split_expiry(record).unwrap();
            expires > now && !remove.iter().any(|key| key == cidr)
        });
        let dropped = before - records.len();
        let mut accepted = 0;
        let mut capped = 0;
        for record in add {
            let Some((_, key)) = split_expiry(record) else {
                continue;
            };
            if let Some(pos) = records
                .iter()
                .position(|row| split_expiry(row).unwrap().1 == key)
            {
                records[pos] = record;
            } else if records.len() >= limit {
                capped += 1;
                continue;
            } else {
                records.push(record);
            }
            accepted += 1;
        }
        RangeUpdate {
            blob: records.concat(),
            dropped,
            accepted,
            capped,
        }
    }

    #[test]
    fn indexed_merge_preserves_order_expiry_and_normalized_identity() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            let row = |id, expiry| range_record(width, id, expiry);
            let mut existing = [row(0, 10), row(1, 11), row(2, 20), row(3, 30)].concat();
            existing.push(0);
            let alias = if width == RANGE_V4_RECORD {
                "10.0.1.254/24"
            } else {
                "2001:db8:1::ff/48"
            };
            let remove = vec![encode_range(alias).unwrap().1];
            let add = vec![row(1, 50), row(2, 60), row(4, 70), row(2, 80), vec![0]];
            let update = merge_range_records(&existing, width, &add, &remove, 10, LIMIT);
            assert_eq!(
                update.blob,
                [row(2, 80), row(3, 30), row(1, 50), row(4, 70)].concat()
            );
            assert_eq!(update.dropped, 2);
            assert_eq!((update.accepted, update.capped), (4, 0));
            for adds in [&add[..], &[]] {
                for deletes in [&remove[..], &[]] {
                    let expected = linear_merge(&existing, width, adds, deletes, 10, LIMIT);
                    let actual = merge_range_records(&existing, width, adds, deletes, 10, LIMIT);
                    assert_eq!(actual.blob, expected.blob);
                    assert_eq!(actual.dropped, expected.dropped);
                    assert_eq!(actual.accepted, expected.accepted);
                    assert_eq!(actual.capped, expected.capped);
                }
            }
        }
    }

    #[test]
    fn a_custom_limit_applies_without_evicting_live_bans() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            let rows: Vec<_> = (0..LIMIT + 1).map(|i| range_record(width, i, 20)).collect();
            let update = merge_range_records(&[], width, &rows, &[], 10, LIMIT + 1);
            assert_eq!((update.accepted, update.capped), (LIMIT + 1, 0));
            assert_eq!(update.blob, rows.concat());

            let stored = rows[..3].concat();
            let update = merge_range_records(&stored, width, &rows[3..4], &[], 10, 1);
            assert_eq!((update.accepted, update.capped), (0, 1));
            assert_eq!(update.blob, stored);
        }
    }

    #[test]
    fn refresh_after_an_overflow_is_kept() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            let mut rows: Vec<_> = (0..LIMIT).map(|i| range_record(width, i, 20)).collect();
            let existing = rows.concat();
            let add = [
                range_record(width, 0, 30),
                range_record(width, LIMIT, 40),
                range_record(width, 1, 50),
            ];
            rows[0] = add[0].clone();
            rows[1] = add[2].clone();
            let update = merge_range_records(&existing, width, &add, &[], 10, LIMIT);
            assert_eq!((update.accepted, update.capped), (2, 1));
            assert_eq!(update.blob, rows.concat());
            let remove = [split_expiry(&rows[2]).unwrap().1.to_vec()];
            let update = merge_range_records(&existing, width, &add, &remove, 10, LIMIT);
            rows.remove(2);
            rows.push(add[1].clone());
            assert_eq!((update.accepted, update.capped), (3, 0));
            assert_eq!(update.blob, rows.concat());
        }
    }

    #[test]
    #[ignore = "run with cargo test --release bench_range_merge -- --ignored --nocapture"]
    fn bench_range_merge() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            for n in [16, 256, 1024, 4096] {
                let rows: Vec<_> = (0..n).map(|i| range_record(width, i, 20)).collect();
                let blob = rows.concat();
                let refresh: Vec<_> = (0..n).rev().map(|i| range_record(width, i, 40)).collect();
                let remove: Vec<_> = rows
                    .iter()
                    .map(|r| split_expiry(r).unwrap().1.to_vec())
                    .collect();
                for (name, old, add, del) in [
                    ("insert", &[][..], &rows[..], &[][..]),
                    ("refresh", &blob[..], &refresh[..], &[][..]),
                    ("remove", &blob[..], &[][..], &remove[..]),
                    ("mixed", &blob[..], &refresh[..], &remove[..n / 2]),
                ] {
                    let original = linear_merge(old, width, add, del, 10, LIMIT);
                    let indexed = merge_range_records(old, width, add, del, 10, LIMIT);
                    assert_eq!(original.blob, indexed.blob);
                    assert_eq!(original.dropped, indexed.dropped);
                    assert_eq!(original.capped, indexed.capped);
                    let mut times = Vec::new();
                    for merge in [linear_merge, merge_range_records] {
                        let mut samples = [0; 7];
                        let repeats = 4096 / n;
                        for sample in &mut samples {
                            let start = Instant::now();
                            for _ in 0..repeats {
                                black_box(merge(black_box(old), width, add, del, 10, LIMIT));
                            }
                            *sample = start.elapsed().as_nanos() / repeats as u128;
                        }
                        samples.sort_unstable();
                        times.push(samples[3]);
                    }
                    println!("merge {width} {n} {name} {} {} ns", times[0], times[1]);
                }
            }
        }
    }

    #[test]
    fn test_lapi_request_authority() {
        let mut config: LAPIConfig =
            serde_json::from_slice(br#"{"cluster":"lapi","key":"test-key"}"#).unwrap();
        for host in ["", "lapi.example.com", "lapi.example.com:8443"] {
            config.host = host.to_string();
            for startup in [true, false] {
                let headers = lapi_request_headers(&config, startup);
                assert!(headers.contains(&(":authority", host)));
                assert!(headers.contains(&("X-Api-Key", "test-key")));
                assert!(headers.contains(&(
                    ":path",
                    if startup {
                        "/v1/decisions/stream?startup=true"
                    } else {
                        "/v1/decisions/stream"
                    }
                )));
            }
        }
    }

    #[test]
    fn stage_mixed_decisions_without_losing_order_or_ttl() {
        let response = serde_json::from_slice::<DecisionsResponse>(
            br#"{
            "deleted":[
                {"type":"Ban","scope":"ip","value":"1.2.3.4","scenario":""},
                {"type":"ban","scope":"Range","value":"10.0.0.1/8","scenario":""},
                {"type":"captcha","scope":"ip","value":"1.2.3.4","scenario":""}
            ],
            "new":[
                {"type":"Ban","scope":"Ip","value":"1.2.3.4","scenario":"a\u002fb","duration":"2s"},
                {"type":"ban","scope":"range","value":"2001:db8::1/32","scenario":""},
                {"type":"ban","scope":"Ip","value":"1.2.3.4","scenario":"","duration":"0"},
                {"type":"captcha","scope":"Ip","value":"1.2.3.4","scenario":""}
            ]
        }"#,
        )
        .unwrap();
        let new = response.new.unwrap();
        assert!(
            matches!(&new[0], Addition::IP { key, reason, ttl_ms:Some(2000) }
            if key == "ip2:1.2.3.4" && reason == "Ban_a/b")
        );
        assert!(
            matches!(&new[1], Addition::Range {table:RangeTable::V6, cidr, ttl_ms:None}
            if *cidr == encode_range("2001:db8::/32").unwrap().1)
        );
        assert!(matches!(
            new[2..],
            [Addition::Expired, Addition::Unsupported]
        ));
        let deleted = response.deleted.unwrap();
        assert!(matches!(&deleted[0], Removal::IP(key) if key == "ip2:1.2.3.4"));
        assert!(matches!(&deleted[1], Removal::Range(RangeTable::V4, cidr)
            if *cidr == encode_range("10.0.0.0/8").unwrap().1));
        assert!(matches!(deleted[2], Removal::Unsupported));
    }

    #[test]
    fn stage_requires_a_complete_response() {
        let empty = serde_json::from_slice::<DecisionsResponse>(br#"{"new":null}"#).unwrap();
        assert!(empty.new.is_none() && empty.deleted.is_none());
        for body in [
            br#"{"new":[{"type":"ban","scope":"Ip","value":"1.2.3.4","scenario":"x"}],"deleted":["#
                .as_slice(),
            br#"{"deleted":[{"type":"ban","scope":"Ip","value":"1.2.3.4"}]}"#,
            br#"{"new":[]} trailing"#,
        ] {
            assert!(serde_json::from_slice::<DecisionsResponse>(body).is_err());
        }
    }

    #[test]
    fn snapshot_state_round_trips() {
        for (value, expected) in [
            (None, Snapshot::Missing),
            (Some(&[][..]), Snapshot::Missing),
            (Some(SNAPSHOT_COMPLETE), Snapshot::Complete),
            (Some(&42u64.to_be_bytes()[..]), Snapshot::Incomplete(42)),
        ] {
            assert_eq!(Snapshot::parse(value), expected);
        }
    }

    #[test]
    fn count_each_family_and_scope() {
        let mut counts = Counts::default();
        for value in ["192.0.2.1", "192.0.2.1/32", "2001:db8::1"] {
            counts.count_host(&host_key(value).unwrap());
        }
        for table in [RangeTable::V4, RangeTable::ListV6, RangeTable::V6] {
            counts.count_range(table);
        }
        assert_eq!((counts.ip4, counts.ip6), (2, 1));
        assert_eq!((counts.range4, counts.range6), (1, 2));
    }

    #[test]
    fn partial_sync_excludes_expected_skips_but_includes_write_failures() {
        let mut stats = SyncStats {
            unsupported: 1,
            expired: 1,
            default_ttl: 1,
            ..SyncStats::default()
        };
        assert!(stats.record_write(Ok(())));
        assert!(!stats.partial());
        assert!(!stats.record_write(Err(Status::CasMismatch)));
        assert!(stats.partial());
        assert!(!stats.record_write(Err(Status::InternalFailure)));
        assert_eq!((stats.cas_conflicts, stats.write_errors), (1, 1));
        assert!(SyncStats {
            invalid: 1,
            ..SyncStats::default()
        }
        .partial());
        assert!(SyncStats {
            capped: 1,
            ..SyncStats::default()
        }
        .partial());
    }

    #[test]
    fn test_parse_go_duration_typical_lapi_values() {
        assert_eq!(parse_go_duration_ms("3h59m57s"), Some(14_397_000));
        assert_eq!(parse_go_duration_ms("29m57s"), Some(1_797_000));
        assert_eq!(parse_go_duration_ms("4h"), Some(14_400_000));
        assert_eq!(parse_go_duration_ms("30m"), Some(1_800_000));
        assert_eq!(parse_go_duration_ms("90s"), Some(90_000));
    }

    #[test]
    fn test_parse_go_duration_negative_means_elapsed() {
        // LAPI reports already-expired decisions with a negative duration
        assert_eq!(parse_go_duration_ms("-52m11s"), Some(-3_131_000));
        assert!(parse_go_duration_ms("-1s").unwrap() < 0);
    }

    #[test]
    fn test_parse_go_duration_fractional_and_small_units() {
        assert_eq!(parse_go_duration_ms("1m30.5s"), Some(90_500));
        assert_eq!(parse_go_duration_ms("1.5s"), Some(1_500));
        assert_eq!(parse_go_duration_ms("250ms"), Some(250));
        assert_eq!(parse_go_duration_ms("3h59m58.123456789s"), Some(14_398_123));
        assert_eq!(parse_go_duration_ms("500us"), Some(0));
        assert_eq!(parse_go_duration_ms("500\u{b5}s"), Some(0));
        assert_eq!(parse_go_duration_ms("1000000ns"), Some(1));
    }

    #[test]
    fn test_parse_go_duration_zero() {
        assert_eq!(parse_go_duration_ms("0"), Some(0));
        assert_eq!(parse_go_duration_ms("0s"), Some(0));
    }

    #[test]
    fn test_parse_go_duration_rejects_garbage() {
        // Unparseable durations fall back to a bounded default rather than being
        // treated as permanent, so they must be reported as None not silently zero
        assert!(parse_go_duration_ms("").is_none());
        assert!(parse_go_duration_ms("forever").is_none());
        assert!(parse_go_duration_ms("12").is_none());
        assert!(parse_go_duration_ms("3d").is_none());
        assert!(parse_go_duration_ms("h").is_none());
    }

    #[test]
    fn only_blocklists_can_supply_subnets_under_ip() {
        let decision = |scope: &str, value: &str, origin: Option<&str>| Decision {
            origin: origin.map(str::to_string),
            decision_type: "ban".to_string(),
            scope: scope.to_string(),
            value: value.to_string(),
            scenario: String::new(),
            duration: String::new(),
        };
        for (value, listed, explicit) in [
            ("192.0.2.9/24", RangeTable::ListV4, RangeTable::V4),
            ("2001:db8::1/32", RangeTable::ListV6, RangeTable::V6),
        ] {
            let cidr = encode_range(value).unwrap().1;
            assert!(matches!(
                decision("Ip", value, Some("lists")).target(),
                Target::Range(table, key) if table == listed && key == cidr
            ));
            assert!(matches!(
                decision("Range", value, Some("lists")).target(),
                Target::Range(table, key) if table == explicit && key == cidr
            ));
            for origin in [None, Some("CAPI"), Some("cscli")] {
                assert!(matches!(
                    decision("Ip", value, origin).target(),
                    Target::ScopeMismatch
                ));
            }
        }
        for value in ["192.0.2.9/33", "192.0.2.9/", "::/129", "bad/24", "bad"] {
            assert!(matches!(
                decision("Ip", value, Some("lists")).target(),
                Target::Invalid
            ));
        }
    }
}
