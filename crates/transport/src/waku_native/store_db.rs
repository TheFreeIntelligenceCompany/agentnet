//! Pure-Rust SQLite Store v3 archive for [`super::NativeWakuRelay`].
//!
//! Archives non-ephemeral Waku messages indexed by `(pubsub_topic, content_topic,
//! timestamp_ns, message_hash)`, enforces clock-skew and retention limits, and
//! answers `/vac/waku/store-query/3.0.0` requests with cursor pagination.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};

use super::proto::{
    StoreQueryRequest, StoreQueryResponse, WakuMessage, WakuMessageKeyValue,
    MAX_STORE_RESPONSE_BYTES,
};
use crate::waku_common::MAX_HISTORY_PAGE_SIZE;
use crate::{TransportError, MAX_CONTENT_TOPIC_LEN};

const DEFAULT_STORE_PAGE_LIMIT: u64 = 20;
/// Maximum accepted length of `StoreQueryRequest.request_id` (bytes).
const MAX_STORE_REQUEST_ID_BYTES: usize = 256;
/// Leave headroom below [`MAX_STORE_RESPONSE_BYTES`] for the response envelope
/// and continuation cursor so every built page encodes cleanly.
const STORE_PAGE_BYTE_BUDGET: usize = MAX_STORE_RESPONSE_BYTES - (512 * 1024);

pub(crate) fn bounded_request_id(id: &str) -> String {
    if id.len() <= MAX_STORE_REQUEST_ID_BYTES {
        return id.to_owned();
    }
    let mut end = MAX_STORE_REQUEST_ID_BYTES;
    while end > 0 && !id.is_char_boundary(end) {
        end -= 1;
    }
    id[..end].to_owned()
}

type StoreQueryResult = Result<(Vec<WakuMessageKeyValue>, Option<Vec<u8>>), (u32, String)>;

/// Retention and archive limits for [`StoreDb`].
#[derive(Clone, Debug)]
pub struct StoreDbLimits {
    /// Maximum age of archived messages in seconds.
    pub retention_seconds: u64,
    /// Maximum number of archived frames kept.
    pub retention_capacity: usize,
    /// Maximum allowed absolute difference between message timestamp and relay
    /// wall clock in seconds (nwaku default: 20 s).
    pub max_clock_skew_seconds: i64,
}

impl Default for StoreDbLimits {
    fn default() -> Self {
        Self {
            retention_seconds: 604_800, // 7 days
            retention_capacity: 100_000,
            max_clock_skew_seconds: 20,
        }
    }
}

/// O(log T) per-topic row-count index for eviction without table scans.
#[derive(Default)]
struct TopicIndex {
    /// `content_topic -> (row_count, last_insert_seq)`.
    counts: HashMap<String, (usize, u64)>,
    /// Ordered by `(row_count, last_insert_seq, content_topic)`:
    /// - `first()` yields the oldest smallest-count topic (evicted on unique-topic spray)
    /// - `last()` yields the largest-count topic (evicted on single-topic flood)
    by_count: BTreeSet<(usize, u64, String)>,
    next_seq: u64,
}

impl TopicIndex {
    fn len(&self) -> usize {
        self.counts.len()
    }

    fn record_insert(&mut self, topic: &str, added: usize) {
        if added == 0 {
            return;
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        if let Some((old_cnt, old_seq)) = self.counts.get_mut(topic) {
            let prev = (*old_cnt, *old_seq);
            self.by_count.remove(&(prev.0, prev.1, topic.to_owned()));
            let new_cnt = prev.0.saturating_add(added);
            *old_cnt = new_cnt;
            *old_seq = seq;
            self.by_count.insert((new_cnt, seq, topic.to_owned()));
        } else {
            let owned = topic.to_owned();
            self.counts.insert(owned.clone(), (added, seq));
            self.by_count.insert((added, seq, owned));
        }
    }

    fn record_delete(&mut self, topic: &str, removed: usize) {
        if removed == 0 {
            return;
        }
        let Some(&(old_cnt, old_seq)) = self.counts.get(topic) else {
            return;
        };
        self.by_count.remove(&(old_cnt, old_seq, topic.to_owned()));
        let new_cnt = old_cnt.saturating_sub(removed);
        if new_cnt == 0 {
            self.counts.remove(topic);
        } else {
            self.counts.insert(topic.to_owned(), (new_cnt, old_seq));
            self.by_count.insert((new_cnt, old_seq, topic.to_owned()));
        }
    }

    /// Oldest topic with the smallest row count (`O(1)`).
    fn smallest(&self) -> Option<(String, usize)> {
        self.by_count.first().map(|(c, _, t)| (t.clone(), *c))
    }

    /// Largest topic and second-largest row count (`O(log T)`).
    fn largest_and_second(&self) -> (Option<(String, usize)>, usize) {
        let mut rev = self.by_count.iter().rev();
        let largest = rev.next().map(|(c, _, t)| (t.clone(), *c));
        let second = rev.next().map_or(0, |(c, _, _)| *c);
        (largest, second)
    }
}

/// Lightweight snapshot of Store archive size and cumulative evictions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Current number of archived messages.
    pub rows: u64,
    /// Current aggregate byte length of archived `raw_message` blobs.
    pub bytes: u64,
    /// Cumulative messages removed by age pruning or capacity/topic eviction.
    pub evictions: u64,
}

/// SQLite-backed Waku Store v3 archive bound to a single serving pubsub shard.
pub struct StoreDb {
    conn: Connection,
    limits: StoreDbLimits,
    pubsub_topic: String,
    row_count: Cell<usize>,
    total_bytes: Cell<u64>,
    evictions: Cell<u64>,
    topic_index: RefCell<TopicIndex>,
}

impl StoreDb {
    /// Opens an in-memory SQLite Store archive bound to `pubsub_topic`.
    pub fn open_in_memory(
        pubsub_topic: impl Into<String>,
        limits: StoreDbLimits,
    ) -> Result<Self, TransportError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| TransportError::Protocol(format!("opening in-memory store db: {e}")))?;
        Self::init(conn, pubsub_topic.into(), limits)
    }

    /// Opens a persistent SQLite Store archive at `path` bound to `pubsub_topic`.
    /// Refuses to open if the database already contains an archive for a
    /// different cluster/shard.
    pub fn open_file(
        path: &Path,
        pubsub_topic: impl Into<String>,
        limits: StoreDbLimits,
    ) -> Result<Self, TransportError> {
        let conn = Connection::open(path).map_err(|e| {
            TransportError::Protocol(format!("opening store db {}: {e}", path.display()))
        })?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        Self::init(conn, pubsub_topic.into(), limits)
    }

    fn init(
        conn: Connection,
        pubsub_topic: String,
        limits: StoreDbLimits,
    ) -> Result<Self, TransportError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS waku_store_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS waku_messages (
                message_hash  BLOB PRIMARY KEY,
                pubsub_topic  TEXT NOT NULL,
                content_topic TEXT NOT NULL,
                timestamp_ns  INTEGER NOT NULL,
                raw_message   BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_waku_store_lookup
                ON waku_messages (pubsub_topic, timestamp_ns, message_hash);
            CREATE INDEX IF NOT EXISTS idx_waku_store_topic_time
                ON waku_messages (pubsub_topic, content_topic, timestamp_ns, message_hash);
            CREATE INDEX IF NOT EXISTS idx_waku_store_time
                ON waku_messages (timestamp_ns, message_hash);",
        )
        .map_err(|e| TransportError::Protocol(format!("initialising store schema: {e}")))?;

        // Refuse to reuse an archive directory across different clusters/shards.
        let stored_topic: Option<String> = conn
            .query_row(
                "SELECT v FROM waku_store_meta WHERE k = 'pubsub_topic'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| TransportError::Protocol(format!("reading store metadata: {e}")))?;
        match stored_topic {
            Some(ref existing) if existing != &pubsub_topic => {
                return Err(TransportError::Protocol(format!(
                    "store archive belongs to pubsub topic {existing:?}, refusing to reopen for {pubsub_topic:?}"
                )));
            }
            Some(_) => {}
            None => {
                // Adopting a fresh or legacy DB: verify no foreign-shard rows exist.
                let foreign: Option<String> = conn
                    .query_row(
                        "SELECT pubsub_topic FROM waku_messages WHERE pubsub_topic != ?1 LIMIT 1",
                        params![&pubsub_topic],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| {
                        TransportError::Protocol(format!("checking legacy archive: {e}"))
                    })?;
                if let Some(other) = foreign {
                    return Err(TransportError::Protocol(format!(
                        "existing store archive contains rows for {other:?}, refusing to reopen for {pubsub_topic:?}"
                    )));
                }
                conn.execute(
                    "INSERT INTO waku_store_meta (k, v) VALUES ('pubsub_topic', ?1)",
                    params![&pubsub_topic],
                )
                .map_err(|e| TransportError::Protocol(format!("recording store metadata: {e}")))?;
            }
        }

        let (initial_count, initial_bytes, topic_index) = Self::load_topic_index(&conn)?;
        Ok(Self {
            conn,
            limits,
            pubsub_topic,
            row_count: Cell::new(initial_count),
            total_bytes: Cell::new(initial_bytes),
            evictions: Cell::new(0),
            topic_index: RefCell::new(topic_index),
        })
    }

    fn load_topic_index(conn: &Connection) -> Result<(usize, u64, TopicIndex), TransportError> {
        let mut st = conn
            .prepare(
                "SELECT content_topic, COUNT(*), COALESCE(SUM(LENGTH(raw_message)), 0)
                 FROM waku_messages
                 GROUP BY content_topic
                 ORDER BY MAX(timestamp_ns) ASC, content_topic ASC",
            )
            .map_err(|e| TransportError::Protocol(format!("prepare topic counts: {e}")))?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| TransportError::Protocol(format!("query topic counts: {e}")))?;
        let mut idx = TopicIndex::default();
        let mut total = 0usize;
        let mut total_bytes = 0u64;
        for row in rows {
            let (topic, cnt, bytes) =
                row.map_err(|e| TransportError::Protocol(format!("read topic count: {e}")))?;
            let c = usize::try_from(cnt).unwrap_or(0);
            let b = u64::try_from(bytes).unwrap_or(0);
            if c > 0 {
                total = total.saturating_add(c);
                total_bytes = total_bytes.saturating_add(b);
                idx.record_insert(&topic, c);
            }
        }
        Ok((total, total_bytes, idx))
    }

    fn refresh_counts(&self) -> Result<(), TransportError> {
        let (total, bytes, idx) = Self::load_topic_index(&self.conn)?;
        self.row_count.set(total);
        self.total_bytes.set(bytes);
        *self.topic_index.borrow_mut() = idx;
        Ok(())
    }

    /// Lightweight O(1) snapshot of stored rows, raw payload bytes, and cumulative evictions.
    pub fn stats(&self) -> StoreStats {
        StoreStats {
            rows: self.row_count.get() as u64,
            bytes: self.total_bytes.get(),
            evictions: self.evictions.get(),
        }
    }

    /// Archives a validated message unless it is ephemeral, for another shard,
    /// or outside the clock skew window. Returns `true` if a new row was inserted.
    pub fn insert(
        &self,
        pubsub_topic: &str,
        message_hash: &[u8; 32],
        msg: &WakuMessage,
        raw_message: &[u8],
        now_ns: i64,
    ) -> Result<bool, TransportError> {
        if pubsub_topic != self.pubsub_topic {
            return Ok(false);
        }
        if msg.ephemeral == Some(true) {
            return Ok(false);
        }
        let ts = msg.timestamp.unwrap_or(0);
        if ts <= 0 {
            return Ok(false);
        }
        let max_skew_ns = u64::try_from(self.limits.max_clock_skew_seconds.max(0))
            .unwrap_or(0)
            .saturating_mul(1_000_000_000);
        if ts.abs_diff(now_ns) > max_skew_ns {
            return Ok(false);
        }
        let changed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO waku_messages
                 (message_hash, pubsub_topic, content_topic, timestamp_ns, raw_message)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    message_hash.as_slice(),
                    pubsub_topic,
                    &msg.content_topic,
                    ts,
                    raw_message,
                ],
            )
            .map_err(|e| TransportError::Protocol(format!("store insert: {e}")))?;
        if changed > 0 {
            self.row_count
                .set(self.row_count.get().saturating_add(changed));
            self.total_bytes.set(
                self.total_bytes
                    .get()
                    .saturating_add(raw_message.len() as u64),
            );
            self.topic_index
                .borrow_mut()
                .record_insert(&msg.content_topic, changed);
            self.enforce_capacity()?;
        }
        Ok(changed > 0)
    }

    /// Removes messages older than `retention_seconds` and enforces capacity.
    pub fn prune(&self, now_ns: i64) -> Result<usize, TransportError> {
        let retention_ns = i64::try_from(self.limits.retention_seconds)
            .unwrap_or(i64::MAX / 1_000_000_000)
            .saturating_mul(1_000_000_000);
        let cutoff = now_ns.saturating_sub(retention_ns);
        let removed_age = self
            .conn
            .execute(
                "DELETE FROM waku_messages WHERE timestamp_ns < ?1",
                params![cutoff],
            )
            .map_err(|e| TransportError::Protocol(format!("store age prune: {e}")))?;
        if removed_age > 0 {
            self.evictions
                .set(self.evictions.get().saturating_add(removed_age as u64));
            self.refresh_counts()?;
        }
        let removed_cap = self.enforce_capacity()?;
        Ok(removed_age + removed_cap)
    }

    /// Maximum distinct content topics retained concurrently before oldest
    /// singleton topics are evicted. Caps unique-topic spray attacks (where a
    /// peer publishes 1 message per fresh topic) so they cannot invert
    /// largest-topic eviction and shrink legitimate multi-row inbox buckets.
    fn max_distinct_topics(&self) -> usize {
        if self.limits.retention_capacity == 0 {
            return 0;
        }
        (self.limits.retention_capacity / 4)
            .clamp(4, 2048)
            .min(self.limits.retention_capacity)
    }

    /// Enforces `max_distinct_topics` and `retention_capacity` in `O(log T)`
    /// per insert without table-wide `GROUP BY` rescans:
    /// 1. If distinct topics exceed `max_distinct_topics`, evict the oldest
    ///    singleton (1-row) topic so unique-topic spray only evicts itself.
    /// 2. If total rows exceed `retention_capacity`, evict oldest-first from
    ///    whichever `content_topic` currently holds the most rows so flooding
    ///    one bucket or discovery topic cannot wipe quieter inbox buckets.
    fn enforce_capacity(&self) -> Result<usize, TransportError> {
        let mut total_removed = 0usize;

        // 1. Cap distinct topics by evicting oldest singleton topics.
        let max_topics = self.max_distinct_topics();
        while self.topic_index.borrow().len() > max_topics {
            let Some((victim, cnt)) = self.topic_index.borrow().smallest() else {
                break;
            };
            if cnt > 1 {
                // Never wipe a multi-row topic solely for the distinct-topic cap.
                break;
            }
            let mut st = self
                .conn
                .prepare_cached(
                    "DELETE FROM waku_messages WHERE rowid IN (
                        SELECT rowid FROM waku_messages
                        WHERE pubsub_topic = ?1 AND content_topic = ?2
                        ORDER BY timestamp_ns ASC, message_hash ASC
                        LIMIT 1
                     ) RETURNING LENGTH(raw_message)",
                )
                .map_err(|e| TransportError::Protocol(format!("store topic cap prune: {e}")))?;
            let deleted_lens: Vec<u64> = st
                .query_map(params![&self.pubsub_topic, &victim], |r| {
                    Ok(u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0))
                })
                .map_err(|e| TransportError::Protocol(format!("store topic cap prune: {e}")))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TransportError::Protocol(format!("store topic cap prune: {e}")))?;
            let r = deleted_lens.len();
            if r == 0 {
                self.refresh_counts()?;
                break;
            }
            let bytes_removed: u64 = deleted_lens.into_iter().sum();
            self.topic_index.borrow_mut().record_delete(&victim, r);
            self.row_count.set(self.row_count.get().saturating_sub(r));
            self.total_bytes
                .set(self.total_bytes.get().saturating_sub(bytes_removed));
            self.evictions
                .set(self.evictions.get().saturating_add(r as u64));
            total_removed = total_removed.saturating_add(r);
        }

        // 2. Enforce total row capacity via O(log T) largest-topic eviction.
        while self.row_count.get() > self.limits.retention_capacity {
            let excess = self.row_count.get() - self.limits.retention_capacity;
            let (largest, second_count) = self.topic_index.borrow().largest_and_second();
            let (removed, bytes_removed) = if let Some((topic, max_count)) =
                largest.filter(|(_, c)| *c > 1)
            {
                let to_delete = excess.min(max_count.saturating_sub(second_count).max(1));
                let mut st = self
                    .conn
                    .prepare_cached(
                        "DELETE FROM waku_messages WHERE rowid IN (
                            SELECT rowid FROM waku_messages
                            WHERE pubsub_topic = ?1 AND content_topic = ?2
                            ORDER BY timestamp_ns ASC, message_hash ASC
                            LIMIT ?3
                         ) RETURNING LENGTH(raw_message)",
                    )
                    .map_err(|e| TransportError::Protocol(format!("store capacity prune: {e}")))?;
                let deleted_lens: Vec<u64> = st
                    .query_map(
                        params![
                            &self.pubsub_topic,
                            &topic,
                            i64::try_from(to_delete).unwrap_or(i64::MAX),
                        ],
                        |r| Ok(u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0)),
                    )
                    .map_err(|e| TransportError::Protocol(format!("store capacity prune: {e}")))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| TransportError::Protocol(format!("store capacity prune: {e}")))?;
                let r = deleted_lens.len();
                let b: u64 = deleted_lens.into_iter().sum();
                if r > 0 {
                    self.topic_index.borrow_mut().record_delete(&topic, r);
                }
                (r, b)
            } else {
                // Every topic holds at most 1 row: delete oldest rows and
                // decrement exact deleted topics via `RETURNING content_topic, LENGTH(raw_message)`
                // (no table-wide `GROUP BY` rescan).
                let mut st = self
                    .conn
                    .prepare_cached(
                        "DELETE FROM waku_messages WHERE rowid IN (
                            SELECT rowid FROM waku_messages
                            ORDER BY timestamp_ns ASC, message_hash ASC
                            LIMIT ?1
                         ) RETURNING content_topic, LENGTH(raw_message)",
                    )
                    .map_err(|e| TransportError::Protocol(format!("store capacity prune: {e}")))?;
                let deleted_rows: Vec<(String, u64)> = st
                    .query_map(params![i64::try_from(excess).unwrap_or(i64::MAX)], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                        ))
                    })
                    .map_err(|e| TransportError::Protocol(format!("store capacity prune: {e}")))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| TransportError::Protocol(format!("store capacity prune: {e}")))?;
                let r = deleted_rows.len();
                let mut b = 0u64;
                let mut idx = self.topic_index.borrow_mut();
                for (t, len) in &deleted_rows {
                    idx.record_delete(t, 1);
                    b = b.saturating_add(*len);
                }
                (r, b)
            };

            if removed == 0 {
                self.refresh_counts()?;
                break;
            }
            self.row_count
                .set(self.row_count.get().saturating_sub(removed));
            self.total_bytes
                .set(self.total_bytes.get().saturating_sub(bytes_removed));
            self.evictions
                .set(self.evictions.get().saturating_add(removed as u64));
            total_removed = total_removed.saturating_add(removed);
        }
        Ok(total_removed)
    }

    /// Total number of messages currently stored.
    pub fn count(&self) -> Result<usize, TransportError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM waku_messages", [], |r| r.get(0))
            .map_err(|e| TransportError::Protocol(format!("store count: {e}")))?;
        let n = usize::try_from(count).unwrap_or(0);
        self.row_count.set(n);
        Ok(n)
    }

    /// Executes a Waku Store v3 query scoped to this archive's pubsub shard.
    pub fn query(&self, req: &StoreQueryRequest) -> StoreQueryResponse {
        let safe_id = bounded_request_id(&req.request_id);
        match self.query_inner(req) {
            Ok((messages, cursor)) => StoreQueryResponse {
                request_id: safe_id,
                status_code: Some(200),
                status_desc: Some("OK".into()),
                messages,
                pagination_cursor: cursor,
            },
            Err((code, desc)) => StoreQueryResponse {
                request_id: safe_id,
                status_code: Some(code),
                status_desc: Some(desc),
                messages: Vec::new(),
                pagination_cursor: None,
            },
        }
    }

    fn query_inner(&self, req: &StoreQueryRequest) -> StoreQueryResult {
        if req.request_id.len() > MAX_STORE_REQUEST_ID_BYTES {
            return Err((
                400,
                format!("request_id exceeds {MAX_STORE_REQUEST_ID_BYTES} bytes"),
            ));
        }
        if let (Some(start), Some(end)) = (req.time_start, req.time_end) {
            if start > end {
                return Err((400, "time_start must be <= time_end".into()));
            }
        }
        if let Some(ps) = &req.pubsub_topic {
            if ps != &self.pubsub_topic {
                return Ok((Vec::new(), None));
            }
        }
        let limit = req
            .pagination_limit
            .unwrap_or(DEFAULT_STORE_PAGE_LIMIT)
            .clamp(1, u64::from(MAX_HISTORY_PAGE_SIZE)) as usize;

        let cursor_anchor: Option<(i64, Vec<u8>)> = match &req.pagination_cursor {
            Some(c) if !c.is_empty() => {
                if c.len() != 32 {
                    return Err((400, "pagination_cursor must be 32 bytes".into()));
                }
                let found: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT timestamp_ns FROM waku_messages
                         WHERE pubsub_topic = ?1 AND message_hash = ?2",
                        params![&self.pubsub_topic, c.as_slice()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| (500, format!("cursor lookup failed: {e}")))?;
                match found {
                    Some(ts) => Some((ts, c.clone())),
                    // Return an explicit error when the anchor row was evicted so
                    // clients do not mistake a missing anchor for end-of-window.
                    None => return Err((400, "pagination cursor not found".into())),
                }
            }
            _ => None,
        };

        let mut sql = if req.include_data {
            String::from(
                "SELECT message_hash, pubsub_topic, raw_message FROM waku_messages WHERE pubsub_topic = ?",
            )
        } else {
            String::from(
                "SELECT message_hash, pubsub_topic FROM waku_messages WHERE pubsub_topic = ?",
            )
        };
        let mut binds: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Text(self.pubsub_topic.clone())];

        if !req.content_topics.is_empty() {
            if req.content_topics.len() > 64 {
                return Err((400, "too many content_topics (max 64)".into()));
            }
            if req
                .content_topics
                .iter()
                .any(|ct| ct.len() > MAX_CONTENT_TOPIC_LEN)
            {
                return Err((
                    400,
                    format!("content_topic exceeds {MAX_CONTENT_TOPIC_LEN} bytes"),
                ));
            }
            sql.push_str(" AND content_topic IN (");
            for (i, ct) in req.content_topics.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push('?');
                binds.push(rusqlite::types::Value::Text(ct.clone()));
            }
            sql.push(')');
        }
        if let Some(start) = req.time_start {
            sql.push_str(" AND timestamp_ns >= ?");
            binds.push(rusqlite::types::Value::Integer(start));
        }
        if let Some(end) = req.time_end {
            sql.push_str(" AND timestamp_ns <= ?");
            binds.push(rusqlite::types::Value::Integer(end));
        }
        if !req.message_hashes.is_empty() {
            if req.message_hashes.len() > 100 {
                return Err((400, "too many message_hashes (max 100)".into()));
            }
            sql.push_str(" AND message_hash IN (");
            for (i, mh) in req.message_hashes.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push('?');
                binds.push(rusqlite::types::Value::Blob(mh.clone()));
            }
            sql.push(')');
        }
        if let Some((cts, chash)) = cursor_anchor {
            if req.pagination_forward {
                sql.push_str(" AND (timestamp_ns > ? OR (timestamp_ns = ? AND message_hash > ?))");
            } else {
                sql.push_str(" AND (timestamp_ns < ? OR (timestamp_ns = ? AND message_hash < ?))");
            }
            binds.push(rusqlite::types::Value::Integer(cts));
            binds.push(rusqlite::types::Value::Integer(cts));
            binds.push(rusqlite::types::Value::Blob(chash));
        }
        if req.pagination_forward {
            sql.push_str(" ORDER BY timestamp_ns ASC, message_hash ASC LIMIT ?");
        } else {
            sql.push_str(" ORDER BY timestamp_ns DESC, message_hash DESC LIMIT ?");
        }
        binds.push(rusqlite::types::Value::Integer((limit + 1) as i64));

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| (500, format!("store prepare: {e}")))?;

        let mut out: Vec<WakuMessageKeyValue> = Vec::new();
        let mut bytes_used: usize = 0;
        let mut has_more = false;

        if req.include_data {
            let mut rows = stmt
                .query(rusqlite::params_from_iter(binds))
                .map_err(|e| (500, format!("store query: {e}")))?;
            while let Some(row) = rows.next().map_err(|e| (500, format!("store row: {e}")))? {
                if out.len() >= limit {
                    has_more = true;
                    break;
                }
                let hash: Vec<u8> = row.get(0).map_err(|e| (500, format!("store hash: {e}")))?;
                let pubsub: String = row
                    .get(1)
                    .map_err(|e| (500, format!("store pubsub: {e}")))?;
                let raw: Vec<u8> = row.get(2).map_err(|e| (500, format!("store raw: {e}")))?;
                let kv = WakuMessageKeyValue {
                    message_hash: hash,
                    message: WakuMessage::decode(raw.as_slice()).ok(),
                    pubsub_topic: Some(pubsub),
                };
                let entry_bytes = kv.encoded_len().saturating_add(16);
                if !out.is_empty()
                    && bytes_used.saturating_add(entry_bytes) > STORE_PAGE_BYTE_BUDGET
                {
                    has_more = true;
                    break;
                }
                bytes_used = bytes_used.saturating_add(entry_bytes);
                out.push(kv);
            }
        } else {
            let mut rows = stmt
                .query(rusqlite::params_from_iter(binds))
                .map_err(|e| (500, format!("store query: {e}")))?;
            while let Some(row) = rows.next().map_err(|e| (500, format!("store row: {e}")))? {
                if out.len() >= limit {
                    has_more = true;
                    break;
                }
                let hash: Vec<u8> = row.get(0).map_err(|e| (500, format!("store hash: {e}")))?;
                let pubsub: String = row
                    .get(1)
                    .map_err(|e| (500, format!("store pubsub: {e}")))?;
                out.push(WakuMessageKeyValue {
                    message_hash: hash,
                    message: None,
                    pubsub_topic: Some(pubsub),
                });
            }
        }

        // Compute the cursor from the last SQL row in traversal order BEFORE
        // reversing backward pages into chronological order (matches nwaku).
        let next_cursor = if has_more {
            out.last().map(|kv| kv.message_hash.clone())
        } else {
            None
        };
        if !req.pagination_forward {
            out.reverse();
        }
        Ok((out, next_cursor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waku_common::waku_message_hash;

    fn make_msg(
        topic: &str,
        body: &[u8],
        ts: i64,
        ephemeral: bool,
    ) -> ([u8; 32], WakuMessage, Vec<u8>) {
        let msg = WakuMessage {
            payload: body.to_vec(),
            content_topic: topic.into(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: if ephemeral { Some(true) } else { None },
        };
        let raw = msg.encode_to_vec();
        let hash = waku_message_hash("/waku/2/rs/66/0", &msg.payload, &msg.content_topic, &[], ts);
        (hash, msg, raw)
    }

    #[test]
    fn insert_paginate_and_prune() {
        let limits = StoreDbLimits {
            retention_seconds: 100,
            retention_capacity: 50,
            max_clock_skew_seconds: 20,
        };
        let db = StoreDb::open_in_memory("/waku/2/rs/66/0", limits).unwrap();
        let base = 1_700_000_000_000_000_000i64;

        // Ephemeral and skewed messages are silently skipped.
        let (h_eph, m_eph, r_eph) = make_msg("/a/1/x/proto", b"eph", base, true);
        assert!(!db
            .insert("/waku/2/rs/66/0", &h_eph, &m_eph, &r_eph, base)
            .unwrap());
        let (h_skew, m_skew, r_skew) =
            make_msg("/a/1/x/proto", b"skew", base + 25_000_000_000, false);
        assert!(!db
            .insert("/waku/2/rs/66/0", &h_skew, &m_skew, &r_skew, base)
            .unwrap());

        for i in 0..5i64 {
            let ts = base + i * 1_000_000_000;
            let (h, m, r) = make_msg("/a/1/x/proto", format!("m{i}").as_bytes(), ts, false);
            assert!(db.insert("/waku/2/rs/66/0", &h, &m, &r, ts).unwrap());
        }
        assert_eq!(db.count().unwrap(), 5);

        // Forward pagination, 2 per page.
        let mut cursor = None;
        let mut seen = Vec::new();
        loop {
            let resp = db.query(&StoreQueryRequest {
                request_id: "r1".into(),
                include_data: true,
                pubsub_topic: Some("/waku/2/rs/66/0".into()),
                content_topics: vec!["/a/1/x/proto".into()],
                time_start: Some(base),
                time_end: Some(base + 10_000_000_000),
                message_hashes: vec![],
                pagination_cursor: cursor.clone(),
                pagination_forward: true,
                pagination_limit: Some(2),
            });
            assert_eq!(resp.status_code, Some(200));
            for kv in &resp.messages {
                seen.push(String::from_utf8(kv.message.as_ref().unwrap().payload.clone()).unwrap());
            }
            if resp.pagination_cursor.is_none() {
                break;
            }
            cursor = resp.pagination_cursor;
        }
        assert_eq!(seen, vec!["m0", "m1", "m2", "m3", "m4"]);

        // Age prune removes old records.
        let pruned = db.prune(base + 103_000_000_000).unwrap();
        assert_eq!(pruned, 3);
        assert_eq!(db.count().unwrap(), 2);

        // Evicted cursor anchor returns explicit 400 error instead of empty 200.
        let (h0, _, _) = make_msg("/a/1/x/proto", b"m0", base, false);
        let missing = db.query(&StoreQueryRequest {
            request_id: "r-missing".into(),
            include_data: true,
            pubsub_topic: Some("/waku/2/rs/66/0".into()),
            content_topics: vec!["/a/1/x/proto".into()],
            time_start: None,
            time_end: None,
            message_hashes: vec![],
            pagination_cursor: Some(h0.to_vec()),
            pagination_forward: true,
            pagination_limit: Some(2),
        });
        assert_eq!(missing.status_code, Some(400));
    }

    #[test]
    fn backward_pagination_returns_chronological_pages_and_shard_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("store.sqlite3");
        let limits = StoreDbLimits::default();
        let db = StoreDb::open_file(&path, "/waku/2/rs/66/0", limits.clone()).unwrap();
        let base = 1_700_000_000_000_000_000i64;
        // Include two messages with identical timestamps to verify tie-breaking.
        let timestamps = [base, base + 1, base + 1, base + 2, base + 3];
        for (i, ts) in timestamps.iter().enumerate() {
            let (h, m, r) = make_msg("/a/1/b/proto", format!("b{i}").as_bytes(), *ts, false);
            assert!(db.insert("/waku/2/rs/66/0", &h, &m, &r, *ts).unwrap());
        }

        // Backward page 1 (newest 2): returned in ascending chronological order.
        let p1 = db.query(&StoreQueryRequest {
            request_id: "b1".into(),
            include_data: true,
            pubsub_topic: None,
            content_topics: vec!["/a/1/b/proto".into()],
            time_start: None,
            time_end: None,
            message_hashes: vec![],
            pagination_cursor: None,
            pagination_forward: false,
            pagination_limit: Some(2),
        });
        assert_eq!(p1.status_code, Some(200));
        assert_eq!(p1.messages.len(), 2);
        let p1_bodies: Vec<String> = p1
            .messages
            .iter()
            .map(|kv| String::from_utf8(kv.message.as_ref().unwrap().payload.clone()).unwrap())
            .collect();
        assert_eq!(p1_bodies, vec!["b3", "b4"]);
        assert!(p1.pagination_cursor.is_some());

        // Backward page 2 using cursor returns next older 2 in chronological order.
        let p2 = db.query(&StoreQueryRequest {
            request_id: "b2".into(),
            include_data: true,
            pubsub_topic: None,
            content_topics: vec!["/a/1/b/proto".into()],
            time_start: None,
            time_end: None,
            message_hashes: vec![],
            pagination_cursor: p1.pagination_cursor.clone(),
            pagination_forward: false,
            pagination_limit: Some(2),
        });
        assert_eq!(p2.status_code, Some(200));
        assert_eq!(p2.messages.len(), 2);
        assert!(p2.pagination_cursor.is_some());
        drop(db);

        // Reopening the same DB for a different cluster/shard fails closed.
        let err = StoreDb::open_file(&path, "/waku/2/rs/67/0", limits)
            .err()
            .expect("must refuse reopening archive for different shard");
        assert!(err.to_string().contains("/waku/2/rs/66/0"), "{err}");
    }
}
