//! `impl AgentApi for Node` and the inherent administration methods.

use std::collections::BTreeSet;

use async_trait::async_trait;
use rusqlite::{params, OptionalExtension, Row};
use tokio::sync::broadcast;

use crate::api::{
    encode_task_result_body, is_valid_room_id, parse_task_result_body, room_conversation_id,
    AcknowledgeResponse, AddContactRequest, AdvertInfo, AdvertiseRequest, AgentApi, ApiError,
    ApiResult, ChangeHint, ContactInfo, ConversationEntry, ConversationPage, CreateRoomRequest,
    CreateTriggerRequest, DelegateTaskRequest, DelegateTaskResponse, DeleteTriggerResponse,
    DeliveryState, Direction, DiscoverPage, DiscoverRequest, ErrorCode, EventPage,
    GetMessageRequest, IdentityInfo, InboxRecord, MessageStatus, NetworkStatus, OutboxPage,
    OutboxRecord, PageRequest, QueueHealth, ReadInboxRequest, ReadInboxResponse, ReadRoomRequest,
    ReplayGuardInfo, ReplyTaskRequest, RoomInfo, RoomMemberSend, RoomSendResponse,
    SendMessageRequest, SendMessageResponse, SendRoomMessageRequest, TaskStatus, TaskSummary,
    TriggerInfo, Trust, UpdateRoomMembersRequest, WithdrawInfo, MAX_QUARANTINE_PAGE_BYTES,
    MAX_ROOM_MEMBERS, MAX_ROOM_NAME_LEN, MESSAGE_TYPE_ROOM_MESSAGE,
};
use crate::crypto::envelope::{
    new_message_id, MESSAGE_TYPE_TASK_REQUEST, MESSAGE_TYPE_TASK_RESULT,
};
use crate::crypto::{Address, Envelope, VerifiedContact};
use crate::cursor::{decode_conv, decode_seq, encode_conv, encode_seq, CursorKind};
use crate::error::SealError;
use crate::invite::{
    encode_invite_uri, is_invite_uri, parse_and_verify_invite_uri, verification_code,
};
use crate::node::{state_from_db, trust_from_db, trust_to_db, Node};
use crate::send::OutboxInsert;
use crate::store::{kv_get, StoreError};
use crate::triggers::clamp_limit;

const MAX_ALIAS_LEN: usize = 64;

const STATUS_COLS: &str = "message_id, recipient, type, conversation_id, state, attempts, created_at, expires_at, last_attempt_at, next_attempt_at, sent_at, delivered_at, last_error";

fn status_from_row(r: &Row<'_>) -> rusqlite::Result<MessageStatus> {
    let state: String = r.get(4)?;
    Ok(MessageStatus {
        message_id: r.get(0)?,
        recipient: r.get(1)?,
        message_type: r.get(2)?,
        conversation_id: r.get(3)?,
        state: state_from_db(&state),
        attempts: r.get(5)?,
        created_at: r.get(6)?,
        expires_at: r.get(7)?,
        last_attempt_at: r.get(8)?,
        next_attempt_at: r.get(9)?,
        sent_at: r.get(10)?,
        delivered_at: r.get(11)?,
        last_error: r.get(12)?,
    })
}

const INBOX_COLS: &str = "seq, message_id, sender, sender_trust, type, conversation_id, correlation_id, created_at, expires_at, received_at, body, acknowledged_at, quarantined";

fn inbox_from_row(r: &Row<'_>) -> rusqlite::Result<InboxRecord> {
    let trust: String = r.get(3)?;
    Ok(InboxRecord {
        cursor: encode_seq(CursorKind::Inbox, r.get(0)?),
        message_id: r.get(1)?,
        sender: r.get(2)?,
        sender_trust: trust_from_db(&trust),
        message_type: r.get(4)?,
        conversation_id: r.get(5)?,
        correlation_id: r.get(6)?,
        created_at: r.get(7)?,
        expires_at: r.get(8)?,
        received_at: r.get(9)?,
        body: r.get(10)?,
        acknowledged: r.get::<_, Option<i64>>(11)?.is_some(),
        quarantined: r.get::<_, i64>(12)? != 0,
    })
}

fn count(c: &rusqlite::Connection, sql: &str, p: impl rusqlite::Params) -> Result<u64, StoreError> {
    let n: i64 = c.query_row(sql, p, |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

impl Node {
    /// Public identity information (same as `get_identity`).
    pub fn identity_info(&self) -> IdentityInfo {
        let contact_record = self.identity.contact_record().to_document();
        let invite_uri = encode_invite_uri(&self.own_str, &contact_record);
        let verification_code = verification_code(&self.own_str);
        IdentityInfo {
            agent_id: self.own_str.clone(),
            contact_record,
            inbox_topic: self.topic.to_string(),
            created_at: self.identity.created_at(),
            kem_expires_at: self.identity.kem_expires_at(),
            revoked: self.local_revocation.is_some(),
            invite_uri,
            verification_code,
        }
    }

    fn contact_info(row: &crate::node::ContactRow, updated: bool) -> ContactInfo {
        ContactInfo {
            address: row.contact.address.to_string(),
            alias: row.alias.clone(),
            trust: row.trust,
            inbox_topic: row.contact.inbox_topic().to_string(),
            added_at: row.added_at,
            kem_expires_at: row.contact.kem_expires_at,
            updated,
            revoked: row.revoked,
            trust_changed: false,
            warning: None,
        }
    }

    /// Change the trust decision of an existing contact.
    pub fn set_contact_trust(&self, address: &str, trust: Trust) -> ApiResult<ContactInfo> {
        if trust == Trust::Unknown {
            return Err(ApiError::invalid(
                "trust must be trusted, untrusted or blocked",
            ));
        }
        let addr: Address = address
            .parse()
            .map_err(|_| ApiError::invalid("invalid address"))?;
        let now = self.now();
        self.store
            .tx(|tx| {
                if Self::is_revoked(tx, &addr)? {
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        "this contact's identity has been revoked (signed tombstone); it cannot be re-trusted",
                    )
                    .into());
                }
                let n = tx.execute(
                    "UPDATE contacts SET trust = ?2, updated_at = ?3 WHERE address = ?1",
                    params![addr.to_string(), trust_to_db(trust), now],
                )?;
                if n == 0 {
                    return Err(ApiError::not_found("no such contact").into());
                }
                if trust == Trust::Blocked {
                    Self::purge_adverts(tx, &addr)?;
                }
                let row = self
                    .load_contact(tx, &addr)?
                    .ok_or(StoreError::Corrupt("contact vanished"))?;
                Ok(Self::contact_info(&row, false))
            })
            .map_err(|e| e.to_api())
    }

    /// Delete a contact. Returns whether it existed. Queued outbox rows keep their
    /// sealed frames and are still sent.
    pub fn remove_contact(&self, address: &str) -> ApiResult<bool> {
        let addr: Address = address
            .parse()
            .map_err(|_| ApiError::invalid("invalid address"))?;
        self.store
            .tx(|tx| {
                Ok(tx.execute(
                    "DELETE FROM contacts WHERE address = ?1",
                    [addr.to_string()],
                )? > 0)
            })
            .map_err(|e| e.to_api())
    }

    /// One page of quarantined messages (oldest first) after `req.cursor`: at
    /// most `req.limit` records (default 50, maximum 200) and at most
    /// [`MAX_QUARANTINE_PAGE_BYTES`] of serialized records (always at least one
    /// when any exist). `has_more` tells whether to continue with `next_cursor`.
    /// Cursors are inbox positions, so held and quarantined rows keep a stable order.
    pub fn list_quarantined_page(&self, req: PageRequest) -> ApiResult<ReadInboxResponse> {
        let after = match &req.cursor {
            Some(c) => decode_seq(CursorKind::Inbox, c)?,
            None => 0,
        };
        let limit = clamp_limit(req.limit);
        self.store
            .read(|c| {
                let mut st = c.prepare(&format!(
                    "SELECT {INBOX_COLS} FROM inbox WHERE quarantined = 1 AND seq > ?1
                     ORDER BY seq LIMIT ?2"
                ))?;
                let rows = st.query_map(
                    params![after, i64::try_from(limit + 1).unwrap_or(i64::MAX)],
                    inbox_from_row,
                )?;
                let mut records = Vec::new();
                let mut bytes = 0usize;
                let mut more = false;
                for r in rows {
                    let r = r?;
                    // A record serializes to JSON as it will on the wire (+1 for the comma).
                    let n = serde_json::to_vec(&r)
                        .map_or(MAX_QUARANTINE_PAGE_BYTES, |v| v.len())
                        .saturating_add(1);
                    if records.len() >= limit
                        || (!records.is_empty()
                            && bytes.saturating_add(n) > MAX_QUARANTINE_PAGE_BYTES)
                    {
                        more = true;
                        break;
                    }
                    bytes = bytes.saturating_add(n);
                    records.push(r);
                }
                let next_cursor = Some(match records.last() {
                    Some(r) => r.cursor.clone(),
                    None => req
                        .cursor
                        .clone()
                        .unwrap_or_else(|| encode_seq(CursorKind::Inbox, 0)),
                });
                Ok(ReadInboxResponse {
                    records,
                    next_cursor,
                    has_more: more,
                })
            })
            .map_err(|e| e.to_api())
    }

    /// Quarantined messages (oldest first, at most 1000). In-process only: the
    /// result can be far larger than a control-socket line; remote callers use
    /// [`Node::list_quarantined_page`].
    pub fn list_quarantined(&self) -> ApiResult<Vec<InboxRecord>> {
        self.store
            .read(|c| {
                let mut st = c.prepare(&format!(
                    "SELECT {INBOX_COLS} FROM inbox WHERE quarantined = 1 ORDER BY seq LIMIT 1000"
                ))?;
                let rows = st.query_map([], inbox_from_row)?;
                let mut v = Vec::new();
                for r in rows {
                    v.push(r?);
                }
                Ok(v)
            })
            .map_err(|e| e.to_api())
    }

    /// Move quarantined message(s) with `message_id` into the normal inbox. The
    /// sender must be a Trusted contact by now. The `message.received` event is
    /// emitted at release, an ack is queued, and triggers are *not* matched
    /// retroactively (use `since_cursor`). Returns the number released.
    pub fn release_quarantined(&self, message_id: &str) -> ApiResult<usize> {
        let now = self.now();
        let released = self
            .store
            .tx(|tx| {
                type Q = (i64, String, String, Option<String>, Option<String>, String, i64, i64);
                let mut st = tx.prepare(
                    "SELECT seq, sender, type, conversation_id, correlation_id, body, created_at, expires_at
                     FROM inbox WHERE message_id = ?1 AND quarantined = 1 AND hold_reason IS NULL
                     ORDER BY seq",
                )?;
                let rows: Vec<Q> = st
                    .query_map([message_id], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
                    })?
                    .collect::<Result<_, _>>()?;
                drop(st);
                if rows.is_empty() {
                    return Err(ApiError::not_found("no such quarantined message").into());
                }
                let mut n = 0usize;
                let mut convs = Vec::new();
                let mut blocked_reason: Option<String> = None;
                for (seq, sender, ty, conv, corr, body, created, expires) in rows {
                    let Ok(addr) = sender.parse::<Address>() else { continue };
                    let contact = self.load_contact(tx, &addr)?;
                    let trusted = contact.as_ref().is_some_and(|r| r.trust == Trust::Trusted);
                    if !trusted {
                        if blocked_reason.is_none() {
                            blocked_reason = Some(match contact {
                                None => format!(
                                    "sender {addr} is not a contact; add their verified certificate first"
                                ),
                                Some(c) => format!(
                                    "sender {addr} is {} (not trusted); raise their trust level first",
                                    trust_to_db(c.trust)
                                ),
                            });
                        }
                        continue;
                    }
                    let live = count(tx, "SELECT COUNT(*) FROM inbox WHERE quarantined = 0", [])?;
                    if live >= self.config.storage.max_inbox_records {
                        return Err(ApiError::unavailable("inbox is full").into());
                    }
                    tx.execute(
                        "UPDATE inbox SET quarantined = 0, sender_trust = 'trusted' WHERE seq = ?1",
                        [seq],
                    )?;
                    self.insert_event(tx, "message.received", message_id, None, None, now)?;
                    let orig = Envelope {
                        v: crate::crypto::envelope::ENVELOPE_VERSION,
                        message_id: message_id.to_owned(),
                        sender: addr,
                        recipient: self.own,
                        message_type: ty,
                        conversation_id: conv.clone(),
                        correlation_id: corr,
                        created_at: created,
                        expires_at: expires,
                        body,
                    };
                    if self.queue_ack(tx, &orig, now)? {
                        tx.execute(
                            "UPDATE seen SET last_reack_at = ?3 WHERE sender = ?1 AND message_id = ?2",
                            params![sender, message_id, now],
                        )?;
                    }
                    convs.extend(conv);
                    n += 1;
                }
                if n == 0 {
                    let reason = blocked_reason.unwrap_or_else(|| {
                        "the sender is not a trusted contact; trust them first".to_owned()
                    });
                    return Err(ApiError::policy(reason).into());
                }
                Ok((n, convs))
            })
            .map_err(|e| e.to_api())?;
        self.metrics.add("quarantine.released", released.0 as u64);
        self.hint(ChangeHint::Inbox);
        self.hint(ChangeHint::Events);
        for c in released.1 {
            self.hint(ChangeHint::Conversation { conversation_id: c });
        }
        self.send_nudge.notify_one();
        Ok(released.0)
    }

    fn queue_health(&self, c: &rusqlite::Connection) -> Result<QueueHealth, StoreError> {
        let now = self.now();
        Ok(QueueHealth {
            outbox_queued: count(
                c,
                "SELECT COUNT(*) FROM outbox WHERE is_ack=0 AND hidden = 0 AND state='queued'",
                [],
            )?,
            outbox_sent_unacked: count(
                c,
                "SELECT COUNT(*) FROM outbox WHERE is_ack=0 AND hidden = 0 AND state='sent'",
                [],
            )?,
            inbox_unread: count(
                c,
                "SELECT COUNT(*) FROM inbox WHERE quarantined=0 AND acknowledged_at IS NULL",
                [],
            )?,
            inbox_quarantined: count(c, "SELECT COUNT(*) FROM inbox WHERE quarantined=1", [])?,
            events_unacked: count(c, "SELECT COUNT(*) FROM events WHERE acked=0", [])?,
            active_triggers: count(
                c,
                "SELECT COUNT(*) FROM triggers WHERE state='active' AND expires_at > ?1",
                [now],
            )?,
        })
    }
}

#[async_trait]
impl AgentApi for Node {
    async fn get_identity(&self) -> ApiResult<IdentityInfo> {
        Ok(self.identity_info())
    }

    async fn send_message(&self, req: SendMessageRequest) -> ApiResult<SendMessageResponse> {
        self.send_message_impl(req)
    }

    async fn read_inbox(&self, req: ReadInboxRequest) -> ApiResult<ReadInboxResponse> {
        let after = match &req.cursor {
            Some(c) => decode_seq(CursorKind::Inbox, c)?,
            None => 0,
        };
        let limit = clamp_limit(req.limit);
        self.store
            .read(|c| {
                let mut st = c.prepare(&format!(
                    "SELECT {INBOX_COLS} FROM inbox
                     WHERE seq > ?1 AND (?2 = 1 OR quarantined = 0)
                       AND (?3 = 0 OR acknowledged_at IS NULL)
                       AND (?4 IS NULL OR conversation_id = ?4)
                     ORDER BY seq LIMIT ?5"
                ))?;
                let rows = st.query_map(
                    params![
                        after,
                        i64::from(req.include_quarantined),
                        i64::from(req.unread_only),
                        req.conversation_id,
                        i64::try_from(limit + 1).unwrap_or(i64::MAX)
                    ],
                    inbox_from_row,
                )?;
                let mut records = Vec::new();
                for r in rows {
                    records.push(r?);
                }
                let has_more = records.len() > limit;
                records.truncate(limit);
                let next_cursor = Some(match records.last() {
                    Some(r) => r.cursor.clone(),
                    None => req
                        .cursor
                        .clone()
                        .unwrap_or_else(|| encode_seq(CursorKind::Inbox, 0)),
                });
                Ok(ReadInboxResponse {
                    records,
                    next_cursor,
                    has_more,
                })
            })
            .map_err(|e| e.to_api())
    }

    async fn get_message(&self, req: GetMessageRequest) -> ApiResult<InboxRecord> {
        self.store
            .read(|c| {
                let mut st = c.prepare(&format!(
                    "SELECT {INBOX_COLS} FROM inbox
                     WHERE message_id = ?1 AND quarantined = 0 AND (?2 IS NULL OR sender = ?2)
                     ORDER BY seq LIMIT 2"
                ))?;
                let rows = st.query_map(params![req.message_id, req.sender], inbox_from_row)?;
                let mut records = Vec::new();
                for r in rows {
                    records.push(r?);
                }
                Ok(records)
            })
            .map_err(|e| e.to_api())
            .and_then(|mut records| match records.len() {
                0 => Err(ApiError::not_found("no such message")),
                1 => Ok(records.remove(0)),
                _ => Err(ApiError::new(
                    ErrorCode::Conflict,
                    "several senders used this message_id; pass `sender` to choose one",
                )),
            })
    }

    /// Acknowledges every non-quarantined inbox row with this `message_id`
    /// (ids are sender-chosen, so two senders may use the same id; all are
    /// acknowledged together).
    async fn acknowledge_message(&self, message_id: String) -> ApiResult<AcknowledgeResponse> {
        let now = self.now();
        self.store
            .tx(|tx| {
                let n = tx.execute(
                    "UPDATE inbox SET acknowledged_at = ?2
                     WHERE message_id = ?1 AND quarantined = 0 AND acknowledged_at IS NULL",
                    params![message_id, now],
                )?;
                if n > 0 {
                    return Ok(true);
                }
                let exists = count(
                    tx,
                    "SELECT COUNT(*) FROM inbox WHERE message_id = ?1 AND quarantined = 0",
                    [&message_id],
                )? > 0;
                if exists {
                    Ok(false)
                } else {
                    Err(ApiError::not_found("no such message").into())
                }
            })
            .map(|newly| AcknowledgeResponse {
                message_id: message_id.clone(),
                newly_acknowledged: newly,
            })
            .map_err(|e| e.to_api())
    }

    async fn get_message_status(&self, message_id: String) -> ApiResult<MessageStatus> {
        self.store
            .read(|c| {
                Ok(c.query_row(
                    &format!(
                        "SELECT {STATUS_COLS} FROM outbox WHERE message_id = ?1 AND is_ack = 0 AND hidden = 0"
                    ),
                    [&message_id],
                    status_from_row,
                )
                .optional()?)
            })
            .map_err(|e| e.to_api())?
            .ok_or_else(|| ApiError::not_found("no such outbound message"))
    }

    /// First contact pins the certificate's fingerprint (pass
    /// `expected_address`, obtained out of band, to bind it). For a known
    /// address the certificate is MERGED into the stored one: new encryption
    /// subkeys, expiry updates and revocations are accepted, nothing is ever
    /// replaced or dropped, and a different primary key is a different address.
    /// Without `expected_address` nothing binds the certificate to an address
    /// the user verified out of band: a new contact is then `untrusted` (with a
    /// warning), and asking for `trusted` is refused. If `trust` is absent a new
    /// contact is `trusted` with `expected_address` and an existing contact keeps
    /// its current trust. Re-adding an existing `untrusted` contact with a matching
    /// certificate and `expected_address` raises it to `trusted`
    /// (`trust_changed`); `blocked` is never overridden (a warning says why) and
    /// a revoked address is refused earlier. Without `expected_address` trust
    /// never changes.
    async fn add_contact(&self, req: AddContactRequest) -> ApiResult<ContactInfo> {
        let now = self.now();
        let trimmed = req.contact_record.trim();
        let vc = if is_invite_uri(trimmed) {
            parse_and_verify_invite_uri(trimmed, now)
                .map_err(|e| ApiError::invalid(e.to_string()))?
                .1
        } else {
            VerifiedContact::parse_and_verify(&req.contact_record, now)
                .map_err(|e| ApiError::invalid(format!("invalid contact certificate: {e}")))?
        };
        if let Some(exp) = &req.expected_address {
            if *exp != vc.address.to_string() {
                return Err(ApiError::invalid(format!(
                    "contact certificate is for {}, not expected {exp}",
                    vc.address
                )));
            }
        }
        if vc.address == self.own {
            return Err(ApiError::invalid(
                "cannot add this agent's own address as a contact",
            ));
        }
        if req.trust == Some(Trust::Unknown) {
            return Err(ApiError::invalid(
                "trust must be trusted, untrusted or blocked",
            ));
        }
        if let Some(a) = &req.alias {
            if a.is_empty() || a.len() > MAX_ALIAS_LEN || a.chars().any(char::is_control) {
                return Err(ApiError::invalid(
                    "alias must be 1..=64 characters without control characters",
                ));
            }
        }
        let addr = vc.address;
        enum AddTx {
            RevokedUnknown {
                outbox_changed: usize,
            },
            Ok {
                info: ContactInfo,
                outbox_changed: usize,
            },
        }
        let res = self.store.tx(|tx| {
            let revoked_in_doc = vc.revocation(now);
            if let Some((revoked_at, reason)) = revoked_in_doc {
                // A revoked certificate is applied as a revocation (merged into an
                // existing contact); it never creates a new contact.
                let rev = crate::crypto::VerifiedRevocation::parse_and_verify(vc.document(), now)
                    .map_err(|_| ApiError::invalid("invalid revoked certificate"))?;
                let _ = (revoked_at, reason);
                let known = self.load_contact(tx, &addr)?.is_some();
                let (_, failed) = self.apply_revocation(tx, &rev, "imported", now)?;
                if !known {
                    // Return Ok so the transaction commits the revocation record
                    // and advert purge before we report Conflict to the caller.
                    return Ok(AddTx::RevokedUnknown {
                        outbox_changed: failed,
                    });
                }
                let row = self
                    .load_contact(tx, &addr)?
                    .ok_or(StoreError::Corrupt("contact vanished"))?;
                return Ok(AddTx::Ok {
                    info: Self::contact_info(&row, true),
                    outbox_changed: failed,
                });
            }
            if Self::is_revoked(tx, &addr)? {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "this address has a verified identity revocation; it cannot be added again",
                )
                .into());
            }
            let old = self.load_contact(tx, &addr)?;
            let verified = req.expected_address.is_some();
            if req.trust == Some(Trust::Trusted)
                && !verified
                && old.as_ref().map(|o| o.trust) != Some(Trust::Trusted)
            {
                return Err(ApiError::invalid(
                    "trusted requires expected_address (the address verified out of band); \
                     add the contact without a trust level, verify the address, then raise the trust level",
                )
                .into());
            }
            let (contact, updated, trust, alias, added_at) = match &old {
                Some(o) => {
                    let merged = o
                        .contact
                        .merge(&vc, now)
                        .map_err(|e| ApiError::invalid(format!("cannot merge certificate: {e}")))?;
                    let changed = !merged.same_record(&o.contact);
                    (
                        merged,
                        changed,
                        // Re-adding with the address verified out of band
                        // raises untrusted to trusted; blocked stays blocked
                        // and without `expected_address` trust never changes.
                        req.trust.unwrap_or(if verified && o.trust == Trust::Untrusted {
                            Trust::Trusted
                        } else {
                            o.trust
                        }),
                        req.alias.clone().or_else(|| o.alias.clone()),
                        o.added_at,
                    )
                }
                None => (
                    vc.clone(),
                    false,
                    req.trust.unwrap_or(if verified {
                        Trust::Trusted
                    } else {
                        Trust::Untrusted
                    }),
                    req.alias.clone(),
                    now,
                ),
            };
            tx.execute(
                "INSERT INTO contacts (address, document, alias, trust, added_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(address) DO UPDATE SET document = excluded.document,
                   alias = excluded.alias, trust = excluded.trust, updated_at = excluded.updated_at",
                params![addr.to_string(), contact.document(), alias, trust_to_db(trust), added_at, now],
            )?;
            if trust == Trust::Blocked {
                Self::purge_adverts(tx, &addr)?;
            }
            let row = crate::node::ContactRow { contact, trust, alias, added_at, revoked: false };
            let mut resealed = 0usize;
            if updated && trust != Trust::Blocked {
                // Pending messages survive the recipient's key rotation.
                resealed = self.reseal_outbox(tx, &row, now)?;
            }
            let mut info = Self::contact_info(&row, updated);
            if let Some(o) = &old {
                if o.trust != trust && trust == Trust::Trusted && verified && req.trust.is_none() {
                    info.trust_changed = true;
                }
                if verified && req.trust.is_none() && o.trust == Trust::Blocked {
                    info.warning = Some(format!(
                        "{addr} is blocked, so --expect / expected_address did not raise its trust; \
                         unblock it explicitly (`elipsis contact trust {addr} trusted`) if you mean to"
                    ));
                }
            }
            if old.is_none() && !verified && trust == Trust::Untrusted {
                let code = verification_code(&addr.to_string());
                info.warning = Some(format!(
                    "added as untrusted: the certificate was not bound to an address verified out of band. \
                     Verify that {addr} (verification code {code}) matches what you received over a separate channel, \
                     then raise the trust level (`elipsis contact trust {addr} trusted`) or add the certificate again \
                     with `--expect {addr}` / `--verify-code {code}` / expected_address"
                ));
            }
            Ok(AddTx::Ok {
                info,
                outbox_changed: resealed,
            })
        });
        match res.map_err(|e| e.to_api())? {
            AddTx::RevokedUnknown { outbox_changed } => {
                if outbox_changed > 0 {
                    self.hint(ChangeHint::Outbox);
                }
                Err(ApiError::new(
                    ErrorCode::Conflict,
                    "this certificate's primary key is revoked; it cannot be added as a contact (the revocation was recorded)",
                ))
            }
            AddTx::Ok {
                info,
                outbox_changed,
            } => {
                if outbox_changed > 0 {
                    self.hint(ChangeHint::Outbox);
                    self.send_nudge.notify_one();
                }
                Ok(info)
            }
        }
    }

    async fn list_contacts(&self) -> ApiResult<Vec<ContactInfo>> {
        self.store
            .read(|c| {
                let mut st =
                    c.prepare("SELECT address FROM contacts ORDER BY added_at, address")?;
                let addrs: Vec<String> =
                    st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
                let mut out = Vec::new();
                for a in addrs {
                    let addr: Address = a
                        .parse()
                        .map_err(|_| StoreError::Corrupt("stored address"))?;
                    if let Some(row) = self.load_contact(c, &addr)? {
                        out.push(Self::contact_info(&row, false));
                    }
                }
                Ok(out)
            })
            .map_err(|e| e.to_api())
    }

    async fn network_status(&self, verbose: bool) -> ApiResult<NetworkStatus> {
        let ts = self.transport.status().await;
        let (queue, watermark) = self
            .store
            .read(|c| {
                Ok((
                    self.queue_health(c)?,
                    kv_get(c, crate::node::KV_HISTORY_WATERMARK)?
                        .and_then(|s| s.parse::<i64>().ok()),
                ))
            })
            .map_err(|e| e.to_api())?;
        let m = self.metrics.snapshot();
        let mut detail = ts.detail.clone();
        let refused = m.get("inbox.full_refused");
        if refused > 0 {
            detail.push_str(&format!(
                "; inbox saturated: {refused} inbound messages refused (not acked)"
            ));
        }
        if self.history_pending() {
            detail.push_str("; history recovery pending");
        }
        let live = self.last_live_poll();
        let replay_guard = match self.guard_state() {
            Some(g) => {
                let held = self
                    .store
                    .read(|c| {
                        count(
                            c,
                            "SELECT COUNT(*) FROM inbox WHERE hold_reason IS NOT NULL",
                            [],
                        )
                    })
                    .unwrap_or(0);
                Some(ReplayGuardInfo {
                    reason: g.reason,
                    since: g.since,
                    until: g.until,
                    held,
                })
            }
            None => None,
        };
        if let Some(g) = &replay_guard {
            detail.push_str(&format!(
                "; REPLAY GUARD ({}): {} message(s) held; run `elipsis doctor --accept-rollback` with the daemon stopped to accept",
                g.reason, g.held
            ));
        }
        if self.local_revocation.is_some() {
            detail.push_str("; this identity is REVOKED: only its revocation notice is sent");
        }
        Ok(NetworkStatus {
            mode: self.config.network_mode.clone(),
            ready: ts.ready,
            connected_peers: u32::try_from(ts.peers.iter().filter(|p| p.connected).count())
                .unwrap_or(u32::MAX),
            foreign_connected_peers: u32::try_from(
                ts.peers
                    .iter()
                    .filter(|p| p.connected && !p.allowed)
                    .count(),
            )
            .unwrap_or(u32::MAX),
            foreign_known_peers: u32::try_from(
                ts.peers
                    .iter()
                    .filter(|p| !p.connected && !p.allowed)
                    .count(),
            )
            .unwrap_or(u32::MAX),
            isolation_violation: ts.isolation_violation,
            isolation_audited: self.config.isolation_audited,
            queue,
            last_live_poll_at: live,
            last_history_sync_at: watermark,
            detail,
            peers: verbose.then(|| ts.peers.iter().map(|p| p.peer_id.clone()).collect()),
            replay_guard,
            identity_revoked: self.local_revocation.is_some(),
        })
    }

    async fn create_trigger(&self, req: CreateTriggerRequest) -> ApiResult<TriggerInfo> {
        self.create_trigger_impl(req)
    }

    async fn list_triggers(&self, include_inactive: bool) -> ApiResult<Vec<TriggerInfo>> {
        self.list_triggers_impl(include_inactive)
    }

    async fn delete_trigger(&self, trigger_id: String) -> ApiResult<DeleteTriggerResponse> {
        self.delete_trigger_impl(trigger_id)
    }

    async fn read_outbox(&self, req: PageRequest) -> ApiResult<OutboxPage> {
        let after = match &req.cursor {
            Some(c) => decode_seq(CursorKind::Outbox, c)?,
            None => 0,
        };
        let limit = clamp_limit(req.limit);
        self.store
            .read(|c| {
                let mut st = c.prepare(&format!(
                    "SELECT {STATUS_COLS}, body, seq FROM outbox WHERE is_ack = 0 AND hidden = 0 AND seq > ?1 ORDER BY seq LIMIT ?2"
                ))?;
                let rows = st.query_map(params![after, i64::try_from(limit + 1).unwrap_or(i64::MAX)], |r| {
                    Ok(OutboxRecord {
                        status: status_from_row(r)?,
                        body: r.get(13)?,
                        cursor: encode_seq(CursorKind::Outbox, r.get(14)?),
                    })
                })?;
                let mut records = Vec::new();
                for r in rows {
                    records.push(r?);
                }
                let has_more = records.len() > limit;
                records.truncate(limit);
                let next_cursor = Some(match records.last() {
                    Some(r) => r.cursor.clone(),
                    None => req.cursor.clone().unwrap_or_else(|| encode_seq(CursorKind::Outbox, 0)),
                });
                Ok(OutboxPage { records, next_cursor, has_more })
            })
            .map_err(|e| e.to_api())
    }

    /// Entries are ordered by local time: `received_at` for inbound and
    /// `created_at` for outbound (both local clock), then direction, then
    /// sequence. A new entry therefore always sorts after any cursor handed out
    /// earlier (given a monotonic clock), so paging never skips late arrivals.
    /// Quarantined messages and acks are excluded. An unknown conversation id
    /// yields an empty page.
    async fn read_conversation(
        &self,
        conversation_id: String,
        req: PageRequest,
    ) -> ApiResult<ConversationPage> {
        if conversation_id.is_empty() || conversation_id.len() > crate::envelope::MAX_ID_LEN {
            return Err(ApiError::invalid("invalid conversation_id"));
        }
        let after = match &req.cursor {
            Some(c) => decode_conv(c)?,
            None => (0, 0, 0),
        };
        let limit = clamp_limit(req.limit);
        self.store
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT ts, d, seq, peer, type, corr, created, body, state, message_id FROM (
                       SELECT received_at AS ts, 0 AS d, seq, sender AS peer, type, correlation_id AS corr,
                              created_at AS created, body, NULL AS state, message_id
                         FROM inbox WHERE conversation_id = ?1 AND quarantined = 0
                       UNION ALL
                       SELECT created_at, 1, seq, recipient, type, correlation_id,
                              created_at, body, state, message_id
                         FROM outbox WHERE conversation_id = ?1 AND is_ack = 0 AND hidden = 0
                     ) WHERE (ts, d, seq) > (?2, ?3, ?4) ORDER BY ts, d, seq LIMIT ?5",
                )?;
                let rows = st.query_map(
                    params![conversation_id, after.0, after.1, after.2, i64::try_from(limit + 1).unwrap_or(i64::MAX)],
                    |r| {
                        let d: i64 = r.get(1)?;
                        let state: Option<String> = r.get(8)?;
                        Ok(ConversationEntry {
                            cursor: encode_conv((r.get(0)?, d, r.get(2)?)),
                            direction: if d == 0 { Direction::Inbound } else { Direction::Outbound },
                            message_id: r.get(9)?,
                            peer: r.get(3)?,
                            message_type: r.get(4)?,
                            correlation_id: r.get(5)?,
                            created_at: r.get(6)?,
                            body: r.get(7)?,
                            state: state.as_deref().map(state_from_db),
                        })
                    },
                )?;
                let mut entries = Vec::new();
                for r in rows {
                    entries.push(r?);
                }
                let has_more = entries.len() > limit;
                entries.truncate(limit);
                let next_cursor = Some(match entries.last() {
                    Some(e) => e.cursor.clone(),
                    None => req.cursor.clone().unwrap_or_else(|| encode_conv((0, 0, 0))),
                });
                Ok(ConversationPage { conversation_id: conversation_id.clone(), entries, next_cursor, has_more })
            })
            .map_err(|e| e.to_api())
    }

    async fn read_events(&self, req: PageRequest) -> ApiResult<EventPage> {
        self.read_events_impl(req)
    }

    async fn ack_events(&self, cursor: String) -> ApiResult<()> {
        self.ack_events_impl(cursor)
    }

    async fn advertise_agent(&self, req: AdvertiseRequest) -> ApiResult<AdvertInfo> {
        self.advertise_impl(req)
    }

    async fn withdraw_advert(&self, topic: String) -> ApiResult<WithdrawInfo> {
        self.withdraw_impl(topic)
    }

    async fn discover_agents(&self, req: DiscoverRequest) -> ApiResult<DiscoverPage> {
        self.discover_impl(req)
    }

    async fn create_room(&self, req: CreateRoomRequest) -> ApiResult<RoomInfo> {
        validate_room_name(&req.name)?;
        let room_id = match req.room_id {
            Some(id) => {
                if !is_valid_room_id(&id) {
                    return Err(ApiError::invalid(
                        "room_id must match [a-z0-9][a-z0-9_-]{0,63}",
                    ));
                }
                id
            }
            None => new_message_id()
                .map_err(|_| ApiError::internal("random number generator failed"))?,
        };
        let members = self.validate_room_members(&req.members)?;
        let now = self.now();
        self.store
            .tx(|tx| {
                let exists: bool = tx
                    .query_row("SELECT 1 FROM rooms WHERE room_id = ?1", [&room_id], |_| {
                        Ok(())
                    })
                    .optional()?
                    .is_some();
                if exists {
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        format!("room {room_id:?} already exists"),
                    )
                    .into());
                }
                tx.execute(
                    "INSERT INTO rooms (room_id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)",
                    params![room_id, req.name, now, now],
                )?;
                for m in &members {
                    tx.execute(
                        "INSERT INTO room_members (room_id, agent_id, added_at) VALUES (?1, ?2, ?3)",
                        params![room_id, m, now],
                    )?;
                }
                Ok(RoomInfo {
                    room_id: room_id.clone(),
                    name: req.name.clone(),
                    created_at: now,
                    members: members.into_iter().collect(),
                })
            })
            .map_err(|e| e.to_api())
    }

    async fn list_rooms(&self) -> ApiResult<Vec<RoomInfo>> {
        self.store
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT room_id, name, created_at FROM rooms ORDER BY created_at, room_id",
                )?;
                let rooms: Vec<(String, String, i64)> = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<_, _>>()?;
                let mut out = Vec::with_capacity(rooms.len());
                for (room_id, name, created_at) in rooms {
                    let members = load_room_members(c, &room_id)?;
                    out.push(RoomInfo {
                        room_id,
                        name,
                        created_at,
                        members,
                    });
                }
                Ok(out)
            })
            .map_err(|e| e.to_api())
    }

    async fn update_room_members(&self, req: UpdateRoomMembersRequest) -> ApiResult<RoomInfo> {
        if !is_valid_room_id(&req.room_id) {
            return Err(ApiError::invalid(
                "room_id must match [a-z0-9][a-z0-9_-]{0,63}",
            ));
        }
        let to_add = self.validate_room_members(&req.add)?;
        let mut to_remove = BTreeSet::new();
        for m in &req.remove {
            let addr: Address = m
                .parse()
                .map_err(|_| ApiError::invalid(format!("invalid member address: {m}")))?;
            to_remove.insert(addr.to_string());
        }
        let now = self.now();
        self.store
            .tx(|tx| {
                let row: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT name, created_at FROM rooms WHERE room_id = ?1",
                        [&req.room_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((name, created_at)) = row else {
                    return Err(ApiError::not_found(format!("no such room: {}", req.room_id)).into());
                };
                for m in &to_remove {
                    tx.execute(
                        "DELETE FROM room_members WHERE room_id = ?1 AND agent_id = ?2",
                        params![req.room_id, m],
                    )?;
                }
                for m in &to_add {
                    tx.execute(
                        "INSERT OR IGNORE INTO room_members (room_id, agent_id, added_at) VALUES (?1, ?2, ?3)",
                        params![req.room_id, m, now],
                    )?;
                }
                let members = load_room_members(tx, &req.room_id)?;
                if members.len() > MAX_ROOM_MEMBERS {
                    return Err(ApiError::invalid(format!(
                        "room cannot exceed {MAX_ROOM_MEMBERS} members"
                    ))
                    .into());
                }
                tx.execute(
                    "UPDATE rooms SET updated_at = ?2 WHERE room_id = ?1",
                    params![req.room_id, now],
                )?;
                Ok(RoomInfo {
                    room_id: req.room_id.clone(),
                    name,
                    created_at,
                    members,
                })
            })
            .map_err(|e| e.to_api())
    }

    async fn send_room_message(&self, req: SendRoomMessageRequest) -> ApiResult<RoomSendResponse> {
        if self.local_revocation.is_some() {
            return Err(ApiError::policy(
                "this identity has been revoked; it can only deliver its revocation notice",
            ));
        }
        if !is_valid_room_id(&req.room_id) {
            return Err(ApiError::invalid(
                "room_id must match [a-z0-9][a-z0-9_-]{0,63}",
            ));
        }
        let d = &self.config.delivery;
        if req.body.len() > d.max_body_bytes {
            return Err(ApiError::new(
                ErrorCode::TooLarge,
                format!(
                    "body is {} bytes; the maximum is {}",
                    req.body.len(),
                    d.max_body_bytes
                ),
            ));
        }
        let ttl_s = match req.ttl_seconds {
            Some(0) => return Err(ApiError::invalid("ttl_seconds must be greater than zero")),
            Some(t) => t.min(d.max_ttl_s),
            None => d.default_ttl_s,
        };
        let ttl_ms = i64::try_from(ttl_s.saturating_mul(1000)).unwrap_or(i64::MAX);
        let conv_id = room_conversation_id(&req.room_id);
        let now = self.now();

        let resp = self
            .store
            .tx(|tx| {
                let exists: bool = tx
                    .query_row(
                        "SELECT 1 FROM rooms WHERE room_id = ?1",
                        [&req.room_id],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !exists {
                    return Err(
                        ApiError::not_found(format!("no such room: {}", req.room_id)).into(),
                    );
                }
                let members = load_room_members(tx, &req.room_id)?;
                if members.is_empty() {
                    return Err(ApiError::invalid(
                        "room has no members; add at least one trusted contact first",
                    )
                    .into());
                }
                let pending: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM outbox WHERE is_ack = 0 AND hidden = 0 AND state IN ('queued','sent')",
                    [],
                    |r| r.get(0),
                )?;
                let pending_u64 = u64::try_from(pending).unwrap_or(u64::MAX);
                if pending_u64.saturating_add(members.len() as u64) > d.max_outbox_pending {
                    return Err(ApiError::unavailable(
                        "outbox does not have room for all room fan-out messages; try again later",
                    )
                    .into());
                }

                // Validate EVERY member is a live, Trusted contact before queueing anything.
                let mut contacts = Vec::with_capacity(members.len());
                for m in &members {
                    let addr: Address = m
                        .parse()
                        .map_err(|_| StoreError::Corrupt("stored room member address"))?;
                    let row = self.load_contact(tx, &addr)?.ok_or_else(|| {
                        ApiError::policy(format!(
                            "room member {m} is not a known contact; add and trust them first"
                        ))
                    })?;
                    if row.revoked {
                        return Err(ApiError::policy(format!(
                            "room member {m} has a revoked identity; remove them from the room"
                        ))
                        .into());
                    }
                    if row.trust != Trust::Trusted {
                        return Err(ApiError::policy(format!(
                            "room member {m} is {} (not trusted); all room members must be trusted contacts",
                            trust_to_db(row.trust)
                        ))
                        .into());
                    }
                    if row.contact.is_kem_expired(now) {
                        return Err(ApiError::invalid(format!(
                            "room member {m} has no usable encryption subkey; import a fresh certificate"
                        ))
                        .into());
                    }
                    contacts.push(row);
                }

                // Seal and enqueue one pairwise OpenPGP message per member.
                let mut deliveries = Vec::with_capacity(contacts.len());
                for row in &contacts {
                    let mut env = Envelope::new(
                        self.own,
                        row.contact.address,
                        MESSAGE_TYPE_ROOM_MESSAGE,
                        req.body.clone(),
                        now,
                        ttl_ms,
                    )
                    .map_err(|_| ApiError::internal("random number generator failed"))?;
                    env.conversation_id = Some(conv_id.clone());
                    env.validate()
                        .map_err(|f| ApiError::invalid(format!("invalid field: {f}")))?;
                    let frame = self
                        .protection
                        .seal(&self.identity, &row.contact, &env, now, self.max_frame_len)
                        .map_err(|e| match e {
                            SealError::TooLarge {
                                max_body_len_hint, ..
                            } => ApiError::new(
                                ErrorCode::TooLarge,
                                format!(
                                    "message does not fit in one frame; at most about {max_body_len_hint} bytes of body fit"
                                ),
                            ),
                            SealError::RecipientKemExpired => ApiError::invalid(
                                "a room member has no usable encryption subkey; import a fresh certificate",
                            ),
                            SealError::RecipientRevoked => ApiError::policy(
                                "a room member's certificate has a revoked primary key",
                            ),
                            SealError::RecipientExpired => ApiError::invalid(
                                "a room member's certificate has expired; import a fresh certificate",
                            ),
                            SealError::InvalidField(f) => {
                                ApiError::invalid(format!("invalid field: {f}"))
                            }
                            _ => ApiError::internal("could not seal room message"),
                        })?;
                    self.insert_outbox_row(
                        tx,
                        &OutboxInsert {
                            env: &env,
                            topic: &row.contact.inbox_topic().to_string(),
                            frame: &frame,
                            is_ack: false,
                            hidden: false,
                            idempotency_key: None,
                            delay_ms: 0,
                            kem_until: row.contact.kem_expires_at,
                        },
                        now,
                    )?;
                    deliveries.push(RoomMemberSend {
                        recipient: row.contact.address.to_string(),
                        message_id: env.message_id,
                        status: DeliveryState::Queued,
                        expires_at: env.expires_at,
                    });
                }

                Ok(RoomSendResponse {
                    room_id: req.room_id.clone(),
                    conversation_id: conv_id.clone(),
                    deliveries,
                })
            })
            .map_err(|e| e.to_api())?;

        self.metrics
            .add("outbox.queued", resp.deliveries.len() as u64);
        self.hint(ChangeHint::Outbox);
        self.hint(ChangeHint::Conversation {
            conversation_id: resp.conversation_id.clone(),
        });
        self.send_nudge.notify_one();
        Ok(resp)
    }

    async fn read_room(&self, req: ReadRoomRequest) -> ApiResult<ConversationPage> {
        if !is_valid_room_id(&req.room_id) {
            return Err(ApiError::invalid(
                "room_id must match [a-z0-9][a-z0-9_-]{0,63}",
            ));
        }
        self.read_conversation(
            room_conversation_id(&req.room_id),
            PageRequest {
                cursor: req.cursor,
                limit: req.limit,
            },
        )
        .await
    }

    async fn delegate_task(&self, req: DelegateTaskRequest) -> ApiResult<DelegateTaskResponse> {
        let existing_corr = if let Some(k) = &req.idempotency_key {
            self.store
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT correlation_id FROM outbox WHERE idempotency_key = ?1",
                        [k],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .flatten())
                })
                .map_err(|e| e.to_api())?
        } else {
            None
        };
        let correlation_id = match existing_corr {
            Some(c) => c,
            None => new_message_id()
                .map_err(|_| ApiError::internal("random number generator failed"))?,
        };
        let resp = self.send_message_impl(SendMessageRequest {
            recipient: req.recipient,
            body: req.body,
            message_type: Some(MESSAGE_TYPE_TASK_REQUEST.to_owned()),
            conversation_id: req.conversation_id,
            correlation_id: Some(correlation_id.clone()),
            ttl_seconds: req.ttl_seconds,
            idempotency_key: req.idempotency_key,
        })?;
        Ok(DelegateTaskResponse {
            message_id: resp.message_id,
            correlation_id,
            conversation_id: resp.conversation_id,
            state: resp.status,
            expires_at: resp.expires_at,
            deduplicated: resp.deduplicated,
        })
    }

    async fn reply_task(&self, req: ReplyTaskRequest) -> ApiResult<SendMessageResponse> {
        let orig = self
            .get_message(GetMessageRequest {
                message_id: req.request_message_id,
                sender: None,
            })
            .await?;
        if orig.message_type != MESSAGE_TYPE_TASK_REQUEST {
            return Err(ApiError::invalid(format!(
                "message {} has type {:?}, expected {:?}",
                orig.message_id, orig.message_type, MESSAGE_TYPE_TASK_REQUEST
            )));
        }
        let status = req.status.unwrap_or(TaskStatus::Ok);
        let encoded_body = encode_task_result_body(status, &req.body);
        let correlation_id = orig.correlation_id.unwrap_or(orig.message_id);
        self.send_message_impl(SendMessageRequest {
            recipient: orig.sender,
            body: encoded_body,
            message_type: Some(MESSAGE_TYPE_TASK_RESULT.to_owned()),
            conversation_id: orig.conversation_id,
            correlation_id: Some(correlation_id),
            ttl_seconds: req.ttl_seconds,
            idempotency_key: None,
        })
    }

    async fn list_tasks(&self) -> ApiResult<Vec<TaskSummary>> {
        self.store
            .read(|c| {
                let mut tasks = Vec::new();
                // Outbound task requests paired with inbound task.result from the same peer.
                let mut out_st = c.prepare(
                    "SELECT message_id, recipient, conversation_id, correlation_id, body, created_at, state
                     FROM outbox
                     WHERE type = ?1 AND is_ack = 0 AND hidden = 0
                     ORDER BY seq DESC LIMIT 200",
                )?;
                let out_rows = out_st
                    .query_map([MESSAGE_TYPE_TASK_REQUEST], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, String>(6)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                for (msg_id, rcpt, conv_id, corr_opt, body, created_at, state) in out_rows {
                    let corr = corr_opt.unwrap_or_else(|| msg_id.clone());
                    let res: Option<(String, String, i64)> = c
                        .query_row(
                            "SELECT message_id, body, received_at FROM inbox
                             WHERE type = ?1 AND quarantined = 0 AND sender = ?2
                               AND (correlation_id = ?3 OR correlation_id = ?4)
                             ORDER BY seq DESC LIMIT 1",
                            params![MESSAGE_TYPE_TASK_RESULT, rcpt, corr, msg_id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    let (task_status, result_message_id, result_body, result_at) = match res {
                        Some((rid, rbody, rat)) => {
                            let (st, text) = parse_task_result_body(&rbody);
                            let label = st.map_or("completed", TaskStatus::as_str).to_owned();
                            (label, Some(rid), Some(text), Some(rat))
                        }
                        None => match state_from_db(&state) {
                            DeliveryState::Failed => ("failed".to_owned(), None, None, None),
                            DeliveryState::Expired => ("expired".to_owned(), None, None, None),
                            _ => ("pending".to_owned(), None, None, None),
                        },
                    };
                    tasks.push(TaskSummary {
                        direction: Direction::Outbound,
                        request_message_id: msg_id,
                        correlation_id: corr,
                        conversation_id: conv_id,
                        peer: rcpt,
                        request_body: body,
                        request_created_at: created_at,
                        request_delivery_state: Some(state_from_db(&state)),
                        task_status,
                        result_message_id,
                        result_body,
                        result_at,
                    });
                }

                // Inbound task requests paired with outbound task.result sent to the same peer.
                let mut in_st = c.prepare(
                    "SELECT message_id, sender, conversation_id, correlation_id, body, received_at
                     FROM inbox
                     WHERE type = ?1 AND quarantined = 0
                     ORDER BY seq DESC LIMIT 200",
                )?;
                let in_rows = in_st
                    .query_map([MESSAGE_TYPE_TASK_REQUEST], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                for (msg_id, sender, conv_id, corr_opt, body, received_at) in in_rows {
                    let corr = corr_opt.unwrap_or_else(|| msg_id.clone());
                    let res: Option<(String, String, i64)> = c
                        .query_row(
                            "SELECT message_id, body, created_at FROM outbox
                             WHERE type = ?1 AND is_ack = 0 AND hidden = 0 AND recipient = ?2
                               AND (correlation_id = ?3 OR correlation_id = ?4)
                             ORDER BY seq DESC LIMIT 1",
                            params![MESSAGE_TYPE_TASK_RESULT, sender, corr, msg_id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    let (task_status, result_message_id, result_body, result_at) = match res {
                        Some((rid, rbody, rat)) => {
                            let (st, text) = parse_task_result_body(&rbody);
                            let label = st.map_or("completed", TaskStatus::as_str).to_owned();
                            (label, Some(rid), Some(text), Some(rat))
                        }
                        None => ("pending".to_owned(), None, None, None),
                    };
                    tasks.push(TaskSummary {
                        direction: Direction::Inbound,
                        request_message_id: msg_id,
                        correlation_id: corr,
                        conversation_id: conv_id,
                        peer: sender,
                        request_body: body,
                        request_created_at: received_at,
                        request_delivery_state: None,
                        task_status,
                        result_message_id,
                        result_body,
                        result_at,
                    });
                }

                tasks.sort_by(|a, b| {
                    b.request_created_at
                        .cmp(&a.request_created_at)
                        .then_with(|| a.request_message_id.cmp(&b.request_message_id))
                });
                Ok(tasks)
            })
            .map_err(|e| e.to_api())
    }

    fn changes(&self) -> broadcast::Receiver<ChangeHint> {
        self.changes.subscribe()
    }
}

fn validate_room_name(name: &str) -> ApiResult<()> {
    let n = name.chars().count();
    if n == 0 || n > MAX_ROOM_NAME_LEN || name.chars().any(char::is_control) {
        return Err(ApiError::invalid(format!(
            "room name must be 1..={MAX_ROOM_NAME_LEN} characters without control characters"
        )));
    }
    Ok(())
}

fn load_room_members(c: &rusqlite::Connection, room_id: &str) -> Result<Vec<String>, StoreError> {
    let mut st =
        c.prepare("SELECT agent_id FROM room_members WHERE room_id = ?1 ORDER BY agent_id")?;
    let rows = st.query_map([room_id], |r| r.get(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

impl Node {
    fn validate_room_members(&self, raw: &[String]) -> ApiResult<BTreeSet<String>> {
        let mut set = BTreeSet::new();
        for m in raw {
            let addr: Address = m
                .parse()
                .map_err(|_| ApiError::invalid(format!("invalid member address: {m}")))?;
            if addr == self.own {
                return Err(ApiError::invalid(
                    "cannot add this agent's own address as a room member",
                ));
            }
            set.insert(addr.to_string());
        }
        if set.len() > MAX_ROOM_MEMBERS {
            return Err(ApiError::invalid(format!(
                "room cannot exceed {MAX_ROOM_MEMBERS} members"
            )));
        }
        Ok(set)
    }
}
