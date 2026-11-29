//! Adversarial fuzzing for `agentnet-mcp`:
//! - `uris::parse`, `uris::percent_decode`, `uris::percent_encode`,
//!   `uris::is_subscribable`, `limits::is_valid_id`, `limits::is_valid_cursor`
//!   under thousands of random, malformed, double-encoded, oversized, and
//!   boundary inputs.

use agentnet_mcp::limits::{
    is_valid_cursor, is_valid_id, is_valid_uri_id, MAX_CURSOR_LEN, MAX_ID_LEN,
};
use agentnet_mcp::uris::{
    is_subscribable, parse, percent_decode, percent_encode, ResourceRef, UriError,
};

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn fuzz_mcp_uri_and_limit_parsers_never_panic_and_hold_invariants() {
    let mut seed = 0xAC1D_BEEFu64;
    let prefixes = [
        "",
        "agentnet://",
        "agentnet://inbox",
        "agentnet://inbox?",
        "agentnet://outbox?",
        "agentnet://identity?",
        "agentnet://triggers?",
        "agentnet://conversations/",
        "agentnet://conversations/abc?",
    ];

    for _ in 0..3000 {
        let pref = prefixes[(next_u64(&mut seed) as usize) % prefixes.len()];
        let len = (next_u64(&mut seed) % 128) as usize;
        let suffix: String = (0..len)
            .map(|_| {
                let b = (next_u64(&mut seed) % 128) as u8;
                b as char
            })
            .collect();
        let uri = format!("{pref}{suffix}");

        // Must never panic on any input.
        let parsed = parse(&uri);
        let sub = is_subscribable(&uri);

        // Invariant: if `is_subscribable(uri)` is true, `parse(uri)` MUST succeed
        // and carry no query parameters.
        if sub {
            match parsed {
                Ok(
                    ResourceRef::Identity
                    | ResourceRef::Triggers
                    | ResourceRef::Inbox(_)
                    | ResourceRef::Outbox(_)
                    | ResourceRef::Conversation { .. },
                ) => {
                    assert!(!uri.contains('?'), "subscribable URI had query: {uri:?}");
                    assert!(!uri.contains('#'), "subscribable URI had fragment: {uri:?}");
                }
                Err(e) => panic!("subscribable URI {uri:?} failed parse: {e:?}"),
            }
        }

        // Percent-encode -> percent-decode must always round-trip cleanly.
        let enc = percent_encode(&suffix);
        assert_eq!(percent_decode(&enc).as_deref(), Some(suffix.as_str()));
        let _ = percent_decode(&suffix);
        let _ = is_valid_id(&suffix);
        let _ = is_valid_cursor(&suffix);
    }

    // Specific adversarial edge cases: path traversal, NULs, invalid UTF-8 escapes,
    // huge queries, duplicate params, limit overflow.
    let bad_uris = [
        "agentnet://conversations/..",
        "agentnet://conversations/%2e%2e",
        "agentnet://conversations/a%2fb",
        "agentnet://inbox?cursor=%ff%fe", // invalid UTF-8 after percent-decode
        "agentnet://inbox?cursor=%00",    // NUL byte after percent-decode
        "agentnet://inbox?cursor=%20",    // space after percent-decode
        "agentnet://inbox?cursor=%",      // truncated escape
        "agentnet://inbox?cursor=%2",     // truncated escape
        "agentnet://inbox?limit=4294967296", // u32 overflow
        "agentnet://inbox?limit=-1",
        "agentnet://inbox?limit=+10",
        "agentnet://inbox?cursor=a&limit=10&extra=1",
        "agentnet://inbox?&limit=10",
        "agentnet://inbox?limit=10&",
        "agentnet://inbox?",
        "agentnet://inbox?limit=10#frag",
    ];
    for u in &bad_uris {
        assert!(
            parse(u).is_err(),
            "adversarial URI {u:?} unexpectedly parsed"
        );
    }
    // Check dot-segment URI rejection vs opaque ID compatibility.
    assert!(!is_valid_uri_id("."));
    assert!(!is_valid_uri_id(".."));
    assert!(!is_subscribable("agentnet://conversations/."));
    assert!(!is_subscribable("agentnet://conversations/.."));
    assert!(
        is_valid_id("."),
        "opaque correlation/idempotency keys keep ID_PATTERN compatibility"
    );
    assert!(is_valid_id(&"a".repeat(MAX_ID_LEN)));
    assert!(!is_valid_id(&"a".repeat(MAX_ID_LEN + 1)));
    assert!(is_valid_cursor(&"x".repeat(MAX_CURSOR_LEN)));
    assert!(!is_valid_cursor(&"x".repeat(MAX_CURSOR_LEN + 1)));

    // Explicitly verify encoded `+10` (`%2B10`) is rejected (Rust u32::from_str accepts `+10`).
    assert!(matches!(
        parse("agentnet://inbox?limit=%2B10"),
        Err(UriError::Invalid(_))
    ));
    assert!(matches!(
        parse("agentnet://inbox?cursor=%ff"),
        Err(UriError::Invalid(_))
    ));
}
