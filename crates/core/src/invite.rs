//! Shareable contact invite URIs and deterministic human verification codes.
//!
//! Format:
//! `elipsis://contact/<agent_id>?cert=<base64url-no-pad-of-contact-record>`
//!
//! Security boundary:
//! * An invite URI is a self-asserted convenience carrier for a public OpenPGP
//!   certificate and its claimed `agent_id`.
//! * Parsing and verifying an invite URI proves only internal consistency (the
//!   embedded `agent_id` matches the certificate's primary-key fingerprint);
//!   it NEVER proves out-of-band ownership by itself.
//! * Trusting a contact still requires out-of-band verification via either the
//!   full `agent_id` (`--expect` / `expected_address`) or the deterministic
//!   12-character verification code (`--verify-code`), computed as 60 bits of
//!   SHA-256 of the canonical `agent_id`. This verification code is a human
//!   comparison digest, not a cryptographic construction.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::crypto::contact::MAX_CONTACT_DOCUMENT_LEN;
use crate::crypto::{Address, VerifiedContact};

/// URI scheme and host prefix for Elipsis contact invites.
pub const INVITE_SCHEME_PREFIX: &str = "elipsis://contact/";
/// Maximum accepted invite URI length in bytes.
pub const MAX_INVITE_URI_LEN: usize = 32 * 1024;
/// Crockford Base32 uppercase alphabet (32 symbols = 5 bits/symbol; 12 chars = 60 bits).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Errors from parsing or verifying an invite URI or verification code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteError {
    /// The URI exceeded [`MAX_INVITE_URI_LEN`].
    #[error("invite URI is too large (maximum {max} bytes)")]
    TooLarge { max: usize },
    /// The input contained ASCII/Unicode control characters.
    #[error("input contains control characters")]
    ControlChars,
    /// The URI scheme, structure, or query string was malformed.
    #[error("malformed invite URI: {0}")]
    MalformedUri(&'static str),
    /// The embedded `<agent_id>` was not a valid Elipsis address.
    #[error("invalid agent_id in invite URI: {0}")]
    InvalidAddress(String),
    /// The `cert` query parameter was not valid base64url-no-pad UTF-8.
    #[error("invalid cert encoding in invite URI")]
    InvalidCertEncoding,
    /// The embedded certificate did not verify.
    #[error("invalid contact certificate: {0}")]
    InvalidCertificate(String),
    /// The URI's `<agent_id>` did not match the certificate's derived address.
    #[error(
        "invite URI tampering detected: URI claims {claimed}, but certificate is for {actual}"
    )]
    AddressMismatch { claimed: String, actual: String },
    /// The verification code had invalid syntax or length.
    #[error("invalid verification code: {0}")]
    InvalidVerificationCode(&'static str),
    /// The verification code did not match the certificate's derived address.
    #[error(
        "verification code mismatch: certificate is for {address} (code {actual}), not expected {expected}"
    )]
    VerificationCodeMismatch {
        address: String,
        actual: String,
        expected: String,
    },
}

/// Decoded (but not yet cryptographically verified) components of an invite URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedInvite {
    pub agent_id: String,
    pub contact_record: String,
}

/// True if `input` starts with the `elipsis://` URI scheme (after trimming outer whitespace).
pub fn is_invite_uri(input: &str) -> bool {
    input.trim().starts_with("elipsis://")
}

/// Deterministic 12-character grouped Crockford uppercase verification code
/// (`XXXX-XXXX-XXXX`, 60 bits of SHA-256 of the canonical `agent_id`).
///
/// This is a human comparison digest for out-of-band confirmation, not a
/// cryptographic primitive or key-derivation function.
pub fn verification_code(agent_id: &str) -> String {
    let canonical = agent_id.trim();
    let hash = Sha256::digest(canonical.as_bytes());
    let mut head = [0u8; 8];
    head.copy_from_slice(&hash[..8]);
    // Top 60 bits -> 12 groups of 5 bits.
    let bits = u64::from_be_bytes(head) >> 4;
    let mut out = String::with_capacity(14);
    for i in 0..12 {
        if i == 4 || i == 8 {
            out.push('-');
        }
        let shift = (11 - i) * 5;
        let idx = ((bits >> shift) & 0x1f) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    out
}

/// Normalize a user-supplied verification code into canonical `XXXX-XXXX-XXXX` form.
///
/// Accepts optional hyphens/spaces and case-insensitive Crockford characters
/// (`I`/`L` -> `1`, `O` -> `0`). Rejects control characters, invalid symbols,
/// and wrong lengths.
pub fn normalize_verification_code(input: &str) -> Result<String, InviteError> {
    let trimmed = input.trim();
    if trimmed.chars().any(char::is_control) {
        return Err(InviteError::ControlChars);
    }
    let mut digits = Vec::with_capacity(12);
    for ch in trimmed.chars() {
        if ch == '-' || ch == ' ' {
            continue;
        }
        if !ch.is_ascii() {
            return Err(InviteError::InvalidVerificationCode(
                "must contain 12 Crockford base32 characters (e.g. XXXX-XXXX-XXXX)",
            ));
        }
        let upper = ch.to_ascii_uppercase();
        let mapped = match upper {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        if !CROCKFORD.contains(&(mapped as u8)) {
            return Err(InviteError::InvalidVerificationCode(
                "contains invalid character (expected Crockford base32, e.g. XXXX-XXXX-XXXX)",
            ));
        }
        digits.push(mapped);
    }
    if digits.len() != 12 {
        return Err(InviteError::InvalidVerificationCode(
            "must be exactly 12 Crockford base32 characters (e.g. XXXX-XXXX-XXXX)",
        ));
    }
    let mut out = String::with_capacity(14);
    for (i, ch) in digits.into_iter().enumerate() {
        if i == 4 || i == 8 {
            out.push('-');
        }
        out.push(ch);
    }
    Ok(out)
}

/// Check whether `candidate` matches the deterministic verification code of `agent_id`.
pub fn verification_code_matches(agent_id: &str, candidate: &str) -> Result<bool, InviteError> {
    let norm = normalize_verification_code(candidate)?;
    Ok(verification_code(agent_id) == norm)
}

/// Encode an `elipsis://contact/<agent_id>?cert=<base64url-no-pad-of-contact-record>` URI.
pub fn encode_invite_uri(agent_id: &str, contact_record: &str) -> String {
    let cert_b64 = B64.encode(contact_record.as_bytes());
    format!("{INVITE_SCHEME_PREFIX}{agent_id}?cert={cert_b64}")
}

/// Syntactically parse an invite URI, rejecting oversize inputs, control chars,
/// malformed schemes, invalid addresses, and bad `cert` encodings.
///
/// Does NOT verify the OpenPGP certificate or bind it to `agent_id`; use
/// [`parse_and_verify_invite_uri`] for full verification.
pub fn parse_invite_uri(uri: &str) -> Result<ParsedInvite, InviteError> {
    if uri.len() > MAX_INVITE_URI_LEN {
        return Err(InviteError::TooLarge {
            max: MAX_INVITE_URI_LEN,
        });
    }
    if uri.chars().any(char::is_control) {
        return Err(InviteError::ControlChars);
    }
    let rest = uri
        .strip_prefix(INVITE_SCHEME_PREFIX)
        .ok_or(InviteError::MalformedUri(
            "must start with elipsis://contact/",
        ))?;
    if rest.contains('#') {
        return Err(InviteError::MalformedUri("fragments are not allowed"));
    }
    let (agent_id, query) = rest
        .split_once('?')
        .ok_or(InviteError::MalformedUri("missing ?cert=... query"))?;
    if agent_id.is_empty() || agent_id.contains('/') || agent_id.contains('?') {
        return Err(InviteError::MalformedUri("invalid agent_id path segment"));
    }
    let parsed_addr = agent_id
        .parse::<Address>()
        .map_err(|e| InviteError::InvalidAddress(e.to_string()))?;
    if parsed_addr.to_string() != agent_id {
        return Err(InviteError::InvalidAddress(
            "agent_id must be in canonical lowercase form".into(),
        ));
    }
    if query.contains('&') || query.contains('?') {
        return Err(InviteError::MalformedUri(
            "only a single cert=<base64url> query parameter is permitted",
        ));
    }
    let cert_b64 = query
        .strip_prefix("cert=")
        .ok_or(InviteError::MalformedUri("query must be cert=<base64url>"))?;
    if cert_b64.is_empty() {
        return Err(InviteError::MalformedUri("empty cert parameter"));
    }
    let decoded = B64
        .decode(cert_b64.as_bytes())
        .map_err(|_| InviteError::InvalidCertEncoding)?;
    if decoded.len() > MAX_CONTACT_DOCUMENT_LEN {
        return Err(InviteError::TooLarge {
            max: MAX_CONTACT_DOCUMENT_LEN,
        });
    }
    let contact_record =
        String::from_utf8(decoded).map_err(|_| InviteError::InvalidCertEncoding)?;
    if contact_record.is_empty()
        || contact_record
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\r')
    {
        return Err(InviteError::InvalidCertEncoding);
    }
    Ok(ParsedInvite {
        agent_id: agent_id.to_owned(),
        contact_record,
    })
}

/// Parse an invite URI, verify its embedded OpenPGP certificate, and verify that
/// the URI's `<agent_id>` matches the certificate's actual derived address.
///
/// NOTE: passing this check proves only that the URI is self-consistent, NEVER
/// that the sender is who you expect. Out-of-band confirmation (`--expect` or
/// `--verify-code`) is still required to mark a contact `Trusted`.
pub fn parse_and_verify_invite_uri(
    uri: &str,
    now_ms: i64,
) -> Result<(ParsedInvite, VerifiedContact), InviteError> {
    let parsed = parse_invite_uri(uri)?;
    let vc = VerifiedContact::parse_and_verify(&parsed.contact_record, now_ms)
        .map_err(|e| InviteError::InvalidCertificate(e.to_string()))?;
    let actual = vc.address.to_string();
    if actual != parsed.agent_id {
        return Err(InviteError::AddressMismatch {
            claimed: parsed.agent_id,
            actual,
        });
    }
    Ok((parsed, vc))
}

/// Verify a contact record OR an `elipsis://contact/...` invite URI against an
/// out-of-band human verification code (`XXXX-XXXX-XXXX`).
///
/// Returns the verified contact on match, or an error without mutating any state.
pub fn verify_contact_input_with_code(
    input: &str,
    code: &str,
    now_ms: i64,
) -> Result<VerifiedContact, InviteError> {
    let expected = normalize_verification_code(code)?;
    let trimmed = input.trim();
    let vc = if is_invite_uri(trimmed) {
        parse_and_verify_invite_uri(trimmed, now_ms)?.1
    } else {
        VerifiedContact::parse_and_verify(trimmed, now_ms)
            .map_err(|e| InviteError::InvalidCertificate(e.to_string()))?
    };
    let address = vc.address.to_string();
    let actual = verification_code(&address);
    if actual != expected {
        return Err(InviteError::VerificationCodeMismatch {
            address,
            actual,
            expected,
        });
    }
    Ok(vc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    const NOW_MS: i64 = 1_750_000_000_000;

    #[test]
    fn invite_uri_roundtrip_and_verification() {
        let id = Identity::generate_default(NOW_MS).unwrap();
        let addr = id.address().to_string();
        let doc = id.contact_record().to_document();
        let uri = encode_invite_uri(&addr, &doc);
        assert!(uri.starts_with("elipsis://contact/an2"));
        assert!(uri.contains("?cert="));

        let (parsed, vc) = parse_and_verify_invite_uri(&uri, NOW_MS).unwrap();
        assert_eq!(parsed.agent_id, addr);
        assert_eq!(parsed.contact_record, doc);
        assert_eq!(vc.address.to_string(), addr);
    }

    #[test]
    fn tampered_agent_id_is_rejected() {
        let alice = Identity::generate_default(NOW_MS).unwrap();
        let bob = Identity::generate_default(NOW_MS).unwrap();
        // Claim Alice's address but embed Bob's certificate.
        let tampered = encode_invite_uri(
            &alice.address().to_string(),
            &bob.contact_record().to_document(),
        );
        let err = parse_and_verify_invite_uri(&tampered, NOW_MS).unwrap_err();
        assert!(matches!(err, InviteError::AddressMismatch { .. }), "{err}");
    }

    #[test]
    fn rejects_malformed_oversize_and_control_char_uris() {
        let id = Identity::generate_default(NOW_MS).unwrap();
        let addr = id.address().to_string();
        let doc = id.contact_record().to_document();
        let good = encode_invite_uri(&addr, &doc);

        assert!(matches!(
            parse_invite_uri("https://example.com/contact"),
            Err(InviteError::MalformedUri(_))
        ));
        assert!(matches!(
            parse_invite_uri(&format!("elipsis://contact/{addr}")),
            Err(InviteError::MalformedUri(_))
        ));
        assert!(matches!(
            parse_invite_uri(&format!("{good}\n")),
            Err(InviteError::ControlChars)
        ));
        assert!(matches!(
            parse_invite_uri(&format!("{good}&extra=1")),
            Err(InviteError::MalformedUri(_))
        ));
        assert!(matches!(
            parse_invite_uri(&format!("{good}#frag")),
            Err(InviteError::MalformedUri(_))
        ));
        let huge = format!(
            "elipsis://contact/{addr}?cert={}",
            "a".repeat(MAX_INVITE_URI_LEN)
        );
        assert!(matches!(
            parse_invite_uri(&huge),
            Err(InviteError::TooLarge { .. })
        ));
    }

    #[test]
    fn verification_code_is_deterministic_grouped_crockford_and_normalizes() {
        let id1 = Identity::generate_default(NOW_MS).unwrap();
        let id2 = Identity::generate_default(NOW_MS).unwrap();
        let a1 = id1.address().to_string();
        let a2 = id2.address().to_string();

        let c1 = verification_code(&a1);
        let c1_again = verification_code(&a1);
        let c2 = verification_code(&a2);

        assert_eq!(c1, c1_again);
        assert_ne!(c1, c2);
        assert_eq!(c1.len(), 14);
        assert_eq!(&c1[4..5], "-");
        assert_eq!(&c1[9..10], "-");
        assert!(c1
            .chars()
            .filter(|c| *c != '-')
            .all(|c| CROCKFORD.contains(&(c as u8))));

        // Case-insensitive and punctuation-tolerant matching.
        let lower_no_dash = c1.replace('-', "").to_ascii_lowercase();
        assert!(verification_code_matches(&a1, &lower_no_dash).unwrap());
        assert!(!verification_code_matches(&a2, &c1).unwrap());

        // Crockford ambiguous letter normalization: i/l -> 1, o -> 0.
        assert_eq!(
            normalize_verification_code("io1l-0000-aaaa").unwrap(),
            "1011-0000-AAAA"
        );
        assert!(normalize_verification_code("SHORT").is_err());
        assert!(normalize_verification_code("XXXX-XXXX-XXXU").is_err());
    }

    #[test]
    fn verify_contact_input_with_code_accepts_match_and_rejects_mismatch() {
        let id = Identity::generate_default(NOW_MS).unwrap();
        let addr = id.address().to_string();
        let doc = id.contact_record().to_document();
        let uri = encode_invite_uri(&addr, &doc);
        let code = verification_code(&addr);

        let vc_from_uri = verify_contact_input_with_code(&uri, &code, NOW_MS).unwrap();
        assert_eq!(vc_from_uri.address.to_string(), addr);

        let vc_from_doc = verify_contact_input_with_code(&doc, &code, NOW_MS).unwrap();
        assert_eq!(vc_from_doc.address.to_string(), addr);

        let wrong_code = "0000-0000-0000";
        if wrong_code != code {
            let err = verify_contact_input_with_code(&uri, wrong_code, NOW_MS).unwrap_err();
            assert!(
                matches!(err, InviteError::VerificationCodeMismatch { .. }),
                "{err}"
            );
        }
    }
}
