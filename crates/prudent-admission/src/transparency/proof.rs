//! Inclusion-proof and checkpoint verification wrappers.
//!
//! The math itself lives in `sigstore-merkle` (RFC 6962 inclusion-
//! proof, hashes per the trillian/CT convention) and `signed_note`
//! (the Sigstore checkpoint signature framing). This module:
//!
//! 1. Wraps both with L7 size caps + L11 discriminated error variants.
//! 2. Parses the `tlog_checkpoint::CheckpointText` text body to extract
//!    `origin / size / root_hash` so callers see typed fields rather
//!    than a string-keyed structure.
//! 3. Defers tile-walking to a later module; the gate scope verifies
//!    the inclusion proof the Rekor API directly returned.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use prudent_core::transparency::{CheckpointRef, ContentInclusion};

use sigstore_merkle::proof::verify_inclusion_proof as merkle_verify;
use sigstore_types::Sha256Hash;
use std::collections::BTreeSet;
use thiserror::Error;
use tlog_checkpoint::CheckpointText;

use super::cache::SignedCheckpoint;

/// Maximum byte length of a checkpoint note (signed_note framing).
///
/// A checkpoint note is `origin\nsize\nbase64(root_hash)\n[extensions]\n\n<sigs>`.
/// In Sigstore's deployments the body is a few hundred bytes; even with
/// witness cosignatures (Phase 1D) it fits comfortably in 16 KiB. We
/// cap at that to bound the parser's exposure (L7).
pub const MAX_CHECKPOINT_BYTES: usize = 16 * 1024;
/// Same count bound as the upstream note parser; at least 16 are supported.
pub const MAX_CHECKPOINT_SIGNATURES: usize = 100;
pub const MAX_CHECKPOINT_VERIFIER_KEY_BYTES: usize = 4096;
pub const MAX_CHECKPOINT_ORIGIN_BYTES: usize = 512;
pub const MAX_CHECKPOINT_KEY_NAME_BYTES: usize = 255;
pub const MAX_CHECKPOINT_LINE_BYTES: usize = 4096;
pub const MAX_CHECKPOINT_EXTENSION_LINES: usize = 32;

/// Maximum number of merkle-path entries we will verify against.
///
/// `sigstore-merkle` enforces a tight `expected_inclusion_proof_length`
/// internally; we additionally pre-cap here so an attacker can't make
/// us allocate a giant `Vec<Sha256Hash>` before the math runs. The
/// `prudent_core::transparency::ContentInclusion` shape caps at
/// `MAX_CONTENT_PROOF_HASHES = 32` for decoded credentials; we mirror that.
pub const MAX_INCLUSION_PROOF_HASHES: usize = 32;

/// Errors returned by inclusion-proof and checkpoint verification.
///
/// One discriminator per failure mode per L11: a verifier (1A.5)
/// reporting "transparency: ProofTooLong(56)" vs.
/// "transparency: CheckpointSizeMismatch { ... }" gives operators
/// enough to diagnose without re-tracing the verifier's path.
#[derive(Debug, Error)]
pub enum ProofError {
    /// Inclusion proof carried more sibling hashes than we'll accept.
    #[error("inclusion proof has {0} hashes; max {MAX_INCLUSION_PROOF_HASHES}")]
    ProofTooLong(usize),

    /// Checkpoint note exceeded the L7 size cap.
    #[error("checkpoint note exceeds {MAX_CHECKPOINT_BYTES} bytes: {0} bytes")]
    CheckpointTooLarge(usize),

    #[error("checkpoint verifier key exceeds {MAX_CHECKPOINT_VERIFIER_KEY_BYTES} bytes")]
    CheckpointVerifierTooLarge,

    #[error("expected checkpoint origin exceeds {MAX_CHECKPOINT_ORIGIN_BYTES} bytes")]
    CheckpointExpectedOriginTooLarge,

    #[error("checkpoint has more than {MAX_CHECKPOINT_SIGNATURES} signatures")]
    CheckpointTooManySignatures,

    #[error("checkpoint repeats a signer name and key ID")]
    CheckpointDuplicateSigner,

    #[error("checkpoint {field} has {actual} bytes; max {max}")]
    CheckpointFieldTooLarge {
        field: &'static str,
        actual: usize,
        max: usize,
    },

    #[error("checkpoint has more than {MAX_CHECKPOINT_EXTENSION_LINES} extension lines")]
    CheckpointTooManyExtensions,

    /// Checkpoint note text could not be parsed (see
    /// `tlog_checkpoint::MalformedCheckpointTextError`).
    #[error("checkpoint note malformed: not a parseable Sigstore checkpoint body")]
    CheckpointMalformed,

    /// The `signed_note` envelope wrapping the checkpoint text was
    /// rejected — either the framing was wrong or no known verifier
    /// produced a valid signature.
    #[error("checkpoint signed-note envelope rejected: {0}")]
    CheckpointSignature(String),

    /// The cached `SignedCheckpoint`'s `tree_size` and the proof's
    /// claim disagree. The verifier must refresh STH before retrying.
    #[error("inclusion proof tree_size {proof} != cached STH tree_size {sth}")]
    CheckpointSizeMismatch { proof: u64, sth: u64 },

    /// The cached `SignedCheckpoint`'s `root_hash` and the proof's
    /// claim disagree at matching `tree_size`. Indicates a log split-
    /// view or a stale cache.
    #[error("inclusion proof root_hash != cached STH root_hash at tree_size {tree_size}")]
    CheckpointRootMismatch { tree_size: u64 },

    /// The proof's `log_index` was outside `[0, tree_size)`.
    #[error("inclusion proof log_index {index} out of range for tree_size {tree_size}")]
    IndexOutOfRange { index: u64, tree_size: u64 },

    /// `sigstore-merkle::verify_inclusion_proof` rejected the proof.
    /// We don't surface the underlying string — it's a math error;
    /// the discriminator + the index + tree_size are what the
    /// verifier logs need.
    #[error("merkle inclusion-proof verification failed: {0}")]
    VerificationFailed(String),

    /// The checkpoint note's `origin` did not match the verifier's
    /// expectation. Defends against operator misconfiguration where
    /// the same C2SP `vkey` is (re-)used across logs with different
    /// origins; the signature would verify against the wrong log
    /// without this check.
    #[error("checkpoint origin mismatch: expected {expected:?}, got {actual:?}")]
    CheckpointOriginMismatch { expected: String, actual: String },
}

/// Wraps `sigstore-merkle::proof::verify_inclusion_proof` with L7 caps
/// and adapts the detached [`ContentInclusion`] shape to
/// the `sigstore-merkle` API.
///
/// The verifier (1A.5) calls this with:
/// - `leaf_hash` = SHA-256(0x00 || canonical Rekor entry JSON), reconstructed
///   from the exact signed artifact/private commitment per ADR-0091. Never a
///   UUID, raw commitment, or bare credential-payload hash.
/// - `proof` = the detached `ContentInclusion`.
/// - `expected_root` = the cached `SignedCheckpoint`'s `root_hash`.
///
/// Returns `Ok(())` if and only if the proof reconstructs to the
/// expected root.
pub fn verify_inclusion_proof(
    leaf_hash: &[u8; 32],
    proof: &ContentInclusion,
    expected_root: &[u8; 32],
) -> Result<(), ProofError> {
    if proof.merkle_path.len() > MAX_INCLUSION_PROOF_HASHES {
        return Err(ProofError::ProofTooLong(proof.merkle_path.len()));
    }

    let tree_size = proof.checkpoint.tree_size;
    if tree_size == 0 || proof.log_index >= tree_size {
        return Err(ProofError::IndexOutOfRange {
            index: proof.log_index,
            tree_size,
        });
    }

    let leaf = Sha256Hash::from_bytes(*leaf_hash);
    let root = Sha256Hash::from_bytes(*expected_root);
    let path: Vec<Sha256Hash> = proof
        .merkle_path
        .iter()
        .map(|h| Sha256Hash::from_bytes(*h))
        .collect();

    merkle_verify(&leaf, proof.log_index, tree_size, &path, &root)
        .map_err(|e| ProofError::VerificationFailed(e.to_string()))
}

/// Decode + signature-verify a checkpoint note. The `verifier_key`
/// parameter is the C2SP "vkey" string the Rekor log publishes
/// (origin name + base64 key blob + key-type tag).
///
/// If `expected_origin` is `Some`, the parsed checkpoint's origin
/// field MUST equal it; otherwise [`ProofError::CheckpointOriginMismatch`]
/// is returned. This is the operator-misconfiguration guard: a C2SP
/// `vkey` re-used across logs would otherwise verify a checkpoint
/// for the wrong log silently. Pass `None` only when the caller has
/// pinned the origin elsewhere (e.g., during ingest_checkpoint testing).
///
/// On success returns a `SignedCheckpoint` whose `tree_size`,
/// `root_hash`, and `origin` were extracted from the verified note
/// body. The note's raw bytes are preserved in `note_bytes` so a
/// cache can persist + re-verify offline without round-tripping the
/// parse. `observed_at` records the wall-clock time the caller
/// observed the bytes — NOT any timestamp embedded in the checkpoint
/// body (C2SP notes don't carry one).
pub fn verify_signed_checkpoint(
    note_bytes: &[u8],
    verifier_key: &str,
    expected_origin: Option<&str>,
    now_secs: u64,
) -> Result<SignedCheckpoint, ProofError> {
    if note_bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(ProofError::CheckpointTooLarge(note_bytes.len()));
    }
    if expected_origin.is_some_and(|o| o.len() > MAX_CHECKPOINT_ORIGIN_BYTES) {
        return Err(ProofError::CheckpointExpectedOriginTooLarge);
    }
    let verifier = checkpoint_verifier(verifier_key)?;
    checkpoint_field_bounds(note_bytes)?;
    let note = signed_note::Note::from_bytes(note_bytes)
        .map_err(|e| ProofError::CheckpointSignature(e.to_string()))?;
    if note.signatures().len() > MAX_CHECKPOINT_SIGNATURES {
        return Err(ProofError::CheckpointTooManySignatures);
    }
    // Generic notes deduplicate signers; C2SP tlog-checkpoint forbids a
    // repeated (name, ID), including repetitions of unknown witness keys.
    let mut signers = BTreeSet::new();
    for signature in note.signatures() {
        if !signers.insert((signature.name().as_str(), signature.id())) {
            return Err(ProofError::CheckpointDuplicateSigner);
        }
    }
    let verifiers = signed_note::VerifierList::new(vec![Box::new(verifier)]);
    note.verify(&verifiers)
        .map_err(|e| ProofError::CheckpointSignature(e.to_string()))?;

    let checkpoint =
        CheckpointText::from_bytes(note.text()).map_err(|_| ProofError::CheckpointMalformed)?;

    if let Some(expected) = expected_origin {
        if checkpoint.origin() != expected {
            return Err(ProofError::CheckpointOriginMismatch {
                expected: expected.to_string(),
                actual: checkpoint.origin().to_string(),
            });
        }
    }

    Ok(SignedCheckpoint {
        origin: checkpoint.origin().to_string(),
        tree_size: checkpoint.size(),
        root_hash: checkpoint.hash().0,
        note_bytes: note_bytes.to_vec(),
        observed_at: now_secs,
    })
}

// Only resource preflight: the upstream standard parsers still decide syntax,
// canonical decimal/base64, text/signature boundaries and signature validity.
fn checkpoint_field_bounds(bytes: &[u8]) -> Result<(), ProofError> {
    let separator = bytes
        .windows(2)
        .rposition(|w| w == b"\n\n")
        .ok_or(ProofError::CheckpointMalformed)?;
    for line in bytes.split(|b| *b == b'\n') {
        if line.len() > MAX_CHECKPOINT_LINE_BYTES {
            return Err(ProofError::CheckpointFieldTooLarge {
                field: "line",
                actual: line.len(),
                max: MAX_CHECKPOINT_LINE_BYTES,
            });
        }
        if let Some(signature) = line.strip_prefix("— ".as_bytes()) {
            let name_len = signature
                .iter()
                .position(|b| *b == b' ')
                .unwrap_or(signature.len());
            if name_len > MAX_CHECKPOINT_KEY_NAME_BYTES {
                return Err(ProofError::CheckpointFieldTooLarge {
                    field: "signer name",
                    actual: name_len,
                    max: MAX_CHECKPOINT_KEY_NAME_BYTES,
                });
            }
        }
    }
    let mut lines = bytes[..separator].split(|b| *b == b'\n');
    let origin = lines.next().ok_or(ProofError::CheckpointMalformed)?;
    if origin.len() > MAX_CHECKPOINT_ORIGIN_BYTES {
        return Err(ProofError::CheckpointFieldTooLarge {
            field: "origin",
            actual: origin.len(),
            max: MAX_CHECKPOINT_ORIGIN_BYTES,
        });
    }
    // Remaining mandatory fields are size/root; all others are extensions.
    if lines.count() > 2 + MAX_CHECKPOINT_EXTENSION_LINES {
        return Err(ProofError::CheckpointTooManyExtensions);
    }
    if bytes[separator + 2..]
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .count()
        > MAX_CHECKPOINT_SIGNATURES
    {
        return Err(ProofError::CheckpointTooManySignatures);
    }
    Ok(())
}

/// Bounded, single-suite verifier parsing shared by pinning and verification.
pub(crate) fn checkpoint_verifier(
    key: &str,
) -> Result<signed_note::Ed25519NoteVerifier, ProofError> {
    if key.len() > MAX_CHECKPOINT_VERIFIER_KEY_BYTES {
        return Err(ProofError::CheckpointVerifierTooLarge);
    }
    // C2SP key IDs use exactly eight lowercase hexadecimal characters.
    // Only the first two '+' characters delimit fields: base64 may contain '+'.
    let (name, rest) = key
        .split_once('+')
        .ok_or_else(|| ProofError::CheckpointSignature("missing verifier fields".into()))?;
    if name.len() > MAX_CHECKPOINT_KEY_NAME_BYTES {
        return Err(ProofError::CheckpointFieldTooLarge {
            field: "verifier name",
            actual: name.len(),
            max: MAX_CHECKPOINT_KEY_NAME_BYTES,
        });
    }
    let (hint, _) = rest
        .split_once('+')
        .ok_or_else(|| ProofError::CheckpointSignature("missing verifier key".into()))?;
    if hint.len() != 8
        || !hint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProofError::CheckpointSignature(
            "noncanonical verifier key ID".into(),
        ));
    }
    signed_note::Ed25519NoteVerifier::new_from_encoded_key(key)
        .map_err(|e| ProofError::CheckpointSignature(e.to_string()))
}

/// Helper for callers that have the raw Rekor V2 `root_hash` /
/// `tree_size` and want to cross-check a proof against a cached STH
/// before invoking `verify_inclusion_proof`.
///
/// Receipt checkpoint references contain only size/root. Authenticate a note
/// independently against the pinned key and origin before selecting this cache
/// state; the reference cannot authenticate itself or establish freshness.
pub fn check_proof_matches_sth(
    proof: &ContentInclusion,
    sth: &SignedCheckpoint,
) -> Result<(), ProofError> {
    check_checkpoint_matches(&proof.checkpoint, sth.tree_size, &sth.root_hash)
}

pub(super) fn check_checkpoint_matches(
    reference: &CheckpointRef,
    tree_size: u64,
    root_hash: &[u8; 32],
) -> Result<(), ProofError> {
    if reference.tree_size != tree_size {
        return Err(ProofError::CheckpointSizeMismatch {
            proof: reference.tree_size,
            sth: tree_size,
        });
    }
    if reference.root_hash != *root_hash {
        return Err(ProofError::CheckpointRootMismatch { tree_size });
    }
    Ok(())
}

/// Convenience helper: SHA-256-hash a credential's CBOR payload with
/// the RFC 6962 leaf-prefix (`0x00 ‖ data`). The Rekor v2 log treats
/// each entry's `body` as the leaf data; the leaf hash that lands in
/// the tree is `SHA-256(0x00 ‖ body)`. The caller is responsible for
/// providing the canonical body bytes — typically the
/// `HybridEnvelope*::encode()` output for the credential being
/// receipted.
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    *sigstore_merkle::tree::hash_leaf(data).as_bytes()
}

/// Base64-decode the `root_hash` field a Rekor V2 `ContentInclusionV2`
/// returns (the API gives back a 32-byte SHA-256 as standard base64).
/// Surfaces L11-discriminated errors so callers don't paper over a
/// malformed response.
pub fn parse_base64_root_hash(s: &str) -> Result<[u8; 32], ProofError> {
    // A base64-decode failure is a format error, not a signature
    // error — emit `CheckpointMalformed` so the discriminator matches
    // the wrong-length branch below.
    let bytes = BASE64
        .decode(s)
        .map_err(|_| ProofError::CheckpointMalformed)?;
    if bytes.len() != 32 {
        return Err(ProofError::CheckpointMalformed);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::transparency::CheckpointRef;
    use sha2::{Digest, Sha256};

    fn rfc6962_leaf(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0u8]);
        h.update(data);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    fn rfc6962_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([1u8]);
        h.update(left);
        h.update(right);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    #[test]
    fn leaf_hash_matches_rfc6962() {
        let data = b"some-credential-bytes";
        assert_eq!(leaf_hash(data), rfc6962_leaf(data));
    }

    #[test]
    fn verify_inclusion_proof_two_leaves_left() {
        // Tree of 2 leaves; verify the left leaf with the right as
        // sibling.
        let l0 = rfc6962_leaf(b"leaf-0");
        let l1 = rfc6962_leaf(b"leaf-1");
        let root = rfc6962_node(&l0, &l1);

        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: vec![l1],
            checkpoint: CheckpointRef {
                tree_size: 2,
                root_hash: root,
            },
        };
        verify_inclusion_proof(&l0, &proof, &root).expect("left-leaf proof verifies");
    }

    #[test]
    fn verify_inclusion_proof_two_leaves_right() {
        let l0 = rfc6962_leaf(b"leaf-0");
        let l1 = rfc6962_leaf(b"leaf-1");
        let root = rfc6962_node(&l0, &l1);

        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 1,
            merkle_path: vec![l0],
            checkpoint: CheckpointRef {
                tree_size: 2,
                root_hash: root,
            },
        };
        verify_inclusion_proof(&l1, &proof, &root).expect("right-leaf proof verifies");
    }

    #[test]
    fn verify_inclusion_proof_rejects_tampered_sibling() {
        let l0 = rfc6962_leaf(b"leaf-0");
        let l1 = rfc6962_leaf(b"leaf-1");
        let root = rfc6962_node(&l0, &l1);

        let mut tampered = l1;
        tampered[0] ^= 0xFF;

        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: vec![tampered],
            checkpoint: CheckpointRef {
                tree_size: 2,
                root_hash: root,
            },
        };
        let err = verify_inclusion_proof(&l0, &proof, &root).unwrap_err();
        assert!(matches!(err, ProofError::VerificationFailed(_)));
    }

    #[test]
    fn verify_inclusion_proof_rejects_index_out_of_range() {
        let l0 = rfc6962_leaf(b"leaf-0");
        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 5,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 1,
                root_hash: l0,
            },
        };
        let err = verify_inclusion_proof(&l0, &proof, &l0).unwrap_err();
        assert!(matches!(
            err,
            ProofError::IndexOutOfRange {
                index: 5,
                tree_size: 1
            }
        ));
    }

    #[test]
    fn verify_inclusion_proof_rejects_zero_tree_size() {
        let l0 = rfc6962_leaf(b"leaf-0");
        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 0,
                root_hash: [0u8; 32],
            },
        };
        let err = verify_inclusion_proof(&l0, &proof, &[0u8; 32]).unwrap_err();
        assert!(matches!(
            err,
            ProofError::IndexOutOfRange {
                index: 0,
                tree_size: 0
            }
        ));
    }

    #[test]
    fn verify_inclusion_proof_rejects_oversize_path() {
        let l0 = rfc6962_leaf(b"leaf-0");
        let path = vec![[0u8; 32]; MAX_INCLUSION_PROOF_HASHES + 1];
        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: path,
            checkpoint: CheckpointRef {
                tree_size: 1 << 33,
                root_hash: [0u8; 32],
            },
        };
        let err = verify_inclusion_proof(&l0, &proof, &[0u8; 32]).unwrap_err();
        assert!(matches!(err, ProofError::ProofTooLong(n) if n == MAX_INCLUSION_PROOF_HASHES + 1));
    }

    #[test]
    fn verify_signed_checkpoint_rejects_oversize_note() {
        let huge = vec![b'A'; MAX_CHECKPOINT_BYTES + 1];
        let err = verify_signed_checkpoint(&huge, "ignored", None, 0).unwrap_err();
        assert!(matches!(err, ProofError::CheckpointTooLarge(_)));
    }

    #[test]
    fn verify_signed_checkpoint_rejects_garbage_note() {
        let bad = b"not-a-note";
        let err = verify_signed_checkpoint(bad, "ignored", None, 0).unwrap_err();
        assert!(matches!(err, ProofError::CheckpointSignature(_)));
    }

    /// Deterministic dedicated log fixture key, with no encoded private-key string.
    fn deterministic_signed_note_key(
        origin: &str,
        seed: u8,
    ) -> (signed_note::Ed25519NoteSigner, String) {
        let name = signed_note::KeyName::new(origin.to_owned()).expect("valid fixture name");
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let vkey = signed_note::new_encoded_ed25519_verifier_key(&name, &key.verifying_key());
        (signed_note::Ed25519NoteSigner::new(name, key), vkey)
    }

    #[test]
    fn verify_signed_checkpoint_happy_path_and_origin_mismatch() {
        // Round-trip a hand-built ed25519 signed note through
        // verify_signed_checkpoint with both correct and wrong
        // expected_origin values.
        let origin = "rekor.example.com/log-1";
        let (signer, vkey) = deterministic_signed_note_key(origin, 0x07);

        // Build a synthetic checkpoint body. tlog_checkpoint encodes
        // `<origin>\n<size>\n<base64-root-hash>\n` (no extension here).
        let tree_size = 42u64;
        let root_hash = [0x77u8; 32];
        let body = format!("{origin}\n{tree_size}\n{}\n", BASE64.encode(root_hash));
        let mut note = signed_note::Note::new(body.as_bytes(), &[]).expect("note new");
        note.add_sigs(&[&signer]).expect("sign note");
        let note_bytes = note.to_bytes();

        // Happy path: expected_origin matches.
        let sc = verify_signed_checkpoint(&note_bytes, &vkey, Some(origin), 1_700_000_000)
            .expect("happy-path verify");
        assert_eq!(sc.origin, origin);
        assert_eq!(sc.tree_size, tree_size);
        assert_eq!(sc.root_hash, root_hash);
        assert_eq!(sc.note_bytes, note_bytes);
        assert_eq!(sc.observed_at, 1_700_000_000);

        // No origin pin: still verifies.
        let sc2 = verify_signed_checkpoint(&note_bytes, &vkey, None, 0).expect("no-pin verify");
        assert_eq!(sc2.origin, origin);

        // Origin mismatch: rejected with the new L11 discriminator.
        let err =
            verify_signed_checkpoint(&note_bytes, &vkey, Some("wrong-origin"), 0).unwrap_err();
        assert!(matches!(
            err,
            ProofError::CheckpointOriginMismatch { ref actual, ref expected }
                if actual == origin && expected == "wrong-origin"
        ));
    }

    #[test]
    fn parse_base64_root_hash_rejects_malformed_base64() {
        // A base64-decode failure should now surface as CheckpointMalformed,
        // not CheckpointSignature (review fix).
        let err = parse_base64_root_hash("!!!not-base64!!!").unwrap_err();
        assert!(matches!(err, ProofError::CheckpointMalformed));
    }

    #[test]
    fn check_proof_matches_sth_size_mismatch() {
        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 5,
                root_hash: [0u8; 32],
            },
        };
        let sth = SignedCheckpoint {
            origin: "x".into(),
            tree_size: 6,
            root_hash: [0u8; 32],
            note_bytes: vec![],
            observed_at: 0,
        };
        let err = check_proof_matches_sth(&proof, &sth).unwrap_err();
        assert!(matches!(
            err,
            ProofError::CheckpointSizeMismatch { proof: 5, sth: 6 }
        ));
    }

    #[test]
    fn check_proof_matches_sth_root_mismatch() {
        let proof = ContentInclusion {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 5,
                root_hash: [0xAB; 32],
            },
        };
        let sth = SignedCheckpoint {
            origin: "x".into(),
            tree_size: 5,
            root_hash: [0xCD; 32],
            note_bytes: vec![],
            observed_at: 0,
        };
        let err = check_proof_matches_sth(&proof, &sth).unwrap_err();
        assert!(matches!(
            err,
            ProofError::CheckpointRootMismatch { tree_size: 5 }
        ));
    }

    #[test]
    fn parse_base64_root_hash_round_trip() {
        let expected = [0x42u8; 32];
        let s = BASE64.encode(expected);
        let got = parse_base64_root_hash(&s).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn parse_base64_root_hash_rejects_wrong_length() {
        let s = BASE64.encode([0u8; 16]);
        let err = parse_base64_root_hash(&s).unwrap_err();
        assert!(matches!(err, ProofError::CheckpointMalformed));
    }
}
