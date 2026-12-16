//! `verify_log_chain` — validates a slice of [`DisasterLogEntry`]s is
//! a correctly hash-chained, site-root-signed sequence per
//! `ADMISSION.md §8.4`.

use alloc::vec::Vec;

use ed25519_dalek::VerifyingKey;

use super::log_entry::DisasterLogEntry;
use super::{DisasterBinding, DisasterError, MAX_LOG_ENTRIES_PER_BATCH};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::codec::CosePurpose;

/// Verify a hash-chained, site-signed disaster log per
/// `ADMISSION.md §8.4`.
///
/// Pairs each entry with its signing envelope: `entries[i]` is the
/// decoded log entry and `envelopes[i]` is the corresponding signed
/// envelope (whose payload re-encodes to the same canonical bytes as
/// `entries[i].encode_payload()`).
///
/// Validation rules (L11 discriminated):
///
/// 1. The slice MUST be non-empty and MUST NOT exceed
///    [`MAX_LOG_ENTRIES_PER_BATCH`] (caller-iteration cap per
///    `feedback_cap_caller_iteration`).
/// 2. The first entry MUST have `seq == 0` and `prev_hash ==
///    DisasterLogEntry::genesis_prev_hash()`.
/// 3. Each subsequent entry's `seq` MUST equal `previous.seq + 1`.
/// 4. Each subsequent entry's `prev_hash` MUST equal the canonical
///    hash of the previous entry.
/// 5. Each envelope MUST be a valid `Ed25519Envelope` whose payload
///    matches the entry's canonical encoding and whose signature
///    verifies under `site_root_pk`.
pub fn verify_log_chain(
    entries: &[DisasterLogEntry],
    envelopes: &[Ed25519Envelope],
    site_root_pk: &VerifyingKey,
) -> Result<(), DisasterError> {
    verify_log_chain_with_binding(entries, envelopes, site_root_pk, None)
}

/// Verify a log chain in the provisioned deployment context.
pub fn verify_log_chain_with_binding(
    entries: &[DisasterLogEntry],
    envelopes: &[Ed25519Envelope],
    site_root_pk: &VerifyingKey,
    binding: Option<&DisasterBinding>,
) -> Result<(), DisasterError> {
    // Rule 1: bounded, non-empty.
    if entries.is_empty() {
        return Err(DisasterError::LogChainEmpty);
    }
    if entries.len() > MAX_LOG_ENTRIES_PER_BATCH {
        return Err(DisasterError::LogChainTooLong {
            count: entries.len(),
            max: MAX_LOG_ENTRIES_PER_BATCH,
        });
    }
    if envelopes.len() != entries.len() {
        return Err(DisasterError::LogChainBroken { at_seq: 0 });
    }

    // Rule 2: genesis.
    let first = &entries[0];
    if first.seq != 0 {
        return Err(DisasterError::LogSeqWrong {
            idx: 0,
            expected: 0,
            actual: first.seq,
        });
    }
    if first.prev_hash != DisasterLogEntry::genesis_prev_hash() {
        return Err(DisasterError::LogGenesisWrong);
    }

    // Verify the genesis entry's envelope BEFORE consuming its
    // canonical hash for chain linkage — otherwise an unsigned (or
    // wrong-keyed) entry could feed `prev_hash` to the rest of the
    // loop. The current control flow already returns on failure
    // before `prev_hash` is used, but ordering the verify first
    // makes the invariant load-bearing rather than incidental.
    verify_envelope(&entries[0], &envelopes[0], site_root_pk, binding)?;
    let mut prev_hash = first.canonical_hash();

    for idx in 1..entries.len() {
        let cur = &entries[idx];
        let prev_seq = entries[idx - 1].seq;
        let expected_seq = prev_seq + 1;
        if cur.seq != expected_seq {
            return Err(DisasterError::LogSeqWrong {
                idx,
                expected: expected_seq,
                actual: cur.seq,
            });
        }
        // Same discipline as the genesis path: verify the envelope
        // BEFORE the current entry's canonical_hash is propagated
        // into `prev_hash` for the next iteration.
        verify_envelope(cur, &envelopes[idx], site_root_pk, binding)?;
        if cur.prev_hash != prev_hash {
            return Err(DisasterError::LogChainBroken { at_seq: cur.seq });
        }
        prev_hash = cur.canonical_hash();
    }

    Ok(())
}

/// Verify that `envelope.payload` re-encodes to `entry`'s canonical
/// bytes and that `envelope.signature` verifies under `site_root_pk`
/// against the RFC COSE structure and expected disaster-log purpose.
fn verify_envelope(
    entry: &DisasterLogEntry,
    envelope: &Ed25519Envelope,
    site_root_pk: &VerifyingKey,
    binding: Option<&DisasterBinding>,
) -> Result<(), DisasterError> {
    if let Some(binding) = binding {
        binding.check_round(entry.round_id)?;
    }
    let expected = entry.encode_payload();
    if envelope.payload != expected {
        return Err(DisasterError::LogChainBroken { at_seq: entry.seq });
    }
    // Use the strict RFC COSE signing/verification API with the operation-selected
    // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

    let context = DisasterBinding::context_for(binding, CosePurpose::DisasterLogEntry);
    envelope
        .verify(context, site_root_pk)
        .map_err(|source| DisasterError::LogEntrySigFailed {
            at_seq: entry.seq,
            source,
        })?;
    Ok(())
}

/// Convenience: sign the canonical encoding of an entry under the
/// Site root Ed25519 signing key (against the domain-separated
/// signing input) and return a paired (entry, envelope) tuple.
/// Useful in tests + the `prudent_admission::disaster` log builder.
pub fn sign_entry(
    entry: DisasterLogEntry,
    site_root_sk: &ed25519_dalek::SigningKey,
) -> Result<(DisasterLogEntry, Ed25519Envelope), DisasterError> {
    let envelope = Ed25519Envelope::sign(
        entry.encode_payload(),
        crate::codec::CosePurpose::DisasterLogEntry,
        site_root_sk,
    )?;
    Ok((entry, envelope))
}

/// Sign a bounded batch of entries, returning no partial result on failure.
pub fn sign_entries(
    entries: Vec<DisasterLogEntry>,
    site_root_sk: &ed25519_dalek::SigningKey,
) -> Result<(Vec<DisasterLogEntry>, Vec<Ed25519Envelope>), DisasterError> {
    if entries.len() > MAX_LOG_ENTRIES_PER_BATCH {
        return Err(DisasterError::LogChainTooLong {
            count: entries.len(),
            max: MAX_LOG_ENTRIES_PER_BATCH,
        });
    }
    let mut out_entries = Vec::with_capacity(entries.len());
    let mut envelopes = Vec::with_capacity(entries.len());
    for e in entries {
        let (e, env) = sign_entry(e, site_root_sk)?;
        out_entries.push(e);
        envelopes.push(env);
    }
    Ok((out_entries, envelopes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disaster::log_entry::EntryType;
    use crate::identity::derive_keyset_from_seed;

    fn sample_chain(len: u64) -> Vec<DisasterLogEntry> {
        let mut entries = Vec::new();
        let mut prev_hash = DisasterLogEntry::genesis_prev_hash();
        for seq in 0..len {
            let entry = DisasterLogEntry {
                seq,
                prev_hash,
                round_id: [0xAA; 8],
                timestamp: 1_700_000_000_000 + seq * 1000,
                roughtime_proof: vec![0xCC; 64],
                entry_type: match seq {
                    0 => EntryType::RoundOpen,
                    s if s == len - 1 => EntryType::RoundClose,
                    _ => EntryType::Issuance,
                },
                payload: if matches!(seq, 0) || seq == len - 1 {
                    vec![]
                } else {
                    vec![0xEE; 32]
                },
            };
            prev_hash = entry.canonical_hash();
            entries.push(entry);
        }
        entries
    }

    fn site_keys() -> (ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey) {
        let (ks, sks) = derive_keyset_from_seed([0x42; 32]);
        (ks.ed25519, sks.ed25519.clone())
    }

    #[test]
    fn happy_path_two_entries() {
        let (pk, sk) = site_keys();
        let (entries, envelopes) = sign_entries(sample_chain(2), &sk).expect("sign test chain");
        verify_log_chain(&entries, &envelopes, &pk).expect("chain must verify");
    }

    #[test]
    fn happy_path_many_entries() {
        let (pk, sk) = site_keys();
        let (entries, envelopes) = sign_entries(sample_chain(5), &sk).expect("sign test chain");
        verify_log_chain(&entries, &envelopes, &pk).expect("chain must verify");
    }

    #[test]
    fn rejects_empty() {
        let (pk, _) = site_keys();
        let err = verify_log_chain(&[], &[], &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogChainEmpty));
    }

    #[test]
    fn rejects_bad_genesis_prev_hash() {
        let (pk, sk) = site_keys();
        let mut chain = sample_chain(2);
        chain[0].prev_hash = [0u8; 32]; // not the genesis tag
        let (entries, envelopes) = sign_entries(chain, &sk).expect("sign test chain");
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogGenesisWrong));
    }

    #[test]
    fn rejects_non_zero_first_seq() {
        let (pk, sk) = site_keys();
        let mut chain = sample_chain(2);
        chain[0].seq = 1; // first entry must be seq 0
        let (entries, envelopes) = sign_entries(chain, &sk).expect("sign test chain");
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogSeqWrong { .. }));
    }

    #[test]
    fn rejects_seq_skip() {
        let (pk, sk) = site_keys();
        let mut chain = sample_chain(3);
        chain[2].seq = 5; // jumped from 1 to 5
                          // re-chain hash after seq tweak so the chain check itself
                          // doesn't fire first.
        chain[2].prev_hash = chain[1].canonical_hash();
        let (entries, envelopes) = sign_entries(chain, &sk).expect("sign test chain");
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogSeqWrong { .. }));
    }

    #[test]
    fn rejects_chain_break() {
        let (pk, sk) = site_keys();
        let mut chain = sample_chain(3);
        chain[2].prev_hash = [0xFF; 32]; // wrong
        let (entries, envelopes) = sign_entries(chain, &sk).expect("sign test chain");
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogChainBroken { at_seq: 2 }));
    }

    #[test]
    fn rejects_wrong_envelope_pairing() {
        let (pk, sk) = site_keys();
        let (entries, mut envelopes) = sign_entries(sample_chain(3), &sk).expect("sign test chain");
        // Swap envelopes[1] and envelopes[2] — envelopes claim payloads
        // that don't match the entries at those positions.
        envelopes.swap(1, 2);
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogChainBroken { .. }));
    }

    #[test]
    fn rejects_wrong_signing_key() {
        let (pk, _) = site_keys();
        let (_, wrong_sk) = {
            let (ks, sks) = derive_keyset_from_seed([0x99; 32]);
            (ks.ed25519, sks.ed25519.clone())
        };
        let (entries, envelopes) =
            sign_entries(sample_chain(2), &wrong_sk).expect("sign test chain");
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogEntrySigFailed { .. }));
    }

    #[test]
    fn rejects_length_mismatch() {
        let (pk, sk) = site_keys();
        let (entries, mut envelopes) = sign_entries(sample_chain(3), &sk).expect("sign test chain");
        envelopes.pop(); // one fewer envelope than entries
        let err = verify_log_chain(&entries, &envelopes, &pk).unwrap_err();
        assert!(matches!(err, DisasterError::LogChainBroken { .. }));
    }
}
