//! X-Site Trust Bundle — a Site's published collection of issued
//! X-Site TCs (`ADMISSION.md §5.2`, Phase 1D.3 per ADR-0034).
//!
//! Sites publish a bundle at the DID Document's `XSiteTrustBundle`
//! service-entry URL; the
//! [`prudent_admission::discovery`](https://example/admission) module
//! fetches and walks the federation graph using these bundles.
//!
//! # Trust model
//!
//! The bundle itself is **not** signed. Authenticity comes from:
//!
//! 1. **HTTPS** — the bundle URL is published in the Site's
//!    `did:web` DID Document; cert-bound fetch authenticates the host.
//! 2. **Per-TC signatures** — each [`HybridEnvelope44`] bytes entry
//!    is individually hybrid-signed by its issuer Site and verified
//!    through `prudent_admission::verifier::chain::walk_chain` after
//!    discovery assembles a chain. A substituted bundle that swaps
//!    legitimate TCs for fabricated ones would fail at chain walk.
//!
//! L25 domain separation isn't applicable at the bundle level (no
//! signature); the contained TCs inherit it via the
//! [`x_site_tc_signing_input`](super::x_site_tc_signing_input) helper.
//!
//! # L7 caps
//!
//! - [`MAX_BUNDLE_PAYLOAD`] — 1 MiB total bundle bytes
//! - [`MAX_TCS_PER_BUNDLE`] — 64 TC envelopes per bundle (matches
//!   `MAX_GROUP_MEMBERS` heuristically; bigger bundles stress
//!   discovery + decoder memory)
//! - Each TC envelope's bytes are length-checked at decode time
//!   via the dcbor byte-string cap; the BFS engine re-decodes them
//!   through [`HybridEnvelope44::decode`] which applies its own L7
//!   discipline (`COSE_Sign` cap).

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{ByteString, Map, CBOR};

use super::{
    extract_string_capped, extract_u64, insert_bytes, open_map_with_limit, CredentialError, DidUri,
    MAX_DID_URI_LEN,
};

/// Maximum bundle payload (1 MiB). 64 envelopes × ~5.7 KiB per
/// hybrid-44 envelope ≈ 365 KiB worst case; the cap is generous
/// to allow for future growth in envelope size or metadata.
pub const MAX_BUNDLE_PAYLOAD: usize = 1024 * 1024;

/// Maximum X-Site TC envelopes carried in one bundle.
pub const MAX_TCS_PER_BUNDLE: usize = 64;

/// Maximum bytes of a single TC envelope inside the bundle. The
/// HybridEnvelope44 decoder enforces its own COSE_Sign cap on the
/// inner structure, but the outer-bundle decode also bounds each
/// `bstr` entry so an adversarial Site can't ship a bundle that
/// claims tiny size but expands to megabytes through one giant
/// envelope.
pub const MAX_TC_BYTES: usize = 64 * 1024;

/// X-Site Trust Bundle per `ADMISSION.md §5.2`.
///
/// A Site's published collection of hybrid-signed X-Site TCs it has
/// issued. Discovery (Phase 1D.3 per ADR-0034) fetches these from
/// the Site's `XSiteTrustBundle` service entry and walks the
/// federation graph by following each TC's `issuer → subject` edge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XSiteTrustBundle {
    /// The Site publishing the bundle (matches the `did:web` host the
    /// bundle was fetched from per the resolver's authenticity check).
    pub issuer: DidUri,
    /// Raw bytes of each [`HybridEnvelope44`] this Site has issued.
    /// Discovery iterates these without enforcing ordering; the
    /// downstream chain walker re-decodes them.
    pub tcs: Vec<Vec<u8>>,
    /// Epoch ms the bundle snapshot was published. Useful for L11
    /// observability (cache-freshness metrics) and operator
    /// dashboards; the discovery engine does NOT trust this value
    /// for temporal decisions — each TC's own `valid_from` /
    /// `valid_until` are the temporal authority.
    pub published_at: u64,
}

impl XSiteTrustBundle {
    /// Serialise the bundle to canonical dCBOR bytes.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode from raw payload bytes. Applies the L7 bundle-payload
    /// cap, per-TC byte cap, and TC-count cap.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = open_map_with_limit(payload, MAX_BUNDLE_PAYLOAD)?;
        super::extract_protocol_version(&map, 1)?;

        let issuer = DidUri::new(extract_string_capped(&map, "issuer", MAX_DID_URI_LEN)?)?;
        let published_at = extract_u64(&map, "published_at")?;

        // tcs: [* bstr]
        let raw_tcs: Vec<ByteString> = map
            .extract::<&str, Vec<ByteString>>("tcs")
            .map_err(|e| match map.get::<&str, CBOR>("tcs") {
                None => CredentialError::MissingField("tcs"),
                Some(_) => CredentialError::Dcbor(alloc::format!("field `tcs`: {e}")),
            })?;
        if raw_tcs.len() > MAX_TCS_PER_BUNDLE {
            return Err(CredentialError::TooManyBundleTcs(raw_tcs.len()));
        }
        let mut tcs: Vec<Vec<u8>> = Vec::with_capacity(raw_tcs.len());
        for (idx, bs) in raw_tcs.into_iter().enumerate() {
            let bytes = bs.data().to_vec();
            if bytes.len() > MAX_TC_BYTES {
                return Err(CredentialError::BundleTcTooLarge {
                    index: idx,
                    max: MAX_TC_BYTES,
                    actual: bytes.len(),
                });
            }
            tcs.push(bytes);
        }

        Ok(Self {
            issuer,
            tcs,
            published_at,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("issuer", self.issuer.as_str().to_string());
        let tc_bytes: Vec<ByteString> = self
            .tcs
            .iter()
            .map(|b| ByteString::from(b.as_slice()))
            .collect();
        map.insert("tcs", tc_bytes);
        map.insert("published_at", self.published_at);
        // We don't use the `insert_bytes` helper here because `tcs` is
        // a `[* bstr]`, not a single `bstr`; the per-element coercion
        // is handled by the `ByteString` collect above.
        let _ = insert_bytes;
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bundle() -> XSiteTrustBundle {
        XSiteTrustBundle {
            issuer: DidUri::new("did:web:site-a.example").unwrap(),
            tcs: vec![vec![0xAA; 100], vec![0xBB; 200], vec![0xCC; 150]],
            published_at: 1_700_000_000_000,
        }
    }

    #[test]
    fn round_trip() {
        let b = sample_bundle();
        let bytes = b.encode_payload();
        let decoded = XSiteTrustBundle::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, b);
    }

    #[test]
    fn empty_tcs_is_legal() {
        // A Site that hasn't issued any TCs yet publishes an empty
        // bundle. Discovery just won't find any edges from this Site.
        let b = XSiteTrustBundle {
            issuer: DidUri::new("did:web:site-empty.example").unwrap(),
            tcs: vec![],
            published_at: 1_700_000_000_000,
        };
        let bytes = b.encode_payload();
        let decoded = XSiteTrustBundle::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded.tcs.len(), 0);
    }

    #[test]
    fn rejects_too_many_tcs() {
        let mut b = sample_bundle();
        b.tcs = (0..=MAX_TCS_PER_BUNDLE).map(|_| vec![0x42; 10]).collect();
        let bytes = b.encode_payload();
        let err = XSiteTrustBundle::decode_payload(&bytes).expect_err("must reject");
        assert!(
            matches!(err, CredentialError::TooManyBundleTcs(n) if n == MAX_TCS_PER_BUNDLE + 1),
            "expected TooManyBundleTcs, got {err:?}"
        );
    }

    #[test]
    fn rejects_oversize_tc_entry() {
        let b = XSiteTrustBundle {
            issuer: DidUri::new("did:web:site-a.example").unwrap(),
            tcs: vec![vec![0xDE; MAX_TC_BYTES + 1]],
            published_at: 1_700_000_000_000,
        };
        let bytes = b.encode_payload();
        let err = XSiteTrustBundle::decode_payload(&bytes).expect_err("must reject");
        assert!(
            matches!(
                err,
                CredentialError::BundleTcTooLarge { index: 0, max, actual }
                if max == MAX_TC_BYTES && actual == MAX_TC_BYTES + 1
            ),
            "expected BundleTcTooLarge, got {err:?}"
        );
    }

    #[test]
    fn at_max_tcs_is_legal() {
        let mut b = sample_bundle();
        b.tcs = (0..MAX_TCS_PER_BUNDLE).map(|_| vec![0x42; 10]).collect();
        let bytes = b.encode_payload();
        let decoded = XSiteTrustBundle::decode_payload(&bytes).expect("boundary case legal");
        assert_eq!(decoded.tcs.len(), MAX_TCS_PER_BUNDLE);
    }
}
