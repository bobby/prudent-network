//! DID Document parsing per `ADMISSION.md §9` + W3C DID Core 1.1.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

/// Maximum DID Document size (L7). 64 KiB is generous — typical
/// admission-layer DID Documents are a few KiB.
pub const MAX_DID_DOCUMENT_BYTES: usize = 64 * 1024;

/// Errors returned when parsing a DID Document.
#[derive(Debug, Error)]
pub enum DidParseError {
    /// Document JSON parse failure.
    #[error("DID Document JSON parse failed: {0}")]
    Json(String),

    /// Document exceeded the L7 size cap.
    #[error("DID Document exceeds {MAX_DID_DOCUMENT_BYTES} bytes: {0} bytes")]
    TooLarge(usize),

    /// Required field missing.
    #[error("DID Document missing required field `{0}`")]
    MissingField(&'static str),

    /// Required service entry not found.
    #[error("DID Document missing required service entry of type `{0}`")]
    MissingService(&'static str),
}

/// A W3C DID Core 1.1 verification-method entry. Preserved as opaque
/// JSON for Phase 1A.3 — the multibase / hybrid-pubkey decode is a
/// follow-up.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct VerificationMethod {
    /// Fragment identifier within the DID Document (e.g.,
    /// `did:web:site.example#root-sign-1`).
    pub id: String,
    /// Method type (e.g., `HybridEd25519MLDSA65`).
    #[serde(rename = "type")]
    pub method_type: String,
    /// Controller DID URI.
    pub controller: String,
    /// Multibase-encoded public key bytes (Phase 1A.3 keeps these
    /// opaque; consumers decode as needed).
    #[serde(rename = "publicKeyMultibase", default)]
    pub public_key_multibase: Option<String>,
}

/// One service-entry per W3C DID Core §10.4 + ADMISSION.md §9.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct ServiceEntry {
    /// Fragment identifier (e.g., `#status-list`).
    pub id: String,
    /// Service type (e.g., `BitstringStatusList2025`, `RekorV2`).
    #[serde(rename = "type")]
    pub service_type: String,
    /// Endpoint URL.
    #[serde(rename = "serviceEndpoint")]
    pub service_endpoint: String,
}

/// Parsed admission-layer DID Document.
///
/// Captures the fields ADMISSION.md §9 cares about; preserves an
/// `extra` catch-all for forward-compatibility with future spec rev
/// additions.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct DidDocument {
    /// The DID URI (`id` field per W3C DID Core).
    pub id: String,
    /// Verification methods (signing + KEM keys).
    #[serde(
        rename = "verificationMethod",
        default,
        deserialize_with = "object_list"
    )]
    pub verification_method: Vec<VerificationMethod>,
    /// `assertionMethod` references (typically fragment IDs into
    /// `verification_method`).
    #[serde(rename = "assertionMethod", default)]
    pub assertion_method: Vec<String>,
    /// `authentication` references.
    #[serde(rename = "authentication", default)]
    pub authentication: Vec<String>,
    /// `keyAgreement` references.
    #[serde(rename = "keyAgreement", default)]
    pub key_agreement: Vec<String>,
    /// Service entries.
    #[serde(default, deserialize_with = "object_list")]
    pub service: Vec<ServiceEntry>,
    /// Unknown / extension fields. Preserved for forward-compatible
    /// roundtripping.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl DidDocument {
    /// Parse from raw bytes (typically the body of a
    /// `https://host/.well-known/did.json` GET). Enforces the L7 size
    /// cap.
    pub fn parse(bytes: &[u8]) -> Result<Self, DidParseError> {
        if bytes.len() > MAX_DID_DOCUMENT_BYTES {
            return Err(DidParseError::TooLarge(bytes.len()));
        }
        serde_json::from_slice::<UniqueJsonMembers>(bytes)
            .map_err(|error| DidParseError::Json(error.to_string()))?;
        let doc: DidDocument =
            serde_json::from_slice(bytes).map_err(|e| DidParseError::Json(e.to_string()))?;
        if doc.id.is_empty() {
            return Err(DidParseError::MissingField("id"));
        }
        Ok(doc)
    }

    /// Find a service entry by `type`. Returns the first match (per
    /// W3C DID Core, multiple entries of the same type are permitted
    /// but the protocol layer treats one as canonical).
    pub fn service_by_type(&self, service_type: &str) -> Option<&ServiceEntry> {
        self.service.iter().find(|s| s.service_type == service_type)
    }

    /// Rekor v2 transparency-log endpoint (Phase 1A.4 client target).
    pub fn rekor_endpoint(&self) -> Option<&str> {
        self.service_by_type("RekorV2")
            .map(|s| s.service_endpoint.as_str())
    }

    /// Status list base URL (Phase 1A.2 status_list bucket fetch).
    pub fn status_list_base(&self) -> Option<&str> {
        self.service_by_type("BitstringStatusList2025")
            .map(|s| s.service_endpoint.as_str())
    }

    /// X-Site Trust Credential bundle URL (Phase 1A.5 chain
    /// discovery pull path).
    pub fn x_site_bundle(&self) -> Option<&str> {
        self.service_by_type("XSiteTrustBundle")
            .map(|s| s.service_endpoint.as_str())
    }

    /// OID4VCI issuer endpoint (Phase 1B issuance).
    pub fn vc_issuance(&self) -> Option<&str> {
        self.service_by_type("OID4VCIIssuer")
            .map(|s| s.service_endpoint.as_str())
    }

    /// Disaster officer set URL (Phase 1B Disaster Mode).
    pub fn disaster_officers(&self) -> Option<&str> {
        self.service_by_type("DisasterOfficerSet")
            .map(|s| s.service_endpoint.as_str())
    }

    /// Status mutation feed URL (Phase 1A.2 mutation feed
    /// subscription target).
    pub fn status_mutation_feed(&self) -> Option<&str> {
        self.service_by_type("StatusMutationFeed2025")
            .map(|s| s.service_endpoint.as_str())
    }
}

// Serde structs also accept positional arrays. DID entries are objects.
fn object_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Vec::<serde_json::Map<String, serde_json::Value>>::deserialize(deserializer)?
        .into_iter()
        .map(|entry| {
            serde_json::from_value(serde_json::Value::Object(entry)).map_err(de::Error::custom)
        })
        .collect()
}

// Serde rejects duplicated fields it recognizes in a struct. Check the
// entire JSON value too, including extension objects that other consumers may
// interpret. The deserializer bounds nesting and the caller bounds input bytes.
struct UniqueJsonMembers;

impl<'de> Deserialize<'de> for UniqueJsonMembers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Self)
    }
}

impl<'de> Visitor<'de> for UniqueJsonMembers {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value with unique object members")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("duplicate JSON object member"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self, S::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sample DID Document derived from ADMISSION.md §9.
    fn sample_did_json() -> &'static str {
        r##"{
          "@context": [
            "https://www.w3.org/ns/did/v1.1",
            "https://example.com/admission-layer/v1"
          ],
          "id": "did:web:site.example",
          "verificationMethod": [
            {
              "id": "did:web:site.example#root-sign-1",
              "type": "HybridEd25519MLDSA65",
              "controller": "did:web:site.example",
              "publicKeyMultibase": "zAB...CD"
            }
          ],
          "assertionMethod": ["did:web:site.example#root-sign-1"],
          "authentication":  ["did:web:site.example#root-sign-1"],
          "service": [
            {
              "id": "#status-list",
              "type": "BitstringStatusList2025",
              "serviceEndpoint": "https://site.example/status/"
            },
            {
              "id": "#transparency-log",
              "type": "RekorV2",
              "serviceEndpoint": "https://rekor.federation.example"
            },
            {
              "id": "#x-site-bundle",
              "type": "XSiteTrustBundle",
              "serviceEndpoint": "https://site.example/x-site/bundle.cbor"
            }
          ]
        }"##
    }

    #[test]
    fn parses_admission_md_section_9_example() {
        let doc = DidDocument::parse(sample_did_json().as_bytes()).expect("parses");
        assert_eq!(doc.id, "did:web:site.example");
        assert_eq!(doc.verification_method.len(), 1);
        assert_eq!(
            doc.verification_method[0].method_type,
            "HybridEd25519MLDSA65"
        );
        assert_eq!(doc.service.len(), 3);
    }

    #[test]
    fn service_lookups_resolve_admission_md_types() {
        let doc = DidDocument::parse(sample_did_json().as_bytes()).unwrap();
        assert_eq!(
            doc.rekor_endpoint(),
            Some("https://rekor.federation.example")
        );
        assert_eq!(doc.status_list_base(), Some("https://site.example/status/"));
        assert_eq!(
            doc.x_site_bundle(),
            Some("https://site.example/x-site/bundle.cbor")
        );
        assert_eq!(doc.vc_issuance(), None);
        assert_eq!(doc.disaster_officers(), None);
    }

    #[test]
    fn rejects_oversize_document() {
        let huge = vec![b'a'; MAX_DID_DOCUMENT_BYTES + 1];
        let err = DidDocument::parse(&huge).unwrap_err();
        assert!(matches!(err, DidParseError::TooLarge(_)));
    }

    #[test]
    fn rejects_empty_id() {
        // serde permits `"id": ""` to parse; the MissingField check
        // is the second-layer guard against an empty string.
        let empty_id = r#"{ "id": "", "verificationMethod": [], "service": [] }"#;
        let err = DidDocument::parse(empty_id.as_bytes()).unwrap_err();
        assert!(matches!(err, DidParseError::MissingField("id")));
    }

    #[test]
    fn rejects_missing_id_field_via_serde() {
        // Truly missing `id` triggers serde's required-field rejection,
        // surfacing as DidParseError::Json.
        let no_id = r#"{ "verificationMethod": [], "service": [] }"#;
        let err = DidDocument::parse(no_id.as_bytes()).unwrap_err();
        assert!(matches!(err, DidParseError::Json(_)));
    }

    #[test]
    fn rejects_malformed_json() {
        let bad = b"not-json{";
        let err = DidDocument::parse(bad).unwrap_err();
        assert!(matches!(err, DidParseError::Json(_)));
    }

    #[test]
    fn preserves_unknown_fields_in_extra() {
        let with_extra = r#"{
          "id": "did:web:site.example",
          "verificationMethod": [],
          "service": [],
          "futureField": "value"
        }"#;
        let doc = DidDocument::parse(with_extra.as_bytes()).unwrap();
        assert!(doc.extra.contains_key("futureField"));
    }
}
