//! Sign first, prepare once, retry the identical public log request, then attach
//! its detached receipt. A failed submission never yields a normal credential.
use super::{ContentLogError, ContentLogSubmitter, LogId};
use prudent_core::{
    codec::{
        cose::{HybridEnvelope44, MAX_COSE_ENVELOPE_BYTES},
        cose_sign1::Ed25519Envelope,
        CoseContext,
    },
    identity::KeySetBytes,
    transparency::{
        AnchorEntropy, AnchorRequest, CommitmentOpening, LogAnchor, LogBinding,
        LoggedEd25519Envelope, LoggedEnvelope44, TransparencyReceipt,
    },
};
use std::fmt;
use zeroize::Zeroizing;

fn check_receipt(
    request: &AnchorRequest,
    receipt: &TransparencyReceipt,
) -> Result<(), ContentLogError> {
    receipt.inclusion.validate()?;
    if receipt.inclusion.log_id != *request.log_id() || receipt.anchor != request.anchor() {
        return Err(ContentLogError::Response(
            "receipt does not match pending log request",
        ));
    }
    // The submitter authenticates the checkpoint. This additional local math
    // check prevents even a buggy adapter from returning an unrelated proof.
    super::content::verify_content_math(&request.leaf_hash(), &receipt.inclusion)
}
fn verify44(
    artifact: &HybridEnvelope44,
    context: CoseContext<'_>,
    issuer: &KeySetBytes,
) -> Result<(), ContentLogError> {
    Ok(artifact.verify_bytes(context, &issuer.ed25519, &issuer.mldsa)?)
}
fn verify1(
    artifact: &Ed25519Envelope,
    context: CoseContext<'_>,
    issuer: &KeySetBytes,
) -> Result<(), ContentLogError> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(&issuer.ed25519)
        .map_err(|_| ContentLogError::Response("invalid issuer Ed25519 key"))?;
    Ok(artifact.verify(context, &key)?)
}
macro_rules! pending {
    ($name:ident,$artifact:ty,$logged:ident,$verify:ident) => {
        pub struct $name {
            artifact: $artifact,
            opening: CommitmentOpening,
            request: AnchorRequest,
        }
        impl $name {
            pub fn prepare<'a>(
                artifact: $artifact,
                context: impl Into<CoseContext<'a>>,
                issuer: &KeySetBytes,
                log: LogId,
                opening: CommitmentOpening,
                entropy: AnchorEntropy,
            ) -> Result<Self, ContentLogError> {
                let context = context.into();
                $verify(&artifact, context, issuer)?;
                let bytes = artifact.encode()?;
                let binding = LogBinding::new(&bytes, context, issuer, &log.0, &opening)?;
                let request = AnchorRequest::prepare(&binding, entropy)?;
                Ok(Self {
                    artifact,
                    opening,
                    request,
                })
            }
            pub fn public_request(&self) -> &AnchorRequest {
                &self.request
            }
            /// Can be retried without re-signing or changing the opening/key.
            pub async fn submit(
                &self,
                log: &dyn ContentLogSubmitter,
                now_secs: u64,
            ) -> Result<$logged, ContentLogError> {
                if log.log_id().0 != *self.request.log_id() {
                    return Err(ContentLogError::Response(
                        "pending request log target mismatch",
                    ));
                }
                let receipt = log.submit(&self.request, now_secs).await?;
                check_receipt(&self.request, &receipt)?;
                Ok($logged {
                    envelope: self.artifact.clone(),
                    opening: self.opening.clone(),
                    receipt,
                })
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("private_artifact", &"[REDACTED]")
                    .finish_non_exhaustive()
            }
        }
    };
}
pending!(
    PendingLogged44,
    HybridEnvelope44,
    LoggedEnvelope44,
    verify44
);
pending!(
    PendingLoggedSign1,
    Ed25519Envelope,
    LoggedEd25519Envelope,
    verify1
);

// Private local journal: version marker, commitment opening, anchor key and
// signature, then the exact canonical COSE envelope. Never sent to the log.
const PENDING44_MAGIC: &[u8; 8] = b"PRUDLG01";
const PENDING44_HEADER_BYTES: usize = PENDING44_MAGIC.len() + 32 + 32 + 64;
const MAX_PENDING44_BYTES: usize = PENDING44_HEADER_BYTES + MAX_COSE_ENVELOPE_BYTES;

impl PendingLogged44 {
    /// The signed artifact, before a transparency receipt is attached.
    pub fn artifact(&self) -> &HybridEnvelope44 {
        &self.artifact
    }

    /// Save the same request across process restarts. Keep these bytes private.
    pub fn encode_private(&self) -> Result<Zeroizing<Vec<u8>>, ContentLogError> {
        let wire = self.artifact.encode()?;
        let mut stored = Zeroizing::new(Vec::with_capacity(PENDING44_HEADER_BYTES + wire.len()));
        stored.extend_from_slice(PENDING44_MAGIC);
        stored.extend_from_slice(self.opening.as_bytes());
        let anchor = self.request.anchor();
        stored.extend_from_slice(&anchor.public_key);
        stored.extend_from_slice(&anchor.signature);
        stored.extend_from_slice(&wire);
        Ok(stored)
    }

    /// Authenticate a stored request against the current operator policy.
    pub fn restore_private<'a>(
        bytes: &[u8],
        context: impl Into<CoseContext<'a>>,
        issuer: &KeySetBytes,
        log: LogId,
    ) -> Result<Self, ContentLogError> {
        let invalid = || ContentLogError::Response("invalid private pending log request");
        if bytes.len() <= PENDING44_HEADER_BYTES || bytes.len() > MAX_PENDING44_BYTES {
            return Err(invalid());
        }
        let bytes = bytes.strip_prefix(PENDING44_MAGIC).ok_or_else(invalid)?;
        let (opening, bytes) = bytes.split_at(32);
        let (key, bytes) = bytes.split_at(32);
        let (signature, wire) = bytes.split_at(64);
        let artifact = HybridEnvelope44::decode_with_limit(wire, MAX_COSE_ENVELOPE_BYTES)?;
        let context = context.into();
        verify44(&artifact, context, issuer)?;
        let opening = CommitmentOpening::new(opening.try_into().map_err(|_| invalid())?);
        let anchor = LogAnchor {
            public_key: key.try_into().map_err(|_| invalid())?,
            signature: signature.try_into().map_err(|_| invalid())?,
        };
        let binding = LogBinding::new(wire, context, issuer, &log.0, &opening)?;
        let request = AnchorRequest::from_anchor(&binding, anchor)?;
        Ok(Self {
            artifact,
            opening,
            request,
        })
    }
}
