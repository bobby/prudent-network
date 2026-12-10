//! Sign first, prepare once, retry the identical public log request, then attach
//! its detached receipt. A failed submission never yields a normal credential.
use super::{ContentLogError, ContentLogSubmitter, LogId};
use prudent_core::{
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CoseContext},
    identity::KeySetBytes,
    transparency::{
        AnchorEntropy, AnchorRequest, CommitmentOpening, LogBinding, LoggedEd25519Envelope,
        LoggedEnvelope44, TransparencyReceipt,
    },
};
use std::fmt;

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
