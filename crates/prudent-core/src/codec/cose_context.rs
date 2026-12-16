//! Operation-selected COSE application context (PROTOCOLS §3.1 / ADR-0090).
use alloc::vec::Vec;
use core::fmt;
use thiserror::Error;

pub const MAX_COSE_BINDING_BYTES: usize = 1024;
pub const COSE_AAD_TAG: &[u8] = b"prudent-cose-v1\0";

/// The receiving operation selects this value; it is never read from an envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CosePurpose {
    Oid4vciProof,
    DeviceAddition,
    DeviceRotation,
    ReaffirmationChallenge,
    MemberVc,
    XSiteTrust,
    FederationGroup,
    CapabilityDelta,
    Reaffirmation,
    OfflineOffer,
    MeshcorePsk,
    StatusBucket,
    StatusSnapshot,
    StatusMutation,
    DidDocument,
    DisasterOfficerSet,
    DisasterLogEntry,
    DisasterBatch,
    RootAnnouncement,
    PeerAdvertisement,
    BootstrapList,
    L2BootNonce,
    L2GroupEpoch,
    L2PairwiseInit,
    L2PairwiseResponse,
    TlsKeyDelegation,
    NebulaWithdrawals,
    NebulaHostKey,
    SiteRootSuccessor,
    SiteRootPredecessor,
    SiteRootRecovery,
}
impl CosePurpose {
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::Oid4vciProof => b"oid4vci-proof",
            Self::DeviceAddition => b"device-addition",
            Self::DeviceRotation => b"device-rotation",
            Self::ReaffirmationChallenge => b"reaffirmation-challenge",
            Self::MemberVc => b"member-vc",
            Self::XSiteTrust => b"x-site-trust",
            Self::FederationGroup => b"federation-group",
            Self::CapabilityDelta => b"capability-delta",
            Self::Reaffirmation => b"reaffirmation",
            Self::OfflineOffer => b"offline-offer",
            Self::MeshcorePsk => b"meshcore-psk",
            Self::StatusBucket => b"status-bucket",
            Self::StatusSnapshot => b"status-snapshot",
            Self::StatusMutation => b"status-mutation",
            Self::DidDocument => b"did-document",
            Self::DisasterOfficerSet => b"disaster-officer-set",
            Self::DisasterLogEntry => b"disaster-log-entry",
            Self::DisasterBatch => b"disaster-batch",
            Self::RootAnnouncement => b"root-announcement",
            Self::PeerAdvertisement => b"peer-advertisement",
            Self::BootstrapList => b"bootstrap-list",
            Self::L2BootNonce => b"l2-boot-nonce",
            Self::L2GroupEpoch => b"l2-group-epoch",
            Self::L2PairwiseInit => b"l2-pairwise-init",
            Self::L2PairwiseResponse => b"l2-pairwise-response",
            Self::TlsKeyDelegation => b"tls-key-delegation",
            Self::NebulaWithdrawals => b"nebula-withdrawals",
            Self::NebulaHostKey => b"nebula-host-key",
            Self::SiteRootSuccessor => b"site-root-successor",
            Self::SiteRootPredecessor => b"site-root-predecessor",
            Self::SiteRootRecovery => b"site-root-recovery",
        }
    }
}

#[derive(Debug, Error)]
#[error("COSE context binding has {actual} bytes, exceeding {limit}")]
pub struct CoseContextError {
    pub actual: usize,
    pub limit: usize,
}

/// Authenticated, verifier-expected context. Debug output omits the binding.
#[derive(Clone, Copy)]
pub struct CoseContext<'a> {
    purpose: CosePurpose,
    binding: &'a [u8],
}
impl<'a> CoseContext<'a> {
    pub const fn new(purpose: CosePurpose) -> Self {
        Self {
            purpose,
            binding: &[],
        }
    }
    #[cfg(feature = "crypto")]
    pub(crate) const fn for_admission_audience(
        purpose: CosePurpose,
        audience: &'a [u8; 32],
    ) -> Self {
        Self {
            purpose,
            binding: audience,
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn for_deployment_enrollment(binding: &'a [u8; 96]) -> Self {
        Self {
            purpose: CosePurpose::Oid4vciProof,
            binding,
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn for_network(
        purpose: CosePurpose,
        network: &'a crate::address::NetworkGid,
    ) -> Self {
        Self {
            purpose,
            binding: &network.0,
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn for_l2_group(purpose: CosePurpose, group_id: &'a [u8; 16]) -> Self {
        Self {
            purpose,
            binding: group_id,
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn for_disaster(purpose: CosePurpose, binding: &'a [u8; 133]) -> Self {
        Self { purpose, binding }
    }

    #[cfg(all(feature = "crypto", feature = "std"))]
    pub(crate) const fn for_status_catalogue(purpose: CosePurpose, binding: &'a [u8; 64]) -> Self {
        Self { purpose, binding }
    }

    /// Create the context for a fixed-width Site and root bound DID companion.
    pub const fn for_did_document(binding: &'a [u8; 64]) -> Self {
        Self {
            purpose: CosePurpose::DidDocument,
            binding,
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn for_meshcore_psk(binding: &'a [u8; 112]) -> Self {
        Self {
            purpose: CosePurpose::MeshcorePsk,
            binding,
        }
    }

    pub fn with_binding(purpose: CosePurpose, binding: &'a [u8]) -> Result<Self, CoseContextError> {
        if binding.len() > MAX_COSE_BINDING_BYTES {
            return Err(CoseContextError {
                actual: binding.len(),
                limit: MAX_COSE_BINDING_BYTES,
            });
        }
        Ok(Self { purpose, binding })
    }
    /// Exact external AAD. Both fields are capped before this allocation/iteration.
    pub fn external_aad(self) -> Vec<u8> {
        let label = self.purpose.label();
        let mut aad =
            Vec::with_capacity(COSE_AAD_TAG.len() + 16 + label.len() + self.binding.len());
        aad.extend_from_slice(COSE_AAD_TAG);
        aad.extend_from_slice(&(label.len() as u64).to_be_bytes());
        aad.extend_from_slice(label);
        aad.extend_from_slice(&(self.binding.len() as u64).to_be_bytes());
        aad.extend_from_slice(self.binding);
        aad
    }
}
impl<'a> From<CosePurpose> for CoseContext<'a> {
    fn from(purpose: CosePurpose) -> Self {
        Self::new(purpose)
    }
}
impl fmt::Debug for CoseContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoseContext")
            .field("purpose", &self.purpose)
            .field("binding_len", &self.binding.len())
            .finish()
    }
}
