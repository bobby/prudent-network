//! Private Site operator commands for preparing and submitting federation issuance.

use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};

use clap::ValueEnum;
use prudent_admission::{
    issuer::{
        capability_delta::prepare_capability_delta,
        federation_group::{prepare_federation_group, FederationGroupIssuanceInput},
        x_site_tc::{prepare_x_site_tc, XSiteTCIssuanceInput},
    },
    local_time::load_operator_time,
    transparency::{HttpContentLog, LogId, MemorySTHCache, PendingLogged44, PinnedContentLog},
};
use prudent_core::{
    capability::{ScopeSet, MAX_SCOPES_PER_SET},
    clock::{DecisionTime, RegressionCheckedClock, SystemClock},
    codec::CosePurpose,
    credentials::{
        AdmissionAudience, CapabilityDelta, CredentialError, DidUri, FederationGroup, XSiteTC,
        MAX_CREDENTIAL_PAYLOAD,
    },
    identity::{keyfile::load_keyset, KeySetBytes, SecretKeyBundle},
    transparency::{AnchorEntropy, CommitmentOpening},
};
use zeroize::Zeroizing;

use super::{
    approved_audience, entropy, https_url, read_bounded, require_directory, Config, Failure,
    MAX_CONFIG_BYTES,
};

// Operator commands only accept bounded federation claims, even though the
// common logged-envelope format also carries larger transparency artifacts.
const MAX_FEDERATION_PENDING_BYTES: usize = MAX_CREDENTIAL_PAYLOAD + 8 * 1024;

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum Kind {
    XSiteTrust,
    FederationGroup,
    CapabilityDelta,
}

impl Kind {
    fn purpose(self) -> CosePurpose {
        match self {
            Self::XSiteTrust => CosePurpose::XSiteTrust,
            Self::FederationGroup => CosePurpose::FederationGroup,
            Self::CapabilityDelta => CosePurpose::CapabilityDelta,
        }
    }

    fn decode(self, payload: &[u8]) -> Result<Claim, CredentialError> {
        Ok(match self {
            Self::XSiteTrust => Claim::Trust(XSiteTC::decode_payload(payload)?),
            Self::FederationGroup => Claim::Group(FederationGroup::decode_payload(payload)?),
            Self::CapabilityDelta => Claim::Delta(CapabilityDelta::decode_payload(payload)?),
        })
    }
}

enum Claim {
    Trust(XSiteTC),
    Group(FederationGroup),
    Delta(CapabilityDelta),
}

impl Claim {
    fn validity_for(&self, site: &DidUri) -> Result<u64, Failure> {
        let (issuer, valid_until, status_url) = match self {
            Self::Trust(claim) => (
                &claim.issuer,
                claim.valid_until,
                &claim.status_list_ref.bucket_url,
            ),
            Self::Group(claim) => (
                &claim.issuer,
                claim.valid_until,
                &claim.status_list_ref.bucket_url,
            ),
            Self::Delta(claim) => (
                &claim.issuer,
                claim.valid_until,
                &claim.status_list_ref.bucket_url,
            ),
        };
        if issuer != site {
            return Err("federation claim issuer differs from the configured Site".into());
        }
        https_url(status_url)?;
        Ok(valid_until)
    }

    fn prepare(
        self,
        parent_scopes: &[String],
        keys: &SecretKeyBundle,
        audience: &AdmissionAudience,
        log: LogId,
    ) -> Result<PendingLogged44, Failure> {
        if parent_scopes.len() > MAX_SCOPES_PER_SET {
            return Err("too many issuing parent scopes".into());
        }
        if !matches!(self, Self::Trust(_)) && !parent_scopes.is_empty() {
            return Err("parent scopes apply only to cross-Site trust credentials".into());
        }
        let opening = CommitmentOpening::new(*entropy()?);
        let anchor = AnchorEntropy::new(*entropy()?);
        Ok(match self {
            Self::Trust(claim) => prepare_x_site_tc(
                XSiteTCIssuanceInput {
                    tc_id: claim.tc_id,
                    issuer_did: claim.issuer,
                    subject_did: claim.subject,
                    subject_root_pubkeys: claim.subject_root_pubkeys,
                    recognised_capabilities: claim.recognised_capabilities,
                    issuer_parent_caps: ScopeSet::from_strings(parent_scopes)?,
                    valid_from: claim.valid_from,
                    valid_until: claim.valid_until,
                    status_list_ref: claim.status_list_ref,
                },
                keys,
                audience,
                log,
                opening,
                anchor,
            )?,
            Self::Group(claim) => prepare_federation_group(
                FederationGroupIssuanceInput {
                    group_id: claim.group_id,
                    admin_did: claim.issuer,
                    member_sites: claim.member_sites,
                    unified_capabilities: claim.unified_capabilities,
                    valid_from: claim.valid_from,
                    valid_until: claim.valid_until,
                    status_list_ref: claim.status_list_ref,
                },
                keys,
                audience,
                log,
                opening,
                anchor,
            )?,
            Self::Delta(claim) => {
                prepare_capability_delta(&claim, keys, audience, log, opening, anchor)?
            }
        })
    }
}

async fn decision_time(config: &Config) -> Result<DecisionTime, Failure> {
    if config.authenticated_time.is_some() {
        return Ok(load_operator_time(&config.admin_socket).await?.decision());
    }
    Ok(DecisionTime::new(Arc::new(RegressionCheckedClock::new(
        Arc::new(SystemClock),
    ))))
}

fn private_directory(path: &Path) -> Result<&Path, Failure> {
    let parent = path
        .parent()
        .ok_or("federation output needs a protected parent directory")?;
    require_directory(parent, 0o077)?;
    Ok(parent)
}

fn output_directory(path: &Path) -> Result<&Path, Failure> {
    let directory = private_directory(path)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err("federation output already exists".into());
    }
    Ok(directory)
}

fn write_new(directory: &Path, path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub(super) async fn prepare(
    config: Config,
    kind: Kind,
    claim_path: &Path,
    parent_scopes: &[String],
    out: &Path,
) -> Result<(), Failure> {
    let directory = output_directory(out)?;
    let audience = approved_audience(&config.admission_audience)?;
    let claim = kind.decode(&read_bounded(claim_path, MAX_CREDENTIAL_PAYLOAD)?)?;
    let valid_until = claim.validity_for(&DidUri::new(&config.issuer_did)?)?;
    decision_time(&config)
        .await?
        .check_interval_until(valid_until)?;
    require_directory(&config.site_keys, 0o077)?;
    let keys = load_keyset(&config.site_keys)?;
    let pin = PinnedContentLog::new(config.log_origin, config.log_verifier_key)?;
    let pending = claim.prepare(parent_scopes, &keys, &audience, pin.id())?;
    write_new(directory, out, &pending.encode_private()?)
}

pub(super) async fn submit(
    config: Config,
    kind: Kind,
    pending_path: &Path,
    out: &Path,
) -> Result<(), Failure> {
    let directory = output_directory(out)?;
    private_directory(pending_path)?;
    let metadata = fs::symlink_metadata(pending_path)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("federation request must be a private regular file".into());
    }
    let mut pending_file = File::open(pending_path)?;
    pending_file.try_lock()?;
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut pending_file)
        .take((MAX_FEDERATION_PENDING_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FEDERATION_PENDING_BYTES {
        return Err("federation request exceeds its size limit".into());
    }

    let audience = approved_audience(&config.admission_audience)?;
    let site = DidUri::new(&config.issuer_did)?;
    let decision = decision_time(&config).await?;
    require_directory(&config.site_keys, 0o077)?;
    let keys = KeySetBytes::from(&load_keyset(&config.site_keys)?.public_keys());
    let pin = PinnedContentLog::new(config.log_origin, config.log_verifier_key)?;
    let pending = PendingLogged44::restore_private(
        &bytes,
        audience.context(kind.purpose()),
        &keys,
        pin.id(),
    )?;
    let valid_until = kind
        .decode(&pending.artifact().payload)?
        .validity_for(&site)?;

    let root =
        reqwest::Certificate::from_der(&read_bounded(&config.log_tls_root_der, MAX_CONFIG_BYTES)?)?;
    let log = HttpContentLog::new_with_tls_root(
        https_url(&config.log_submit_url)?,
        pin,
        Arc::new(MemorySTHCache::new()),
        root,
    )?;
    let now = decision.check_interval_until(valid_until)?;
    let logged = pending.submit(&log, now.earliest_ms() / 1_000).await?;
    decision.check_interval_until(valid_until)?;
    write_new(directory, out, &Zeroizing::new(logged.encode()?))
}
