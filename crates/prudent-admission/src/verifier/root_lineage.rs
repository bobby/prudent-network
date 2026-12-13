//! Protected local lineage storage for authenticated Site root transitions.

use std::path::Path;

use prudent_core::{
    clock::{DecisionTime, DecisionTimeError},
    credentials::{CredentialError, SiteRootTransition},
    identity::KeySetBytes,
};
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::transparency::STHCache;

use super::{
    root_transition::{
        verify_site_root_transition, SiteRootTransitionError, SiteRootTransitionProofs,
    },
    root_transition::{SiteRootTransitionState, VerifiedSiteRootTransition},
    status_history::{blob, durability, initialize_database, open_database, sync_new_database},
    StatusError,
};

const APP_ID: i64 = 0x5052_4C31;
const SCHEMA: &str = include_str!("../../../../spec/local/site-root-lineage.sql");
const MAX_EVENTS: usize = 1024;
const MAX_CLAIM_BYTES: usize = 4096;

/// Copy this floor into independently retained, authenticated operator state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRootLineageFloor {
    pub epoch: u64,
    pub event_id: [u8; 32],
    pub time_floor_ms: u64,
    pub conflicting_event: Option<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SiteRootLineageCommit {
    Accepted,
    AlreadyAccepted,
    Quarantined,
}

#[derive(Debug, thiserror::Error)]
pub enum SiteRootLineageError {
    #[error("protected lineage storage: {0}")]
    Storage(#[from] StatusError),
    #[error("lineage database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error(transparent)]
    Claim(#[from] CredentialError),
    #[error(transparent)]
    Verify(#[from] SiteRootTransitionError),
    #[error(transparent)]
    Time(#[from] DecisionTimeError),
    #[error("invalid Site root lineage: {0}")]
    Format(&'static str),
    #[error("the root lineage differs from the independently retained floor")]
    Continuity,
    #[error("verified transition does not match its retained predecessor")]
    Predecessor,
    #[error("verified time is earlier than the committed lineage clock floor")]
    ClockRollback,
    #[error("Site root lineage is quarantined")]
    Quarantined,
    #[error("Site root lineage is at its storage cap")]
    AtCapacity,
}

pub struct SiteRootLineage {
    connection: Connection,
    genesis: SiteRootTransitionState,
    genesis_id: [u8; 32],
}

struct Authority {
    epoch: u64,
    event_id: [u8; 32],
    keys: KeySetBytes,
}

struct Retained {
    events: Vec<Authority>,
    time_floor_ms: u64,
    conflict: Option<[u8; 32]>,
}

impl Retained {
    fn head(&self) -> &Authority {
        // Genesis is authenticated by the local configuration and always present.
        &self.events[self.events.len() - 1]
    }

    fn floor(&self) -> SiteRootLineageFloor {
        SiteRootLineageFloor {
            epoch: self.head().epoch,
            event_id: self.head().event_id,
            time_floor_ms: self.time_floor_ms,
            conflicting_event: self.conflict,
        }
    }
}

impl SiteRootLineage {
    /// First provisioning only. An existing lineage is never overwritten.
    pub fn initialize(
        path: &Path,
        genesis: &SiteRootTransitionState,
    ) -> Result<(), SiteRootLineageError> {
        let genesis_id = genesis_id(genesis)?;
        let (mut connection, file) = initialize_database(path)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(SCHEMA)?;
        transaction.pragma_update(None, "application_id", APP_ID)?;
        transaction.pragma_update(None, "user_version", 1)?;
        transaction.execute(
            "INSERT INTO root_lineage_meta VALUES (1, ?1, ?2, NULL)",
            params![genesis_id.as_slice(), 0u64.to_be_bytes().as_slice()],
        )?;
        transaction.commit()?;
        sync_new_database(path, connection, file)?;
        Ok(())
    }

    /// Opens existing state and verifies the independently supplied continuity floor.
    pub fn open_existing(
        path: &Path,
        genesis: SiteRootTransitionState,
        expected: &SiteRootLineageFloor,
    ) -> Result<Self, SiteRootLineageError> {
        let genesis_id = genesis_id(&genesis)?;
        let connection = open_database(path)?;
        durability(&connection)?;
        if connection.pragma_query_value(None, "application_id", |row| row.get::<_, i64>(0))?
            != APP_ID
            || connection.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))? != 1
        {
            return Err(SiteRootLineageError::Format("database profile"));
        }
        let mut lineage = Self {
            connection,
            genesis,
            genesis_id,
        };
        let retained = lineage.read()?;
        if retained.floor() != *expected {
            return Err(SiteRootLineageError::Continuity);
        }
        Ok(lineage)
    }

    pub fn floor(&mut self) -> Result<SiteRootLineageFloor, SiteRootLineageError> {
        Ok(self.read()?.floor())
    }

    /// Load the current authority after the committed floor has been retained independently.
    pub fn active_state(
        &mut self,
        expected: &SiteRootLineageFloor,
    ) -> Result<SiteRootTransitionState, SiteRootLineageError> {
        let retained = self.read()?;
        if retained.conflict.is_some() {
            return Err(SiteRootLineageError::Quarantined);
        }
        if retained.floor() != *expected {
            return Err(SiteRootLineageError::Continuity);
        }
        Ok(self.state_for(retained.head()))
    }

    /// Historical keys are available to verify competing transitions, never as
    /// the current authority for ordinary credential verification.
    pub fn transition_predecessor(
        &mut self,
        epoch: u64,
        event_id: [u8; 32],
    ) -> Result<SiteRootTransitionState, SiteRootLineageError> {
        let retained = self.read()?;
        if retained.conflict.is_some() {
            return Err(SiteRootLineageError::Quarantined);
        }
        let authority = retained
            .events
            .iter()
            .find(|candidate| candidate.epoch == epoch && candidate.event_id == event_id)
            .ok_or(SiteRootLineageError::Predecessor)?;
        Ok(self.state_for(authority))
    }

    /// Verify delivered proof bytes against retained authority and commit the result.
    pub fn verify_and_commit_bundle(
        &mut self,
        bundle: &[u8],
        cache: &dyn STHCache,
        time: DecisionTime,
    ) -> Result<SiteRootLineageCommit, SiteRootLineageError> {
        let proofs =
            SiteRootTransitionProofs::decode(bundle).map_err(SiteRootTransitionError::from)?;
        let claim = SiteRootTransition::decode_payload(&proofs.successor.envelope.payload)?;
        let prior = self.transition_predecessor(claim.prior_epoch, claim.prior_event)?;
        let verified = verify_site_root_transition(&prior, &proofs, cache, time)?;
        self.commit(&verified)
    }

    /// Compare and commit under the database write lock, including against
    /// another process that verified a competing successor.
    pub fn commit(
        &mut self,
        verified: &VerifiedSiteRootTransition,
    ) -> Result<SiteRootLineageCommit, SiteRootLineageError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let retained = read_retained(&transaction, &self.genesis, &self.genesis_id)?;
        if retained.conflict.is_some() {
            return Err(SiteRootLineageError::Quarantined);
        }
        let claim = verified.claim();
        if claim.issuer != self.genesis.issuer
            || claim.scope != self.genesis.scope
            || claim.recovery_policy != self.genesis.recovery.id()
        {
            return Err(SiteRootLineageError::Predecessor);
        }
        let prior = retained
            .events
            .iter()
            .position(|authority| {
                authority.epoch == claim.prior_epoch && authority.event_id == claim.prior_event
            })
            .ok_or(SiteRootLineageError::Predecessor)?;
        if !verified.matches_predecessor(&retained.events[prior].keys, self.genesis.log) {
            return Err(SiteRootLineageError::Predecessor);
        }
        let now = verified.check_fresh()?;
        if now < retained.time_floor_ms {
            return Err(SiteRootLineageError::ClockRollback);
        }
        let position = prior + 1;
        let event_id = verified.event_id();
        let outcome = if let Some(existing) = retained.events.get(position) {
            if existing.event_id == event_id {
                return Ok(SiteRootLineageCommit::AlreadyAccepted);
            }
            transaction.execute(
                "UPDATE root_lineage_meta SET conflict = ?1 WHERE id = 1",
                params![event_id.as_slice()],
            )?;
            SiteRootLineageCommit::Quarantined
        } else {
            if position > MAX_EVENTS {
                return Err(SiteRootLineageError::AtCapacity);
            }
            transaction.execute(
                "INSERT INTO root_lineage_events VALUES (?1, ?2)",
                params![position as i64, claim.encode_payload()?],
            )?;
            SiteRootLineageCommit::Accepted
        };
        let final_time = verified.check_fresh()?;
        transaction.execute(
            "UPDATE root_lineage_meta SET time_floor = ?1 WHERE id = 1",
            params![final_time.to_be_bytes().as_slice()],
        )?;
        transaction.commit()?;
        Ok(outcome)
    }

    fn read(&mut self) -> Result<Retained, SiteRootLineageError> {
        let transaction = self.connection.transaction()?;
        let result = read_retained(&transaction, &self.genesis, &self.genesis_id)?;
        transaction.commit()?;
        Ok(result)
    }

    fn state_for(&self, authority: &Authority) -> SiteRootTransitionState {
        SiteRootTransitionState {
            root: authority.keys.clone(),
            epoch: authority.epoch,
            event_id: authority.event_id,
            ..self.genesis.clone()
        }
    }
}

fn read_retained(
    connection: &Connection,
    genesis: &SiteRootTransitionState,
    genesis_id: &[u8; 32],
) -> Result<Retained, SiteRootLineageError> {
    let (id, time, conflict) = connection.query_row(
        "SELECT genesis, time_floor, conflict FROM root_lineage_meta WHERE id = 1",
        [],
        |row| {
            let conflict = match row.get_ref(2)? {
                rusqlite::types::ValueRef::Null => None,
                _ => Some(blob(row, 2, 32)?),
            };
            Ok((blob(row, 0, 32)?, blob(row, 1, 8)?, conflict))
        },
    )?;
    if id.as_slice() != genesis_id {
        return Err(SiteRootLineageError::Format("genesis pin"));
    }
    let mut retained = Retained {
        events: vec![Authority {
            epoch: genesis.epoch,
            event_id: genesis.event_id,
            keys: genesis.root.clone(),
        }],
        time_floor_ms: u64::from_be_bytes(fixed(&time)?),
        conflict: conflict.as_deref().map(fixed).transpose()?,
    };
    let mut statement = connection
        .prepare("SELECT position, claim FROM root_lineage_events ORDER BY position LIMIT ?1")?;
    let mut rows = statement.query([MAX_EVENTS as i64 + 1])?;
    while let Some(row) = rows.next()? {
        let position = row.get::<_, i64>(0)?;
        if position != retained.events.len() as i64 || position > MAX_EVENTS as i64 {
            return Err(SiteRootLineageError::Format("event sequence"));
        }
        let claim = SiteRootTransition::decode_payload(&blob(row, 1, MAX_CLAIM_BYTES)?)?;
        let prior = retained.head();
        if claim.issuer != genesis.issuer
            || claim.scope != genesis.scope
            || claim.recovery_policy != genesis.recovery.id()
            || claim.prior_epoch != prior.epoch
            || claim.prior_event != prior.event_id
        {
            return Err(SiteRootLineageError::Format("retained claim lineage"));
        }
        retained.events.push(Authority {
            epoch: claim.successor_epoch,
            event_id: claim.event_id()?,
            keys: claim.successor_keys,
        });
    }
    Ok(retained)
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], SiteRootLineageError> {
    bytes
        .try_into()
        .map_err(|_| SiteRootLineageError::Format("fixed-width metadata"))
}

fn genesis_id(genesis: &SiteRootTransitionState) -> Result<[u8; 32], SiteRootLineageError> {
    if genesis.epoch == 0 {
        return Err(SiteRootLineageError::Format("genesis epoch"));
    }
    let root = genesis
        .root
        .four_pubkey_ikm()
        .map_err(|_| SiteRootLineageError::Format("genesis keys"))?;
    let mut hash = Sha256::new();
    hash.update(b"prudent-site-root-lineage-genesis-v1\0");
    for field in [
        genesis.issuer.as_str().as_bytes(),
        &genesis.scope,
        &genesis.epoch.to_be_bytes(),
        &genesis.event_id,
        &root,
        &genesis.recovery.id(),
        &genesis.log.0,
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    Ok(hash.finalize().into())
}
