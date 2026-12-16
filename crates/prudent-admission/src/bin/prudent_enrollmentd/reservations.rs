//! Private enrollment reservations for a single Site status bucket.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use prudent_core::{credentials::AdmissionAudience, status_list::MAX_BUCKET_SIZE};
use sha2::{Digest as _, Sha256};

const RECORD_BYTES: usize = 117;
const NO_PREDECESSOR: u32 = u32::MAX;
type DeviceKey = ([u8; 32], [u8; 32]);

#[derive(Clone, Copy)]
pub(super) struct Reservation {
    pub audience: AdmissionAudience,
    pub device: [u8; 32],
    pub predecessor: Option<u32>,
    pub rotation: Option<RotationReservation>,
}

#[derive(Clone, Copy)]
pub(super) struct RotationReservation {
    pub deadline: u64,
    pub member_valid_until: u64,
    pub policy: [u8; 32],
    pub state: RotationState,
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub(super) enum RotationState {
    Prepared = 1,
    Committed = 2,
    Cancelled = 3,
}

impl Reservation {
    fn device_key(self) -> DeviceKey {
        (*self.audience.as_bytes(), self.device)
    }

    fn rotation_state(self) -> Option<RotationState> {
        self.rotation.map(|rotation| rotation.state)
    }

    fn encode(self) -> [u8; RECORD_BYTES] {
        let mut record = [0; RECORD_BYTES];
        record[..32].copy_from_slice(self.audience.as_bytes());
        record[32..64].copy_from_slice(&self.device);
        record[64..68].copy_from_slice(&self.predecessor.unwrap_or(NO_PREDECESSOR).to_be_bytes());
        if let Some(rotation) = self.rotation {
            record[68] = rotation.state as u8;
            record[69..77].copy_from_slice(&rotation.deadline.to_be_bytes());
            record[77..85].copy_from_slice(&rotation.member_valid_until.to_be_bytes());
            record[85..].copy_from_slice(&rotation.policy);
        }
        record
    }

    fn decode(record: [u8; RECORD_BYTES]) -> io::Result<Self> {
        let mut audience = [0; 32];
        let mut device = [0; 32];
        let mut slot = [0; 4];
        audience.copy_from_slice(&record[..32]);
        device.copy_from_slice(&record[32..64]);
        slot.copy_from_slice(&record[64..68]);
        let slot = u32::from_be_bytes(slot);
        let rotation = match record[68] {
            0 if record[69..].iter().all(|byte| *byte == 0) => None,
            state @ 1..=3 if slot != NO_PREDECESSOR => {
                let deadline =
                    u64::from_be_bytes(record[69..77].try_into().map_err(|_| invalid())?);
                let member_valid_until =
                    u64::from_be_bytes(record[77..85].try_into().map_err(|_| invalid())?);
                if deadline == 0 || deadline > member_valid_until {
                    return Err(invalid());
                }
                Some(RotationReservation {
                    deadline,
                    member_valid_until,
                    policy: record[85..].try_into().map_err(|_| invalid())?,
                    state: match state {
                        1 => RotationState::Prepared,
                        2 => RotationState::Committed,
                        3 => RotationState::Cancelled,
                        _ => return Err(invalid()),
                    },
                })
            }
            _ => return Err(invalid()),
        };
        Ok(Self {
            audience: AdmissionAudience::new(audience).map_err(|_| invalid())?,
            device,
            predecessor: (slot != NO_PREDECESSOR).then_some(slot),
            rotation,
        })
    }
}

pub(super) struct SlotReservations {
    path: PathBuf,
    records: BTreeMap<u32, Reservation>,
    replaced: BTreeMap<u32, u32>,
    devices: BTreeMap<DeviceKey, DeviceReservations>,
}

#[derive(Default)]
struct DeviceReservations {
    slots: Vec<u32>,
    replaced: bool,
    rotation: Option<RotationState>,
}

impl SlotReservations {
    /// The issuer or inspection command holds the namespace lock for the
    /// lifetime of this store. Enforce the same bounds before accepting traffic.
    pub fn open(path: &Path, capacity: u32) -> io::Result<Self> {
        if !(1..=MAX_BUCKET_SIZE).contains(&capacity) {
            return Err(invalid());
        }
        let mut records = BTreeMap::new();
        let mut replaced = BTreeMap::new();
        let mut devices: BTreeMap<DeviceKey, DeviceReservations> = BTreeMap::new();
        for (count, entry) in fs::read_dir(path)?.enumerate() {
            if count >= capacity as usize {
                return Err(invalid());
            }
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(invalid)?;
            let slot: u32 = name.parse().map_err(|_| invalid())?;
            if slot >= capacity || slot.to_string() != name {
                return Err(invalid());
            }
            let metadata = entry.path().symlink_metadata()?;
            if !metadata.is_file()
                || metadata.len() != RECORD_BYTES as u64
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(invalid());
            }
            let mut wire = [0; RECORD_BYTES];
            File::open(entry.path())?.read_exact(&mut wire)?;
            let record = Reservation::decode(wire)?;
            records.insert(slot, record);
            let device = devices.entry(record.device_key()).or_default();
            device.slots.push(slot);
            if let Some(rotation) = record.rotation_state() {
                if device.rotation.replace(rotation).is_some() {
                    return Err(invalid());
                }
            }
        }
        for (slot, record) in &records {
            if let Some(prior) = record.predecessor {
                let old = records.get(&prior).ok_or_else(invalid)?;
                if prior == *slot || old.audience != record.audience || old.device == record.device
                {
                    return Err(invalid());
                }
                if record.rotation_state() == Some(RotationState::Cancelled) {
                    continue;
                }
                if replaced.insert(prior, *slot).is_some() {
                    return Err(invalid());
                }
                let prior_device = devices.get_mut(&old.device_key()).ok_or_else(invalid)?;
                if prior_device.replaced {
                    return Err(invalid());
                }
                prior_device.replaced = true;
            }
        }
        if devices.values().any(|device| {
            matches!(
                device.rotation,
                Some(RotationState::Prepared | RotationState::Cancelled)
            ) && (device.slots.len() != 1 || device.replaced)
        }) {
            return Err(invalid());
        }
        // Every successor has one predecessor and every predecessor at most
        // one successor. A walk starting at each root covers all records
        // exactly once unless restored data contains a disconnected cycle.
        let mut visited = 0;
        for (slot, record) in &records {
            if record.predecessor.is_none()
                || record.rotation_state() == Some(RotationState::Cancelled)
            {
                let mut next = Some(slot);
                while let Some(current) = next {
                    visited += 1;
                    next = replaced.get(current);
                }
            }
        }
        if visited != records.len() {
            return Err(invalid());
        }
        Ok(Self {
            path: path.to_owned(),
            records,
            replaced,
            devices,
        })
    }

    pub fn get(&self, slot: u32) -> Option<Reservation> {
        self.records.get(&slot).copied()
    }

    pub fn contains_device(&self, audience: AdmissionAudience, device: [u8; 32]) -> bool {
        self.devices.contains_key(&(*audience.as_bytes(), device))
    }

    pub fn is_replaced_device(&self, audience: AdmissionAudience, device: [u8; 32]) -> bool {
        self.devices
            .get(&(*audience.as_bytes(), device))
            .is_some_and(|record| record.replaced)
    }

    pub fn rotation_state(
        &self,
        audience: AdmissionAudience,
        device: [u8; 32],
    ) -> Option<RotationState> {
        self.devices
            .get(&(*audience.as_bytes(), device))
            .and_then(|record| record.rotation)
    }

    pub fn has_unissued_rotation(&self, audience: AdmissionAudience, device: [u8; 32]) -> bool {
        matches!(
            self.rotation_state(audience, device),
            Some(RotationState::Prepared | RotationState::Cancelled)
        )
    }

    pub fn device_slots(&self, audience: AdmissionAudience, device: [u8; 32]) -> Option<&[u32]> {
        self.devices
            .get(&(*audience.as_bytes(), device))
            .map(|record| record.slots.as_slice())
    }

    pub fn reserve(&mut self, slot: u32, record: Reservation) -> io::Result<()> {
        if self.records.contains_key(&slot)
            || self.has_unissued_rotation(record.audience, record.device)
            || record
                .predecessor
                .is_some_and(|prior| self.replaced.contains_key(&prior))
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }

        let previous = record
            .predecessor
            .map(|prior| {
                self.records
                    .get(&prior)
                    .copied()
                    .map(|old| (prior, old))
                    .ok_or_else(invalid)
            })
            .transpose()?;

        if previous.is_some_and(|(_, old)| {
            self.is_replaced_device(old.audience, old.device)
                || self.has_unissued_rotation(old.audience, old.device)
        }) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }

        // Stage in the private parent so an interrupted write cannot leave
        // a partial entry in the live namespace.
        let staged = self.stage(record)?;
        staged.persist_noclobber(self.path.join(slot.to_string()))?;
        // Keep the in-process decision conservative if directory sync fails
        // after the entry became visible. The caller withholds the offer.
        self.records.insert(slot, record);
        let device = self.devices.entry(record.device_key()).or_default();
        device.slots.push(slot);
        if let Some(rotation) = record.rotation_state() {
            device.rotation = Some(rotation);
        }
        if let Some((prior, old)) = previous {
            self.replaced.insert(prior, slot);
            self.devices.entry(old.device_key()).or_default().replaced = true;
        }
        File::open(&self.path)?.sync_all()
    }

    pub fn commit_rotation(&mut self, slot: u32) -> io::Result<()> {
        self.finish_rotation(slot, RotationState::Committed)
    }

    pub fn cancel_rotation(&mut self, slot: u32) -> io::Result<()> {
        if self.get(slot).and_then(Reservation::rotation_state) == Some(RotationState::Cancelled) {
            return File::open(&self.path)?.sync_all();
        }
        self.finish_rotation(slot, RotationState::Cancelled)
    }

    fn finish_rotation(&mut self, slot: u32, state: RotationState) -> io::Result<()> {
        let mut record = self.get(slot).ok_or_else(invalid)?;
        let rotation = record
            .rotation
            .as_mut()
            .filter(|rotation| rotation.state == RotationState::Prepared)
            .ok_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists))?;
        let prior = record.predecessor.ok_or_else(invalid)?;
        let predecessor = self.get(prior).ok_or_else(invalid)?;
        rotation.state = state;
        let staged = self.stage(record)?;
        staged.persist(self.path.join(slot.to_string()))?;
        self.records.insert(slot, record);
        self.devices
            .entry(record.device_key())
            .or_default()
            .rotation = Some(state);
        if state == RotationState::Cancelled {
            self.replaced.remove(&prior);
            self.devices
                .entry(predecessor.device_key())
                .or_default()
                .replaced = false;
        }
        File::open(&self.path)?.sync_all()
    }

    fn stage(&self, record: Reservation) -> io::Result<tempfile::NamedTempFile> {
        let parent = self.path.parent().ok_or_else(invalid)?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(&record.encode())?;
        staged.as_file().sync_all()?;
        Ok(staged)
    }

    pub fn hash_into(&self, digest: &mut Sha256) {
        for (slot, record) in &self.records {
            digest.update(slot.to_be_bytes());
            digest.update(record.encode());
        }
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid enrollment slot reservation",
    )
}
