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

const RECORD_BYTES: usize = 68;
const NO_PREDECESSOR: u32 = u32::MAX;
type DeviceKey = ([u8; 32], [u8; 32]);

#[derive(Clone, Copy)]
pub(super) struct Reservation {
    pub audience: AdmissionAudience,
    pub device: [u8; 32],
    pub predecessor: Option<u32>,
}

impl Reservation {
    fn device_key(self) -> DeviceKey {
        (*self.audience.as_bytes(), self.device)
    }

    fn encode(self) -> [u8; RECORD_BYTES] {
        let mut record = [0; RECORD_BYTES];
        record[..32].copy_from_slice(self.audience.as_bytes());
        record[32..64].copy_from_slice(&self.device);
        record[64..].copy_from_slice(&self.predecessor.unwrap_or(NO_PREDECESSOR).to_be_bytes());
        record
    }

    fn decode(record: [u8; RECORD_BYTES]) -> io::Result<Self> {
        let mut audience = [0; 32];
        let mut device = [0; 32];
        let mut slot = [0; 4];
        audience.copy_from_slice(&record[..32]);
        device.copy_from_slice(&record[32..64]);
        slot.copy_from_slice(&record[64..]);
        let slot = u32::from_be_bytes(slot);
        Ok(Self {
            audience: AdmissionAudience::new(audience).map_err(|_| invalid())?,
            device,
            predecessor: (slot != NO_PREDECESSOR).then_some(slot),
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
            devices
                .entry(record.device_key())
                .or_default()
                .slots
                .push(slot);
        }
        for (slot, record) in &records {
            if let Some(prior) = record.predecessor {
                let old = records.get(&prior).ok_or_else(invalid)?;
                if prior == *slot
                    || old.audience != record.audience
                    || old.device == record.device
                    || replaced.insert(prior, *slot).is_some()
                {
                    return Err(invalid());
                }
                let prior_device = devices.get_mut(&old.device_key()).ok_or_else(invalid)?;
                if prior_device.replaced {
                    return Err(invalid());
                }
                prior_device.replaced = true;
            }
        }
        // Every successor has one predecessor and every predecessor at most
        // one successor. A walk starting at each root covers all records
        // exactly once unless restored data contains a disconnected cycle.
        let mut visited = 0;
        for (slot, record) in &records {
            if record.predecessor.is_none() {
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

    pub fn device_slots(&self, audience: AdmissionAudience, device: [u8; 32]) -> Option<&[u32]> {
        self.devices
            .get(&(*audience.as_bytes(), device))
            .map(|record| record.slots.as_slice())
    }

    pub fn reserve(&mut self, slot: u32, record: Reservation) -> io::Result<()> {
        if self.records.contains_key(&slot)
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

        if previous.is_some_and(|(_, old)| self.is_replaced_device(old.audience, old.device)) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }

        // Stage in the private parent so an interrupted write cannot leave
        // a partial entry in the live namespace.
        let parent = self.path.parent().ok_or_else(invalid)?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(&record.encode())?;
        staged.as_file().sync_all()?;
        staged.persist_noclobber(self.path.join(slot.to_string()))?;
        // Keep the in-process decision conservative if directory sync fails
        // after the entry became visible. The caller withholds the offer.
        self.records.insert(slot, record);
        self.devices
            .entry(record.device_key())
            .or_default()
            .slots
            .push(slot);
        if let Some((prior, old)) = previous {
            self.replaced.insert(prior, slot);
            self.devices.entry(old.device_key()).or_default().replaced = true;
        }
        File::open(&self.path)?.sync_all()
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
