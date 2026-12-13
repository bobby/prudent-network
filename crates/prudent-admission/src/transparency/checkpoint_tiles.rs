//! Retrieve a signed checkpoint and its consistency path from a C2SP tiled log.
//! Requests depend only on configured log and checkpoint sizes.

use std::{collections::HashMap, sync::Arc, time::Duration};

use prudent_core::clock::{DecisionTime, DecisionTimeError};
use reqwest::{Certificate, Client, ClientBuilder, StatusCode};
use sigstore_merkle::tree::hash_children;
use sigstore_types::Sha256Hash;
use url::Url;

use super::{
    cache::observation_advances,
    client::{bounded_body, checkpoint_client_builder, normalise_base_url, valid_checkpoint_url},
    proof::MAX_CHECKPOINT_BYTES,
    verify_signed_checkpoint, CheckpointHistory, CheckpointHistoryError, PinnedContentLog,
    RekorError, SignedCheckpoint,
};

const TILE_WIDTH: usize = 256;
const HASH_BYTES: usize = 32;
const MAX_TILES: usize = 128;
const MAX_BASE_URL_BYTES: usize = 2048;
const REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
type Hash = [u8; HASH_BYTES];

#[derive(Debug, thiserror::Error)]
pub enum CheckpointTileError {
    #[error(transparent)]
    Http(#[from] RekorError),
    #[error(transparent)]
    History(#[from] CheckpointHistoryError),
    #[error(transparent)]
    Clock(#[from] DecisionTimeError),
    #[error("checkpoint refresh exceeded its total time budget")]
    Timeout,
    #[error("checkpoint proof exceeded its tile budget")]
    TileBudget,
    #[error("checkpoint tile has an invalid length")]
    TileLength,
    #[error("checkpoint storage worker did not finish")]
    Worker,
}

/// One configured C2SP tlog-tiles HTTPS prefix and a pinned checkpoint
/// history. Callers decide when to fetch and commit a new checkpoint.
pub struct CheckpointTileSource {
    base: Url,
    http: Client,
    pin: PinnedContentLog,
    history: Arc<CheckpointHistory>,
}

impl CheckpointTileSource {
    pub fn new(
        base: &str,
        pin: PinnedContentLog,
        history: Arc<CheckpointHistory>,
    ) -> Result<Self, CheckpointTileError> {
        Self::with_client_builder(base, pin, history, checkpoint_client_builder())
    }

    /// Use only the supplied TLS root for the independent log source.
    pub fn new_with_tls_root(
        base: &str,
        pin: PinnedContentLog,
        history: Arc<CheckpointHistory>,
        root: Certificate,
    ) -> Result<Self, CheckpointTileError> {
        Self::with_client_builder(
            base,
            pin,
            history,
            checkpoint_client_builder().tls_certs_only([root]),
        )
    }

    fn with_client_builder(
        base: &str,
        pin: PinnedContentLog,
        history: Arc<CheckpointHistory>,
        builder: ClientBuilder,
    ) -> Result<Self, CheckpointTileError> {
        let base = parse_prefix(base)?;
        if history.log_id() != pin.id() || history.origin() != pin.origin() {
            return Err(CheckpointHistoryError::LogMismatch.into());
        }
        let http = builder
            .build()
            .map_err(|error| RekorError::ClientBuildFailed(error.to_string()))?;
        Ok(Self {
            base: normalise_base_url(base),
            http,
            pin,
            history,
        })
    }

    /// Check an operator-supplied prefix without doing I/O.
    pub fn validate_prefix(base: &str) -> Result<(), RekorError> {
        parse_prefix(base).map(|_| ())
    }

    /// Advance the durable history using the authenticated current checkpoint
    /// and a consistency proof reconstructed from bounded C2SP hash tiles.
    /// A concurrent write triggers the history's committed-floor checks.
    pub async fn refresh(
        &self,
        time: DecisionTime,
    ) -> Result<SignedCheckpoint, CheckpointTileError> {
        let (candidate, proof) =
            tokio::time::timeout(REFRESH_TIMEOUT, self.fetch_observation(&time))
                .await
                .map_err(|_| CheckpointTileError::Timeout)??;
        let history = Arc::clone(&self.history);
        tokio::task::spawn_blocking(move || history.observe(&candidate.note_bytes, &proof, time))
            .await
            .map_err(|_| CheckpointTileError::Worker)?
            .map_err(Into::into)
    }

    async fn fetch_observation(
        &self,
        time: &DecisionTime,
    ) -> Result<(SignedCheckpoint, Vec<Hash>), CheckpointTileError> {
        let history = Arc::clone(&self.history);
        let retained = tokio::task::spawn_blocking(move || history.current())
            .await
            .map_err(|_| CheckpointTileError::Worker)??;
        let response = self.get("checkpoint").await?;
        let note = bounded_body(require_ok(response)?, MAX_CHECKPOINT_BYTES).await?;
        let candidate = verify_signed_checkpoint(
            &note,
            self.pin.verifier_key(),
            Some(self.pin.origin()),
            time.now_ms()? / 1_000,
        )
        .map_err(CheckpointHistoryError::from)?;
        let advances =
            observation_advances(&retained, &candidate).map_err(CheckpointHistoryError::from)?;
        let mut proof = Vec::new();
        if advances && retained.tree_size != 0 {
            let mut tiles = HashMap::new();
            for range in consistency_ranges(retained.tree_size, candidate.tree_size) {
                proof.push(
                    self.range_hash(range, candidate.tree_size, &mut tiles)
                        .await?,
                );
            }
        }
        Ok((candidate, proof))
    }

    async fn get(&self, resource: &str) -> Result<reqwest::Response, RekorError> {
        let url = self
            .base
            .join(resource)
            .map_err(|_| RekorError::CheckpointEndpoint)?;
        self.http
            .get(url)
            .send()
            .await
            .map_err(|error| RekorError::Transport(error.without_url().to_string()))
    }

    async fn range_hash(
        &self,
        mut range: LeafRange,
        size: u64,
        tiles: &mut HashMap<(u32, u64), Vec<Hash>>,
    ) -> Result<Hash, CheckpointTileError> {
        let mut parts = Vec::new();
        while range.len > 0 {
            let height = range.len.ilog2();
            let width = 1u64 << height;
            let level = height / 8;
            let aligned = range.start >> (level * 8);
            let index = aligned / TILE_WIDTH as u64;
            let offset = (aligned % TILE_WIDTH as u64) as usize;
            let count = 1usize << (height % 8);
            let cap_reached = tiles.len() == MAX_TILES;
            let tile = match tiles.entry((level, index)) {
                std::collections::hash_map::Entry::Occupied(tile) => tile.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    // Charge the proof-local cache before issuing a tile request.
                    // The request count is at most twice this bound.
                    if cap_reached {
                        return Err(CheckpointTileError::TileBudget);
                    }
                    let available = (size >> (level * 8))
                        .checked_sub(index * TILE_WIDTH as u64)
                        .filter(|width| *width > 0)
                        .ok_or(CheckpointTileError::TileLength)?;
                    let expected = available.min(TILE_WIDTH as u64) as usize;
                    entry.insert(self.fetch_tile(level, index, expected).await?)
                }
            };
            let hashes = tile
                .get(offset..offset + count)
                .ok_or(CheckpointTileError::TileLength)?;
            parts.push(perfect_tree_hash(hashes));
            range.start += width;
            range.len -= width;
        }
        let mut parts = parts.into_iter().rev();
        let right = parts.next().ok_or(CheckpointTileError::TileLength)?;
        Ok(parts.fold(right, |right, left| combine(left, right)))
    }

    async fn fetch_tile(
        &self,
        level: u32,
        index: u64,
        width: usize,
    ) -> Result<Vec<Hash>, CheckpointTileError> {
        let full = format!("tile/{level}/{}", tile_index(index));
        let (response, expected) = if width == TILE_WIDTH {
            (self.get(&full).await?, TILE_WIDTH)
        } else {
            let partial = self.get(&format!("{full}.p/{width}")).await?;
            if matches!(partial.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
                (self.get(&full).await?, TILE_WIDTH)
            } else {
                (partial, width)
            }
        };
        let bytes = bounded_body(require_ok(response)?, expected * HASH_BYTES).await?;
        if bytes.len() != expected * HASH_BYTES {
            return Err(CheckpointTileError::TileLength);
        }
        Ok(bytes.as_chunks::<HASH_BYTES>().0.to_vec())
    }
}

fn parse_prefix(base: &str) -> Result<Url, RekorError> {
    if base.len() > MAX_BASE_URL_BYTES {
        return Err(RekorError::CheckpointEndpoint);
    }
    let base = Url::parse(base).map_err(|_| RekorError::CheckpointEndpoint)?;
    if !valid_checkpoint_url(&base) {
        return Err(RekorError::CheckpointEndpoint);
    }
    Ok(base)
}

fn require_ok(response: reqwest::Response) -> Result<reqwest::Response, RekorError> {
    if response.status() != StatusCode::OK {
        return Err(RekorError::Transport(format!(
            "HTTP response {}",
            response.status()
        )));
    }
    Ok(response)
}

fn tile_index(index: u64) -> String {
    if index < 1000 {
        return format!("{index:03}");
    }
    let previous = tile_index(index / 1000);
    let (prefix, last) = previous.rsplit_once('/').unwrap_or(("", &previous));
    let group = index % 1000;
    if prefix.is_empty() {
        format!("x{last}/{group:03}")
    } else {
        format!("{prefix}/x{last}/{group:03}")
    }
}

#[derive(Clone, Copy)]
struct LeafRange {
    start: u64,
    len: u64,
}

// RFC 6962 SUBPROOF. Record siblings while descending, then emit them
// from the innermost subtree outward.
fn consistency_ranges(mut old: u64, mut new: u64) -> Vec<LeafRange> {
    let mut path = Vec::new();
    let mut start = 0;
    while old != new {
        let split = 1u64 << (new - 1).ilog2();
        if old <= split {
            path.push(LeafRange {
                start: start + split,
                len: new - split,
            });
            new = split;
        } else {
            path.push(LeafRange { start, len: split });
            start += split;
            old -= split;
            new -= split;
        }
    }
    if start != 0 {
        path.push(LeafRange { start, len: new });
    }
    path.reverse();
    path
}

fn perfect_tree_hash(hashes: &[Hash]) -> Hash {
    if let [hash] = hashes {
        return *hash;
    }
    let (left, right) = hashes.split_at(hashes.len() / 2);
    combine(perfect_tree_hash(left), perfect_tree_hash(right))
}

fn combine(left: Hash, right: Hash) -> Hash {
    *hash_children(
        &Sha256Hash::from_bytes(left),
        &Sha256Hash::from_bytes(right),
    )
    .as_bytes()
}

#[cfg(test)]
mod tests {
    use sigstore_merkle::{tree::hash_leaf, verify_consistency_proof};

    use super::*;

    fn tree_root(leaves: &[Sha256Hash]) -> Sha256Hash {
        if let [leaf] = leaves {
            return *leaf;
        }
        let split = 1usize << (leaves.len() - 1).ilog2();
        hash_children(&tree_root(&leaves[..split]), &tree_root(&leaves[split..]))
    }

    #[test]
    fn proof_ranges_match_rfc_6962_across_tile_boundaries() {
        assert_eq!(tile_index(1_234_067), "x001/x234/067");
        let leaves: Vec<_> = (0..520u32).map(|n| hash_leaf(&n.to_be_bytes())).collect();
        for new in [7, 16, 255, 256, 257, 513, 520] {
            let new_root = tree_root(&leaves[..new]);
            for old in 1..new {
                let ranges = consistency_ranges(old as u64, new as u64);
                let proof: Vec<_> = ranges
                    .iter()
                    .map(|range| {
                        let start = range.start as usize;
                        assert!(start + range.len as usize <= new);
                        tree_root(&leaves[start..start + range.len as usize])
                    })
                    .collect();
                let old_root = tree_root(&leaves[..old]);
                verify_consistency_proof(old as u64, new as u64, &proof, &old_root, &new_root)
                    .unwrap_or_else(|error| panic!("proof {old} to {new}: {error}"));
            }
        }
    }

    #[cfg(not(madsim))]
    #[tokio::test]
    async fn refresh_rejects_bad_tls_tiles_without_committing_and_preserves_observation() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use prudent_core::clock::FixedClock;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = "checkpoint.test/log";
        let name = signed_note::KeyName::new(origin.into()).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x8e; 32]);
        let vkey =
            signed_note::new_encoded_ed25519_verifier_key(&name, &signing_key.verifying_key());
        let signer = signed_note::Ed25519NoteSigner::new(name, signing_key);
        let note = |size, root: &Sha256Hash| {
            let text = format!("{origin}\n{size}\n{}\n", STANDARD.encode(root.as_bytes()));
            let mut note = signed_note::Note::new(text.as_bytes(), &[]).unwrap();
            note.add_sigs(&[&signer]).unwrap();
            note.to_bytes()
        };
        let leaves: Vec<_> = (0..513u32).map(|n| hash_leaf(&n.to_be_bytes())).collect();
        let next = note(513, &tree_root(&leaves));
        let full_tile: Vec<_> = leaves[..256]
            .iter()
            .flat_map(|hash| *hash.as_bytes())
            .collect();
        let higher_tile: Vec<_> = leaves[..512]
            .chunks_exact(256)
            .flat_map(|leaves| *tree_root(leaves).as_bytes())
            .collect();
        let last_hash = leaves[512].as_bytes().to_vec();
        let mut corrupt = higher_tile.clone();
        corrupt[HASH_BYTES] ^= 1;
        let mut full_last_tile = last_hash.clone();
        full_last_tile.resize(TILE_WIDTH * HASH_BYTES, 0);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint.sqlite");
        let pin = PinnedContentLog::new(origin.into(), vkey).unwrap();
        CheckpointHistory::initialize(&path, &pin, &note(1, &leaves[0]), 1_000).unwrap();
        let history = Arc::new(CheckpointHistory::open_existing(&path, pin.clone()).unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec![host.ip().to_string()]).unwrap();
        let root = reqwest::Certificate::from_der(cert.cert.der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let server = tokio::spawn(async move {
            for (path, status, body) in [
                ("/log/checkpoint", "200 OK", next.clone()),
                ("/log/tile/0/000", "200 OK", full_tile.clone()),
                ("/log/tile/1/000.p/2", "200 OK", corrupt),
                ("/log/tile/0/002.p/1", "200 OK", last_hash),
                ("/log/checkpoint", "200 OK", next.clone()),
                ("/log/tile/0/000", "200 OK", full_tile),
                ("/log/tile/1/000.p/2", "200 OK", higher_tile),
                ("/log/tile/0/002.p/1", "404 Not Found", Vec::new()),
                ("/log/tile/0/002", "200 OK", full_last_tile),
                ("/log/checkpoint", "200 OK", next),
            ] {
                let (io, _) = listener.accept().await.unwrap();
                let mut io = acceptor.accept(io).await.unwrap();
                let mut head = [0u8; 2048];
                let mut filled = 0;
                while !head[..filled].ends_with(b"\r\n\r\n") {
                    let len = io.read(&mut head[filled..]).await.unwrap();
                    assert_ne!(len, 0);
                    filled += len;
                }
                assert!(head[..filled].starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                io.write_all(response.as_bytes()).await.unwrap();
                io.write_all(&body).await.unwrap();
                io.shutdown().await.unwrap();
            }
        });
        let source = CheckpointTileSource::new_with_tls_root(
            &format!("https://{host}/log/"),
            pin,
            Arc::clone(&history),
            root,
        )
        .unwrap();
        let clock = FixedClock::new(2_000_000);
        assert!(matches!(
            source.refresh(clock.decision()).await,
            Err(CheckpointTileError::History(
                CheckpointHistoryError::Consistency
            ))
        ));
        assert_eq!(history.current().unwrap().tree_size, 1);
        let accepted = source.refresh(clock.decision()).await.unwrap();
        assert_eq!(accepted.tree_size, 513);
        assert_eq!(accepted.observed_at, 2_000);
        let later = FixedClock::new(3_000_000);
        assert_eq!(source.refresh(later.decision()).await.unwrap(), accepted);
        server.await.unwrap();
    }
}
