//! Bounded stable Rekor v2 submission. Does not send plaintext credentials.
//! All verification inputs come from pinned configuration and the local request.
use super::content::{
    verify_content_inclusion, ContentLogError, ContentLogSubmitter, SubmitFuture,
};
use super::proof::{
    checkpoint_verifier, MAX_CHECKPOINT_ORIGIN_BYTES, MAX_CHECKPOINT_VERIFIER_KEY_BYTES,
};
use super::{verify_signed_checkpoint, LogId, STHCache};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::StreamExt as _;
use prudent_core::transparency::{
    AnchorRequest, CheckpointRef, ContentInclusion, TransparencyReceipt, MAX_REKOR_ENTRY_BYTES,
};
use serde::{
    de::{self, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::{sync::Arc, time::Duration};
use url::Url;

pub const MAX_CONTENT_RESPONSE_BYTES: usize = 64 * 1024;
pub const CONTENT_TIMEOUT_SECS: u64 = 30;
const MAX_NOTE_BYTES: usize = 16 * 1024;
/// Current stable private-log profile uses Ed25519 C2SP checkpoint notes.
/// The full key ID is derived from the validated note verifier, not selected
/// from server fields. Other checkpoint suites require an explicit profile.
#[derive(Clone, Debug)]
pub struct PinnedContentLog {
    origin: String,
    verifier_key: String,
    id: LogId,
}
impl PinnedContentLog {
    pub fn new(origin: String, verifier_key: String) -> Result<Self, ContentLogError> {
        if origin.is_empty()
            || origin.len() > MAX_CHECKPOINT_ORIGIN_BYTES
            || origin.contains(['\r', '\n'])
            || verifier_key.len() > MAX_CHECKPOINT_VERIFIER_KEY_BYTES
        {
            return Err(ContentLogError::Response("log configuration bounds"));
        }
        checkpoint_verifier(&verifier_key)
            .map_err(|_| ContentLogError::Response("invalid pinned C2SP verifier"))?;
        let (name, rest) = verifier_key
            .split_once('+')
            .ok_or(ContentLogError::Response("missing verifier name"))?;
        let (_hint, raw) = rest
            .split_once('+')
            .ok_or(ContentLogError::Response("missing verifier key"))?;
        let key = STANDARD
            .decode(raw)
            .map_err(|_| ContentLogError::Response("verifier base64"))?;
        if key.len() != 33 || key[0] != 1 {
            return Err(ContentLogError::Response("unsupported checkpoint suite"));
        }
        let mut hash = Sha256::new();
        hash.update(name.as_bytes());
        hash.update([0x0a]);
        hash.update(key);
        Ok(Self {
            origin,
            verifier_key,
            id: LogId(hash.finalize().into()),
        })
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn verifier_key(&self) -> &str {
        &self.verifier_key
    }
    pub fn id(&self) -> LogId {
        self.id
    }
    /// Protocol verification shared by real HTTP and deterministic byte fixtures.
    /// This function never advances a cache on an invalid body/proof/checkpoint.
    pub fn verify_response(
        &self,
        body: &[u8],
        request: &AnchorRequest,
        now_secs: u64,
        cache: &dyn STHCache,
    ) -> Result<TransparencyReceipt, ContentLogError> {
        if request.log_id() != &self.id.0 {
            return Err(ContentLogError::Response("request log binding mismatch"));
        }
        if body.len() > MAX_CONTENT_RESPONSE_BYTES {
            return Err(ContentLogError::Response("response byte budget"));
        }
        let response: EntryResponse = serde_json::from_slice(body)
            .map_err(|_| ContentLogError::Response("invalid bounded Rekor response"))?;
        if response.kind_version.kind != "hashedrekord" || response.kind_version.version != "0.0.2"
        {
            return Err(ContentLogError::Response("unsupported Rekor kind/version"));
        }
        let log_id = decode_fixed::<32>(&response.log_id.key_id)?;
        if log_id != self.id.0 {
            return Err(ContentLogError::Response("pinned log ID mismatch"));
        }
        // canonicalizedBody is optional in modern Rekor bundles. Reconstruct
        // the exact known entry regardless; compare received body if supplied.
        if !response.canonicalized_body.is_empty() {
            let entry = STANDARD
                .decode(&response.canonicalized_body)
                .map_err(|_| ContentLogError::Response("entry base64"))?;
            if entry.len() > MAX_REKOR_ENTRY_BYTES || entry != request.canonicalized_body() {
                return Err(ContentLogError::Response(
                    "returned entry does not match local request",
                ));
            }
        }
        let index = parse_index(&response.log_index)?;
        let checkpoint = verify_signed_checkpoint(
            response.inclusion_proof.checkpoint.envelope.as_bytes(),
            &self.verifier_key,
            Some(&self.origin),
            now_secs,
        )?;
        let mut path = Vec::with_capacity(response.inclusion_proof.hashes.len());
        for hash in response.inclusion_proof.hashes {
            path.push(decode_fixed::<32>(&hash.0)?);
        }
        let inclusion = ContentInclusion {
            log_id,
            log_index: index,
            merkle_path: path,
            checkpoint: CheckpointRef {
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
            },
        };
        verify_content_inclusion(&request.leaf_hash(), &inclusion, &checkpoint)?;
        cache
            .advance(&self.id, checkpoint)
            .map_err(|_| ContentLogError::Response("checkpoint rollback or split view"))?;
        Ok(TransparencyReceipt {
            anchor: request.anchor(),
            inclusion,
        })
    }
}
fn parse_index(s: &str) -> Result<u64, ContentLogError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ContentLogError::Response("invalid log index"));
    }
    let i = s
        .parse::<u64>()
        .map_err(|_| ContentLogError::Response("log index overflow"))?;
    if i > i64::MAX as u64 {
        return Err(ContentLogError::Response("Rekor index exceeds int64"));
    }
    Ok(i)
}
fn decode_fixed<const N: usize>(s: &str) -> Result<[u8; N], ContentLogError> {
    STANDARD
        .decode(s)
        .map_err(|_| ContentLogError::Response("invalid base64"))?
        .try_into()
        .map_err(|_| ContentLogError::Response("wrong fixed byte length"))
}

pub struct HttpContentLog {
    http: reqwest::Client,
    endpoint: Url,
    pinned: PinnedContentLog,
    cache: Arc<dyn STHCache>,
}
impl HttpContentLog {
    pub fn new(
        endpoint: Url,
        pinned: PinnedContentLog,
        cache: Arc<dyn STHCache>,
    ) -> Result<Self, ContentLogError> {
        Self::build(endpoint, pinned, cache, false, None)
    }
    /// Use only the configured TLS root for the log's submission endpoint.
    pub fn new_with_tls_root(
        endpoint: Url,
        pinned: PinnedContentLog,
        cache: Arc<dyn STHCache>,
        root: reqwest::Certificate,
    ) -> Result<Self, ContentLogError> {
        Self::build(endpoint, pinned, cache, false, Some(root))
    }

    /// Explicit local fixture/reverse-proxy endpoint; no DNS or non-loopback HTTP.
    pub fn loopback(
        endpoint: Url,
        pinned: PinnedContentLog,
        cache: Arc<dyn STHCache>,
    ) -> Result<Self, ContentLogError> {
        Self::build(endpoint, pinned, cache, true, None)
    }
    fn build(
        endpoint: Url,
        pinned: PinnedContentLog,
        cache: Arc<dyn STHCache>,
        loopback: bool,
        root: Option<reqwest::Certificate>,
    ) -> Result<Self, ContentLogError> {
        let local = matches!(endpoint.host(),Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(endpoint.host(),Some(url::Host::Ipv6(ip)) if ip.is_loopback());
        if endpoint.scheme() != "https" && !(loopback && local && endpoint.scheme() == "http") {
            return Err(ContentLogError::Response(
                "log endpoint requires HTTPS or explicit IP loopback",
            ));
        }
        if !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(ContentLogError::Response(
                "unsupported log endpoint credentials/fragment",
            ));
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(CONTENT_TIMEOUT_SECS));
        let client = match root {
            Some(root) => client.tls_certs_only([root]).no_proxy(),
            None => client,
        };
        let http = client
            .build()
            .map_err(|_| ContentLogError::Response("HTTP client construction"))?;
        Ok(Self {
            http,
            endpoint,
            pinned,
            cache,
        })
    }
}
impl ContentLogSubmitter for HttpContentLog {
    fn log_id(&self) -> LogId {
        self.pinned.id
    }
    fn submit<'a>(&'a self, request: &'a AnchorRequest, now_secs: u64) -> SubmitFuture<'a> {
        Box::pin(async move {
            if request.log_id() != &self.pinned.id.0 {
                return Err(ContentLogError::Response("request log binding mismatch"));
            }
            let response = self
                .http
                .post(self.endpoint.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(request.create_entry_request())
                .send()
                .await
                .map_err(|_| ContentLogError::Transport("submission failed".into()))?;
            if !response.status().is_success() {
                return Err(ContentLogError::Transport(format!(
                    "HTTP {}",
                    response.status().as_u16()
                )));
            }
            if response
                .content_length()
                .is_some_and(|n| n > MAX_CONTENT_RESPONSE_BYTES as u64)
            {
                return Err(ContentLogError::Response("response content-length budget"));
            }
            let mut bytes = Vec::new();
            let mut stream = response.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk =
                    chunk.map_err(|_| ContentLogError::Transport("response read failed".into()))?;
                if chunk.len() > MAX_CONTENT_RESPONSE_BYTES.saturating_sub(bytes.len()) {
                    return Err(ContentLogError::Response("streaming response budget"));
                }
                bytes.extend_from_slice(&chunk);
            }
            self.pinned
                .verify_response(&bytes, request, now_secs, self.cache.as_ref())
        })
    }
}

fn capped<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<String, D::Error> {
    struct Text<const N: usize>;
    impl<'de, const N: usize> Visitor<'de> for Text<N> {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "string at most {N} bytes")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
            if v.len() > N {
                return Err(E::custom("string budget"));
            }
            Ok(v.into())
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<String, E> {
            if v.len() > N {
                return Err(E::custom("string budget"));
            }
            Ok(v)
        }
    }
    d.deserialize_string(Text::<N>)
}
fn de_id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    capped::<D, 44>(d)
}
fn de_index<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    capped::<D, 20>(d)
}
fn de_kind<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    capped::<D, 16>(d)
}
fn de_note<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    capped::<D, MAX_NOTE_BYTES>(d)
}
fn de_body<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    capped::<D, 1400>(d)
}
#[derive(Deserialize)]
struct HashText(#[serde(deserialize_with = "de_id")] String);
fn de_path<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<HashText>, D::Error> {
    struct Path;
    impl<'de> Visitor<'de> for Path {
        type Value = Vec<HashText>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("at most 32 sibling hashes")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(hash) = a.next_element()? {
                if out.len() == 32 {
                    return Err(de::Error::custom("proof hash count"));
                }
                out.push(hash);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Path)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryResponse {
    #[serde(deserialize_with = "de_index")]
    log_index: String,
    log_id: ResponseLogId,
    kind_version: KindVersion,
    inclusion_proof: ResponseProof,
    #[serde(default, deserialize_with = "de_body")]
    canonicalized_body: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResponseLogId {
    #[serde(deserialize_with = "de_id")]
    key_id: String,
}
#[derive(Deserialize)]
struct KindVersion {
    #[serde(deserialize_with = "de_kind")]
    kind: String,
    #[serde(deserialize_with = "de_kind")]
    version: String,
}
#[derive(Deserialize)]
struct ResponseProof {
    #[serde(deserialize_with = "de_path")]
    hashes: Vec<HashText>,
    checkpoint: ResponseCheckpoint,
}
#[derive(Deserialize)]
struct ResponseCheckpoint {
    #[serde(deserialize_with = "de_note")]
    envelope: String,
}
