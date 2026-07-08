//! PKCS#8 PEM I/O for the four-algorithm [`SecretKeyBundle`].
//!
//! The implementation moved to `prudent_core::identity::keyfile` (so
//! `prudent-l2d` can load the same shared L15 identity without depending
//! on prudent-mesh). Re-exported here for API stability — existing
//! `prudent_mesh::daemon::{load_keyset, write_keyset, keyset_from_secrets,
//! KeyfileError}` callers are unaffected.

pub use prudent_core::identity::keyfile::*;
