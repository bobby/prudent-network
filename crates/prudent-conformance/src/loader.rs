//! Filesystem loader for locked vectors under `spec/vectors/`.
//!
//! Resolves paths relative to the **workspace root** (not the crate
//! manifest dir), because the same files must be loadable by:
//!
//! - This Rust crate's tests
//! - The future `reference-impl-go/` Go workspace
//! - Ad-hoc tooling and CI scripts
//!
//! …all of which run with the workspace root as the natural CWD. The
//! resolver uses `CARGO_MANIFEST_DIR` (the conformance crate's manifest
//! location) and walks up two parents to reach the workspace root.

use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Errors returned by [`load_vector`].
#[derive(Debug, Error)]
pub enum LoaderError {
    /// The requested vector file did not exist or was unreadable.
    #[error("vector {path} not found or unreadable: {source}")]
    NotFound {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Locate the workspace root via `CARGO_MANIFEST_DIR` + two parents.
///
/// `CARGO_MANIFEST_DIR` is set by cargo to the crate's manifest
/// directory (`<workspace>/crates/prudent-conformance/`); the workspace
/// root is two parents up. Result is a static `PathBuf` rebuild on
/// every call (cheap; the resolver runs once per test).
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root is two parents above CARGO_MANIFEST_DIR")
        .to_path_buf()
}

/// `<workspace>/spec/vectors/`. Every locked vector lives under this
/// path; per-category subdirectories (`cose/positive`, `cose/negative`,
/// `crypto/kat`, etc.) live one level down.
pub fn vector_root() -> PathBuf {
    workspace_root().join("spec/vectors")
}

/// Load the bytes of a vector at `relative_path` under [`vector_root`].
///
/// Example: `load_vector("cose/positive/hybrid44-empty-payload.cbor")`.
/// Callers normally pass a `pub const` path from the [`super::vectors`]
/// module rather than a literal.
pub fn load_vector(relative_path: impl AsRef<Path>) -> Result<Vec<u8>, LoaderError> {
    let path = vector_root().join(relative_path.as_ref());
    fs::read(&path).map_err(|source| LoaderError::NotFound { path, source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_root_resolves() {
        let root = workspace_root();
        // The workspace root must contain a `Cargo.toml` at the top.
        assert!(
            root.join("Cargo.toml").exists(),
            "expected Cargo.toml at workspace root {}",
            root.display()
        );
    }

    #[test]
    fn vector_root_resolves() {
        let v = vector_root();
        assert!(
            v.is_dir(),
            "spec/vectors must be a directory: {}",
            v.display()
        );
    }

    #[test]
    fn load_vector_reads_existing() {
        // A Phase-0.F vector that exists on disk.
        let bytes =
            load_vector("cose/positive/hybrid44-empty-payload.cbor").expect("vector exists");
        assert!(!bytes.is_empty(), "vector should be nonempty");
    }

    #[test]
    fn load_vector_errors_on_missing() {
        let err = load_vector("does/not/exist.bin").unwrap_err();
        assert!(matches!(err, LoaderError::NotFound { .. }));
    }
}
