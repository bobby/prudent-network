//! Public synthetic classical PKCS#8 witnesses from the production writer.
use prudent_core::identity::{derive_keyset_from_seed, write_keyset};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (_, mut keys) = derive_keyset_from_seed([0x31; 32]);
    keys.ed25519 = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    keys.x25519 = x25519_dalek::StaticSecret::from([0x31; 32]);
    let tmp = tempfile::tempdir()?;
    write_keyset(tmp.path(), &keys)?;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/keyfile");
    std::fs::create_dir_all(&root)?;
    for kind in ["ed25519", "x25519"] {
        std::fs::copy(
            tmp.path().join(format!("{kind}.pem")),
            root.join(format!("rust-{kind}.pem")),
        )?;
    }
    Ok(())
}
