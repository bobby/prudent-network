//! Public synthetic C2SP witnesses, reciprocal with the independent Go oracle.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use prudent_admission::transparency::PinnedContentLog;
use serde_json::json;
use signed_note::{Ed25519NoteSigner, KeyName, Note};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let origin = "checkpoints.example/log";
    let name = KeyName::new("checkpoints.example/key".into())?;
    let mut selected = None;
    for seed in 0u8..=255 {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let vk = signed_note::new_encoded_ed25519_verifier_key(&name, &sk.verifying_key());
        if vk
            .splitn(3, '+')
            .nth(2)
            .is_some_and(|raw| raw.contains('+'))
        {
            selected = Some((sk, vk));
            break;
        }
    }
    let (sk, vk) = selected.ok_or("missing plus fixture")?;
    let signer = Ed25519NoteSigner::new(name, sk);
    let root = [0x43; 32];
    let text = format!("{origin}\n7\n{}\n", STANDARD.encode(root));
    let pin = PinnedContentLog::new(origin.into(), vk.clone())?;
    let hex = |b: &[u8]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let mut rows = Vec::new();
    for (name, text) in [
        ("single-base64-plus-key", text.clone()),
        (
            "opaque-signed-extensions",
            format!("{text}Timestamp: 999999999999999999\nignored=true\n"),
        ),
    ] {
        let mut note = Note::new(text.as_bytes(), &[])?;
        note.add_sigs(&[&signer])?;
        rows.push(
            json!({"name":name,"verifier_key":vk,"expected_origin":origin,
            "note":String::from_utf8(note.to_bytes())?,"log_id":hex(&pin.id().0),
            "root_hash":hex(&root),"tree_size":7,"want_go_note":true,
            "want_pin":true,"want_checkpoint":true}),
        );
    }
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/checkpoint");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("rust-witnesses.json"),
        serde_json::to_string_pretty(&rows)? + "\n",
    )?;
    Ok(())
}
