<!--
Prudent PR template. Keep what's relevant; delete what isn't.
-->

## Summary

<!-- One or two sentences on what this PR changes and why. -->

## Lessons cited

<!--
If this PR touches load-bearing behaviour (decoder/encoder, security gates, anti-entropy
schedule, hybrid sig handling, identity binding), cite the relevant L# from ROADMAP §2.
e.g., "L4 — hybrid envelope rejection enforced at type level".
-->

- [ ] N/A — non-load-bearing change

## Checklist

- [ ] CDDL schema updated (or N/A) — **L1**
- [ ] Locked test vectors updated (or N/A) — **L5**
- [ ] Adversary size caps audited on any new decoded `Vec`/`String` — **L7**
- [ ] `Zeroize` derives present on any new key-bearing struct — **L10**
- [ ] Both CI lanes green (`cargo test` and `RUSTFLAGS="--cfg madsim" cargo test`) — **L18**
- [ ] `cargo test --no-default-features` green — **L22**
- [ ] ADR added or referenced for non-obvious decisions — **L23**

## Risk / blast radius

<!--
What breaks if this PR is wrong? On-wire? Stored data? Security? Choose carefully.
-->
