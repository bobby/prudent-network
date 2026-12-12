# ADR-0138 — Bind L2 control signatures to the configured group

- Status: Accepted
- Date: 2026-12-11
- Applies to: #62, #79 and #81
- Lessons: L1, L9, L12, L15, L23 and L25

An L2 group uses its configured 16-byte group ID as the COSE external
binding for pairwise init, pairwise response, boot nonce, and group epoch
controls. The receiver uses its own configured group ID. The daemon
already provisions the value as `group_id_hex`. SDK consumers obtain it
from `L2ShimAgentConfig`. Use a distinct ID for each independent L2 group.

Group context is checked before learning a boot nonce, opening an
epoch, or changing a pairwise association. Existing directory and
distributor checks still determine which members may act. Control bodies
and data frame layout are unchanged. Pre-release control signatures
issued with an empty binding must be regenerated.

Scope is limited to acceptance of the four control artifacts. Group
membership policy, data-plane key distribution and withdrawal, and
the selected hardware pilot retain their own gates. The deterministic
corpus uses group ID `4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c`.
