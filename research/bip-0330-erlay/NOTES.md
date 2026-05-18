# BIP-0330 — Transaction Relay using Set Reconciliation (Erlay)

Bitcoin Improvement Proposal specifying the p2p messages and state machine for Erlay-style set reconciliation between Bitcoin nodes: `sendtxrcncl`, `reqrecon`, `sketch`, `reconcildiff`, `reqsketchext`, plus the Q-multiplier tuning. Supports Prudent `MESH_ROUTING.md §6.2`, which adopts the same wire-message shape (renamed but structurally identical) for mesh gossip reconciliation. Saved as `.mediawiki`; the proposal is stable but Bitcoin Core's deployment ramp continues.
