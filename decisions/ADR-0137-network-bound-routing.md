# ADR-0137 — Bind routing control signatures to the configured network

- Status: Accepted
- Date: 2026-12-11
- Applies to: #62, #79 and #81
- Lessons: L1, L9, L12, L15, L23 and L25

A RootAnnouncement names a root and a PeerAdvertisement describes one
peer on the sender's local mesh. A Site or device can participate in
several networks using the same keys. Bind these two artifacts to the
network that interprets their claims.

For each purpose in PROTOCOLS §3.1, the COSE external binding is exactly
the five raw bytes of the configured NetworkGid in network prefix order.
The verifier supplies that value from its local configuration. In the
native daemon the same value selects TLS and IPv6 addressing. It is set
when constructing the routing actor. Root forwarding inside the network
preserves the original envelope. A federation prefix remains a signed
reachability claim on the advertising node's local network.

The CBOR payload layouts and algorithms remain the same. Existing
pre-release signatures with an empty binding must be regenerated.
Different configured IDs provide separate signing contexts. Deployments
requiring separate contexts must assign different IDs. Application
identities, federation credentials, and L2 control artifacts have their
own scoping review under #62.

The deterministic routing fixtures use GID `feedc0de42`. Go independently
verifies and recreates their signed envelope bytes and checks rejection
with an empty or different binding.
