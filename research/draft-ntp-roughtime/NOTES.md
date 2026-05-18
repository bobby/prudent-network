# draft-ietf-ntp-roughtime (rev -19)

NTP WG draft specifying Roughtime, a UDP protocol for coarse-grained authenticated time with built-in misbehaviour detection (clients chain responses across servers so a lying server gets caught). Supports Prudent `ADMISSION.md §8.2`, where Roughtime is used to anchor credential `iat`/`exp` checks without trusting a single NTP source — important on offline-mesh boot where leap-of-faith into a misconfigured clock breaks admission. Late-stage draft, codepoints stable.
