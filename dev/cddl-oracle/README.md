# Independent CDDL shape oracle

The locked Ruby `cddl` 0.12.14 validator checks the ADR-0091 bundle corpus,
including empty and nonempty inclusion paths and the 32-hash bound. Use Ruby
3.4 and Bundler 4.1.2 (selected by `Gemfile.lock`):

```sh
cd dev/cddl-oracle
bundle install
cd ../..
python3 dev/check-transparency-cddl.py
```

The existing Rust `cddl` 0.10.5 remains the schema compile/COSE-shape tool. Its
validator mishandles bounded array occurrence in this corpus: some equivalent
spellings reject valid empty/nonempty paths, while others accept 33 hashes.
Do not change the protocol bound or treat that validator as the security gate.
The Ruby oracle accepts both positive bundles and rejects all four negative
shapes; production Rust decoding separately enforces the cap. CDDL shape checks
do not prove canonical encoding, crypto authenticity, Merkle inclusion or trust.

No Ruby code is added to the Prudent runtime. Dependencies and package checksums
are locked here. The normative cardinality remains `0*32`.
