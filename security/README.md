# Dependency maintenance policy

Vulnerability records and new/changed notices fail the security gates. Four
maintenance-only notices have temporary, exact scopes in
[advisory-scopes.toml](advisory-scopes.toml), reviewed in
[ADR-0094](../decisions/ADR-0094-scoped-maintenance-advisory-policy.md). The owner
is the repository maintainers (bobby); re-review is required by **2027-01-15 UTC**
and before sensitive pilot approval. Advisory text, checksum, feature or importer changes and
new API use require earlier review. The notices remain real maintenance risks.

Run the complete gate with Python 3.11+ and installed cargo-audit/cargo-deny:

```sh
python3 -m unittest discover -s dev/tests -p test_advisory_scopes.py
python3 dev/check-advisory-scopes.py --db /tmp/prudent-rustsec --report-dir /tmp/prudent-advisory-review
cargo audit --db /tmp/prudent-rustsec --no-fetch --deny warnings
cargo deny --all-features check
```

Use `--no-fetch` on the Python command only to reproduce against an already
refreshed database. The scope gate runs an unfiltered audit from an isolated
lockfile and rejects filtered report settings, then checks the all-feature Cargo
graph. Both config ignore lists must match its policy. Running only the filtered
cargo-audit/cargo-deny commands does not verify allowance scope.

CI preserves the unfiltered report and scope summary, including the RustSec
revision and input hashes. Green filtered checks mean the current findings
match reviewed, unexpired scopes; they do not mean those notices disappeared or
that deployment is secure. The graph check cannot prove function-level
reachability. Maintainers must review new uses of dormant Date/diagnostic APIs
and complete #77 and the remaining #81 gates before sensitive deployment.
