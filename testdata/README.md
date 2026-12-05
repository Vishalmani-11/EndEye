# Test data

No static secrets, cookies, or auth profiles are stored here. Integration
tests create temporary scope/config/auth files under `t.TempDir()` so fixtures
cannot be mistaken for real credentials. URL normalization, scope JSON, static
JavaScript, PII, and finding-deduplication fuzz seeds are defined in their
package test files.

Future lab fixtures (M5) must use synthetic data only and must be clearly
labelled.
