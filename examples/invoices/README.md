# Example settings

Environment settings used here are conventions owned by this example. Local
settings functions explicitly map the standalone config loader into typed service
options. Shared services never load these settings. Persistent keys and injected
resources remain the application owner’s responsibility. See the local settings
files for supported fields and parsing, and constructor options for validation.

Generate a persistent 32-byte `APP_KEY` with `openssl rand -base64 32`; keep
`APP_PREVIOUS_KEYS=[]` initially. The settings derive separate `auth-encryption`,
`auth-proof`, `csrf`, and `job-payload` keys from the application master. No
additional auth or job-payload secret settings are required. During rotation,
retain previous masters in the JSON array until auth ciphertext maintenance,
live authentication proofs, queued jobs, and CSRF cookies no longer require
them. See the companion auth README for the `reencrypt-keys` command in namespace `auth` and its API.
Never replace missing persistent masters automatically at startup.
