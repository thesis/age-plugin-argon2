# Changelog

## Unreleased

### Added

- `CachedMaterial::derive(passphrase, params)` derives fresh key material (a
  random salt and file key, and the wrapping key) in one Argon2id run. A file
  sealed to it with `CachedRecipient` opens with `Argon2idIdentity` and the same
  passphrase. Re-keying a file under a new salt took two runs before: a seal
  with `Argon2idRecipient`, then an unwrap to capture the material.

### Changed

- `Argon2idIdentity`, `Argon2idRecipient` and the plugin binary hold their
  copies of the passphrase in buffers that are wiped on drop. No public type
  changes.
- The memory Argon2id works in, the wrapping key, and the keys derived for the
  header and the payload are wiped after use.

### Fixed

- `encrypt_with_file_key` seals the payload in 64 KiB chunks. It sealed a
  plaintext over 64 KiB as one chunk, which `age::decrypt`, and so every
  identity in this crate, refused.
