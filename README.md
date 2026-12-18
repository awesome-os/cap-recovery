# `io.github.awesome-os.cap-recovery`

Awesome-OS recovery, crash diagnostics, UEFI Secure Boot enrollment, and OCI-CAS integrity verification capability.

Adapts `cachyos-recovery`, `cachyos-kdump-tools`, and `sbctl` workflows into a zero-dependency native Node.js `.mts` capability with SemVer-Triplet ABI tracking.

## Provided Methods

- `recovery.inspectCrash` — Diagnoses boot, kernel panic, kdump, and UGDF compositor crash bundles.
- `recovery.planSecureBoot` — Plans PK/KEK/db UEFI Secure Boot key enrollment and PE/COFF signing for `BOOTX64.EFI`, `BOOTAA64.EFI`, and `vmlinuz-linux`.
- `recovery.verifyCas` — Verifies SHA-256 digests of OCI-CAS capability blobs and reports tampered or corrupt entries.
- `recovery.rollbackBoot` — Plans and records an atomic bootloader generation rollback to a last-known-good generation.

## Development

```bash
npm run build:prebuilt
npm test
```

## License

Apache-2.0 — Copyright 2027 AwesomeOs contributors.
