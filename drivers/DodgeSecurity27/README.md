# DodgeSecurity27

The static library targets the OnePlus 13 SM8750 board on iPadOS 27
(`arm64e-apple-ios27.0`, `xnu-12377.121.6`). Its kernel entry points take
board-owned I/O and credentials. `DodgeXnuBindings` connects the policy to
XNU's credential, SecureDT, corecrypto and vnode APIs and the SoftwareAES
and AppleKeyStoreState component symbols.

- **TRNG.** Pin the uncached 4 KiB device mapping at `0x10c3000`, then supply
  it to `trngMmio`. Use `xnuOpenTrng` with the IOKit opener's referenced
  credential and deliver data only through the resulting session. The first
  word primes the continuous test, and a repeated, zero or all-ones word
  latches a health failure. Samples are published in 32-byte units. The
  continuous test uses a two-word cutoff and carries the reference across
  requests. [NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final)
- **RPMB.** Reserve one block in an owner-controlled, keyed UFS RPMB region
  and serialize its SCSI Security Protocol transactions. Supply a fresh
  nonce source and the region's provisioned HMAC provider. `provision`
  enrolls a blank block. For normal boot, authenticate the manifest with
  VerifiedRoot and pass its generation to `commitBoot`. A fresh readback
  must authenticate the new record before the boot nonce is returned. The
  nonce contains the committed write counter and 12 random bytes.
  [UFS RPMB wire reference](https://github.com/SanDisk-Open-Source/ufs-utils/blob/dev/ufs_rpmb.c)
- **Seed sync.** Bind `SeedFileIo` to a pinned, verified APFS Data directory
  at `/private/var/db`. Route all seed writes through one policy instance.
  The canonical file keeps the 32-byte PRNG format. Publication first
  saves the validated predecessor as a versioned, SHA-256-checked fallback,
  then publishes the new primary. Both replacements use a private exclusive
  temp file, `F_FULLFSYNC`, same-directory atomic rename and directory fsync.
  Recovery accepts a valid primary or fallback as supplemental PRNG input.
- **SoftwareAES and AppleKeyStoreState.** Pass the platform corecrypto POST
  result to `xnuKeyStoreAesIo`. A nonzero, eight-byte
  `/chosen/unique-chip-id` gates the software `0x899` key and boot
  scheduler start. Use the derived key synchronously through SoftwareAES
  and start boot schedulers after the RPMB commit and POST checks succeed.
  State queries `17` and `35` return `kIOReturnNotFound` for per-user handles.
  [SoftwareAES revision](https://github.com/UniXNU/SoftwareAES/commit/e060206f)
  [AppleKeyStoreState revision](https://github.com/UniXNU/AppleKeyStoreState/commit/309cf585)

The build verifies the archive's Mach-O members and runs the policy tests with
ASan and UBSan. The report records host validation and cross-compilation.
