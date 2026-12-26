# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major
version is zero, a minor release may change the CLI or a serialization.

## [Unreleased]

- Kerberos TGS-REP: `krb5tgs17` and `krb5tgs18` are merged into
  `krb5tgs-aes`, which holds the etype, user, realm, optional SPN, checksum
  and ciphertext, selects hashcat 19600 or 19700 by etype, and offers John's
  `krb5tgs-sha1` for both etypes. It also reads John's salt-only
  `$krb5tgs$<etype>$<salt>$<checksum>$<ciphertext>` form, which only John is
  offered. One extractor, `krb5tgs-aes`, replaces the etype 17 and 18
  extractors; it now writes the ticket's SPN, and skips messages whose
  ciphertext is shorter than the 32 bytes both tools need.
- Kerberos pre-authentication: `krb5pa17`, `krb5pa18` and the John type
  `krb5pa-sha1` are merged into `krb5pa-aes`, which holds the etype, user,
  realm, salt, encrypted timestamp and checksum, and selects hashcat 19800 or
  19900 by etype. John is offered values with a 44-byte timestamp, the only
  length it reads, and is given the upper-case realm and username as the
  salt when the realm is not upper-case, since John's default keeps the
  realm's case and hashcat's does not. The John type `krb5pa-md5` is merged
  into `krb5pa23`, which now reads John's `$mskrb5$` form and holds the
  timestamp and checksum as bytes. One extractor, `krb5pa-aes`, replaces the
  etype 17 and 18 extractors.
- PBKDF2-HMAC: the four hashcat types `pbkdf2-hmac-md5`, `-sha1`, `-sha256`
  and `-sha512` and the five John types `pbkdf2-hmac-md4` and
  `pbkdf2-hmac-*-legacy` are merged into `pbkdf2-hmac`, which holds the hash
  function, iteration count, salt and digest as their own values instead of
  one string for John. Each value renders as hashcat's
  `<hash>:<iterations>:<salt>:<digest>` and as John's form for that hash
  function, and is offered to each tool only when its iteration count, salt
  and digest fit that tool's parser. John is not offered SHA-256 values with
  a 10-byte salt at 20000 iterations, which it reads as Cisco type 8 salts.
- `netntlmv2`: an LMv2 response whose user name or domain contains `$` is no
  longer offered as John's `netlmv2`, since John's `$NETLMv2$` identity ends
  at the first `$`; it is still rendered for hashcat. A `$NETLMv2$` hash whose
  identity contains `:` is now rejected, since neither John nor hashcat can
  load it. Found by the `parse_hash` fuzz target.
- `as400-ssha1`: a John hash whose user name contains `*` is now John-only.
  Hashcat 35200 ends the user name at the first `*`, so the hashcat form was
  rendered but could not be parsed back. Found by the `parse_hash` fuzz
  target.
- BitShares: `bitshares-payload` is renamed `bitshares-v2` ("BitShares 2
  wallet"), since it is not John's form of the v0.x `bitshares` hash but a
  different one. SQLite (BitShares 2 light) wallets are extracted as
  `bitshares-v2` John hashes from the last two blocks of each wallet's
  `encryption_key`, as `bitshares2john` does. They were taken as hashcat
  21000 digests, which fit only v0.x LevelDB `checksum` records, and a real
  wallet's 48-byte key was rejected. `bitshares-v2` values are checked
  against what John loads: payload type 0 or 1, whole AES blocks, at least
  256 bytes behind a 33-byte public key for backups, and at most 1024 bytes.
  Backups that do not fit are refused instead of rendered, and the backup
  probe checks the content instead of the `.bin` extension.
- `nsec3-payload` is merged into `nsec3`, which now holds the digest, salt
  and iteration count as their own values and renders John's
  `$NSEC3$<iterations>$<salt>$<digest>$<zone>.`. The zone, salt, digest and
  iteration count are checked as hashcat and John read them.
- Bitwarden types are named for their hashes: `bitwarden-payload` is
  `bitwarden-encrypted-key` (the client's encrypted symmetric key, John's
  `Bitwarden`), holding the e-mail salt, IV and 80-byte key instead of one
  string, and `bitwarden` is `bitwarden-master-hash` (the master password
  hash in `data.json`, hashcat 23400).
- BestCrypt types are named for their products and model their fields:
  `bestcrypt-payload` is `bestcrypt-container` (Jetico `.jbc` containers,
  John's `BestCrypt`) and `bestcrypt` is `bestcrypt-volume` (BestCrypt Volume
  Encryption, hashcat 23900 and 24000). John's `BestCryptVE4` is offered for
  version 4 volumes only, as it reads no version 3 salt, and not for RC6.
  Containers with key generator 4 are refused instead of extracted as lines
  John does not load.
- Cardano types are named for their wallets and model their fields:
  `cardano-payload` is `cardano-byron` (Byron-era `secret.key` files, John's
  `cardano`), holding the 128-byte encrypted key, and `cardano` is
  `cardano-eternl` (hashcat 37700), holding the salt, nonce, tag and
  ciphertext instead of one unchecked string. They are different schemes.
  The `secret.key` fixture was declared as the Eternl type, which has no
  extractor, so its extraction was never checked end to end; it now is.
- `netlmv2-payload` is merged into `netntlmv2`: an LMv2 response is the
  NTLMv2 computation over an 8-byte client challenge, which hashcat 5600 reads
  as the blob. A NetNTLMv2 value with an 8-byte blob is offered to John's
  `netlmv2` as `$NETLMv2$<USER><domain>$...`, and such lines parse back with
  the combined identity as the domain.
- Apple DMG types are named for their header and key-blob cipher:
  `dmg-payload` is split into `apple-dmg-v1` (cdsaencr headers) and
  `apple-dmg-v2-3des` (encrcdsa headers with a 3DES-wrapped key blob, as
  John's `dmg` reads them), each with its own fields and extractor, and
  `apple-dmg` is renamed `apple-dmg-v2-aes` (AES-192 key blobs, hashcat
  38300), whose constant size fields are now checks. They are not merged:
  hashcat's AES-192 blob and John's 3DES blob with a data chunk are
  different schemes, and neither line carries what the other tool needs.
  The 3DES extractor now refuses key blobs of any other algorithm instead
  of emitting a hash John cannot crack.
- `ike-psk-md5`, `ike-psk-sha1` and `ike-payload` are one type, `ike-psk`,
  with one extractor. The digest length selects hashcat 5300 or 5400, and
  John's `$ike$` is rendered from the same fields, which now carry
  psk-crack's names (`g_xr` to `hash_r`) and a `nortel` flag for John's
  Nortel variant, which hashcat does not read.
- `krb5tgs-payload` is merged into `krb5tgs23` and `krb5asrep-payload` into
  `krb5asrep23` and `krb5asrep-aes`. Both etype 23 types offer John's
  `krb5tgs` and `krb5asrep` and keep the account as optional: hashcat and
  John read TGS-REP lines with or without it; John's AS-REP lines leave it
  out and hashcat's need it, so an AS-REP read from John's form renders only
  for John. Ciphertexts shorter than the 32 bytes hashcat reads are
  rejected, and John is offered from the 40 it reads.
- `mozilla-payload` is merged into `mozilla-3des`, which renders John's
  `Mozilla` key3.db line. The global and entry salts are bytes instead of
  unchecked hex text and the constant cipher name is gone; hashcat is offered
  for the 20-byte salts it reads, John for any up to 20 bytes.
- `django-payload` is merged into `django-pbkdf2-sha256`, which renders
  John's `$django$*1*pbkdf2_sha256$...` and offers it for salts of at most 31
  bytes, the most John reads. Zero or signed iteration counts and salts over
  255 bytes are rejected.
- `wbb3-payload` is merged into `wbb3`, which now renders John's
  `$wbb3$*1*<salt>*<digest>`. The salt is any 40 characters, as hashcat reads
  it, instead of decimal digits only; John is offered when it is lower-case
  hex, as WBB3 writes it.
- `openssl-enc` extraction now requires `--opt cipher=` and `--opt digest=`.
  The `Salted__` envelope records neither, and the previous AES-256/SHA-256
  default silently produced an uncrackable hash for files made with another
  cipher or with OpenSSL 1.0's MD5 digest.
- Fixed KeePass hash parsing accepting malformed fields, which the
  `parse_hash` fuzzer found as a value that did not render back.
- Extraction fixes found by comparing each extractor with its John and hashcat
  counterparts:
  - KeePass: KDBX 2/3 key files are applied, key files follow KeePass's own
    rules (XML, 32-byte raw, 64-character hex, otherwise SHA-256), and header
    sizes are checked.
  - SSH: hashcat 36800 is offered for `aes256-cbc` keys; zero bcrypt rounds
    and IVs or bodies that do not fit the cipher are refused.
  - PuTTY: comments are kept verbatim, as the MAC covers them.
  - Ansible Vault 1.2 headers with a vault ID are read.
  - Bitcoin wallets render the `$2$00$2$00` John form, which John loads.
  - Blockchain.com v1 wallets are read from the encrypted blob.
  - Electrum 2.8+ encrypted files, 1.x, upgraded, multisig and old imported
    wallets are read; imported keys no longer panic.
  - Enpass requires `--opt version=<5|6|6.8>`, since the iteration count is
    not stored.
  - GELI metadata is found at the start of the last sector for every sector
    size and checked against its MD5.
  - GNOME keyrings that hold items yield the whole encrypted block.
  - Java keystores with only trusted certificates are extracted.
  - Kerberos: AES pre-auth and AS-REP hashes use the salt the KDC announces;
    John's AS-REP layout is rendered for John; TGS-REP hashes come from the
    ticket's encrypted part.
  - MetaMask vaults with any iteration count are extracted.
  - DMG v2 follows the key table to the password header.
  - OpenBSD softraid metadata is located and validated like
    openbsd_softraid2hashcat.
  - 7-Zip: preprocessing filters (BCJ, Delta, ARM and others) are encoded
    as John reads them, each encrypted folder uses its own first file's CRC,
    and hashcat 11600 is offered only for archives it accepts.
  - TrueCrypt and VeraCrypt take `--opt offset=` for hidden volumes and
    system drives.
  - Kerberos database exports take `--opt realm=` for keys printed without a
    salt (secretsdump, gosecretsdump, ntdissector); ntdissector records are
    now recognized.
  - Agile Office documents that also have a certificate encryptor, V4 PDFs
    that state their key length only in the crypt filter, eCryptfs v1 files
    and `.ecryptfsrc` salts, EncFS wrapped base64, 1Password, Cardano and
    ADXCSOUF edge cases.
- NetNTLMv1 hashes are offered to John's `netntlm` format, which reads the
  same `user::domain:lm:nt:challenge` line, extended session security
  included.
- John formats are offered only for the values a type's mode function allows:
  a Keccak digest is offered to `Raw-Keccak-256` or `Raw-Keccak` by its
  length, no longer to both, and AS/400 DES, DCC2, bcrypt, BitLocker, DPAPI,
  KeePass, HMAC, iTunes backup, PKZIP, RAKP and SHA-3 restrictions apply.
- The README's John badge counts the pinned John build's formats that omniex
  can name (286 of 286) instead of the labels omniex declares, which always
  showed full coverage.
- John formats for hashes omniex already parses: `HAVAL-128-4` and
  `HAVAL-256-3`, `Tiger`, `ripemd-128` and `ripemd-160`, `skein-256`,
  `Stribog-256` and `Stribog-512`, `aix-ssha1`, `aix-ssha256` and
  `aix-ssha512`, `HMAC-SHA224` and `HMAC-SHA384` for 28- and 48-byte
  `hmac-legacy` digests, and `MSCHAPv2` for `mschapv2-naive` lines. `skein-512` is
  offered only for 64-byte Skein digests.
- John formats that need their own serialization, which `--tool john` now
  renders: `LM` as `$LM$<digest>`, and `lotus5` and `xsha` (macOS 10.4-10.6
  SHA-1) in upper-case hex, and `Raw-SHA1-AxCrypt` as the 20-byte SHA-1 with
  the four bytes AxCrypt zeroes.
- Kerberos database keys render for John's `krb5-17`, `krb5-18` and `krb5-3`
  as `$krb<etype>$<realm><user>$<key>`. `krb5db17`, `krb5db18` and
  `krb5db-old` now hold the salt (realm, then username) and the username, so
  John's form, which does not say where the realm ends, parses into the same
  types; such a value renders only for John. The separate John-only `krb5-18`
  type is gone, and its lines parse as `krb5db18`.
- TrueCrypt extraction takes
  `--opt prf=<ripemd160|ripemd160-boot|sha512|whirlpool>` for the header hash
  function the volume does not record. With it, only that function's three
  hashcat modes are offered, and John's `tc_ripemd160`, `tc_ripemd160boot`,
  `tc_sha512`, `tc_whirlpool`, `tc_aes_xts` and `TrueCrypt-opencl` read the
  header as `truecrypt_<function>$<header>`. John's TrueCrypt lines parse as
  `truecrypt`; the separate `truecrypt-header` type, which also accepted
  SHA-512 and Whirlpool prefixes John does not use, is gone.
- `#[derive(HashType)]` accepts `Option<T>` fields, described as empty when
  unset.
- New John-only types: `dragonfly-crypt` (DragonFly BSD `$3$` and `$4$`,
  offered to both of John's 32-bit and 64-bit formats, since the hash does not
  say which build wrote it), `encdatavault-md5` and `encdatavault-pbkdf2`
  (ENCSecurity DataVault), and `epi` (EPiServer SID). Every format of the
  pinned John build that describes a hash is now named (286 of 286).

## [0.2.4] - 2026-12-14

- Added `registry::identify` and `registry::Identified` to the library API:
  they return every hash type that parses an input, in registry order, as
  `omniex identify` does. The README has a new "Using omniex as a library"
  section covering parse, render, identify, and extract.
- Auto-detection no longer aborts when one extractor's probe panics: the probe
  is treated as not recognizing the artifact and `omniex extract` prints a
  warning naming the extractor. A panic during extraction is reported as a
  normal error instead of a raw panic.
- Fixed probe panics and unchecked offset arithmetic on hostile input in the
  1Password cloudkeychain and `onepassword-cloud` profiles (a `}` before the
  first `{`), APFS and FileVault 2 block offsets, and 7-Zip header ranges.
- Release builds enable `overflow-checks`.
- Fixed panics when a multi-byte UTF-8 character lands on a fixed field
  offset: `omniex parse` on 27 fixed-layout hash types (AIX `{ssha*}`,
  Citrix NetScaler, MSSQL, phpass, Password Safe, legacy TrueCrypt and
  VeraCrypt, and others) now reports a parse error, and the MultiBit, Terra,
  and VMX probes reject such input. `krb5asrep23` no longer panics on values
  without the `user@realm:` account field and rejects them. Cisco-IOS `$9$`
  now requires the `$` between salt and digest.
- `omniex extract` no longer panics on an Office document whose standard
  `EncryptionInfo` stream is shorter than its fixed header; it reports the
  document as truncated.

## [0.2.3] - 2026-12-02

- Shell completion is activated by the environment instead of a subcommand:
  sourcing `COMPLETE=bash omniex` (also `zsh`, `fish`, `elvish`,
  `powershell`) installs a script that the binary itself generates and answers
  at completion time. It completes subcommands and flags, registered hash
  type slugs for `--type` and `show`, and file paths for artifacts and
  `--file`. `COMPLETE=0` disables the engine.
- The completed hashcat and John mode checklist is gone. The registry and its
  conformance vectors are now the only record of mode coverage, and the README
  badges are checked against fixed upstream mode counts.
- `RUSTSEC-2026-0620` (curve25519-dalek AVX-512 scalar multiplication) is
  documented and ignored: it arrives through `pgp`, which still pins the 4.x
  series, and omniex only parses key material, so no scalar multiplication runs
  on any input.

## [0.2.2] - 2026-11-18

- PDF `/P` permissions are canonicalized to signed 32-bit integers; both signed
  and unsigned input spellings are accepted and unsigned values render in the
  form hashcat and John expect.
- `openssl-enc` is auto-detected from the `Salted__` envelope and reads only the
  header, sample, and tail instead of the whole artifact. `--opt cipher=...`
  and `--opt digest=...` replace the one-byte companion files; non-AES block
  sizes are refused instead of being labelled AES-256. `show` now documents the
  real defaults (`aes-256`, `sha256`).
- `identify` marks ambiguous input with a follow-up notice and an `ambiguous`
  flag in JSON output.
- OpenPGP extraction uses `pgp` 0.14 and ZIP readers use `zip` 9, clearing the
  RustSec findings; `cargo audit` runs in CI with documented ignores for
  cryptographic operations the parser never performs.
- The minimum supported Rust version is now 1.90, and the toolchain is pinned
  for local and CI builds.
- Release archives are static `x86_64` Linux binaries built with musl.
- CI installs the Python sample dependencies with `uv`, fails when an
  external-sample case is skipped, and runs a full-history secret scan.

## [0.2.1] - 2026-11-16

- `extract --opt NAME[=VALUE]` passes extractor-specific options; `omniex show`
  lists them. `--deep` moved to `--opt deep`.
- Auto-detection bounds each probe to 2 MiB, so a multi-gigabyte artifact no
  longer makes detection read the whole file once per extractor.
- `omniex show` now documents each extractor's companion roles and marks the
  ones extraction requires. Companion aliases without upstream support
  (`email`, `iter`, `system`, `uidkeyhex`) were removed; use the canonical
  `username`, `iterations`, `SYSTEM`, and `uid-key` roles.
- Probes for APFS, Android FDE, Android backups, FileVault 2, iTunes backups,
  iPhone keybags, Telegram, Veeam, and KeePass-style containers now read
  bounded headers and tails instead of scanning the artifact. LastPass CLI and
  ADXCSOUF record extractors are Maybe-only because their input has no
  structural signature, and Keplr JSON keyrings are recognized directly.
- PKZIP extraction reads the central directory, understands zip64 archives, and
  no longer loads the whole archive. New `--opt checksum-only` matches
  `zip2john -c`; `--opt full-data` streams the embedded entry instead of
  buffering it when it exceeds hashcat's 320 KiB data limit.

## [0.2.0] - 2026-11-11

First release.

- Every hashcat 8.0.0 mode entry and every John jumbo format label that
  describes a hash is parsed and rendered, using one struct per logical hash
  type.
- Extraction for 208 artifact formats across 239 extractors, from disk
  encryption and password managers to network captures and plain hash lists.
- 617 pinned external sample files from 23 upstream projects are extracted in
  CI and compared field by field with the reference `*2john` and `*2hashcat`
  output.
- CLI for parsing, identifying, describing, and extracting, with table and JSON
  output.
- Conformance tests against pinned hashcat and John builds.
- Hash detection rejects malformed Kerberos, leet, and Netscreen values instead
  of claiming unrelated hashes such as Office documents.
- Structured formats validate their version, layout, and alphabet: UUID
  versions, MongoDB SCRAM versions, Kerberos pre-authentication etypes, the
  NetLM field layout, and Bitcoin address alphabets.
