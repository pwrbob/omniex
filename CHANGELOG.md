# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major
version is zero, a minor release may change the CLI or a serialization.

## [0.3.0] - 2026-12-31

This release reviews every hash type and every extractor against John and
hashcat. One logical hash is now one type, whichever tool reads it, so many
lines convert between the two tools and fewer inputs are ambiguous. Every
hashcat mode and John format of 0.2.4 is still there. Extractors read more of
the files that programs really write, report what they leave out, and drop many
lines that could never crack.

It renames types and fields. Read the next section before you update a script.

### Upgrading from 0.2.4

- 118 type names are gone, each merged into or renamed to another one. Use the
  new name with `--type` and when you read JSON output:

| Name in 0.2.4 | Name in 0.3.0 |
| --- | --- |
| `adobe-aem-sha256-salt`, `adobe-aem-sha512-salt`, `sspr-md5`, `sspr-sha1`, `sspr-sha1-salt`, `sspr-sha256-salt`, `sspr-sha512-salt` | `sspr` |
| `aes128-ecb-nokdf`, `aes192-ecb-nokdf`, `aes256-ecb-nokdf` | `aes-ecb-nokdf` |
| `agilekeychain` | `onepassword-agile` |
| `apple-dmg` | `apple-dmg-v2-aes` |
| `bcrypt-md5`, `bcrypt-sha1`, `bcrypt-sha512` | `bcrypt` |
| `bestcrypt` | `bestcrypt-volume` |
| `bestcrypt-payload` | `bestcrypt-container` |
| `bitshares-payload` | `bitshares-v2` |
| `bitwarden` | `bitwarden-master-hash` |
| `bitwarden-payload` | `bitwarden-encrypted-key` |
| `blake2b-256`, `blake2b-512` | `blake2b` |
| `cardano` | `cardano-eternl` |
| `cardano-payload` | `cardano-byron` |
| `cloudkeychain` | `onepassword-cloud` |
| `django-payload` | `django-pbkdf2-sha256` |
| `dmd5` | `sasl-digest-md5` |
| `dmg-payload` | `apple-dmg-v1` or `apple-dmg-v2-3des` |
| `dominosec` | `lotus6` |
| `dominosec8` | `lotus8` |
| `edon-r-256`, `edon-r-512` | `edon-r` |
| `encdv` | `encdatavault-md5` or `encdatavault-pbkdf2` |
| `hmac-legacy` | `hmac` |
| `ike-payload`, `ike-psk-md5`, `ike-psk-sha1` | `ike-psk` |
| `ipmi2-rakp-md5`, `ipmi2-rakp-sha1` | `rakp` |
| `krb5-18`, `krb5db17`, `krb5db18` | `krb5db-aes` |
| `krb5asrep-payload` | `krb5asrep-aes` or `krb5asrep23` |
| `krb5pa-md5` | `krb5pa23` |
| `krb5pa-sha1`, `krb5pa17`, `krb5pa18` | `krb5pa-aes` |
| `krb5tgs-payload` | `krb5tgs23` |
| `krb5tgs17`, `krb5tgs18` | `krb5tgs-aes` |
| `lastpass-legacy`, `lp` | `lastpass` |
| `lotus-notes` | `lotus6` or `lotus8` |
| `md5-double-salt-md5`, `md5-salt-sha1-salt`, `md5-sandwich-salt`, `md5-sha1-md5`, `md5-simpla` | `salted-md5` |
| `md5-sha1-md5-nested`, `md5-sha1-md5-sha1` | `md5` |
| `md5-triple-two-salts`, `md5-two-nested-salts` | `md5-two-salts` |
| `md5ns` | `juniper-screenos` |
| `mongodb-scram-sha256`, `postgres-scram-sha256`, `scram-pbkdf2-sha256` | `scram-sha256` |
| `mozilla-payload` | `mozilla-3des` |
| `mscash` | `dcc` |
| `mschapv2-naive` | `mschapv2` |
| `net-md5` | `ospf-md5` |
| `nethalflm`, `netlm`, `netntlm-naive` | `netntlmv1` |
| `netlmv2-payload` | `netntlmv2` |
| `nsec3-payload` | `nsec3` |
| `ntlm-double` | `ntlm` |
| `oracle-legacy` | `oracle-h` |
| `oracle11` | `oracle-sha1` |
| `oracle12c` | `oracle-t` |
| `pbkdf2-hmac-md4`, `pbkdf2-hmac-md5`, `pbkdf2-hmac-md5-legacy`, `pbkdf2-hmac-sha1`, `pbkdf2-hmac-sha1-legacy`, `pbkdf2-hmac-sha256`, `pbkdf2-hmac-sha256-legacy`, `pbkdf2-hmac-sha512`, `pbkdf2-hmac-sha512-legacy` | `pbkdf2-hmac` |
| `pfx` | `pkcs12` |
| `phpass-md5` | `phpass` |
| `pkcs8-pbes2` | `pem-private-key` |
| `pwsafe-v3` | `pwsafe` |
| `racf-kdfaes-legacy` | `racf-kdfaes` |
| `salted-blake2b-256`, `salted-blake2b-512` | `salted-blake2b` |
| `scram-pbkdf2-sha1-mongodb` | `mongodb-scram` |
| `sha1-double-md5` | `sha1` |
| `sha1-md5`, `sha1-nested-salt` | `salted-sha1` |
| `sha224-double`, `sha224-sha1` | `sha224` |
| `sha256-double`, `sha256-md5` | `sha256` |
| `sha256-double-salt`, `sha256-nested-salted`, `sha256-salt-sha256`, `sha256-salt-sha256-bin`, `sha256-sandwich-salt`, `symfony-legacy-sha256` | `salted-sha256` |
| `sha384-utf16` | `sha384` |
| `sha512-double-bin-salt`, `sha512-double-salt` | `salted-sha512` |
| `truecrypt-header` | `truecrypt` |
| `vdi` | `virtualbox` |
| `vmx-keysafe` | `vmware-vmx` |
| `wbb3-payload` | `wbb3` |
| `wpapsk`, `wpapsk-pmk` | `wpa-pmkid` |

- Many other types have new field names in JSON output, because values that were
  one string are now separate fields. `omniex show TYPE` lists the fields.
- Some artifacts do not record a value that 0.2.4 guessed, so it has to be
  given: `openssl-enc` needs `--opt cipher=` and `--opt digest=`, `enpass`
  needs `--opt version=`, `krb5tgs-aes` needs `--opt account=`, and `krb4`
  needs `--opt key=`.
- `pwsafe` lines are written for John unless `--tool hashcat` is given.
- iSCSI CHAP logins are detected as `iscsi-chap`, for hashcat. Give
  `--type chap` to extract them for John.
- An OpenPGP message above 4 MiB needs `--format hash`.
- Values that neither tool loads are refused, and so are numbers with a leading
  `+`.
- Extract again what 0.2.4 extracted from WPA handshakes, VNC and EIGRP
  captures and PKCS#12 files written by Firefox: those lines could be wrong and
  never crack. SHA-crypt, md5crypt and apr1 lines with a round count were
  written wrongly too.

### Command line and library

- Password Safe: hashcat 9000 and 40011 open the database itself and not a file
  with hash lines. `pwsafe` lines are therefore written for John unless
  `--tool hashcat` is given, and `extract` warns when it prints a line that
  hashcat cannot use. `Mode::opens_file` tells such modes in the library.
- `extract` warns on stderr about records it recognizes but leaves out, and
  extracts the ones next to them: EIGRP, OSPF, RIP, TCP MD5, HSRP and SNMPv3
  packets longer than the tools read, Oracle logins with another verifier,
  encrypted private keys with an unsupported algorithm, 7-Zip folders with an
  unsupported coder, and any hash outside the limits of both tools. An
  unsupported key used to hide every other key of a PEM file, and an Oracle
  login was lost when John could not read the client's answer; its server part
  is extracted now.
- `#[derive(HashType)]` accepts `Option<T>` fields, described as empty when
  unset.
- `sqlcipher` takes `--opt preset`, `type` and `iterations`, and
  `diskcryptor` an `--opt offset`. Companion files may have a byte order mark
  or be UTF-16, and a wrong value is reported as such.
- `radius` and `lastpass` read companion files with a byte order mark or in
  UTF-16, which gave lines that never crack.
- `db.kdbx.key`, `.keyfile` and `.salt` are attached as documented; `db.key` is
  used only when the first does not exist.
- Recognised files whose hash no tool can use say so in detection, instead of
  sending the user to unrelated types: LUKS, GELI, softraid, KeePass and
  Outlook files, as BitLocker volumes do.
- Unprotected Office documents and Outlook files, Telegram profiles without a
  passcode, JCEKS keys and tokens without an HMAC are named as such in
  detection, and no longer spoil `--all` or give a line that cannot crack.
- `extract --tool` prints every hash the tool reads and warns about the rest,
  instead of failing at the first one it does not read. `--format human`
  follows `--tool` too, and `--opt full-data --tool hashcat` no longer prints a
  line over hashcat's limit. An unknown `--companion` name is a usage error.
  `--full` no longer takes minutes for values of several kilobytes.
- EXTRACTION.md no longer lists sources that were never read, such as cached
  credentials in a SECURITY hive.

### Hash types

- `pkzip` holds its entries in typed fields. `checksum_size` and
  `entries` replace the text in `payload`. Numbers are written without leading
  zeros. Lines without a checksum byte, and those that name an archive for John
  to open, are offered only to John.
- Fields that were misread have their real meaning: `andotp` holds the IV,
  ciphertext and GCM tag, not a salt and iteration count, and `osc` a 2-byte
  salt, not a year. `iterated-sha256` shows its iterations and salt, `chap`
  its `id` (was `kind`), and `axcrypt1` its `wrapped_key` (was `data`).
- The remaining types whose binary values were hex or base64 text now hold
  bytes: SSH keys, SNMPv3, SolarWinds, 1Password mobile, RC4, Terra,
  `known_hosts`, NetWitness, MySQL `$A$`, and the passlib and NetIQ SSPR
  PBKDF2 types. `scryptcrypt` shows its cost parameters and converts to
  John's `scrypt`. SNMPv3 digests longer than 12 bytes and SolarWinds v2,
  which John does not load, are no longer offered to it.
- 7-Zip, WinZip, SecureZIP and Mozilla `key4.db` hashes hold typed fields. A
  7-Zip IV that is not 8 or 16 bytes is written with its padding for John,
  which refused it. 7-Zip folders with several compressors or filters are
  reported as unsupported; their lines could not be loaded.
- KeePass: KeePass 1 databases are offered to hashcat 13400 and 29700. PDF,
  KeePass 2 to 4 and OpenDocument hashes hold every value, such as the key
  file digest, in its own field.
- ENCDataVault: hashcat's `encdv` is merged into `encdatavault-md5` and
  `encdatavault-pbkdf2`, which now convert between the tools. Each has its
  own extractor; a vault with an `enckey.dat` is of the PBKDF2 type.
- KWallet, OpenBSD softraid, iTunes backups, Electrum, JWT, Flask and
  Mojolicious cookies, Veeam, SecureCRT and iClass hold typed fields. The
  hashcat mode of a softraid volume follows its key derivation; it was taken
  from the iteration count, so a PBKDF2 volume with 16 rounds got the bcrypt
  mode. Electrum and KWallet are offered only to the tools that load the
  length of their data.
- Partially typed John formats now hold every value in its own field and are
  checked as John checks them: AFS, BlackBerry ES10, Clipperz, CryptoSafe,
  HSRP, IPB2, Iterated-SHA1, Kerberos 4, `leet`, AH, keyed SHA1 packets,
  Nuked-Klan, the Oracle logons, RAKP, SAP PSE, Signal, TCP MD5, VTP and
  WoWSRP. RAKP offers only the format its digest belongs to. `net-md5` is
  merged into `ospf-md5`, and hashcat is offered packets up to 256 bytes.
- VirtualBox and VMware: `vdi` is merged into `virtualbox` and `vmx-keysafe`
  into `vmware-vmx`. Both convert John's line to hashcat's, and VirtualBox
  converts back too.
- Bitcoin addresses: `bitcoin-wif` and `bip39` check the address checksum,
  and `bitcoin-wif` offers only the hashcat modes for the kind of address.
  `bip39` checks its derivation path; the address field is now `target`.
- RACF: `racf-kdfaes-legacy` is merged into `racf-kdfaes`, and both KDFAES
  types show the memory and repetition factors.
- Oracle: `oracle-legacy`, `oracle11` and `oracle12c` are merged into
  `oracle-h`, `oracle-sha1` and `oracle-t`, which convert between the tools.
  The salt of `oracle-h` is the user name; it was limited to digits, which no
  real hash has. One extractor per type finds them in SQL dumps and exports.
- PKCS#12 and PKCS#8: `pfx` is merged into `pkcs12` and `pkcs8-pbes2` into
  `pem-private-key`, for both tools. The key extractor reads 3DES keys and
  salts of 8 to 32 bytes for hashcat too. It no longer writes John lines for
  keys derived with HMAC-SHA224, SHA256, SHA384 or SHA512, which John does not
  load; those with SHA256 are extracted for hashcat.
- Types whose hash was one opaque string now hold typed fields and check them
  as the tools do: HTTP digest access authentication (`hdaa`), EncFS, Enpass,
  EIGRP, django-scrypt, fscrypt, GELI, Keplr, GNOME Keyring, Java keystores,
  Monero, the Kerberos `krb5` ticket, MEGA links, TOTP, `openssl enc`,
  OpenVMS, OSPF, Padlock, Palshop, PGP WDE, PuTTY, restic, RSVP, Siemens S7,
  `streebog256crypt`, STRIP, Sybase-PROP, Tezos, BKS, Dashlane, XCA, Fernet,
  Juniper IVE, descrypt, BSDi crypt and the yescrypt types. John's `dmd5` is
  merged into `sasl-digest-md5`. `lotus-notes` and John's `dominosec` and
  `dominosec8` become `lotus6` and `lotus8`, one per algorithm, with the salt,
  iteration count and digest decoded.
- 1Password: `agilekeychain` is merged into `onepassword-agile` and
  `cloudkeychain` into `onepassword-cloud`, which read and write both tools'
  lines, so one extraction serves hashcat and John and the vault files are no
  longer ambiguous. An agile keychain gives one hash per key. Keys without a
  salt or of another size, which neither tool can attack, are refused.
- SCRAM: `postgres-scram-sha256`, `mongodb-scram-sha256` and John's
  `scram-pbkdf2-sha256`, which kept its line as one string, are merged into
  `scram-sha256`, and `scram-pbkdf2-sha1-mongodb` into `mongodb-scram`. A
  PostgreSQL or MongoDB SCRAM-SHA-256 verifier now converts to John's line,
  and John's converts back to hashcat 40053. The two tools attack different
  keys of a MongoDB SCRAM-SHA-1 credential, so `mongodb-scram` has separate
  `stored_key` and `server_key` fields and is offered only to the tool whose
  key it has. `xmpp-scram` holds its salt and stored key as bytes. Key and
  salt lengths and iteration counts are checked as the tools check them.
- WPA: John's `wpapsk` and `wpapsk-pmk` types, which kept the handshake as
  one string, are merged into `wpa-pmkid`. The type holds the PMKID or MIC,
  both nonces, the EAPOL frame, the message pair and hashcat's three
  fast-transition values as separate fields (`pmkid` is now `digest`, and
  `kind` is a number), reads and writes John's `$WPAPSK$` and PMKID lines,
  and so converts a handshake between the tools in both directions. John is
  not offered fast-transition or HMAC-SHA256 PMKID records, frames over 256
  bytes, or handshakes whose ESSID would break its line. `wpa-pmkid-legacy`
  stays separate, because hashcat 16800 and 16801 read a different line.
- MSCHAPv2: `mschapv2-naive` is renamed `mschapv2` and holds the domain, user
  name, server challenge, NT response and peer challenge as separate fields
  instead of the whole line. The challenges were named the wrong way round
  in parse errors. A user name over 256 bytes, which John does not load, is
  rejected, and a domain in the third field is written as `DOMAIN\user`. The
  extractor refuses a user name with a colon or line break, which would
  break the hash line.
- NetNTLMv1: `netlm`, `nethalflm` and `netntlm-naive` are merged into
  `netntlmv1`, which reads the same line. The NT response is optional, so an
  LM-only exchange parses. hashcat and John's `netntlm` and `netntlm-naive`
  are offered when there is an NT response, and John's `netlm` and
  `nethalflm` when there is an LM response that is neither an ESS client
  challenge nor a copy of the NT response. Placeholder text in the unused
  response field, as in John's test vectors, is no longer accepted.
- Kerberos database keys: `krb5db17` and `krb5db18` are merged into
  `krb5db-aes`, which holds the etype and a key of the etype's length, and
  selects hashcat 28800 or 28900 and John's `krb5-17` or `krb5-18` by
  etype. One extractor replaces the two, so a mimikatz or DSInternals
  export now yields its etype 17 and 18 keys together. `krb5db-aes` and
  `krb5db-old` hold the user, realm and salt as optional values, as
  `krb5tgs-aes` does, and name the key `key`. John was given the realm as
  written followed by the user as the salt, while hashcat upper-cases the
  realm; it is now given the upper-case realm, and `--opt realm=` is
  upper-cased. An export whose salt has a realm that is not upper case is
  kept as an explicit salt and offered only to John. hashcat is offered only
  user and realm fields it reads back: without `$` or `*`, 1 to 512 bytes
  each for etypes 17 and 18, and at most 128 bytes together for 38400.
- Kerberos AES salts and lengths: `krb5asrep-aes` holds its user, realm and
  salt as optional values instead of empty strings, requires the 32 bytes of
  ciphertext both tools read, and offers John only 40 to 4092 bytes, the
  lengths John reads. John was given the realm as written followed by the
  user as the salt, while hashcat upper-cases the realm; it is now given the
  upper-case realm. The AS-REP and AS-REQ extractors record the RFC 4120
  default salt explicitly when the realm is not upper-case or the principal
  has several components, since hashcat's derivation would differ.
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
- Kerberos database keys render for John's `krb5-17`, `krb5-18` and `krb5-3`
  as `$krb<etype>$<realm><user>$<key>`. `krb5db-aes` and `krb5db-old` hold the
  salt (realm, then username) and the username, so John's form, which does not
  say where the realm ends, parses into the same types; such a value renders
  only for John. The separate John-only `krb5-18` type is gone, and its lines
  parse as `krb5db-aes`.
- TrueCrypt extraction takes
  `--opt prf=<ripemd160|ripemd160-boot|sha512|whirlpool>` for the header hash
  function the volume does not record. With it, only that function's three
  hashcat modes are offered, and John's `tc_ripemd160`, `tc_ripemd160boot`,
  `tc_sha512`, `tc_whirlpool`, `tc_aes_xts` and `TrueCrypt-opencl` read the
  header as `truecrypt_<function>$<header>`. John's TrueCrypt lines parse as
  `truecrypt`; the separate `truecrypt-header` type, which also accepted
  SHA-512 and Whirlpool prefixes John does not use, is gone.
- New types: `dragonfly-crypt` (DragonFly BSD `$3$` and `$4$`, offered to both
  of John's 32-bit and 64-bit formats, since the hash does not say which build
  wrote it) and `epi` (EPiServer SID). Every format of the pinned John build
  that describes a hash is now named (286 of 286).
- `sspr` holds every NetIQ SSPR and Adobe AEM `$sspr$` hash. It replaces
  `sspr-md5`, `sspr-sha1`, `sspr-sha1-salt`, `sspr-sha256-salt`,
  `sspr-sha512-salt`, `adobe-aem-sha256-salt` and `adobe-aem-sha512-salt`,
  which differed only in the algorithm number that the hash itself states, or
  in the iteration count and salt length that select the hashcat mode.
- `lastpass` replaces `lp` and `lastpass-legacy` and converts between hashcat
  6800 and John's `lp` and `LastPass`. All three check the key that
  PBKDF2-HMAC-SHA256 derives from the master password: `lp` by the encrypted
  text `lastpass rocks`, `LastPass` by the encrypted username, and hashcat by
  both. A hashcat line does not say which of the two it holds, so it is not
  offered to John. `lp` lines with an iteration count are read; without one,
  the count is 500. The `hash` field is now `iv`.
- `hmac` replaces `hmac-legacy` and converts between hashcat and John's
  `HMAC-MD5` to `HMAC-SHA512`. John always takes the password as the key, so a
  John line is offered only to the hashcat modes that do the same (such as 50
  and 150), and John is offered only within its message lengths. The `key`
  field is now `salt`, since it is the message in those modes.
- Salted digests whose line is `<digest>:<salt>` are one type per algorithm,
  and the order in which the password and salt are hashed is a hashcat mode:
  - `salted-md5` replaces `md5-double-salt-md5`, `md5-salt-sha1-salt`,
    `md5-sandwich-salt`, `md5-sha1-md5` and `md5-simpla`;
  - `salted-sha1` replaces `sha1-md5` and `sha1-nested-salt`;
  - `salted-sha256` replaces `sha256-double-salt`, `sha256-sandwich-salt`,
    `sha256-salt-sha256`, `sha256-nested-salted`, `sha256-salt-sha256-bin` and
    `symfony-legacy-sha256`;
  - `salted-sha512` replaces `sha512-double-salt` and
    `sha512-double-bin-salt`;
  - `md5-two-salts` replaces `md5-two-nested-salts` and
    `md5-triple-two-salts`.
- Digests of a digest are modes of the outer algorithm, as `md5(md5($pass))`
  already was: `md5` replaces `md5-sha1-md5-sha1` and `md5-sha1-md5-nested`,
  `sha1` replaces `sha1-double-md5`, `sha224` replaces `sha224-double` and
  `sha224-sha1`, `sha256` replaces `sha256-md5` and `sha256-double`, `sha384`
  replaces `sha384-utf16`, and `ntlm` replaces `ntlm-double`.
- `blake2b` replaces `blake2b-256` and `blake2b-512`, `salted-blake2b`
  replaces `salted-blake2b-256` and `salted-blake2b-512`, and `edon-r`
  replaces `edon-r-256` and `edon-r-512`; the digest length selects the mode.
  The salt of hashcat 34810 and 34820 is text, not hex, and salts of up to 256
  characters are offered to hashcat 610 and 620 instead of 127.
- `aes-ecb-nokdf` replaces `aes128-ecb-nokdf`, `aes192-ecb-nokdf` and
  `aes256-ecb-nokdf`; the line does not state the key size.
- `mysql-sha1` holds hashcat mode 300, without the `*`, and macOS PBKDF2 lines
  are offered to John and may hold the full 128-byte entropy.
- `pwsafe-v3` is merged into `pwsafe`, which writes the same database for
  either tool, so it is detected without `--type`. Databases under 360 bytes
  are read for John.
- More types that describe the same hash are merged, so their
  lines are parsed without `--type` and convert between the tools:
  - `bcrypt` replaces `bcrypt-md5`, `bcrypt-sha1` and `bcrypt-sha512`, and
    `phpass` replaces `phpass-md5`;
  - `dcc` replaces `mscash`;
  - `rakp` replaces `ipmi2-rakp-md5` and `ipmi2-rakp-sha1`;
  - `juniper-screenos` replaces `md5ns`; its salt is the user name.

### Reading and writing lines for hashcat and John

- SHA-crypt, md5crypt and apr1 hashes with a round count were written as
  `rounds=$6000$`, which no tool reads. md5crypt and apr1 hashes with one are
  offered to hashcat only.
- `hmac` no longer offers John a salt that starts with `$DCC2$` or `M$`, whose
  line John and omniex read as a cached domain logon.
- `$krb5tgs$23$` lines of a computer account, whose name ends with `$`, are
  read.
- Lines that John loads but omniex refused are read:
  - John's tags on plain digests, such as `$NT$`, `$MD4$`, `$SHA256$`,
    `$keccak256$`, `$ripemd$` and `$haval$`, which name the type, so the line
    needs no `--type`. `$gost$` and `$gost-cp$` also tell the S-box set, which
    `gost` keeps in the new field `sbox` and uses to choose the hashcat mode.
    `{MD4}` and `{MD5}` with base64 are read too.
  - The `$dynamic_N$` spelling that John writes to its pot file for a named
    format: MD5, SHA1, Cisco PIX and ASA, OSC, PHPS, MediaWiki, FormSpring and
    AS/400 SSHA1. Other `$dynamic_N$` lines stay unread.
  - `$NETNTLM$`, `$NETLM$`, `$NETHALFLM$`, `$NETNTLMv2$` and `$MSCHAPv2$`,
    which convert to hashcat where it has a mode. The challenges of `mschapv2`
    are optional, next to a new `challenge_hash`.
  - `$mongodb$1$` network logins, with the server's nonce in the new field
    `salt`; `version` is gone and other versions are refused.
  - SunMD5 with `$md5$`, a salt of up to 16 characters or a single `$` before
    the digest; bcrypt `$2x$`; md5crypt with an empty salt or any characters;
    SHA-crypt with a salt over 16 characters, which is cut there as crypt(3)
    does; DCC2 without an iteration count or with a `#` in the user name;
    mscash as `M$user#digest`; `$LION$`; `$sisha256$`; `$crc32c$`; `$cisco4$`;
    SAP user names with a `$`; MediaWiki and PHPS salts that are not decimal
    digits.
  - QNX hashes with a round count, and `qnx-sha256` and `qnx-sha512` are
    offered to John. S/Key chains of MD5, SHA1 and RIPEMD-160, CHAP challenges
    of up to 128 bytes, which the extractor also finds, eCryptfs lines without
    a salt, AxCrypt 1 with a key file, and GPG keys with a simple
    string-to-key or protected only by a checksum.
- A SunMD5 line with a single `$` before the digest was written with two,
  which makes it another hash.
- `cisco-asa` is written for John as `$dynamic_20$`. Of a file with several
  `user:hash` lines John loads only the first.
- NetNTLMv2 exchanges are offered to John only when the user name and domain
  hold no `$` and the blob has 14 to 512 bytes, and DCC2 hashes to each tool
  only within its limits.
- Hashes that a tool loads but omniex refused are read: PDF lines with
  a known user password (hashcat 25400), KeePass 1 databases over 8 MiB
  (John), `sm3crypt` salts of 17 to 20 characters (hashcat), `$7$` scrypt
  hashes with an empty salt or one over 64 characters (John), and iClass
  lines with a single exchange (hashcat).
- Modes that would not load a hash are no longer offered: hashcat 10510 for
  PDFs without a document ID, 25400 for PDFs whose permissions are over six
  characters, 13400 and 29700 for KeePass 1 databases over 8 MiB or of
  exactly 32 bytes, and 18400 and 18600 for OpenDocument files with fewer
  than 1000 iterations. KeePass 2 databases encrypted with Twofish, OSPF
  packets over 814 bytes, RC4 plaintexts that run past the ciphertext and
  SASL DIGEST-MD5 lines with an authorization identity load in no tool and
  are refused.
- NetIQ SSPR and Adobe AEM: John's `sspr` is offered for every `$sspr$` hash,
  and hashcat only for the iteration count and salt length its modes read.
- `bitcoin-wif` writes a Bech32 address given in upper case in lower case, as
  hashcat requires.
- PDF: version 4 documents (128-bit AES or RC4 crypt filters) are offered to
  hashcat 10500 and 25400, which load them; they had only a John format. Key
  length and document ID size are taken into account too, so hashcat is no
  longer given documents it refuses.
- `cisco-ios4` refused digests with a `.`, because it read them as standard
  base64. The Dashlane extractor refuses vaults without the `KWC3` marker,
  which John does not load.
- `sm3crypt` read its digest as standard base64 and refused one with a `.`.
  It and the GOST crypt types accept an explicit round count.
- `sip-digest` offers each tool only the field lengths it reads.
- PDF: John's older `$pdf$Standard*` lines are read and written in the
  current form, which hashcat loads too.
- OpenDocument: John's `$sxc$*` lines for StarOffice and old OpenOffice files
  are read and written as `$odf$*`. hashcat 18600 is offered those whose
  checksum covers all of the data, as it does for files of 1 KiB and more.
- `krb5db-aes` and `krb5db-old` read hashcat's form with an SPN before the
  key and keep the SPN in a new `spn` field.
- Numbers in a hash are digits only: nearly every type took a leading `+`,
  which is now refused, and the error gives the position in the whole line.
  Also refused are `rounds=0` in SHA-crypt and apr1 lines, which was read as
  the default count, `$fvde$` and `$rar5$` length fields that do not match
  their value, and LUKS2 key sizes over 65535.
- `netntlmv2`: an LMv2 response whose user name or domain contains `$` is no
  longer offered as John's `netlmv2`, since John's `$NETLMv2$` identity ends
  at the first `$`; it is still rendered for hashcat. A `$NETLMv2$` hash whose
  identity contains `:` is now rejected, since neither John nor hashcat can
  load it. Found by the `parse_hash` fuzz target.
- `as400-ssha1`: a John hash whose user name contains `*` is now John-only.
  Hashcat 35200 ends the user name at the first `*`, so the hashcat form was
  rendered but could not be parsed back. Found by the `parse_hash` fuzz
  target.
- Fixed KeePass hash parsing accepting malformed fields, which the
  `parse_hash` fuzzer found as a value that did not render back.
- NetNTLMv1 hashes are offered to John's `netntlm` format, which reads the
  same `user::domain:lm:nt:challenge` line, extended session security
  included.
- John formats are offered only for the values a type's mode function allows:
  a Keccak digest is offered to `Raw-Keccak-256` or `Raw-Keccak` by its
  length, no longer to both, and AS/400 DES, DCC2, bcrypt, BitLocker, DPAPI,
  KeePass, HMAC, iTunes backup, PKZIP, RAKP and SHA-3 restrictions apply.
- John formats for hashes omniex already parses: `HAVAL-128-4` and
  `HAVAL-256-3`, `Tiger`, `ripemd-128` and `ripemd-160`, `skein-256`,
  `Stribog-256` and `Stribog-512`, `aix-ssha1`, `aix-ssha256` and
  `aix-ssha512`, `HMAC-SHA224` and `HMAC-SHA384` for 28- and 48-byte
  `hmac` digests, and `MSCHAPv2` for `mschapv2` lines. `skein-512` is
  offered only for 64-byte Skein digests.
- John formats that need their own serialization, which `--tool john` now
  renders: `LM` as `$LM$<digest>`, and `lotus5` and `xsha` (macOS 10.4-10.6
  SHA-1) in upper-case hex, and `Raw-SHA1-AxCrypt` as the 20-byte SHA-1 with
  the four bytes AxCrypt zeroes.
- OpenPGP keys of RSA-5120 and more are offered to John only.
- `oldoffice` lines with both a second block and an RC4 key are parsed.
- Lines are offered only to the tools that load them: NetNTLM names and blobs,
  POP3 APOP challenges, sheet protection spin counts, SAP CODVN H salts,
  DPAPI contents, Argon2 variants, IKE payloads, Snefru and Telegram formats,
  and text with a `:`, at which John splits a line. An LMv2 or NTLMv2 line of
  the form `DOMAIN\user:::` is split as John splits it.
- John gets lines for `yescrypt` (`crypt`), `jwt` (HMAC-SHA256 to 512, within
  their message lengths), `ldap-sha1`, `aix-smd5`, `apfs` (`FVDE`),
  `multibit-wallet`, `multibit-hd` and `bitshares` (`dynamic_84`).
- John's `BitLocker-opencl` is named for recovery passwords. RAR3 files over
  327,520 packed bytes, LastPass CLI addresses over 32 bytes and long Java key
  aliases no longer give lines that a tool refuses, and `bitwarden-master-hash`
  has its second iteration count in place of a `kdf`.
- Parsers refuse what no tool loads: `mssql-2025`, `redhat-389ds`,
  `sap-codvn-h`, `pkzip`, `blockchain-second`, `windows-hello`, `dpapi`,
  `racf-passphrase` and `lotus85` check their lengths, and `hmac` leaves
  `$DCC2$` and `M$` lines to their own types. The first three and
  `blockchain-second` have real fields in place of a payload.

### Extraction in general

- OpenPGP messages, SQLite databases and SQL dumps with `mysql-a` hashes are
  read in parts instead of as a whole. An encrypted message above 4 MiB
  streams to the output, so it needs `--format hash`; the 150 MB that a 20 MB
  message took are now 15 MB. BitShares wallets above 64 MiB are read.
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
- Extractors read the files that the programs themselves write, where they
  followed a wrong layout before:
  - `ntlm`: SAM hives. They need `--companion SYSTEM=PATH`, since the boot key
    is in the SYSTEM hive.
  - `dpapi`: master key files with any flags, and 3DES keys.
  - `apfs`, `encfs`, `filezilla-server`, `virtualbox` (all disks of a machine),
    `vmware-vmx`, `odf` manifests of OpenOffice 2, and `telegram` from Desktop
    2.1.14 on.
  - `android-fde`: footers of Android 4, in partition images and whole disks. A
    footer partition alone needs `--companion data=PATH`.
- One record that no tool reads no longer hides the others: LUKS keyslots,
  SSH, PuTTY and Java keys and CoreStorage volumes.
- One hash with a control character in a name no longer hides the others of a
  file.
- Other files are no longer taken for `racf-passphrase` and `lotus5`, and
  a Word document with an embedded workbook is read as a Word document.
- Unrelated files are no longer claimed as Veeam backups, PGP self-decrypting
  archives, Bouncy Castle keystores, STRIP or Enpass databases, encrypted
  volumes or LastPass CLI files, so plain text is reported as not recognized.
- Lines of files that could never crack are no longer written:
  - LUKS volumes with a detached header need `--companion data=PATH`.
  - Bitwarden accounts with Argon2id, PuTTY keys whose
    comment is not UTF-8 and old KWallet files with the CBC cipher are refused.
  - Java private keys of 128, 129 and 256 to 258 bytes get the right known data.
  - The `enckey.dat` and `keychain.dat` next to an ENCDataVault are attached.
  - `ansible-vault` lines are offered to each tool only within its limits.

### Archives, disks and volumes

- FileVault 2 volumes with a compressed key plist are extracted.
- 7-Zip: the hash of an encrypted folder of 4 GiB or more held a wrong size,
  so that John checked one byte of padding and could report wrong passwords.
  John is offered only the compression methods and filters it reads, which
  excludes PPMd and Zstandard, and Delta over bzip2 or Deflate is written as
  it reads it.
- More archives and disk images are extracted:
  - RAR5, header-encrypted RAR3 and 7-Zip archives after the first MiB of a
    file, and encrypted ZIP files with data in front, are found.
  - BitLocker volumes with the standard GUID are found without `--opt deep`,
    which now adds to the volumes at partition starts. Logical partitions and
    the last key protector are read.
  - VDI images with zero blocks or extra data per block, and QCOW2 images with
    many tables or zero clusters. QCOW2 images with compressed clusters, an
    external data file or extended L2 entries are refused with that reason.
  - A damaged WinZip AES entry or one over 64 MiB no longer hides the others.
- ZIP: `pkzip` takes `--opt entry=NAME` for archives with several passwords and
  says when it joins entries. An archive that lost its end is read from its
  local headers, with the CRC and sizes of its data descriptors, in one pass.
  Entries that no tool reads are reported. SecureZIP entries that a password or
  a certificate opens are extracted, and long names are cut for hashcat.
- 7-Zip: folders of several files give a line that cracks, folders with coders
  or without the CRC that the tools need are tested by their padding, solid
  archives over 8 MiB are cut to what the first file needs, and Zstandard is
  offered to hashcat. Stray signatures are told apart by the header checksum,
  and damaged headers no longer panic.
- A RAR archive or record that cannot be read no longer hides the others, and
  is reported: split, solid and empty files, records without or with a damaged
  password check value, and volumes or incomplete archives with encrypted
  headers, whose lines could never crack. When nothing else is in the file,
  detection gives that reason.
- `filevault2` reads real volumes, whose property lists end with a NUL byte.
  FileVault 2 and APFS volumes are detected in the partitions of a disk.
- BitLocker disks with 4096-byte sectors are read, and a volume that a password
  does not open says what does, a suspended one above all.
- `luks-v1` and `luks-v2` read partitions and virtual disks, `ansible-vault`
  reads vaults inside YAML files, and `openbsd-softraid` returns every volume.

### Documents

- PDF extraction reads V 1, 2 and 4 with R 2 to 4, takes the key length from
  the version and crypt filter as readers do, and gives each of several joined
  or attached documents its own ID. PDFs without a document ID, with escaped
  names, or with permissions as a real or 64-bit number are read, files up to
  2 MiB are detected wherever the dictionary lies, and larger ones are no
  longer read into memory. Crafted files no longer stall or crash it.
- `office` reads password-protected Access databases of Office 2010 and later
  and every encrypted page of OneNote sections, and offers each tool only the
  key sizes, salts and spin counts it reads.
- `office2016-sheetprotection` also reads the passwords of chart, macro and
  dialog sheets, of editable ranges, of the workbook structure and to modify
  the file, and a sheet it cannot read no longer hides the others.
- `oldoffice` reads Access 2007 databases with RC4 encryption, presentations
  that were saved again and files that lost their last bytes, and names Word 95
  and Excel 95 files.
- OpenDocument files of OpenOffice.org 1 to 3 are read, a member of at least
  1024 bytes is chosen, as the tools need, and OpenPGP and encrypted-package
  documents are named as such.
- iWork verifiers are all read, also from the `.iwpv2` file of a document in
  package form.
- Outlook files with the default compressible encryption give their password
  checksum; the method was read at the wrong offset.

### Keys, password managers and wallets

- `openssl-enc` extraction now requires `--opt cipher=` and `--opt digest=`.
  The `Salted__` envelope records neither, and the previous AES-256/SHA-256
  default silently produced an uncrackable hash for files made with another
  cipher or with OpenSSL 1.0's MD5 digest.
- LastPass vault extraction accepts an encrypted username of more than one AES
  block, which is any of 16 characters or more.
- KeePass databases with the AES-KDF id of KeePassXC, or with another
  end-of-header content, are read.
- OpenPGP files: every armored block is read, and a key or message that no line
  can describe is reported instead of ending the extraction: offline and
  smartcard keys, version 3 keys, messages also encrypted to a public key, AEAD
  protection, SHA-3 and the RFC 9580 curve formats. Unknown packets are passed
  over. Brainpool and secp256k1 keys, keys with a simple or salted
  string-to-key and keys with only a checksum are extracted, and `gpg -c`
  files over 1 MiB are detected. hashcat 17040 is offered RSA keys only, and
  John no keys of the GnuPG agent, whose IV it refuses.
- A PuTTY, SSH or PKCS#8 key that is cut off or that no line can hold is
  reported and no longer hides the other keys of a file.
- PKCS#12 files written by Firefox gave a hash of the wrong data. BitShares and
  LastPass databases lost about one in eight large records, and a LastPass
  export its vault after an unrelated `iterations=`.
- PKCS#8 keys that no tool reads and damaged GNOME keyrings give their reason,
  and `ecryptfs` version 1 files are named as candidates.
- SQLite: rows of a write-ahead log are read from `--companion wal=`, and its
  absence is reported when the database uses one. UTF-16 databases are read. A
  LastPass database with several accounts gives the vault of the named one, and
  one odd Apple note no longer hides the others.
- Firefox and Thunderbird stores without a primary password are reported
  instead of giving a hash.
- `encdatavault-*` takes the version from the header, and an `index.dat` or the
  token of a sparse bundle says which companion it needs.
- `bitwarden-master-hash` writes the address in lower case, as the salt has it,
  and takes `--opt legacy` for data of old clients.
- SAP PSE version 4 files are refused, since they hold a MAC in place of the
  encrypted PIN.
- Wallet extraction reads every record of a file and reports the ones it
  leaves out: a damaged or unsupported record no longer hides the good ones in
  1Password, Cardano, Armory, Stellar, Tezos, Dogechain, Blockchain.com, Keplr
  and Bitcoin Core files. Lists of Ethereum, Terra and MetaMask wallets give
  all their hashes, and a byte order mark in front of JSON is skipped.
- MetaMask vaults are found in the browser's LevelDB files and in copied text.
  Electrum files of version 4.5 and later, old Blockchain.com wallets of any
  length and wallets inside the service's own object, exported Terra keys,
  longer Dogechain payloads, the Cardano root key and big-endian Bitcoin
  wallets are read.
- Bisq wallets are read as bitcoinj writes them; real ones were refused as
  unencrypted. Armory hashes have the memory size John expects, and `armory`
  holds each value in its own field and checks the checksum.
- Wallet hashes are offered only to modes that load and can crack them:
  Ethereum (John reads scrypt and pre-sale wallets too), Blockchain.com,
  Bitcoin wallets over 999,999 rounds, Electrum `yprv` keys, and WIF keys by
  the kind of their public key.
- Files that only resemble a wallet are no longer recognized with certainty:
  databases with an `encryption_key`, a SHA-512 `checksum`, keystores of other
  chains than Ethereum, and Ethereum keystores as Keplr. `openssl-enc` answers
  with certainty only when its options are given, so `--all` works for
  MultiBit keys. Unencrypted Bitcoin, Electrum and MultiBit wallets are named.
- Backups, keystores and vaults: Xiaomi's Android backups, UBER keystores,
  GELI providers in the partitions of a disk image, Dashlane vaults of any
  name and Enpass 5 `.walletx` files are recognized. An unencrypted or cut
  record no longer hides others in Android and Veeam backups, and Flask
  cookies and `known_hosts` entries that were dropped in silence are read or
  reported.
- Signal preferences are read by their names. A crafted XML file or Java
  keystore no longer makes omniex busy or run out of memory.

### Network captures

- The WPA extractor wrote handshakes that no tool could crack: the EAPOL frame
  kept its MIC, which has to be zeroed before it is hashed. It now zeroes it.
  Messages are paired by the replay counter rule of the four-way handshake,
  with the latest earlier message when counters repeat, and only station
  frames with a nonce and a key version of 1 to 3 are extracted, so records
  built from message 3 or an empty message 4 are gone. Hidden-network beacons
  no longer replace a known ESSID.
- VRRP packets with Cisco's MD5 authentication are extracted as `hsrp`.
- `krb5tgs-aes` extraction no longer salts the ticket with the client's name
  and realm. The ticket is encrypted with the service account's key, whose
  name a TGS-REP does not carry, so it is now given with `--opt account=`,
  and the salt uses the ticket's realm. Without it the extractor reports
  `Maybe` and asks for the option, and it refuses captures with tickets for
  more than one SPN.
- Network captures are read by one reader for every type. It reads link types
  that were passed over (loopback, PPP, PPPoE, 802.11, PPI, Prism, AVS, TZSP),
  every section of a pcapng file in either byte order, fragmented IP packets,
  repeated and reordered TCP segments, and packets without a length from the
  sending host. A capture that ends inside a packet keeps what comes before,
  and large ones are detected by what they hold first. Unread link types are
  named.
- Kerberos and NTLM exchanges in captures:
  - Kerberos and NTLM messages that span TCP segments are read, and NTLM logins
    over HTTP, SMTP and IMAP, which carry them in base64.
  - NTLM responses are paired with the challenge of their own connection.
    Anonymous, cut and unpaired logins are reported and no longer stop the
    extraction.
  - `krb5pa-aes` takes the salt that the KDC announced to the same user, and
    leaves out a login whose salt it cannot tell.
  - Lines of computer accounts load, and John gets the port in an SPN after a
    `~`, since it splits lines at `:`.
  - `krb5tgs-aes` ignores tickets for `krbtgt` and takes `--opt spn=`.
  - `krb4` reads the real reply layout and UDP port 750. It needs
    `--opt key=des` or `--opt key=afs`, which a reply does not tell.
- WPA: names come from the network in use, messages of different logins are not
  paired, PMKIDs in association requests, 802.1X version 3 and bridges are
  read, and networks with SHA-256 or fast roaming get the line for their key
  derivation. WPA3, Enterprise and nameless handshakes are reported.
  `wpa-pmkid-legacy` no longer makes PMKID captures ambiguous.
- MSCHAPv2 and CHAP logins are found in PPTP, L2TP, VLANs and PPP captures, and
  after a Success message. User names that a line cannot hold, or that are not
  UTF-8, are written as the challenge hash. Mutual iSCSI logins are paired
  correctly and base64 values read; other algorithms than MD5 are reported.
- iSCSI CHAP logins are detected as `iscsi-chap` only, for every challenge
  length; `--type chap` still extracts them for John.
- An MSCHAPv2 login that no hash line can hold no longer hides the others.
- `radius` takes `--opt user=` to name whose password is known. Hashcat is
  offered iSCSI challenges of 16 bytes and TACACS+ replies of up to 128 only.
- Oracle logins with 4-byte packet lengths are read, and other or damaged
  streams, SIP bodies, IKE exchanges with longer hashes and VNC sessions on any
  port no longer hide a login.
- Captured lines that could never crack or load are no longer written: signed
  OSPF, RIP and NTP packets with another algorithm, packets the capture cut, SIP
  logins with `auth-int` or a `*`, and VNC logins of TightVNC, whose challenge
  was misread. EIGRP hellos with a sequence and packets over IPv6 are right now,
  and TCP MD5 over IPv6, GLBP and HSRP for IPv6 are read.

### Password files, system files and dumps

- Password files: hashes of locked accounts are extracted, a comment in another
  encoding no longer makes the file unreadable, nor a name in LDIF, SQL, AIX
  and RACF files, and large files are detected. An ordinary word is no longer
  detected with certainty as a DES or BSDi hash, nor 16 hex digits as a MySQL 3
  or RACF one.
- Lists, logs and dumps:
  - Text files may have a byte order mark or be UTF-16, and only their start is
    read to detect them, so large dumps are named too.
  - `ldap-*` joins folded lines and takes any case of `userPassword`, `ntlm` and
    `lm` read pwdump lines, `mysql-a` the values that MySQL 8 stores, `jwt` and
    `fernet` every token in a text, `dcc2` user names with spaces, quotes and
    letters outside ASCII, and database hashes may follow a `user:`.
  - `ldap-*` and the SQL types read large dumps in parts.
  - `krb5db-*` no longer puts keys under the previous user when a name has a
    space, and keeps the salt of renamed accounts.
- `krb5db-*` reads UTF-16 exports and reports keys that it leaves out.
- A SAM hive is detected with a SYSTEM hive of any size.
- Apple files as macOS and iTunes write them: password plists with 128 bytes of
  entropy, in XML form or as a decoded `ShadowHashData`, the text shadow files
  of macOS 10.4 to 10.6, every keychain of a file by its metadata table and
  with blob versions 0x101 and 0x200, XML `Manifest.plist` files, and
  AES disk images with more than one key. Unencrypted backups and keybags of
  another kind no longer give a line that cannot crack.

### Hostile and damaged files

- The EIGRP extractor could panic on a truncated record, and the Enpass
  extractor accepted files too short to be a database.
- Files that aborted omniex are refused: SQLite b-trees and overflow pages that
  form a loop, records longer than the file, and deeply nested BER, key4.db and
  Clipperz data. A SIP message with an impossible length no longer stops the
  scan.
- Small hostile files no longer exhaust memory, the stack or time: keyrings and
  DPAPI keys inside each other's data, deeply nested XML, and registry lists
  and values that refer to each other.
- Crafted CBOR, LevelDB, SQLite and Tezos files no longer crash omniex or keep
  it busy, and files with many WIF keys are read quickly.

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
