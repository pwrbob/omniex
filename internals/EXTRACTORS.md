# Registered extractors

This file documents the extractors currently registered in
`omniex::extract::EXTRACTORS`. Extraction coverage status remains in
[`EXTRACTION.md`](../EXTRACTION.md). An extractor is exact when it can return
`Probe::Yes` for at least one valid artifact; extractors that are always
`Probe::Maybe` override `Extractor::exact()` to return `false`.

Network extractors read captures through `src/extract/net.rs`: `scan_frames`
for frames, `scan_ip` for IP packets and `scan_datagrams` for UDP and ordered
TCP data. Its `End` gives the probe answer and the error when nothing was found.

- `pgp` - OpenPGP secret keys, including armored and binary keys, subkeys, and
  ECC. The extractor scans the whole keyring, so secret keys are found even
  when public-key packets come first. RSA keys render to the matching hashcat
  mode among `17010`, `17020`, `17030`, `17040`, and `17050`; ECC keys render
  for John's `gpg` format because hashcat 8.0.0 rejects their two-digit
  public-key algorithm. Keys without their secret part, version 3 keys and
  messages whose session key is encrypted separately are noted and left out.
- `ansible-vault` - Ansible Vault files (hashcat `16900`).
- `filezilla-server` - FileZilla Server XML configurations with salted SHA-512 hashes (hashcat `15000`); older MD5 users are left out.
- `enpass` - Enpass databases (John only), selected by the `.enpassdb` or `.walletx`
  extension and requiring `--type` and `--opt version=<5|6|6.8>`, since the
  database does not record its KDF parameters.
- `fernet` - Fernet tokens whose version, timestamp, IV, ciphertext, and HMAC
  layout is valid.
- `jwt` - JSON Web Tokens with an HMAC signature, anywhere in a text. Tokens
  with another algorithm are named as unsupported.
- `known-hosts` - Hashed SSH `known_hosts` entries (John only).
- `pwsafe` - Password Safe v3 databases. hashcat `40011` needs the first 360
  bytes, which a small database does not have, and opens the database itself,
  so the line is written for John unless `--tool hashcat` asks otherwise.
- `encfs` - EncFS `.encfs6.xml` configurations (John only).
- `onepassword-agile` - 1Password agilekeychain `encryptionKeys.js` files, one hash per key.
- `monero` - Monero `.keys` wallet files (John only).
- `bks` - Bouncy Castle BKS v1/v2 and UBER keystores (John only).
- `dashlane` - Dashlane `KWC3` vaults and secure archives (John only).
- `geli` - FreeBSD GELI metadata from providers, `geli backup` files, and the partitions of disk images.
- `openbsd-softraid` - OpenBSD softraid crypto metadata from disk images.
- `pgpsda` - PGP self-decrypting archive stubs.
- `iwork` - Apple iWork 2009 and later password verifiers: every `.iwpv2` entry of a ZIP, the `.iwpv2` file of a document in package form, and the central directory of iWork 2009 files.
- `ecryptfs` - eCryptfs version 2 wrapped passphrases.
- `kwallet` - legacy KDE KWallet files.
- `odf` - encrypted OpenDocument packages, and those of OpenOffice.org 1 to 3, whose manifests leave out the start key generation and key size. `content.xml` is used, or the first other member of at least 1024 bytes, which hashcat and John hash.
- `winzip` - WinZip AES ZIP entries.
- `apple-dmg-v1` - Apple DMG cdsaencr (header v1) images.
- `apple-dmg-v2-3des` - Apple DMG encrcdsa (header v2) images whose key blob is wrapped with 3DES, as dmg2john reads them.
- `bisq` - Bisq bitcoinj wallets.
- `blockchain` - Blockchain.com wallet JSON, on its own or in the service's object, and version 1 blobs.
- `cardano-byron` - Cardano Byron-era (Daedalus) `secret.key` files.
- `electrum` - encrypted Electrum wallets, with the patches version 4.5 and later append. John recognizes files over 16 KB only if their JSON is indented, as older versions write it.
- `exodus` - Exodus `seed.seco` wallets.
- `ethereum-pbkdf2` - Ethereum keystore wallets using PBKDF2.
- `ethereum-presale` - Ethereum pre-sale wallets.
- `ethereum-scrypt` - Ethereum keystore wallets using scrypt.
- `metamask` - MetaMask browser-extension vaults.
- `metamask-mobile` - MetaMask mobile vaults.
- `adxcrypt` - IBM/Toshiba 4690 ADXCSOUF user databases.
- `bitshares-v2` - BitShares 2 SQLite wallets (the last two blocks of each `encryption_key`) and backup files, as `bitshares2john` reads them.
- `multibit` - MultiBit Classic `.key` files.
- `multibit-hd` - MultiBit HD `.wallet.aes` files.
- `virtualbox` - VirtualBox disk key stores from `.vbox` configuration files.
- `pgpdisk` - PGP Virtual Disk headers and user records.
- `pgpwde` - PGP Whole Disk Encryption user records.
- `ldap-sha1` - LDAP `{SHA}` attributes in LDIF exports.
- `ldap-ssha1` - LDAP `{SSHA}` attributes in LDIF exports.
- `ldap-ssha256` - LDAP `{SSHA256}` attributes in LDIF exports.
- `ldap-ssha512` - LDAP `{SSHA512}` attributes in LDIF exports.
- `apr1` - Apache `$apr1$` password hashes in text password files.
- `bcrypt` - bcrypt password hashes in text password files.
- `bsdi-crypt` - BSDi crypt hashes from `master.passwd` dumps.
- `descrypt` - traditional DES crypt hashes from shadow files.
- `md5crypt` - md5crypt hashes from shadow files.
- `sha1crypt` - Solaris SHA1 crypt hashes.
- `sha256crypt` - sha256crypt hashes from shadow files.
- `sha512crypt` - sha512crypt hashes from shadow files.
- `sunmd5` - Solaris SunMD5 hashes.
- `yescrypt` - yescrypt hashes from shadow files.
- `aix-smd5` - AIX `{smd5}` password hashes.
- `ssha1-aix` - AIX `{ssha1}` password hashes.
- `ssha256-aix` - AIX `{ssha256}` password hashes.
- `ssha512-aix` - AIX `{ssha512}` password hashes.
- `lotus5` - Lotus Notes/Domino 5 user ID blobs.
- `racf` - RACF DES records from CRACF.TXT.
- `mssql-2000`, `mssql-2005`, `mssql-2012`, `mssql-2025` - database user hashes in SQL dumps.
- `mysql323`, `mysql-sha1`, `mysql-a` - MySQL user-table hashes in SQL dumps.
- `oracle-h`, `oracle-sha1`, `oracle-t` - Oracle password hashes in SQL dumps and hash exports.
- `scram-sha256` - PostgreSQL SCRAM verifiers in SQL dumps.
- `as400-des`, `as400-ssha1` - AS/400 hash exports.
- `lotus6`, `lotus8` - Lotus Notes/Domino 6 and 8 hash exports and user ID files.
- `openvms` - OpenVMS hash exports.
- `oracle-otm` - Oracle hash exports.
- `racf-kdfaes`, `racf-passphrase` - RACF KDFAES and passphrase exports.
- `sybase-prop` - Sybase hash exports.
- `pkzip` - ZIP archives with ZipCrypto entry encryption. Reads the central
  directory, including zip64 records, and falls back to scanning local headers
  only when no directory is present. It never loads the archive. Options:
  `--opt checksum-only` emits checksum records only, like `zip2john -c`;
  `--opt full-data` streams the compressed entry when it exceeds hashcat's
  320 KiB data limit. Without either option, an entry above that limit is an
  error that names both options. `--opt entry=NAME` hashes one entry instead of
  joining up to eight, which assumes that they share a password.
- `securezip` - SecureZIP AES archives.
- `rar3p`, `rar3hp` - RAR3 archives with password and header encryption.
- `rar5` - RAR5 archives.
- `sevenzip` - 7-Zip archives. Folders whose coders the tools cannot undo give the padding form, which only John reads.
- `oldoffice` - MS Office 97-2003 documents and Access 2007 databases with RC4 encryption.
- `office` - MS Office 2007+ documents, and Access databases and OneNote sections with agile encryption.
- `office2016-sheetprotection` - Excel SHA-512 protection passwords of sheets, editable ranges, the workbook structure and the password to modify. Binary workbooks (`.xlsb`) are refused.
- `pdf` - PDF user and owner password encryption dictionaries, each with the document ID of the trailer that names it.
- `pst` - PST mail stores.
- `sappse` - SAP PSE files.
- `openssl-enc` - OpenSSL `enc` files. The `Salted__` envelope is detected directly; the cipher and digest are not stored, so extraction requires `--opt cipher=aes-256|aes-128` and `--opt digest=md5|sha1|sha256`. Ciphertexts that are not a multiple of the AES block size are refused because John's format only serializes AES. Base64 inputs are buffered up to 16 MiB; decode larger files first.
- `pkcs12` - PKCS#12 and PFX bundle MAC records.
- `pem-private-key` - PEM private keys.
- `jks-private-key` - private keys in JKS key stores. No tool reads those of JCEKS.
- `sshng` - OpenSSH private keys.
- `putty` - PuTTY private keys.
- `xca` - XCA databases.
- `keepass` - KeePass KDBX v2 and v3 databases.
- `keepass4` - KeePass KDBX v4 databases.
- `pwsafe-v2` - Password Safe v2 databases. hashcat `9000` opens the database
  itself; the line is only a record of it.
- `clipperz` - Clipperz exports.
- `onepassword-cloud` - 1Password cloudkeychain `profile.js` files.
- `onepassword-mobile` - 1Password mobile account records.
- `bitwarden-master-hash` - Bitwarden local data (`data.json`): the master password hash. Old clients hashed the master key once, which the file does not tell: `--opt legacy`.
- `lastpass` - LastPass LPB64 vaults, inline-prefixed browser exports, and SQLite `LastPassData` tables with a companion username.
- `lpcli` - LastPass CLI state with companion username and iteration records.
- `cryptosafe` - cryptoSafe vaults.
- `keyring` - GNOME Keyring files.
- `mozilla-aes` - Firefox `key4.db` master-password verifiers.
- `mozilla-3des` - Firefox `key3.db` and `key4.db` 3DES master-password verifiers.
- `armory` - Armory wallets.
- `blockchain-second` - Blockchain.com second-password wallets.
- `dogechain` - Dogechain wallets.
- `tezos` - Tezos wallets.
- `keplr` - Keplr wallet records from JSON, LevelDB write-ahead logs, and LevelDB tables.
- `stellar` - Stellar wallets.
- `terra` - Terra wallets.
- `bitcoin-wif` - raw WIF private keys.
- `bitcoin-wallet` - Bitcoin Core `wallet.dat` files.
- `multibit-wallet` - MultiBit Classic `.wallet` files.
- `bitshares` - BitShares v0.x LevelDB wallets: the `checksum` record.
- `wpa-pmkid` - WPA/WPA2 EAPOL handshakes and PMKID captures.
- `wpa-pmkid-legacy` - legacy WPA PMKID captures, with `--type` only, as `wpa-pmkid` finds the same records.
- `krb5asrep23` - Kerberos AS-REP etype 23 exchanges.
- `krb5asrep-aes` - Kerberos AS-REP etype 17 and 18 exchanges.
- `krb5tgs23` - Kerberos TGS-REP etype 23 exchanges.
- `dcc2` - `$DCC2$` records in text dumps.
- `dpapi` - DPAPI master key records.
- `windows-hello` - `$WINHELLO$` PIN records in text dumps.
- `bitlocker` - BitLocker FVE volume metadata and VMK material. Raw volumes, MBR partitions including logical ones, GPT partitions, VDI images, and unencrypted QCOW2 images without compressed clusters are read through the shared container layer. Use `--opt deep` to scan also for embedded volumes that are not at a partition start.
- `veeam` - Veeam VBK backup metadata.
- `apple-keychain` - macOS login keychains, by the database blob in the metadata table of every keychain in the file.
- `apple-secure-notes` - Apple Secure Notes.
- `macos-sha1`, `macos-sha512`, `macos-pbkdf2-sha512` - macOS local account password plists in binary or XML form, or the decoded `ShadowHashData` value; `macos-sha1` also reads the text shadow files of macOS 10.4 to 10.6. An NT hash beside the salted one is named in a warning.
- `iphone-passcode` - iOS system keybags, with the device UID key as the required `uid-key` companion.
- `itunes-backup` - iTunes and Finder iOS backups (`Manifest.plist`, binary or XML). Keybags of another type and backups without a password are refused.
- `apple-dmg-v2-aes` - Apple DMG encrcdsa (header v2) images whose key blob is AES-192 key-wrapped (hashcat 38300).
- `android-backup` - Android backups.
- `android-fde`, `android-fde-samsung` - Android FDE footers. A footer in a partition of its own needs the userdata partition as `--companion data=`.
- `luks-v1`, `luks-v2` - LUKS volume headers at the start of the artifact and of its partitions, also in VDI and QCOW2 images. A detached header needs the encrypted device as `--companion data=`.
- `truecrypt`, `veracrypt` - TrueCrypt and VeraCrypt volume headers; `--opt offset=bootable|hidden|bootable+hidden|N` selects a system drive's or hidden volume's header; TrueCrypt's `--opt prf=ripemd160|ripemd160-boot|sha512|whirlpool` names the header hash function, which narrows the hashcat modes and enables John.
- `diskcryptor` - DiskCryptor volumes, at `--opt offset` in the image of a whole disk.
- `filevault2` - FileVault 2 volumes, with plain or zlib-compressed plists.
- `apfs` - APFS volumes.
- `fscrypt` - Google fscrypt policy and key material.
- `vmware-vmx` - VMware VMX encryption keySafe entries.
- `signal` - `SecureSMS-Preferences.xml` of old Signal versions for Android; backups are not supported.
- `telegram` - Telegram local data.
- `sqlcipher` - SQLCipher databases; the key derivation is given with `--opt preset` or `type` and `iterations`.
- `flask-session` - Flask signed session cookies.
- `racf-kdfaes-passphrase` - RACF KDFAES passphrase records.
- `krb5tgs-aes` - Kerberos TGS-REP AES exchanges. The ticket key is salted with the service account, which the reply does not name, so it comes from `--opt account=`; the ticket realm completes the salt. `--opt spn=` chooses among tickets for several services.
- `krb5pa23`, `krb5pa-aes` - Kerberos AS-REQ pre-authentication exchanges.
- `krb4` - Kerberos 4 KDC replies. `--opt key=des|afs` names the key derivation, which a reply does not tell.
- `netntlmv1`, `netntlmv2` - NTLMSSP NetNTLM exchanges.
- `mschapv2`, `chap` - MSCHAPv2 and CHAP exchanges in PPP, PPPoE, PPTP and L2TP.
- `iscsi-chap` - iSCSI CHAP exchanges. `chap` extracts the same logins for John with `--type`.
- `snmpv3` - SNMPv3 authenticated messages.
- `radius` - RADIUS shared-secret exchanges. A known password (`--companion radius-password=`) belongs to one user, whom `--opt user=` names when the capture holds several.
- `tacacs-plus` - TACACS+ exchanges.
- `sip-digest` - SIP digest authentication.
- `ospf-md5` - OSPFv2 and RIPv2 MD5 authentication.
- `tcp-md5` - TCP MD5 signatures.
- `hsrp` - HSRP, GLBP and VRRP MD5 authentication. For VRRP the covered bytes
  follow John's first `vrrp2john.py`; no real capture was available, and
  packets with several addresses are reported only.
- `eigrp` - EIGRP authentication. The MD5 digest covers the TLVs after the authentication TLV without the last 20 bytes, which every packet of the real sample captures confirms.
- `sntp-ms` - MS SNTP authenticated packets, told from NTP symmetric keys by the byte order and range of the key identifier.
- `krb5db-aes`, `krb5db-old` - Kerberos database extracts from mimikatz, DSInternals, secretsdump/gosecretsdump and ntdissector. Keys printed without a salt need `--opt realm=`, as krb5db2hashcat's `--realm`; machine accounts and password history are left out.
- `ike-psk` - IKEv1 aggressive-mode pre-shared-key exchanges, MD5 and SHA-1.
- `ntlm` - SAM registry hives, with their SYSTEM hive as the companion `SYSTEM`, and plain NTLM hash lists.
- Plain hash lists for `md4`, `md5`, `lm`, `sha1`, `ripemd`, `sha224`, `sha256`, `sha384`, and `sha512`.
- Plain hash lists also cover `gost`, `keccak`, `md2`, `sha0`, `sha3`, `sm3`, `streebog`, `tiger`, `whirlpool`, and `skein-512`.
- Plain hash lists also cover `blake2b`, `blake2s-256`, `snefru`, `md6`, `has-160`, `panama`, `mdc2`, `radiogatun`, and `edon-r`.
- Plain hash lists also cover `fugue`, `groestl`, `hamsi`, `jh`, `luffa`, `shabal`, `shavite3`, and `simd`.
- `bestcrypt-container` - Jetico BestCrypt containers (`.jbc`) with key generator 5, as bestcrypt2john reads them.
- `encdatavault-md5`, `encdatavault-pbkdf2` - ENCDataVault key and vault containers.
- `keystore` - Java KeyStore container passwords.
- `strip` - STRIP database password verifiers.
- `o5logon` - Oracle O5LOGON authentication exchanges from TNS captures.
- `pop3-apop` - POP3 APOP challenge-response exchanges from captures.
- `vnc` - VNC challenge-response exchanges from captures (John only).
- `lotus85` - Lotus Notes/Domino 8.5 user ID blobs (John only).
- `oubliette-blowfish`, `oubliette-idea` - Oubliette password manager files (John only).
