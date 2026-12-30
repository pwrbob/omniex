# Registered extractors

This file documents the extractors currently registered in
`omniex::extract::EXTRACTORS`. Extraction coverage status remains in
[`EXTRACTION.md`](../EXTRACTION.md). An extractor is exact when it can return
`Probe::Yes` for at least one valid artifact; extractors that are always
`Probe::Maybe` override `Extractor::exact()` to return `false`.

- `pgp` - OpenPGP secret keys, including armored and binary keys, subkeys, and
  ECC. The extractor scans the whole keyring, so secret keys are found even
  when public-key packets come first. RSA keys render to the matching hashcat
  mode among `17010`, `17020`, `17030`, `17040`, and `17050`; ECC keys render
  for John's `gpg` format because hashcat 8.0.0 rejects their two-digit
  public-key algorithm.
- `ansible-vault` - Ansible Vault files (hashcat `16900`).
- `filezilla-server` - FileZilla Server XML configurations (hashcat `15000`).
- `enpass` - Enpass databases (John only), selected by the `.enpassdb`
  extension and requiring `--type` and `--opt version=<5|6|6.8>`, since the
  database does not record its KDF parameters.
- `fernet` - Fernet tokens whose version, timestamp, IV, ciphertext, and HMAC
  layout is valid.
- `jwt` - HMAC JSON Web Tokens whose header, payload, algorithm, and signature
  length are structurally valid. Non-HMAC JWTs are reported as possible
  candidates and require `--type`.
- `known-hosts` - Hashed SSH `known_hosts` entries (John only).
- `pwsafe` - Password Safe v3 databases in the John serialization.
- `pwsafe-v3` - Password Safe v3 database headers for hashcat `40011`.
- `encfs` - EncFS `.encfs6.xml` configurations (John only).
- `onepassword-agile` - 1Password agilekeychain `encryptionKeys.js` files, one hash per key.
- `monero` - Monero `.keys` wallet files (John only).
- `bks` - Bouncy Castle BKS v1/v2 keystores (John only).
- `dashlane` - Dashlane `.aes` databases and secure archives (John only).
- `geli` - FreeBSD GELI metadata from disk images.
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
- `blockchain` - Blockchain.com wallet JSON.
- `cardano-byron` - Cardano Byron-era (Daedalus) `secret.key` files.
- `electrum` - encrypted Electrum wallets.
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
  error that names both options.
- `securezip` - SecureZIP AES archives.
- `rar3p`, `rar3hp` - RAR3 archives with password and header encryption.
- `rar5` - RAR5 archives.
- `sevenzip` - 7-Zip archives.
- `oldoffice` - MS Office 97-2003 documents.
- `office` - MS Office 2007+ documents, and Access databases and OneNote sections with agile encryption.
- `office2016-sheetprotection` - Excel SHA-512 protection passwords of sheets, editable ranges, the workbook structure and the password to modify. Binary workbooks (`.xlsb`) are refused.
- `pdf` - PDF user and owner password encryption dictionaries, each with the document ID of the trailer that names it.
- `pst` - PST mail stores.
- `sappse` - SAP PSE files.
- `openssl-enc` - OpenSSL `enc` files. The `Salted__` envelope is detected directly; the cipher and digest are not stored, so extraction requires `--opt cipher=aes-256|aes-128` and `--opt digest=md5|sha1|sha256`. Ciphertexts that are not a multiple of the AES block size are refused because John's format only serializes AES. Base64 inputs are buffered up to 16 MiB; decode larger files first.
- `pkcs12` - PKCS#12 and PFX bundle MAC records.
- `pem-private-key` - PEM private keys.
- `jks-private-key` - JKS and JCEKS private keys.
- `sshng` - OpenSSH private keys.
- `putty` - PuTTY private keys.
- `xca` - XCA databases.
- `keepass` - KeePass KDBX v2 and v3 databases.
- `keepass4` - KeePass KDBX v4 databases.
- `pwsafe-v2` - Password Safe v2 databases.
- `clipperz` - Clipperz exports.
- `onepassword-cloud` - 1Password cloudkeychain `profile.js` files.
- `onepassword-mobile` - 1Password mobile account records.
- `bitwarden-master-hash` - Bitwarden local data (`data.json`): the master password hash.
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
- `wpa-pmkid-legacy` - legacy WPA PMKID captures.
- `krb5asrep23` - Kerberos AS-REP etype 23 exchanges.
- `krb5asrep-aes` - Kerberos AS-REP etype 17 and 18 exchanges.
- `krb5tgs23` - Kerberos TGS-REP etype 23 exchanges.
- `dcc2` - DCC2 cached domain credential records.
- `dpapi` - DPAPI master key records.
- `windows-hello` - Windows Hello PIN and container records.
- `bitlocker` - BitLocker FVE volume metadata and VMK material. Raw volumes, MBR/GPT partitions, VDI images, and unencrypted QCOW2 images are read through the shared container layer. Use `--opt deep` to scan for embedded volumes that are not at a partition start.
- `veeam` - Veeam VBK backup metadata.
- `apple-keychain` - macOS login keychains, by the database blob in the metadata table of every keychain in the file.
- `apple-secure-notes` - Apple Secure Notes.
- `macos-sha1`, `macos-sha512`, `macos-pbkdf2-sha512` - macOS local account password plists in binary or XML form, or the decoded `ShadowHashData` value; `macos-sha1` also reads the text shadow files of macOS 10.4 to 10.6. An NT hash beside the salted one is named in a warning.
- `iphone-passcode` - iOS system keybags, with the device UID key as the required `uid-key` companion.
- `itunes-backup` - iTunes and Finder iOS backups (`Manifest.plist`, binary or XML). Keybags of another type and backups without a password are refused.
- `apple-dmg-v2-aes` - Apple DMG encrcdsa (header v2) images whose key blob is AES-192 key-wrapped (hashcat 38300).
- `android-backup` - Android backups.
- `android-fde`, `android-fde-samsung` - Android FDE footers.
- `luks-v1`, `luks-v2` - LUKS volume headers.
- `truecrypt`, `veracrypt` - TrueCrypt and VeraCrypt volume headers; `--opt offset=bootable|hidden|bootable+hidden|N` selects a system drive's or hidden volume's header; TrueCrypt's `--opt prf=ripemd160|ripemd160-boot|sha512|whirlpool` names the header hash function, which narrows the hashcat modes and enables John.
- `diskcryptor` - DiskCryptor volumes.
- `filevault2` - FileVault 2 volumes.
- `apfs` - APFS volumes.
- `fscrypt` - Google fscrypt policy and key material.
- `vmware-vmx` - VMware VMX encryption keySafe entries.
- `signal` - Signal backups.
- `telegram` - Telegram local data.
- `sqlcipher` - SQLCipher databases.
- `flask-session` - Flask signed session cookies.
- `racf-kdfaes-passphrase` - RACF KDFAES passphrase records.
- `krb5tgs-aes` - Kerberos TGS-REP AES exchanges. The ticket key is salted with the service account, which the reply does not name, so it comes from `--opt account=`; the ticket realm completes the salt.
- `krb5pa23`, `krb5pa-aes` - Kerberos AS-REQ pre-authentication exchanges.
- `krb4` - Kerberos 4 exchanges.
- `netntlmv1`, `netntlmv2` - NTLMSSP NetNTLM exchanges.
- `mschapv2`, `chap` - MSCHAPv2 and CHAP exchanges.
- `iscsi-chap` - iSCSI CHAP exchanges.
- `snmpv3` - SNMPv3 authenticated messages.
- `radius` - RADIUS shared-secret exchanges.
- `tacacs-plus` - TACACS+ exchanges.
- `sip-digest` - SIP digest authentication.
- `ospf-md5` - OSPFv2 and RIPv2 MD5 authentication.
- `tcp-md5` - TCP MD5 signatures.
- `hsrp` - HSRP authentication.
- `eigrp` - EIGRP authentication.
- `sntp-ms` - MS SNTP authenticated packets.
- `krb5db-aes`, `krb5db-old` - Kerberos database extracts from mimikatz, DSInternals, secretsdump/gosecretsdump and ntdissector. Keys printed without a salt need `--opt realm=`, as krb5db2hashcat's `--realm`; machine accounts and password history are left out.
- `ike-psk` - IKEv1 aggressive-mode pre-shared-key exchanges, MD5 and SHA-1.
- `ntlm` - SAM registry hives and plain NTLM hash lists.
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
