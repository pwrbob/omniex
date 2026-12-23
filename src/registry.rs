//! Static registry of every concrete hash type.

use crate::types::*;
use crate::{HashTypeDescriptor, HashValue, ParseError, ParseFn, ParseOptions};

/// Every hash type known to this build.
pub static REGISTRY: &[&HashTypeDescriptor] = &[
    &Md4::DESCRIPTOR,
    &Md5::DESCRIPTOR,
    &SaltedMd5::DESCRIPTOR,
    &Sha1::DESCRIPTOR,
    &SaltedSha1::DESCRIPTOR,
    &OracleSha1::DESCRIPTOR,
    &LdapSha1::DESCRIPTOR,
    &LdapSsha1::DESCRIPTOR,
    &MacosSha1::DESCRIPTOR,
    &DjangoSha1::DESCRIPTOR,
    &ArubaSha1::DESCRIPTOR,
    &Mssql2000::DESCRIPTOR,
    &Mssql2005::DESCRIPTOR,
    &PeoplesoftSha1::DESCRIPTOR,
    &Episerver::DESCRIPTOR,
    &Mysql323::DESCRIPTOR,
    &Phpass::DESCRIPTOR,
    &Md5Crypt::DESCRIPTOR,
    &JuniperIve::DESCRIPTOR,
    &JuniperScreenos::DESCRIPTOR,
    &Blake2b512::DESCRIPTOR,
    &SaltedBlake2b512::DESCRIPTOR,
    &Ntlm::DESCRIPTOR,
    &Dcc::DESCRIPTOR,
    &Sha224::DESCRIPTOR,
    &Sha256::DESCRIPTOR,
    &SaltedSha256::DESCRIPTOR,
    &HmailServer::DESCRIPTOR,
    &Sha512::DESCRIPTOR,
    &SaltedSha512::DESCRIPTOR,
    &LdapSsha256::DESCRIPTOR,
    &LdapSsha512::DESCRIPTOR,
    &EpiserverNet4::DESCRIPTOR,
    &DesCrypt::DESCRIPTOR,
    &Apr1::DESCRIPTOR,
    &MacosSha512::DESCRIPTOR,
    &Mssql2012::DESCRIPTOR,
    &Sha512Crypt::DESCRIPTOR,
    &Dcc2::DESCRIPTOR,
    &CiscoPix::DESCRIPTOR,
    &CiscoAsa::DESCRIPTOR,
    &Phps::DESCRIPTOR,
    &Lm::DESCRIPTOR,
    &OracleH::DESCRIPTOR,
    &Bcrypt::DESCRIPTOR,
    &SunMd5::DESCRIPTOR,
    &Racf::DESCRIPTOR,
    &As400Des::DESCRIPTOR,
    &Scrypt::DESCRIPTOR,
    &RacfKdfaes::DESCRIPTOR,
    &LinuxCryptoapi::DESCRIPTOR,
    &AppleSecureNotes::DESCRIPTOR,
    &Electrum::DESCRIPTOR,
    &Telegram::DESCRIPTOR,
    &Multibit::DESCRIPTOR,
    &Sqlcipher::DESCRIPTOR,
    &VmwareVmx::DESCRIPTOR,
    &AwsSigv4::DESCRIPTOR,
    &Radmin3::DESCRIPTOR,
    &WpaPmkidLegacy::DESCRIPTOR,
    &MysqlA::DESCRIPTOR,
    &Nsec3::DESCRIPTOR,
    &EthereumPbkdf2::DESCRIPTOR,
    &EthereumScrypt::DESCRIPTOR,
    &Solarwinds::DESCRIPTOR,
    &Snmpv3::DESCRIPTOR,
    &BitcoinWif::DESCRIPTOR,
    &Virtualbox::DESCRIPTOR,
    &TrueCrypt::DESCRIPTOR,
    &TrueCryptLegacy::DESCRIPTOR,
    &VeraCrypt::DESCRIPTOR,
    &VeraCryptLegacy::DESCRIPTOR,
    &Diskcryptor::DESCRIPTOR,
    &Bitwarden::DESCRIPTOR,
    &MongodbScram::DESCRIPTOR,
    &Stellar::DESCRIPTOR,
    &Exodus::DESCRIPTOR,
    &Axcrypt2::DESCRIPTOR,
    &AppleKeychain::DESCRIPTOR,
    &Stuffit5::DESCRIPTOR,
    &Terra::DESCRIPTOR,
    &JksPrivateKey::DESCRIPTOR,
    &EthereumPresale::DESCRIPTOR,
    &MultibitWallet::DESCRIPTOR,
    &PemPrivateKey::DESCRIPTOR,
    &Pkcs12::DESCRIPTOR,
    &OnepasswordAgile::DESCRIPTOR,
    &OnepasswordCloud::DESCRIPTOR,
    &Lastpass::DESCRIPTOR,
    &Lotus5::DESCRIPTOR,
    &Iwork::DESCRIPTOR,
    &WindowsHello::DESCRIPTOR,
    &LotusNotes::DESCRIPTOR,
    &Axcrypt1::DESCRIPTOR,
    &AxcryptSha1::DESCRIPTOR,
    &Bestcrypt::DESCRIPTOR,
    &PkzipMasterKey::DESCRIPTOR,
    &Mozilla3des::DESCRIPTOR,
    &MozillaAes::DESCRIPTOR,
    &Blockchain::DESCRIPTOR,
    &Rar3p::DESCRIPTOR,
    &OldOffice::DESCRIPTOR,
    &Office::DESCRIPTOR,
    &Pdf::DESCRIPTOR,
    &Pgp::DESCRIPTOR,
    &Dpapi::DESCRIPTOR,
    &Keepass::DESCRIPTOR,
    &Keepass4::DESCRIPTOR,
    &Odf::DESCRIPTOR,
    &Apfs::DESCRIPTOR,
    &AndroidBackup::DESCRIPTOR,
    &Ecryptfs::DESCRIPTOR,
    &ItunesBackup::DESCRIPTOR,
    &MultibitHd::DESCRIPTOR,
    &Sshng::DESCRIPTOR,
    &BitLocker::DESCRIPTOR,
    &Blake2s256::DESCRIPTOR,
    &Blake2b256::DESCRIPTOR,
    &SaltedBlake2b256::DESCRIPTOR,
    &Sm3::DESCRIPTOR,
    &As400Ssha1::DESCRIPTOR,
    &WerkzeugMd5::DESCRIPTOR,
    &WerkzeugSha256::DESCRIPTOR,
    &AnopeSha256::DESCRIPTOR,
    &DaneSha256::DESCRIPTOR,
    &Md5Sha1Md5Nested::DESCRIPTOR,
    &Grub2::DESCRIPTOR,
    &OracleT::DESCRIPTOR,
    &AzureSync::DESCRIPTOR,
    &ShiroSha512::DESCRIPTOR,
    &HuaweiH6::DESCRIPTOR,
    &Redhat389ds::DESCRIPTOR,
    &XmppScram::DESCRIPTOR,
    &MongodbScramSha256::DESCRIPTOR,
    &OracleOtm::DESCRIPTOR,
    &SapCodvnH::DESCRIPTOR,
    &Krb5AsrepAes::DESCRIPTOR,
    &MurmurHash64aZero::DESCRIPTOR,
    &Sm3crypt::DESCRIPTOR,
    &Scryptcrypt::DESCRIPTOR,
    &Pbkdf2Sha512Utf16::DESCRIPTOR,
    &Mssql2025::DESCRIPTOR,
    &Bisq::DESCRIPTOR,
    &MetamaskMobile::DESCRIPTOR,
    &Dogechain::DESCRIPTOR,
    &Kgb::DESCRIPTOR,
    &Rc4Dropn::DESCRIPTOR,
    &MicrosoftOnline::DESCRIPTOR,
    &WordpressBcrypt::DESCRIPTOR,
    &Gost12512crypt::DESCRIPTOR,
    &Mega::DESCRIPTOR,
    &Kwallet::DESCRIPTOR,
    &RacfPassphrase::DESCRIPTOR,
    &RacfKdfaesPassphrase::DESCRIPTOR,
    &Geli::DESCRIPTOR,
    &OpenbsdSoftraid::DESCRIPTOR,
    &Fscrypt::DESCRIPTOR,
    &Veeam::DESCRIPTOR,
    &SntpMs::DESCRIPTOR,
    &Argon2::DESCRIPTOR,
    &Encdv::DESCRIPTOR,
    &SecureCrt::DESCRIPTOR,
    &PostgresScramSha256::DESCRIPTOR,
    &FlaskSession::DESCRIPTOR,
    &BlockchainSecond::DESCRIPTOR,
    &Krb5pa23::DESCRIPTOR,
    &SipDigest::DESCRIPTOR,
    &BcryptSha256Hmac::DESCRIPTOR,
    &CiscoIos14::DESCRIPTOR,
    &Securezip::DESCRIPTOR,
    &Xca::DESCRIPTOR,
    &Iclass::DESCRIPTOR,
    &Mifare::DESCRIPTOR,
    &Cardano::DESCRIPTOR,
    &Mikrotik::DESCRIPTOR,
    &Totp::DESCRIPTOR,
    &Bip39::DESCRIPTOR,
    &OnepasswordMobile::DESCRIPTOR,
    &AppleDmg::DESCRIPTOR,
    &Pkzip::DESCRIPTOR,
    &Yescrypt::DESCRIPTOR,
    &GostYescrypt::DESCRIPTOR,
    &JohnHmac::DESCRIPTOR,
    &Adxcrypt::DESCRIPTOR,
    &Afs::DESCRIPTOR,
    &Bfegg::DESCRIPTOR,
    &Cq::DESCRIPTOR,
    &Ipb2::DESCRIPTOR,
    &IteratedSha1::DESCRIPTOR,
    &Mscash::DESCRIPTOR,
    &LastpassJohn::DESCRIPTOR,
    &Lp::DESCRIPTOR,
    &Lpcli::DESCRIPTOR,
    &MongodbJohn::DESCRIPTOR,
    &Money::DESCRIPTOR,
    &OracleJohn::DESCRIPTOR,
    &Oracle11::DESCRIPTOR,
    &Oracle12c::DESCRIPTOR,
    &Osc::DESCRIPTOR,
    &Pwsafe::DESCRIPTOR,
    &Radius::DESCRIPTOR,
    &Rvary::DESCRIPTOR,
    &Skey::DESCRIPTOR,
    &Strip::DESCRIPTOR,
    &TcpMd5::DESCRIPTOR,
    &Vnc::DESCRIPTOR,
    &Zed::DESCRIPTOR,
    &Zipmonster::DESCRIPTOR,
    &MysqlSha1::DESCRIPTOR,
    &Nk::DESCRIPTOR,
    &O3logon::DESCRIPTOR,
    &O5logon::DESCRIPTOR,
    &O10glogon::DESCRIPTOR,
    &Pgpdisk::DESCRIPTOR,
    &Pgpsda::DESCRIPTOR,
    &Pst::DESCRIPTOR,
    &Sappse::DESCRIPTOR,
    &KnownHosts::DESCRIPTOR,
    &Leet::DESCRIPTOR,
    &Md5ns::DESCRIPTOR,
    &Monero::DESCRIPTOR,
    &DragonflyCrypt::DESCRIPTOR,
    &EncDataVaultMd5::DESCRIPTOR,
    &EncDataVaultPbkdf2::DESCRIPTOR,
    &Epi::DESCRIPTOR,
    &NetAh::DESCRIPTOR,
    &NetMd5::DESCRIPTOR,
    &NetSha1::DESCRIPTOR,
    &OpensslEnc::DESCRIPTOR,
    &Openvms::DESCRIPTOR,
    &Pgpwde::DESCRIPTOR,
    &Putty::DESCRIPTOR,
    &SybaseProp::DESCRIPTOR,
    &Tezos::DESCRIPTOR,
    &Vdi::DESCRIPTOR,
    &Keystore::DESCRIPTOR,
    &Chap::DESCRIPTOR,
    &CardanoJohn::DESCRIPTOR,
    &Dmd5::DESCRIPTOR,
    &Eigrp::DESCRIPTOR,
    &Hdaa::DESCRIPTOR,
    &Hsrp::DESCRIPTOR,
    &IkeJohn::DESCRIPTOR,
    &Krb4::DESCRIPTOR,
    &Krb5John::DESCRIPTOR,
    &Rakp::DESCRIPTOR,
    &Wowsrp::DESCRIPTOR,
    &Andotp::DESCRIPTOR,
    &Bks::DESCRIPTOR,
    &BlackberryEs10::DESCRIPTOR,
    &Clipperz::DESCRIPTOR,
    &Cryptosafe::DESCRIPTOR,
    &Dashlane::DESCRIPTOR,
    &Encfs::DESCRIPTOR,
    &Enpass::DESCRIPTOR,
    &Keplr::DESCRIPTOR,
    &Keyring::DESCRIPTOR,
    &AgilekeychainJohn::DESCRIPTOR,
    &Armory::DESCRIPTOR,
    &FormSpring::DESCRIPTOR,
    &Gost94crypt::DESCRIPTOR,
    &IteratedSha256::DESCRIPTOR,
    &Lotus85::DESCRIPTOR,
    &Po::DESCRIPTOR,
    &CloudkeychainJohn::DESCRIPTOR,
    &BestcryptJohn::DESCRIPTOR,
    &BitsharesJohn::DESCRIPTOR,
    &BitwardenJohn::DESCRIPTOR,
    &DjangoJohn::DESCRIPTOR,
    &DjangoScryptJohn::DESCRIPTOR,
    &DmgJohn::DESCRIPTOR,
    &DominosecJohn::DESCRIPTOR,
    &Dominosec8John::DESCRIPTOR,
    &Krb5asrepJohn::DESCRIPTOR,
    &Krb5paMd5John::DESCRIPTOR,
    &Krb5paSha1John::DESCRIPTOR,
    &Krb5tgsJohn::DESCRIPTOR,
    &MozillaJohn::DESCRIPTOR,
    &Mschapv2NaiveJohn::DESCRIPTOR,
    &NethalflmJohn::DESCRIPTOR,
    &Netlmv2John::DESCRIPTOR,
    &NetlmJohn::DESCRIPTOR,
    &NetntlmNaiveJohn::DESCRIPTOR,
    &Nsec3John::DESCRIPTOR,
    &OspfJohn::DESCRIPTOR,
    &PadlockJohn::DESCRIPTOR,
    &PalshopJohn::DESCRIPTOR,
    &Pbkdf2HmacMd4John::DESCRIPTOR,
    &Pbkdf2HmacMd5John::DESCRIPTOR,
    &Pbkdf2HmacSha1John::DESCRIPTOR,
    &Pbkdf2HmacSha256John::DESCRIPTOR,
    &Pbkdf2HmacSha512John::DESCRIPTOR,
    &PemJohn::DESCRIPTOR,
    &PfxJohn::DESCRIPTOR,
    &RacfKdfaesJohn::DESCRIPTOR,
    &ResticJohn::DESCRIPTOR,
    &RsvpJohn::DESCRIPTOR,
    &ScramJohn::DESCRIPTOR,
    &ScramPbkdf2Sha256John::DESCRIPTOR,
    &SiemensS7John::DESCRIPTOR,
    &Streebog256cryptJohn::DESCRIPTOR,
    &VmxJohn::DESCRIPTOR,
    &Wbb3John::DESCRIPTOR,
    &WpapskJohn::DESCRIPTOR,
    &WpapskPmkJohn::DESCRIPTOR,
    &Signal::DESCRIPTOR,
    &Sl3::DESCRIPTOR,
    &Vtp::DESCRIPTOR,
    &Rar3hp::DESCRIPTOR,
    &Rar5::DESCRIPTOR,
    &WinZip::DESCRIPTOR,
    &FileVault2::DESCRIPTOR,
    &SevenZip::DESCRIPTOR,
    &AndroidFde::DESCRIPTOR,
    &AndroidFdeSamsung::DESCRIPTOR,
    &BitcoinWallet::DESCRIPTOR,
    &ChaCha20::DESCRIPTOR,
    &CramMd5::DESCRIPTOR,
    &Ipmi2RakpSha1::DESCRIPTOR,
    &Ipmi2RakpMd5::DESCRIPTOR,
    &SapBcode::DESCRIPTOR,
    &SapPasscode::DESCRIPTOR,
    &WpaPmkid::DESCRIPTOR,
    &MediaWikiB::DESCRIPTOR,
    &Md5TwoSalts::DESCRIPTOR,
    &IscsiChap::DESCRIPTOR,
    &HalfMd5::DESCRIPTOR,
    &IkePskMd5::DESCRIPTOR,
    &IkePskSha1::DESCRIPTOR,
    &NetNtlmV1::DESCRIPTOR,
    &NetNtlmV2::DESCRIPTOR,
    &CiscoIos4::DESCRIPTOR,
    &SamsungAndroid::DESCRIPTOR,
    &Whirlpool::DESCRIPTOR,
    &Gost::DESCRIPTOR,
    &LuksJohn::DESCRIPTOR,
    &LuksV1::DESCRIPTOR,
    &LuksV2::DESCRIPTOR,
    &PwsafeV2::DESCRIPTOR,
    &PwsafeV3::DESCRIPTOR,
    &OublietteBlowfish::DESCRIPTOR,
    &OublietteIdea::DESCRIPTOR,
    &IphonePasscode::DESCRIPTOR,
    &Ripemd::DESCRIPTOR,
    &Streebog::DESCRIPTOR,
    &Hmac::DESCRIPTOR,
    &RadioGatun::DESCRIPTOR,
    &Md6::DESCRIPTOR,
    &Snefru::DESCRIPTOR,
    &Skein512::DESCRIPTOR,
    &Simd::DESCRIPTOR,
    &Shavite3::DESCRIPTOR,
    &Sha3::DESCRIPTOR,
    &Shabal::DESCRIPTOR,
    &Luffa::DESCRIPTOR,
    &Keccak::DESCRIPTOR,
    &Jh::DESCRIPTOR,
    &Hamsi::DESCRIPTOR,
    &Groestl::DESCRIPTOR,
    &Fugue::DESCRIPTOR,
    &Echo::DESCRIPTOR,
    &CubeHash::DESCRIPTOR,
    &Bmw::DESCRIPTOR,
    &Blake::DESCRIPTOR,
    &Haval::DESCRIPTOR,
    &Sha384::DESCRIPTOR,
    &SaltedSha384::DESCRIPTOR,
    &Sha384Utf16::DESCRIPTOR,
    &Md2::DESCRIPTOR,
    &Sha0::DESCRIPTOR,
    &Tiger::DESCRIPTOR,
    &Panama::DESCRIPTOR,
    &Mdc2::DESCRIPTOR,
    &Has160::DESCRIPTOR,
    &EdonR256::DESCRIPTOR,
    &EdonR512::DESCRIPTOR,
    &Sha256Md5::DESCRIPTOR,
    &Md5Sha1Md5Sha1::DESCRIPTOR,
    &Sha256Double::DESCRIPTOR,
    &Sha1DoubleMd5::DESCRIPTOR,
    &Sha224Double::DESCRIPTOR,
    &Sha224Sha1::DESCRIPTOR,
    &NtlmDouble::DESCRIPTOR,
    &Sha256DoubleSalt::DESCRIPTOR,
    &Sha1Md5::DESCRIPTOR,
    &Md5Sha1Md5::DESCRIPTOR,
    &Sha256SandwichSalt::DESCRIPTOR,
    &Sha1NestedSalt::DESCRIPTOR,
    &Sha256SaltSha256::DESCRIPTOR,
    &Sha256NestedSalted::DESCRIPTOR,
    &Md5SaltSha1Salt::DESCRIPTOR,
    &Sha256SaltSha256Bin::DESCRIPTOR,
    &Md5Simpla::DESCRIPTOR,
    &Sha512DoubleSalt::DESCRIPTOR,
    &Sha512DoubleBinSalt::DESCRIPTOR,
    &WhirlpoolCubeCart::DESCRIPTOR,
    &Md5SandwichSalt::DESCRIPTOR,
    &Md5TwoNestedSalts::DESCRIPTOR,
    &Md5TripleTwoSalts::DESCRIPTOR,
    &Sha1TwoSalts::DESCRIPTOR,
    &AuthMeSha256::DESCRIPTOR,
    &NetWitnessSha256::DESCRIPTOR,
    &Sha1Utf16UsernameSalt::DESCRIPTOR,
    &AixSmd5::DESCRIPTOR,
    &AixSsha1::DESCRIPTOR,
    &AixSsha256::DESCRIPTOR,
    &AixSsha512::DESCRIPTOR,
    &Sha256Crypt::DESCRIPTOR,
    &CitrixNetScalerSha1::DESCRIPTOR,
    &Wbb3::DESCRIPTOR,
    &QnxMd5::DESCRIPTOR,
    &QnxSha256::DESCRIPTOR,
    &QnxSha512::DESCRIPTOR,
    &Pbkdf2HmacMd5::DESCRIPTOR,
    &Pbkdf2HmacSha1::DESCRIPTOR,
    &Pbkdf2HmacSha256::DESCRIPTOR,
    &Pbkdf2HmacSha512::DESCRIPTOR,
    &PasslibPbkdf2Sha512::DESCRIPTOR,
    &PasslibPbkdf2Sha256::DESCRIPTOR,
    &PasslibPbkdf2Sha1::DESCRIPTOR,
    &DjangoPbkdf2Sha256::DESCRIPTOR,
    &AtlassianPbkdf2Sha1::DESCRIPTOR,
    &Prestashop::DESCRIPTOR,
    &Sha1crypt::DESCRIPTOR,
    &Drupal7::DESCRIPTOR,
    &CiscoIos8::DESCRIPTOR,
    &MacosPbkdf2Sha512::DESCRIPTOR,
    &Pbkdf1Sha1::DESCRIPTOR,
    &Web2pyPbkdf2Sha512::DESCRIPTOR,
    &Crc32::DESCRIPTOR,
    &Crc32C::DESCRIPTOR,
    &MurmurHash::DESCRIPTOR,
    &MurmurHash3::DESCRIPTOR,
    &Crc64Jones::DESCRIPTOR,
    &JavaHashcode::DESCRIPTOR,
    &Siphash::DESCRIPTOR,
    &SaltedSha224::DESCRIPTOR,
    &UuidV3::DESCRIPTOR,
    &UuidV5::DESCRIPTOR,
    &ModxEvolution::DESCRIPTOR,
    &CiscoIseSha256::DESCRIPTOR,
    &Fortigate256::DESCRIPTOR,
    &Qnx7Sha512::DESCRIPTOR,
    &UmbracoHmacSha1::DESCRIPTOR,
    &DahuaMd5::DESCRIPTOR,
    &BesderMd5::DESCRIPTOR,
    &PostgresCramMd5::DESCRIPTOR,
    &MysqlCramSha1::DESCRIPTOR,
    &CramMd5Dovecot::DESCRIPTOR,
    &TacacsPlus::DESCRIPTOR,
    &Pop3Apop::DESCRIPTOR,
    &SaslDigestMd5::DESCRIPTOR,
    &OspfMd5::DESCRIPTOR,
    &MysqlCachingSha2::DESCRIPTOR,
    &ColdFusion10::DESCRIPTOR,
    &PeoplesoftPsToken::DESCRIPTOR,
    &WindowsPhonePin::DESCRIPTOR,
    &Opencart::DESCRIPTOR,
    &Md5DoubleSaltMd5::DESCRIPTOR,
    &SymfonyLegacySha256::DESCRIPTOR,
    &Sha1Cx::DESCRIPTOR,
    &Skip32::DESCRIPTOR,
    &RailsRestfulAuth::DESCRIPTOR,
    &MurmurHash64A::DESCRIPTOR,
    &DesPlaintext::DESCRIPTOR,
    &Des3Plaintext::DESCRIPTOR,
    &Aes128EcbNokdf::DESCRIPTOR,
    &Aes192EcbNokdf::DESCRIPTOR,
    &Aes256EcbNokdf::DESCRIPTOR,
    &Krb5Pa17::DESCRIPTOR,
    &Krb5Pa18::DESCRIPTOR,
    &Krb5Db17::DESCRIPTOR,
    &Krb5Db18::DESCRIPTOR,
    &Krb5DbOld::DESCRIPTOR,
    &Krb5Tgs17::DESCRIPTOR,
    &Krb5Tgs18::DESCRIPTOR,
    &Krb5Tgs23::DESCRIPTOR,
    &Krb5Tgs3::DESCRIPTOR,
    &Krb5AsRep23::DESCRIPTOR,
    &Krb5AsRep3::DESCRIPTOR,
    &SsprMd5::DESCRIPTOR,
    &SsprSha1::DESCRIPTOR,
    &SsprSha1Salt::DESCRIPTOR,
    &SsprSha256Salt::DESCRIPTOR,
    &AdobeAemSha256Salt::DESCRIPTOR,
    &SsprSha512Salt::DESCRIPTOR,
    &AdobeAemSha512Salt::DESCRIPTOR,
    &SsprPbkdf2Sha1::DESCRIPTOR,
    &SsprPbkdf2Sha256::DESCRIPTOR,
    &SsprPbkdf2Sha512::DESCRIPTOR,
    &FilezillaServer::DESCRIPTOR,
    &CitrixNetScalerPbkdf2Sha256::DESCRIPTOR,
    &Fernet::DESCRIPTOR,
    &BcryptMd5::DESCRIPTOR,
    &BcryptSha1::DESCRIPTOR,
    &BcryptSha512::DESCRIPTOR,
    &PhpassMd5::DESCRIPTOR,
    &CiscoIos9::DESCRIPTOR,
    &BsdiCrypt::DESCRIPTOR,
    &Radmin2::DESCRIPTOR,
    &Fortigate::DESCRIPTOR,
    &SybaseAse::DESCRIPTOR,
    &CitrixNetScalerSha512::DESCRIPTOR,
    &Bitshares::DESCRIPTOR,
    &RailsRestfulAuthentication::DESCRIPTOR,
    &Tripcode::DESCRIPTOR,
    &OpenedgeProgress::DESCRIPTOR,
    &Teamspeak3::DESCRIPTOR,
    &AesCryptSha256::DESCRIPTOR,
    &Jwt::DESCRIPTOR,
    &Mojolicious::DESCRIPTOR,
    &AnsibleVault::DESCRIPTOR,
    &KnxIpSecure::DESCRIPTOR,
    &Metamask::DESCRIPTOR,
    &Office2016Sheetprotection::DESCRIPTOR,
];

/// Returns every registered descriptor.
#[must_use]
pub fn all() -> &'static [&'static HashTypeDescriptor] {
    REGISTRY
}

/// Looks up a descriptor by slug.
#[must_use]
pub fn by_slug(slug: &str) -> Option<&'static HashTypeDescriptor> {
    REGISTRY.iter().copied().find(|entry| entry.slug == slug)
}

/// Parses through a descriptor.
pub fn parse(
    descriptor: &HashTypeDescriptor,
    input: &str,
    opts: &ParseOptions,
) -> Result<Box<dyn crate::HashValue>, ParseError> {
    let parse: ParseFn = descriptor.parse;
    parse(input, opts)
}

/// A hash type that accepted an input, with the value it parsed.
pub struct Identified {
    /// The hash type whose parser accepted the input.
    pub descriptor: &'static HashTypeDescriptor,
    /// The parsed value.
    pub value: Box<dyn HashValue>,
}

/// Parses `input` with every registered descriptor and returns each match, in
/// the order of [`all`].
///
/// An input that no hash type accepts, including the empty string, gives an
/// empty `Vec`. Several matches are normal: many serializations, such as a bare
/// hex digest, fit more than one hash type. `opts` reaches every parser
/// unchanged, as with [`parse`].
///
/// ```
/// use omniex::ParseOptions;
/// use omniex::registry;
///
/// let matches = registry::identify("8743b52063cd84097a65d1633f5c74f5", &ParseOptions::default());
/// assert!(matches.iter().any(|found| found.descriptor.slug == "md5"));
/// assert!(registry::identify("not-a-hash", &ParseOptions::default()).is_empty());
/// ```
#[must_use]
pub fn identify(input: &str, opts: &ParseOptions) -> Vec<Identified> {
    REGISTRY
        .iter()
        .filter_map(|descriptor| {
            parse(descriptor, input, opts)
                .ok()
                .map(|value| Identified { descriptor, value })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mode;

    #[test]
    fn slugs_are_unique_and_valid() {
        let mut slugs = Vec::new();
        for descriptor in all() {
            assert!(
                !descriptor.slug.is_empty()
                    && descriptor.slug.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'),
                "invalid slug {}",
                descriptor.slug
            );
            assert!(
                !slugs.contains(&descriptor.slug),
                "duplicate slug {}",
                descriptor.slug
            );
            slugs.push(descriptor.slug);
        }
    }

    #[test]
    fn every_type_has_fields_and_modes() {
        for descriptor in all() {
            assert!(!descriptor.fields.is_empty(), "{}", descriptor.slug);
            assert!(!descriptor.all_modes.is_empty(), "{}", descriptor.slug);
            for field in descriptor.fields {
                assert!(!field.description.is_empty(), "{}", field.name);
                assert!(!field.ty.is_empty(), "{}", field.name);
            }
        }
    }

    #[test]
    fn reference_types_are_registered() {
        assert!(by_slug("md5").is_some());
        assert!(by_slug("salted-md5").is_some());
        assert!(by_slug("missing").is_none());
    }

    fn identified_slugs(input: &str) -> Vec<&'static str> {
        identify(input, &ParseOptions::default())
            .iter()
            .map(|found| found.descriptor.slug)
            .collect()
    }

    #[test]
    fn identify_returns_the_single_matching_type() {
        let matches = identify(
            "$1$38652870$DUjsu4TTlTsOe/xxZ05uf/",
            &ParseOptions::default(),
        );
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].descriptor.slug, "md5crypt");
        assert_eq!(
            matches[0]
                .value
                .render_value(&crate::RenderOptions::default()),
            "$1$38652870$DUjsu4TTlTsOe/xxZ05uf/"
        );
    }

    #[test]
    fn identify_returns_every_match_in_registry_order() {
        let input = "8743b52063cd84097a65d1633f5c74f5";
        let expected = all()
            .iter()
            .filter(|descriptor| parse(descriptor, input, &ParseOptions::default()).is_ok())
            .map(|descriptor| descriptor.slug)
            .collect::<Vec<_>>();
        let found = identified_slugs(input);
        assert!(found.len() > 1, "{found:?}");
        assert!(
            found.contains(&"md5") && found.contains(&"md4"),
            "{found:?}"
        );
        assert_eq!(found, expected);
    }

    #[test]
    fn identify_returns_nothing_for_garbage_or_empty_input() {
        assert!(identified_slugs("not-a-hash").is_empty());
        assert!(identified_slugs("").is_empty());
    }

    #[test]
    fn md5_declares_expected_metadata() {
        let descriptor = by_slug("md5").expect("md5 registered");
        assert_eq!(descriptor.name, "MD5");
        assert_eq!(
            descriptor.all_modes,
            &[
                Mode::Hashcat(0),
                Mode::Hashcat(70),
                Mode::Hashcat(2600),
                Mode::Hashcat(3500),
                Mode::Hashcat(4300),
                Mode::Hashcat(4400),
                Mode::John("Raw-MD5"),
                Mode::John("Raw-MD5u"),
            ]
        );
        assert_eq!(descriptor.fields[0].name, "digest");
        assert_eq!(descriptor.fields[0].ty, "[u8; 16]");
    }
}
