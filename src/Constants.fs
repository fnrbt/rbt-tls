namespace Fsssl

/// On-the-wire numeric constants from RFC 8446 (TLS 1.3) and the IANA TLS
/// registries. We keep them as plain `int`/`byte` literals rather than closed
/// unions because the protocol must round-trip values it does not recognize
/// (unknown cipher suites, extensions, groups, ...).
module Constants =

    /// TLSPlaintext.type / TLSInnerPlaintext.type
    module ContentType =
        let invalid = 0uy
        let changeCipherSpec = 20uy
        let alert = 21uy
        let handshake = 22uy
        let applicationData = 23uy

    /// Handshake.msg_type
    module HandshakeType =
        let clientHello = 1uy
        let serverHello = 2uy
        /// DTLS only (RFC 6347 §4.2.1)
        let helloVerifyRequest = 3uy
        let newSessionTicket = 4uy
        let endOfEarlyData = 5uy
        let encryptedExtensions = 8uy
        let certificate = 11uy
        /// TLS 1.2 only
        let serverKeyExchange = 12uy
        let certificateRequest = 13uy
        /// TLS 1.2 only
        let serverHelloDone = 14uy
        let certificateVerify = 15uy
        /// TLS 1.2 only
        let clientKeyExchange = 16uy
        let finished = 20uy
        let keyUpdate = 24uy
        let messageHash = 254uy

    /// legacy_record_version / legacy_version. TLS 1.3 pins these to 1.2 on the
    /// wire and negotiates the real version through the supported_versions ext.
    [<Literal>]
    let legacyVersionTls12 = 0x0303
    [<Literal>]
    let tls13 = 0x0304

    module ExtensionType =
        let serverName = 0
        let maxFragmentLength = 1
        let statusRequest = 5
        let supportedGroups = 10
        /// TLS 1.2 only (RFC 8422 §5.1.2)
        let ecPointFormats = 11
        let signatureAlgorithms = 13
        let useSrtp = 14
        let heartbeat = 15
        let alpn = 16
        let signedCertificateTimestamp = 18
        let clientCertificateType = 19
        let serverCertificateType = 20
        let padding = 21
        /// TLS 1.2 only (RFC 7627)
        let extendedMasterSecret = 23
        let preSharedKey = 41
        let earlyData = 42
        let supportedVersions = 43
        let cookie = 44
        let pskKeyExchangeModes = 45
        let certificateAuthorities = 47
        let oidFilters = 48
        let postHandshakeAuth = 49
        let signatureAlgorithmsCert = 50
        let keyShare = 51
        /// TLS 1.2 only (RFC 5746)
        let renegotiationInfo = 0xFF01

    module CipherSuite =
        [<Literal>]
        let TLS_AES_128_GCM_SHA256 = 0x1301
        [<Literal>]
        let TLS_AES_256_GCM_SHA384 = 0x1302
        [<Literal>]
        let TLS_CHACHA20_POLY1305_SHA256 = 0x1303
        // TLS 1.2 / DTLS 1.2 (RFC 5289, RFC 7905).
        [<Literal>]
        let TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B
        [<Literal>]
        let TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C
        [<Literal>]
        let TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F
        [<Literal>]
        let TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030
        [<Literal>]
        let TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA8
        [<Literal>]
        let TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA9
        /// RFC 5746 signalling cipher suite value
        [<Literal>]
        let TLS_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF

    let tls12CipherSuites: int list =
        [ CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
          CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
          CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
          CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
          CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
          CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ]

    module NamedGroup =
        [<Literal>]
        let secp256r1 = 0x0017
        [<Literal>]
        let secp384r1 = 0x0018
        [<Literal>]
        let secp521r1 = 0x0019
        [<Literal>]
        let x25519 = 0x001D
        [<Literal>]
        let x448 = 0x001E
        [<Literal>]
        let ffdhe2048 = 0x0100
        [<Literal>]
        let ffdhe3072 = 0x0101

    module SignatureScheme =
        [<Literal>]
        let rsa_pkcs1_sha256 = 0x0401
        [<Literal>]
        let rsa_pkcs1_sha384 = 0x0501
        [<Literal>]
        let rsa_pkcs1_sha512 = 0x0601
        [<Literal>]
        let ecdsa_secp256r1_sha256 = 0x0403
        [<Literal>]
        let ecdsa_secp384r1_sha384 = 0x0503
        [<Literal>]
        let ecdsa_secp521r1_sha512 = 0x0603
        [<Literal>]
        let rsa_pss_rsae_sha256 = 0x0804
        [<Literal>]
        let rsa_pss_rsae_sha384 = 0x0805
        [<Literal>]
        let rsa_pss_rsae_sha512 = 0x0806
        [<Literal>]
        let ed25519 = 0x0807
        [<Literal>]
        let ed448 = 0x0808
        [<Literal>]
        let rsa_pss_pss_sha256 = 0x0809

    /// psk_key_exchange_modes
    module PskMode =
        let pskKe = 0uy
        let pskDheKe = 1uy

    module AlertLevel =
        let warning = 1
        let fatal = 2

    /// AlertDescription (RFC 8446 §6).
    module Alert =
        let closeNotify = 0
        let unexpectedMessage = 10
        let badRecordMac = 20
        let recordOverflow = 22
        let handshakeFailure = 40
        let badCertificate = 42
        let unsupportedCertificate = 43
        let certificateRevoked = 44
        let certificateExpired = 45
        let certificateUnknown = 46
        let illegalParameter = 47
        let unknownCa = 48
        let accessDenied = 49
        let decodeError = 50
        let decryptError = 51
        let protocolVersion = 70
        let insufficientSecurity = 71
        let internalError = 80
        let inappropriateFallback = 86
        let userCanceled = 90
        let missingExtension = 109
        let unsupportedExtension = 110
        let unrecognizedName = 112
        let badCertificateStatusResponse = 113
        let unknownPskIdentity = 115
        let certificateRequired = 116
        let noApplicationProtocol = 120

    type HashAlgorithm =
        | SHA256
        | SHA384

    /// TLS 1.2 PRF / Finished hash or TLS 1.3 transcript / HKDF hash.
    let hashOfCipherSuite (cs: int) =
        match cs with
        | CipherSuite.TLS_AES_256_GCM_SHA384
        | CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 -> SHA384
        | _ -> SHA256

    /// The 32-byte ServerHello.random sentinel that marks a HelloRetryRequest
    /// (RFC 8446 §4.1.3): SHA-256 of "HelloRetryRequest".
    let helloRetryRequestRandom =
        [| 0xCFuy; 0x21uy; 0xADuy; 0x74uy; 0xE5uy; 0x9Auy; 0x61uy; 0x11uy
           0xBEuy; 0x1Duy; 0x8Cuy; 0x02uy; 0x1Euy; 0x65uy; 0xB8uy; 0x91uy
           0xC2uy; 0xA2uy; 0x11uy; 0x16uy; 0x7Auy; 0xBBuy; 0x8Cuy; 0x5Euy
           0x07uy; 0x9Euy; 0x09uy; 0xE2uy; 0xC8uy; 0xA8uy; 0x33uy; 0x9Cuy |]
