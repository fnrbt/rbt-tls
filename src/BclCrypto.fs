namespace Fsssl

/// Reference implementation of the crypto-primitive abstractions, backed by
/// System.Security.Cryptography. This is deliberately the ONLY place a real
/// cipher is touched — the entire TLS protocol above is written against the
/// `Crypto.CryptoProvider` record and never sees a concrete algorithm. Swap
/// this module out to use a different primitive library.
module BclCrypto =

    open System
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates
    open Fsssl.Constants
    open Fsssl.Crypto

    let private hashProvider (alg: HashAlgorithm) : HashProvider =
        match alg with
        | SHA256 ->
            { OutputLength = 32
              Hash = fun data -> SHA256.HashData data
              Hmac =
                fun key data ->
                    use h = new HMACSHA256(key)
                    h.ComputeHash data }
        | SHA384 ->
            { OutputLength = 48
              Hash = fun data -> SHA384.HashData data
              Hmac =
                fun key data ->
                    use h = new HMACSHA384(key)
                    h.ComputeHash data }

    // ReadOnlySpan / Span helpers keep the AEAD calls readable.
    let inline private ros (a: byte[]) = ReadOnlySpan<byte>(a)
    let inline private spn (a: byte[]) = Span<byte>(a)

    let private aesGcm (keyLength: int) : AeadProvider =
        { KeyLength = keyLength
          NonceLength = 12
          TagLength = 16
          Seal =
            fun key nonce aad plaintext ->
                use g = new AesGcm(key, 16)
                let ct = Array.zeroCreate plaintext.Length
                let tag = Array.zeroCreate 16
                g.Encrypt(ros nonce, ros plaintext, spn ct, spn tag, ros aad)
                Array.append ct tag
          Open =
            fun key nonce aad ciphertext ->
                let ctLen = ciphertext.Length - 16
                if ctLen < 0 then
                    None
                else
                    let ct = Array.sub ciphertext 0 ctLen
                    let tag = Array.sub ciphertext ctLen 16
                    let pt = Array.zeroCreate ctLen
                    try
                        use g = new AesGcm(key, 16)
                        g.Decrypt(ros nonce, ros ct, ros tag, spn pt, ros aad)
                        Some pt
                    with :? CryptographicException ->
                        None }

    let private chaCha20Poly1305 () : AeadProvider =
        { KeyLength = 32
          NonceLength = 12
          TagLength = 16
          Seal =
            fun key nonce aad plaintext ->
                use c = new ChaCha20Poly1305(key)
                let ct = Array.zeroCreate plaintext.Length
                let tag = Array.zeroCreate 16
                c.Encrypt(ros nonce, ros plaintext, spn ct, spn tag, ros aad)
                Array.append ct tag
          Open =
            fun key nonce aad ciphertext ->
                let ctLen = ciphertext.Length - 16
                if ctLen < 0 then
                    None
                else
                    let ct = Array.sub ciphertext 0 ctLen
                    let tag = Array.sub ciphertext ctLen 16
                    let pt = Array.zeroCreate ctLen
                    try
                        use c = new ChaCha20Poly1305(key)
                        c.Decrypt(ros nonce, ros ct, ros tag, spn pt, ros aad)
                        Some pt
                    with :? CryptographicException ->
                        None }

    /// ECDHE over a NIST prime curve. The private key is round-tripped as
    /// PKCS#8; the public key_share is the uncompressed point 0x04 || X || Y,
    /// where each coordinate is `coordLen` bytes.
    let private kexNist (curve: ECCurve) (coordLen: int) : KexProvider =
        { GenerateKeyPair =
            fun () ->
                use dh = ECDiffieHellman.Create curve
                let pkcs8 = dh.ExportPkcs8PrivateKey()
                let p = dh.PublicKey.ExportParameters()
                let share = Array.concat [ [| 4uy |]; p.Q.X; p.Q.Y ]
                pkcs8, share
          DeriveSharedSecret =
            fun priv peerShare ->
                if peerShare.Length <> 1 + 2 * coordLen || peerShare.[0] <> 4uy then
                    AlertProtocol.fail Alert.illegalParameter
                try
                    use dh = ECDiffieHellman.Create()
                    let mutable read = 0
                    dh.ImportPkcs8PrivateKey(ros priv, &read)
                    let mutable q = ECPoint()
                    q.X <- Array.sub peerShare 1 coordLen
                    q.Y <- Array.sub peerShare (1 + coordLen) coordLen
                    let mutable ep = ECParameters()
                    ep.Curve <- curve
                    ep.Q <- q
                    use peer = ECDiffieHellman.Create ep
                    // Raw agreement = the X coordinate, exactly TLS's shared secret.
                    dh.DeriveRawSecretAgreement(peer.PublicKey)
                with
                | :? ArgumentException
                | :? CryptographicException -> AlertProtocol.fail Alert.illegalParameter }

    let private verifySignature (certDer: byte[]) (scheme: int) (data: byte[]) (signature: byte[]) =
        try
            use cert = X509CertificateLoader.LoadCertificate certDer
            let verifyEc hash curveOid =
                use ec = cert.GetECDsaPublicKey()
                if isNull ec || ec.ExportParameters(false).Curve.Oid.Value <> curveOid then false
                else ec.VerifyData(data, signature, hash, DSASignatureFormat.Rfc3279DerSequence)
            let verifyRsa hash padding =
                use rsa = cert.GetRSAPublicKey()
                if isNull rsa then false
                else rsa.VerifyData(data, signature, hash, padding)
            match scheme with
            | s when s = SignatureScheme.ecdsa_secp256r1_sha256 ->
                verifyEc HashAlgorithmName.SHA256 "1.2.840.10045.3.1.7"
            | s when s = SignatureScheme.ecdsa_secp384r1_sha384 ->
                verifyEc HashAlgorithmName.SHA384 "1.3.132.0.34"
            | s when s = SignatureScheme.ecdsa_secp521r1_sha512 ->
                verifyEc HashAlgorithmName.SHA512 "1.3.132.0.35"
            | s when s = SignatureScheme.rsa_pss_rsae_sha256 ->
                verifyRsa HashAlgorithmName.SHA256 RSASignaturePadding.Pss
            | s when s = SignatureScheme.rsa_pss_rsae_sha384 ->
                verifyRsa HashAlgorithmName.SHA384 RSASignaturePadding.Pss
            | s when s = SignatureScheme.rsa_pss_rsae_sha512 ->
                verifyRsa HashAlgorithmName.SHA512 RSASignaturePadding.Pss
            | s when s = SignatureScheme.rsa_pkcs1_sha256 ->
                verifyRsa HashAlgorithmName.SHA256 RSASignaturePadding.Pkcs1
            | _ -> false
        with
        | :? CryptographicException
        | :? ArgumentException -> false

    /// The assembled provider that the protocol consumes.
    let provider: CryptoProvider =
        { Random = fun n -> RandomNumberGenerator.GetBytes n
          Hash = hashProvider
          Aead =
            fun cs ->
                match cs with
                | CipherSuite.TLS_AES_128_GCM_SHA256 -> aesGcm 16
                | CipherSuite.TLS_AES_256_GCM_SHA384 -> aesGcm 32
                | CipherSuite.TLS_CHACHA20_POLY1305_SHA256 -> chaCha20Poly1305 ()
                | CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                | CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -> aesGcm 16
                | _ -> failwithf "unsupported cipher suite 0x%04x" cs
          Kex =
            fun g ->
                match g with
                | NamedGroup.secp256r1 -> kexNist ECCurve.NamedCurves.nistP256 32
                | NamedGroup.secp384r1 -> kexNist ECCurve.NamedCurves.nistP384 48
                | _ -> failwithf "unsupported group 0x%04x" g
          VerifySignature = verifySignature }

    // ---- DTLS credentials -------------------------------------------------
    // The private-key operation is a primitive, so building a DtlsCredential
    // from a BCL key lives here rather than in the protocol code.

    open Fsssl.Dtls.Dtls12

    let private hashOfScheme (scheme: int) =
        match scheme with
        | s when s = SignatureScheme.ecdsa_secp384r1_sha384
                 || s = SignatureScheme.rsa_pss_rsae_sha384
                 || s = SignatureScheme.rsa_pkcs1_sha384 -> HashAlgorithmName.SHA384
        | s when s = SignatureScheme.ecdsa_secp521r1_sha512
                 || s = SignatureScheme.rsa_pss_rsae_sha512
                 || s = SignatureScheme.rsa_pkcs1_sha512 -> HashAlgorithmName.SHA512
        | _ -> HashAlgorithmName.SHA256

    /// DTLS credential for an ECDSA key + DER certificate chain (leaf first).
    /// In TLS 1.2 the scheme names the hash only, so any curve can sign; we
    /// advertise the scheme matching the key's curve.
    let ecdsaCredential (key: ECDsa) (chain: byte[] list) : DtlsCredential =
        let scheme =
            match key.KeySize with
            | 384 -> SignatureScheme.ecdsa_secp384r1_sha384
            | 521 -> SignatureScheme.ecdsa_secp521r1_sha512
            | _ -> SignatureScheme.ecdsa_secp256r1_sha256
        { CertificateChain = chain
          SignatureSchemes = [ scheme ]
          Sign = fun s data -> key.SignData(data, hashOfScheme s, DSASignatureFormat.Rfc3279DerSequence) }

    /// DTLS credential for an RSA key: PKCS#1 v1.5 (what browsers expect in
    /// DTLS 1.2) and RSA-PSS (rsae), chosen per the peer's signature_algorithms.
    let rsaCredential (key: RSA) (chain: byte[] list) : DtlsCredential =
        { CertificateChain = chain
          SignatureSchemes =
            [ SignatureScheme.rsa_pkcs1_sha256
              SignatureScheme.rsa_pss_rsae_sha256
              SignatureScheme.rsa_pkcs1_sha384
              SignatureScheme.rsa_pss_rsae_sha384 ]
          Sign =
            fun s data ->
                let padding =
                    if s = SignatureScheme.rsa_pss_rsae_sha256 || s = SignatureScheme.rsa_pss_rsae_sha384
                       || s = SignatureScheme.rsa_pss_rsae_sha512 then RSASignaturePadding.Pss
                    else RSASignaturePadding.Pkcs1
                key.SignData(data, hashOfScheme s, padding) }

    /// DTLS credential from an X509Certificate2 carrying its private key.
    let certificateCredential (cert: X509Certificate2) : DtlsCredential =
        let der = cert.Export X509ContentType.Cert
        match cert.GetECDsaPrivateKey() with
        | null ->
            match cert.GetRSAPrivateKey() with
            | null -> invalidArg "cert" "certificate has no ECDSA or RSA private key"
            | rsa -> rsaCredential rsa [ der ]
        | ec -> ecdsaCredential ec [ der ]

    /// A fresh self-signed ECDSA P-256 certificate (the usual WebRTC identity).
    /// Returns the credential, the key (owned by the caller) and the DER.
    let selfSignedEcdsaCredential (commonName: string) =
        let key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        let req = CertificateRequest("CN=" + commonName, key, HashAlgorithmName.SHA256)
        use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddDays(30.0))
        let der = cert.Export X509ContentType.Cert
        ecdsaCredential key [ der ], key, der

