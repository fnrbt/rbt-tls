namespace Fsssl

/// Reference implementation of the crypto-primitive abstractions, backed by
/// System.Security.Cryptography and OpenSSL for X25519. This is the only place a real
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
                        None
          CreateCipher =
            fun key ->
                let g = new AesGcm(key, 16)
                { new IAeadCipher with
                    member _.Seal(nonce, aad, plaintext, ciphertext, tag) =
                        g.Encrypt(nonce, plaintext, ciphertext, tag, aad)
                    member _.Open(nonce, aad, ciphertext, tag, plaintext) =
                        try
                            g.Decrypt(nonce, ciphertext, tag, plaintext, aad)
                            true
                        with :? CryptographicException ->
                            false
                    member _.Dispose() = g.Dispose() } }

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
                        None
          CreateCipher =
            fun key ->
                let c = new ChaCha20Poly1305(key)
                { new IAeadCipher with
                    member _.Seal(nonce, aad, plaintext, ciphertext, tag) =
                        c.Encrypt(nonce, plaintext, ciphertext, tag, aad)
                    member _.Open(nonce, aad, ciphertext, tag, plaintext) =
                        try
                            c.Decrypt(nonce, ciphertext, tag, plaintext, aad)
                            true
                        with :? CryptographicException ->
                            false
                    member _.Dispose() = c.Dispose() } }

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

    // .NET does not expose X25519 through ECDiffieHellman. Use OpenSSL's
    // EVP implementation for both scalar multiplication and public keys.
    module private X25519 =
        open System.Runtime.InteropServices

        [<Literal>]
        let Lib = "libcrypto.so.3"

        [<DllImport(Lib)>]
        extern void EVP_PKEY_free(nativeint key)
        [<DllImport(Lib)>]
        extern void EVP_PKEY_CTX_free(nativeint ctx)
        [<DllImport(Lib)>]
        extern void ERR_clear_error()

        type Key() =
            inherit SafeHandle(0n, true)
            override this.IsInvalid = this.handle = 0n
            override this.ReleaseHandle() =
                EVP_PKEY_free(this.handle)
                true

        type Context() =
            inherit SafeHandle(0n, true)
            override this.IsInvalid = this.handle = 0n
            override this.ReleaseHandle() =
                EVP_PKEY_CTX_free(this.handle)
                true

        [<DllImport(Lib)>]
        extern Key EVP_PKEY_new_raw_private_key_ex(nativeint libctx, string algorithm, nativeint properties, byte[] data, unativeint size)
        [<DllImport(Lib)>]
        extern Key EVP_PKEY_new_raw_public_key_ex(nativeint libctx, string algorithm, nativeint properties, byte[] data, unativeint size)
        [<DllImport(Lib)>]
        extern int EVP_PKEY_get_raw_public_key(Key key, [<Out>] byte[] data, unativeint& size)
        [<DllImport(Lib)>]
        extern Context EVP_PKEY_CTX_new_from_pkey(nativeint libctx, Key key, nativeint properties)
        [<DllImport(Lib)>]
        extern int EVP_PKEY_derive_init(Context ctx)
        [<DllImport(Lib)>]
        extern int EVP_PKEY_derive_set_peer(Context ctx, Key peer)
        [<DllImport(Lib)>]
        extern int EVP_PKEY_derive(Context ctx, [<Out>] byte[] data, unativeint& size)

        let private fail description =
            // Do not leave a failed agreement on the thread's OpenSSL error queue.
            ERR_clear_error()
            AlertProtocol.fail description

        let private privateKey (priv: byte[]) =
            if priv.Length <> 32 then AlertProtocol.fail Alert.illegalParameter
            let key = EVP_PKEY_new_raw_private_key_ex(0n, "X25519", 0n, priv, 32un)
            if key.IsInvalid then fail Alert.internalError
            key

        let private publicKey priv =
            use key = privateKey priv
            let share = Array.zeroCreate 32
            let mutable size = 32un
            if EVP_PKEY_get_raw_public_key(key, share, &size) <> 1 || size <> 32un then
                fail Alert.internalError
            share

        let private zero = Array.zeroCreate<byte> 32

        let private derive priv (share: byte[]) =
            if share.Length <> 32 then AlertProtocol.fail Alert.illegalParameter
            use key = privateKey priv
            use peer = EVP_PKEY_new_raw_public_key_ex(0n, "X25519", 0n, share, 32un)
            if peer.IsInvalid then fail Alert.illegalParameter
            use ctx = EVP_PKEY_CTX_new_from_pkey(0n, key, 0n)
            if ctx.IsInvalid || EVP_PKEY_derive_init(ctx) <> 1 then fail Alert.internalError
            let secret = Array.zeroCreate 32
            let mutable size = 32un
            if EVP_PKEY_derive_set_peer(ctx, peer) <> 1
               || EVP_PKEY_derive(ctx, secret, &size) <> 1
               || size <> 32un
               || CryptographicOperations.FixedTimeEquals(ros secret, ros zero) then
                CryptographicOperations.ZeroMemory(spn secret)
                fail Alert.illegalParameter
            secret

        let supported () =
            // A present libcrypto can still disable X25519 by provider policy.
            // The fixed input is clamped by EVP, as for any RFC 7748 scalar.
            try
                derive zero (publicKey zero) |> ignore
                true
            with
            | :? DllNotFoundException
            | :? EntryPointNotFoundException
            | :? BadImageFormatException
            | AlertProtocol.FatalAlert _ -> false

        let kex: KexProvider =
            { GenerateKeyPair = fun () ->
                let priv = RandomNumberGenerator.GetBytes 32
                priv, publicKey priv
              DeriveSharedSecret = derive }

    /// Available on Linux with OpenSSL 3 (libcrypto.so.3) and an enabled
    /// X25519 provider. Otherwise offer only the BCL-backed NIST groups.
    let x25519Supported = OperatingSystem.IsLinux() && X25519.supported ()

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
            | s when s = SignatureScheme.rsa_pkcs1_sha384 ->
                verifyRsa HashAlgorithmName.SHA384 RSASignaturePadding.Pkcs1
            | s when s = SignatureScheme.rsa_pkcs1_sha512 ->
                verifyRsa HashAlgorithmName.SHA512 RSASignaturePadding.Pkcs1
            | _ -> false
        with
        | :? CryptographicException
        | :? ArgumentException -> false

    let internal selectAead aes chacha cs =
        match cs with
        | CipherSuite.TLS_AES_128_GCM_SHA256
        | CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -> aes 16
        | CipherSuite.TLS_AES_256_GCM_SHA384
        | CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 -> aes 32
        | CipherSuite.TLS_CHACHA20_POLY1305_SHA256
        | CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 -> chacha ()
        | _ -> failwithf "unsupported cipher suite 0x%04x" cs

    /// The assembled provider that the protocol consumes.
    let provider: CryptoProvider =
        { Random = fun n -> RandomNumberGenerator.GetBytes n
          Hash = hashProvider
          Aead = selectAead aesGcm chaCha20Poly1305
          Kex =
            fun g ->
                match g with
                | NamedGroup.x25519 when x25519Supported -> X25519.kex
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

