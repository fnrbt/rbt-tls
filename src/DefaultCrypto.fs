namespace Fsssl

/// Provider used by the stream client and the interop driver.
module DefaultCrypto =
#if RBT_CRYPTO
    open System
    open System.Formats.Asn1
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates
    open Fsssl.Constants
    open Fsssl.Crypto
    open Rbt.Crypto

    let x25519Supported = true

    let private hash alg size =
        { OutputLength = size; Hash = Primitives.hash alg; Hmac = Primitives.hmac alg }
    let private sha256 = hash 3 32
    let private sha384 = hash 4 48

    let private aead chacha size =
        { KeyLength = size; NonceLength = 12; TagLength = 16
          Seal = Primitives.seal chacha; Open = Primitives.openRecord chacha }
    let private aes128 = aead false 16
    let private aes256 = aead false 32
    let private chacha = aead true 32

    let private exchange x25519 =
        let rec generate () =
            let scalar = RandomNumberGenerator.GetBytes 32
            match Primitives.publicKey x25519 scalar with
            | Some point -> scalar, point
            | None ->
                CryptographicOperations.ZeroMemory(scalar.AsSpan())
                if x25519 then raise (CryptographicException("X25519 key generation failed"))
                generate () // rejection sampling for P-256
        { GenerateKeyPair = generate
          DeriveSharedSecret = fun scalar peer ->
              match Primitives.derive x25519 scalar peer with
              | Some secret -> secret
              | None -> AlertProtocol.fail Alert.illegalParameter }
    let private x25519 = exchange true
    let private p256 = exchange false

    // TLS carries DER INTEGERs; the pack expects two unsigned 32-byte values.
    let private decodeSignature (signature: byte[]) =
        let reader = AsnReader(ReadOnlyMemory signature, AsnEncodingRules.DER)
        let pair = reader.ReadSequence()
        reader.ThrowIfNotEmpty()
        let raw = Array.zeroCreate<byte> 64
        for endOffset in [32; 64] do
            let n = pair.ReadIntegerBytes().Span
            if n[0] >= 128uy || n.Length > 33 || (n.Length = 33 && n[0] <> 0uy) then
                raise (AsnContentException())
            let width = min n.Length 32
            n.Slice(n.Length - width).CopyTo(raw.AsSpan(endOffset - width, width))
        pair.ThrowIfNotEmpty()
        raw

    let private verify certDer scheme data signature =
        match scheme with
        | SignatureScheme.ecdsa_secp384r1_sha384 | SignatureScheme.ecdsa_secp521r1_sha512 ->
            BclCrypto.provider.VerifySignature certDer scheme data signature
        | _ ->
            try
                use cert = X509CertificateLoader.LoadCertificate(certDer: byte[])
                let rsa pss alg =
                    use key = cert.GetRSAPublicKey()
                    if isNull key then false else
                    let p = key.ExportParameters false
                    if p.Exponent.Length > 4 then false else
                    let e = Array.fold (fun acc b -> acc * 256L + int64 b) 0L p.Exponent
                    e <= int64 Int32.MaxValue && Primitives.verifyRsa pss alg p.Modulus (int e) (Primitives.hash alg data) signature
                match scheme with
                | SignatureScheme.ecdsa_secp256r1_sha256 ->
                    use key = cert.GetECDsaPublicKey()
                    if isNull key then false else
                    let p = key.ExportParameters false
                    p.Curve.Oid.Value = "1.2.840.10045.3.1.7" &&
                        Primitives.verifyP256 (cert.GetPublicKey()) (sha256.Hash data) (decodeSignature signature)
                | SignatureScheme.rsa_pss_rsae_sha256 -> rsa true 3
                | SignatureScheme.rsa_pss_rsae_sha384 -> rsa true 4
                | SignatureScheme.rsa_pss_rsae_sha512 -> rsa true 5
                | SignatureScheme.rsa_pkcs1_sha256 -> rsa false 3
                | SignatureScheme.rsa_pkcs1_sha384 -> rsa false 4
                | SignatureScheme.rsa_pkcs1_sha512 -> rsa false 5
                | _ -> false
            with
            | :? AsnContentException | :? CryptographicException | :? ArgumentException -> false

    let provider: CryptoProvider =
        { Random = fun n -> RandomNumberGenerator.GetBytes n
          Hash = function SHA256 -> sha256 | SHA384 -> sha384
          Aead = BclCrypto.selectAead (function 16 -> aes128 | _ -> aes256) (fun () -> chacha)
          Kex = function
              | NamedGroup.x25519 -> x25519
              | NamedGroup.secp256r1 -> p256
              | group -> BclCrypto.provider.Kex group
          VerifySignature = verify }
#else
    let x25519Supported = BclCrypto.x25519Supported
    let provider = BclCrypto.provider
#endif
