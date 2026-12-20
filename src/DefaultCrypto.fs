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
    open Fsssl.Dtls.Dtls12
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

    let private exchangeNist (scalarLen: int) (publicKey: byte[] -> byte[] option) (derive: byte[] -> byte[] -> byte[] option) (rejectLoop: bool) =
        let rec generate () =
            let scalar = RandomNumberGenerator.GetBytes scalarLen
            match publicKey scalar with
            | Some point -> scalar, point
            | None ->
                CryptographicOperations.ZeroMemory(scalar.AsSpan())
                if not rejectLoop then raise (CryptographicException("Key generation failed"))
                generate ()
        { GenerateKeyPair = generate
          DeriveSharedSecret = fun scalar peer ->
              match derive scalar peer with
              | Some secret -> secret
              | None -> AlertProtocol.fail Alert.illegalParameter }
    let private x25519 = exchangeNist 32 (Primitives.publicKey true) (Primitives.derive true) false
    let private p256 = exchangeNist 32 (Primitives.publicKey false) (Primitives.derive false) true
    let private p384 = exchangeNist 48 Primitives.publicKeyP384 Primitives.deriveP384 true

    // TLS carries DER INTEGERs; the pack expects two unsigned fixed-width values.
    let private decodeSignature (coordBytes: int) (signature: byte[]) =
        let reader = AsnReader(ReadOnlyMemory signature, AsnEncodingRules.DER)
        let pair = reader.ReadSequence()
        reader.ThrowIfNotEmpty()
        let raw = Array.zeroCreate<byte> (2 * coordBytes)
        for endOffset in [ coordBytes; 2 * coordBytes ] do
            let n = pair.ReadIntegerBytes().Span
            if n[0] >= 128uy || n.Length > coordBytes + 1 || (n.Length = coordBytes + 1 && n[0] <> 0uy) then
                raise (AsnContentException())
            let width = min n.Length coordBytes
            n.Slice(n.Length - width).CopyTo(raw.AsSpan(endOffset - width, width))
        pair.ThrowIfNotEmpty()
        raw

    // Encode fixed-width big-endian r || s as a DER SEQUENCE of two positive INTEGERs.
    let private encodeSignature (coordBytes: int) (raw: byte[]) =
        let writer = AsnWriter(AsnEncodingRules.DER)
        writer.PushSequence() |> ignore
        writer.WriteIntegerUnsigned(ReadOnlySpan<byte>(raw, 0, coordBytes))
        writer.WriteIntegerUnsigned(ReadOnlySpan<byte>(raw, coordBytes, coordBytes))
        writer.PopSequence()
        writer.Encode()

    let private leftPad (len: int) (src: byte[]) =
        if src.Length > len then raise (CryptographicException("Parameter exceeds expected width"))
        let dst = Array.zeroCreate<byte> len
        Buffer.BlockCopy(src, 0, dst, len - src.Length, src.Length)
        dst

    let private verify certDer scheme data signature =
        try
            use cert = X509CertificateLoader.LoadCertificate(certDer: byte[])
            let verifyEc oid coordBytes alg verifyFn =
                use key = cert.GetECDsaPublicKey()
                if isNull key then false else
                let p = key.ExportParameters false
                p.Curve.Oid.Value = oid &&
                    verifyFn (cert.GetPublicKey()) (Primitives.hash alg data) (decodeSignature coordBytes signature)
            let rsa pss alg =
                use key = cert.GetRSAPublicKey()
                if isNull key then false else
                let p = key.ExportParameters false
                if p.Exponent.Length > 4 then false else
                let e = Array.fold (fun acc b -> acc * 256L + int64 b) 0L p.Exponent
                e <= int64 Int32.MaxValue && Primitives.verifyRsa pss alg p.Modulus (int e) (Primitives.hash alg data) signature
            match scheme with
            | SignatureScheme.ecdsa_secp256r1_sha256 -> verifyEc "1.2.840.10045.3.1.7" 32 3 Primitives.verifyP256
            | SignatureScheme.ecdsa_secp384r1_sha384 -> verifyEc "1.3.132.0.34" 48 4 Primitives.verifyP384
            | SignatureScheme.ecdsa_secp521r1_sha512 -> verifyEc "1.3.132.0.35" 66 5 Primitives.verifyP521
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
              | NamedGroup.secp384r1 -> p384
              | group -> failwithf "unsupported group 0x%04x" group
          VerifySignature = verify }

    let private algOfScheme (scheme: int) =
        match scheme with
        | s when s = SignatureScheme.ecdsa_secp384r1_sha384
                 || s = SignatureScheme.rsa_pss_rsae_sha384
                 || s = SignatureScheme.rsa_pkcs1_sha384 -> 4, 48
        | s when s = SignatureScheme.ecdsa_secp521r1_sha512
                 || s = SignatureScheme.rsa_pss_rsae_sha512
                 || s = SignatureScheme.rsa_pkcs1_sha512 -> 5, 64
        | _ -> 3, 32

    /// DTLS credential for an ECDSA key signed by native RFC 6979 P-256 / P-384 / P-521.
    let ecdsaCredential (key: ECDsa) (chain: byte[] list) : DtlsCredential =
        let scheme, coordBytes, signRaw =
            match key.KeySize with
            | 384 -> SignatureScheme.ecdsa_secp384r1_sha384, 48, Primitives.signP384
            | 521 -> SignatureScheme.ecdsa_secp521r1_sha512, 66, Primitives.signP521
            | _ -> SignatureScheme.ecdsa_secp256r1_sha256, 32, Primitives.signP256
        { CertificateChain = chain
          SignatureSchemes = [ scheme ]
          Sign = fun s data ->
              let p = key.ExportParameters true
              let d = leftPad coordBytes p.D
              try
                  if not (isNull p.D) then CryptographicOperations.ZeroMemory(p.D.AsSpan())
                  let alg, _ = algOfScheme s
                  match signRaw d (Primitives.hash alg data) with
                  | Some raw -> encodeSignature coordBytes raw
                  | None -> raise (CryptographicException("Native ECDSA signing failed"))
              finally
                  CryptographicOperations.ZeroMemory(d.AsSpan()) }

    /// DTLS credential for an RSA key signed by native constant-time RSA-CRT (PKCS#1 v1.5 / PSS).
    let rsaCredential (key: RSA) (chain: byte[] list) : DtlsCredential =
        { CertificateChain = chain
          SignatureSchemes =
            [ SignatureScheme.rsa_pkcs1_sha256
              SignatureScheme.rsa_pss_rsae_sha256
              SignatureScheme.rsa_pkcs1_sha384
              SignatureScheme.rsa_pss_rsae_sha384 ]
          Sign = fun s data ->
              let p = key.ExportParameters true
              let modBits = key.KeySize
              let halfLen = ((modBits + 7) / 8) / 2
              let pp = leftPad halfLen p.P
              let qq = leftPad halfLen p.Q
              let dp = leftPad halfLen p.DP
              let dq = leftPad halfLen p.DQ
              let qi = leftPad halfLen p.InverseQ
              try
                  for arr in [ p.D; p.P; p.Q; p.DP; p.DQ; p.InverseQ ] do
                      if not (isNull arr) then CryptographicOperations.ZeroMemory(arr.AsSpan())
                  let alg, hLen = algOfScheme s
                  let digest = Primitives.hash alg data
                  let pss =
                      s = SignatureScheme.rsa_pss_rsae_sha256 || s = SignatureScheme.rsa_pss_rsae_sha384
                      || s = SignatureScheme.rsa_pss_rsae_sha512
                  let result =
                      if pss then
                          let salt = RandomNumberGenerator.GetBytes hLen
                          try Primitives.signRsaPss pp qq dp dq qi modBits alg digest salt
                          finally CryptographicOperations.ZeroMemory(salt.AsSpan())
                      else
                          Primitives.signRsaPkcs1 pp qq dp dq qi modBits alg digest
                  match result with
                  | Some sigBytes -> sigBytes
                  | None -> raise (CryptographicException("Native RSA signing failed"))
              finally
                  for arr in [ pp; qq; dp; dq; qi ] do
                      CryptographicOperations.ZeroMemory(arr.AsSpan()) }

    /// DTLS credential from an X509Certificate2 carrying its private key.
    let certificateCredential (cert: X509Certificate2) : DtlsCredential =
        let der = cert.Export X509ContentType.Cert
        match cert.GetECDsaPrivateKey() with
        | null ->
            match cert.GetRSAPrivateKey() with
            | null -> invalidArg "cert" "certificate has no ECDSA or RSA private key"
            | rsa -> rsaCredential rsa [ der ]
        | ec -> ecdsaCredential ec [ der ]
#else
    let x25519Supported = BclCrypto.x25519Supported
    let provider = BclCrypto.provider
    let ecdsaCredential = BclCrypto.ecdsaCredential
    let rsaCredential = BclCrypto.rsaCredential
    let certificateCredential = BclCrypto.certificateCredential
#endif
