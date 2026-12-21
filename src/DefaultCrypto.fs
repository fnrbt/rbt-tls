namespace Fsssl

/// Provider used by the stream client and the interop driver.
module DefaultCrypto =
#if RBT_CRYPTO
    open System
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
          Seal = Primitives.seal chacha; Open = Primitives.openRecord chacha
#if !RBT
          CreateCipher =
            fun key ->
                { new IAeadCipher with
                    member _.Seal(nonce, aad, plaintext, ciphertext, tag) =
                        let out = Primitives.seal chacha key (nonce.ToArray()) (aad.ToArray()) (plaintext.ToArray())
                        let ptLen = plaintext.Length
                        ReadOnlySpan<byte>(out, 0, ptLen).CopyTo(ciphertext)
                        ReadOnlySpan<byte>(out, ptLen, 16).CopyTo(tag)
                    member _.Open(nonce, aad, ciphertext, tag, plaintext) =
                        let ctLen = ciphertext.Length
                        let combined = Array.zeroCreate<byte> (ctLen + tag.Length)
                        ciphertext.CopyTo(Span<byte>(combined, 0, ctLen))
                        tag.CopyTo(Span<byte>(combined, ctLen, tag.Length))
                        match Primitives.openRecord chacha key (nonce.ToArray()) (aad.ToArray()) combined with
                        | Some pt ->
                            ReadOnlySpan<byte>(pt).CopyTo(plaintext)
                            true
                        | None -> false
                    member _.Dispose() = () }
#endif
        }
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

    // Encode fixed-width big-endian r || s as a DER SEQUENCE of two positive INTEGERs.
    let private encodeSignature (coordBytes: int) (raw: byte[]) =
        Der.encodeEcdsaSignature coordBytes raw

    let private leftPad (len: int) (src: byte[]) =
        if src.Length > len then raise (CryptographicException("Parameter exceeds expected width"))
        let dst = Array.zeroCreate<byte> len
        Buffer.BlockCopy(src, 0, dst, len - src.Length, src.Length)
        dst

    let private primitiveVerifier: X509.PrimitiveVerifier =
        { Hash = Primitives.hash
          VerifyP256 = Primitives.verifyP256
          VerifyP384 = Primitives.verifyP384
          VerifyP521 = Primitives.verifyP521
          VerifyRsa = Primitives.verifyRsa }

    let private verify certDer scheme data signature =
        X509.verifyTlsSignature primitiveVerifier certDer scheme data signature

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
