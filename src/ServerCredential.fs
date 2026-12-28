namespace Fsssl

/// Server identities from .NET certificates.
module ServerCredential =

    open System
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates
    open Connection
    open Constants

    let private selfIssued (cert: X509Certificate2) =
        cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData.AsSpan())

    /// An identity for `certificate`, which must hold its private key, sent
    /// with `intermediates` in issuing order. Roots are left out: peers have
    /// their own. Nothing is looked up or downloaded, so an incomplete list is
    /// sent incomplete. ECDSA P-256/P-384/P-521 and RSA (PSS) keys.
    ///
    /// The credential signs with `certificate` and may be shared by concurrent
    /// connections; keep the certificate undisposed while it is in use.
    let ofCertificate (certificate: X509Certificate2) (intermediates: X509Certificate2 seq) : Credential =
        if not certificate.HasPrivateKey then
            invalidArg (nameof certificate) "The certificate has no private key"
        let scheme, sign =
            match certificate.GetECDsaPrivateKey(), certificate.GetRSAPrivateKey() with
            | null, null -> invalidArg (nameof certificate) "Only ECDSA and RSA certificates are supported"
            | null, rsa ->
                rsa.Dispose()
                // A key handle per signature: handles are not thread-safe.
                SignatureScheme.rsa_pss_rsae_sha256,
                fun (data: byte[]) ->
                    use key = certificate.GetRSAPrivateKey()
                    key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
            | ec, _ ->
                let size = ec.KeySize
                ec.Dispose()
                let scheme, hash =
                    match size with
                    | 256 -> SignatureScheme.ecdsa_secp256r1_sha256, HashAlgorithmName.SHA256
                    | 384 -> SignatureScheme.ecdsa_secp384r1_sha384, HashAlgorithmName.SHA384
                    | 521 -> SignatureScheme.ecdsa_secp521r1_sha512, HashAlgorithmName.SHA512
                    | _ -> invalidArg (nameof certificate) $"Unsupported ECDSA key size {size}"
                scheme,
                fun (data: byte[]) ->
                    use key = certificate.GetECDsaPrivateKey()
                    key.SignData(data, hash, DSASignatureFormat.Rfc3279DerSequence)
        { Chain =
            certificate.RawData
            :: [ for issuer in intermediates do
                    if not (selfIssued issuer) then issuer.RawData ]
          SignatureScheme = scheme
          Sign = sign }
