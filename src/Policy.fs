namespace Fsssl

/// Pluggable certificate-validation policies. A policy is just a
/// `byte[] list -> bool` (DER chain, leaf first), so callers can drop in their
/// own. These BCL-backed implementations are provided as ready-made choices;
/// the protocol core never hard-codes any of them — `ClientConfig` /
/// `ServerConfig` take whichever function you pass.
module Policy =

    open System
    open System.Collections.Generic
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates

    /// Accept any non-empty chain. For tests / pinned-by-other-means setups.
    let acceptAny: byte[] list -> bool = fun chain -> not (List.isEmpty chain)

    /// Reject everything (e.g. to disable client-cert acceptance).
    let rejectAll: byte[] list -> bool = fun _ -> false

    /// Build a chain-only validator, suitable for client certificates (which
    /// have no server hostname). `extraAnchors` add trust to the OS root store;
    /// `allowUnknownCa` additionally accepts any otherwise valid untrusted root
    /// and should only be used when trust is established by other means.
    let chain (extraAnchors: byte[] list) (allowUnknownCa: bool) : byte[] list -> bool =
        fun derChain ->
            try
                match derChain with
                | [] -> false
                | leafDer :: intermediates ->
                    use leaf = X509CertificateLoader.LoadCertificate leafDer
                    let certs = ResizeArray<X509Certificate2>()
                    try
                        let add (store: X509Certificate2Collection) (der: byte[]) =
                            let cert = X509CertificateLoader.LoadCertificate der
                            certs.Add cert
                            store.Add cert |> ignore
                        use path = new X509Chain()
                        path.ChainPolicy.RevocationMode <- X509RevocationMode.NoCheck
                        for der in intermediates do add path.ChainPolicy.ExtraStore der
                        if allowUnknownCa then
                            path.ChainPolicy.VerificationFlags <- X509VerificationFlags.AllowUnknownCertificateAuthority
                        if path.Build leaf then true
                        elif List.isEmpty extraAnchors then false
                        else
                            use anchoredPath = new X509Chain()
                            anchoredPath.ChainPolicy.RevocationMode <- X509RevocationMode.NoCheck
                            anchoredPath.ChainPolicy.TrustMode <- X509ChainTrustMode.CustomRootTrust
                            for der in intermediates do add anchoredPath.ChainPolicy.ExtraStore der
                            for der in extraAnchors do add anchoredPath.ChainPolicy.CustomTrustStore der
                            anchoredPath.Build leaf
                    finally
                        for cert in certs do cert.Dispose()
            with
            | :? CryptographicException
            | :? ArgumentException -> false

    /// Validate a server certificate against the expected DNS name or IP
    /// address AND the OS root store plus any explicitly supplied roots.
    /// ServerName in ClientConfig is only an SNI hint; pass the intended peer
    /// identity here independently even if SNI is omitted.
    let server (host: string) (extraAnchors: byte[] list) : byte[] list -> bool =
        let trusted = chain extraAnchors false
        fun derChain ->
            try
                match derChain with
                | [] -> false
                | leafDer :: _ ->
                    use leaf = X509CertificateLoader.LoadCertificate leafDer
                    leaf.MatchesHostname(host) && trusted derChain
            with
            | :? CryptographicException
            | :? ArgumentException -> false

    /// Hostname-aware OS trust validation for production server authentication.
    let systemDefault (host: string) : byte[] list -> bool = server host []
