namespace Fsssl

/// Pluggable certificate-validation policies. A policy is just a
/// `byte[] list -> bool` (DER chain, leaf first), so callers can drop in their
/// own. These BCL-backed implementations are provided as ready-made choices;
/// the protocol core never hard-codes any of them — `ClientConfig` /
/// `ServerConfig` take whichever function you pass.
module Policy =

    open System
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates

    /// Accept any non-empty chain. For tests / pinned-by-other-means setups.
    let acceptAny: byte[] list -> bool = fun chain -> not (List.isEmpty chain)

    /// Reject everything (e.g. to disable client-cert acceptance).
    let rejectAll: byte[] list -> bool = fun _ -> false

    let private validate host (extraAnchors: byte[] list) allowUnknownCa (onVerified: X509Chain -> unit) =
        fun (derChain: byte[] list) ->
            try
                match derChain with
                | [] -> false
                | leafDer :: intermediates ->
                    use leaf = X509CertificateLoader.LoadCertificate leafDer
                    match host with
                    | Some name when not (leaf.MatchesHostname(name, allowCommonName = false)) -> false
                    | _ ->
                        use path = new X509Chain()
                        let policy = path.ChainPolicy
                        policy.DisableCertificateDownloads <- true
                        policy.RevocationMode <- X509RevocationMode.NoCheck
                        if Option.isSome host then
                            // Enforce serverAuth on the entire certification path.
                            policy.ApplicationPolicy.Add(Oid("1.3.6.1.5.5.7.3.1")) |> ignore
                        if allowUnknownCa then
                            policy.VerificationFlags <- X509VerificationFlags.AllowUnknownCertificateAuthority
                        try
                            // Peer-supplied certificates can help build the chain,
                            // but only explicitly configured roots add trust.
                            for der in intermediates do
                                policy.ExtraStore.Add(X509CertificateLoader.LoadCertificate der) |> ignore
                            let trusted =
                                if path.Build leaf then true
                                elif List.isEmpty extraAnchors then false
                                else
                                    policy.VerificationFlags <- X509VerificationFlags.NoFlag
                                    policy.TrustMode <- X509ChainTrustMode.CustomRootTrust
                                    for der in extraAnchors do
                                        policy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificate der) |> ignore
                                    path.Build leaf
                            if trusted then onVerified path
                            trusted
                        finally
                            for cert in policy.ExtraStore do cert.Dispose()
                            for cert in policy.CustomTrustStore do cert.Dispose()
            with
            | :? CryptographicException
            | :? ArgumentException -> false

    /// Build a chain-only validator, suitable for client certificates (which
    /// have no server hostname). `extraAnchors` add trust to the OS root store;
    /// `allowUnknownCa` additionally accepts any otherwise valid untrusted root
    /// and should only be used when trust is established by other means.
    let chain (extraAnchors: byte[] list) (allowUnknownCa: bool) : byte[] list -> bool =
        validate None extraAnchors allowUnknownCa ignore

    // The stream client needs the verified path's expiry to bound resumption.
    let internal serverWithChain host extraAnchors onVerified =
        validate (Some host) extraAnchors false onVerified

    /// Require a matching DNS or IP subject alternative name and a chain
    /// valid for server authentication under OS or explicitly supplied roots.
    /// ServerName in ClientConfig is only an SNI hint; pass the intended peer
    /// identity here independently even if SNI is omitted.
    let server (host: string) (extraAnchors: byte[] list) : byte[] list -> bool =
        serverWithChain host extraAnchors ignore

    /// Hostname-aware OS trust validation for production server authentication.
    let systemDefault (host: string) : byte[] list -> bool = server host []
