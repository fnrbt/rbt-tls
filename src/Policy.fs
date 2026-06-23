namespace Fsssl

/// Pluggable certificate-validation policies. A policy is just a
/// `byte[] list -> bool` (DER chain, leaf first), so callers can drop in their
/// own. These BCL-backed implementations are provided as ready-made choices;
/// the protocol core never hard-codes any of them — `ClientConfig` /
/// `ServerConfig` take whichever function you pass.
module Policy =

    open System.Security.Cryptography.X509Certificates

    /// Accept any non-empty chain. For tests / pinned-by-other-means setups.
    let acceptAny: byte[] list -> bool = fun chain -> not (List.isEmpty chain)

    /// Reject everything (e.g. to disable client-cert acceptance).
    let rejectAll: byte[] list -> bool = fun _ -> false

    /// Build an X509Chain validator. `extraAnchors` are additional trusted roots
    /// (e.g. a self-signed peer cert for testing); when `allowUnknownCa` is true
    /// an otherwise-untrusted root is tolerated as long as the chain is
    /// structurally and temporally valid — handy for self-signed interop.
    let chain (extraAnchors: byte[] list) (allowUnknownCa: bool) : byte[] list -> bool =
        fun derChain ->
            match derChain with
            | [] -> false
            | leafDer :: intermediates ->
                use leaf = X509CertificateLoader.LoadCertificate leafDer
                use chain = new X509Chain()
                chain.ChainPolicy.RevocationMode <- X509RevocationMode.NoCheck
                for d in intermediates do
                    chain.ChainPolicy.ExtraStore.Add(X509CertificateLoader.LoadCertificate d) |> ignore
                for d in extraAnchors do
                    chain.ChainPolicy.ExtraStore.Add(X509CertificateLoader.LoadCertificate d) |> ignore
                if allowUnknownCa then
                    chain.ChainPolicy.VerificationFlags <- X509VerificationFlags.AllowUnknownCertificateAuthority
                chain.Build leaf

    /// Validate against the OS trust store (full path + expiry validation).
    let systemDefault: byte[] list -> bool = chain [] false
