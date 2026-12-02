namespace Fsssl.Dtls

/// Certificate fingerprints as carried in SDP `a=fingerprint` (RFC 8122 §5):
/// "sha-256 AB:CD:...". WebRTC authenticates the self-signed DTLS peer by
/// matching its end-entity certificate against this value — no chain
/// validation. Hashes come from the injected CryptoProvider.
module DtlsFingerprint =

    open System
    open Fsssl
    open Fsssl.Constants
    open Fsssl.Crypto

    /// Uppercase colon-separated hex, as SDP writes it.
    let format (digest: byte[]) =
        digest |> Array.map (fun b -> b.ToString("X2")) |> String.concat ":"

    let private hashFor (crypto: CryptoProvider) (algorithm: string) =
        match algorithm.Trim().ToLowerInvariant() with
        | "sha-256" -> Some(crypto.Hash SHA256)
        | "sha-384" -> Some(crypto.Hash SHA384)
        | _ -> None

    /// Fingerprint of a DER certificate in SDP form, e.g. "sha-256 AB:CD:...".
    let compute (crypto: CryptoProvider) (algorithm: string) (certDer: byte[]) =
        match hashFor crypto algorithm with
        | Some h -> sprintf "%s %s" (algorithm.Trim().ToLowerInvariant()) (format (h.Hash certDer))
        | None -> invalidArg "algorithm" (sprintf "unsupported fingerprint hash %s" algorithm)

    let sha256 (crypto: CryptoProvider) (certDer: byte[]) = compute crypto "sha-256" certDer

    /// Parse "sha-256 AB:CD:..." (the SDP attribute value) into the hash name
    /// and digest bytes. Separators ':' / '-' / whitespace are tolerated.
    let parse (fingerprint: string) : (string * byte[]) option =
        let parts = fingerprint.Trim().Split([| ' '; '\t' |], 2, StringSplitOptions.RemoveEmptyEntries)
        if parts.Length <> 2 then
            None
        else
            let hex =
                parts.[1]
                |> String.filter (fun c -> c <> ':' && c <> '-' && not (Char.IsWhiteSpace c))
            try
                Some(parts.[0].ToLowerInvariant(), Convert.FromHexString hex)
            with :? FormatException ->
                None

    /// Constant-time check that `certDer` hashes to the SDP fingerprint.
    let matches (crypto: CryptoProvider) (fingerprint: string) (certDer: byte[]) =
        match parse fingerprint with
        | Some(alg, expected) ->
            match hashFor crypto alg with
            | Some h -> Bytes.constantTimeEquals (h.Hash certDer) expected
            | None -> false
        | None -> false

    /// A `VerifyPeerCertificate` policy: the leaf must match one of the SDP
    /// fingerprints (an SDP may list several, e.g. sha-256 and sha-384).
    let verifier (crypto: CryptoProvider) (fingerprints: string list) : byte[] list -> bool =
        function
        | leaf :: _ -> fingerprints |> List.exists (fun fp -> matches crypto fp leaf)
        | [] -> false
