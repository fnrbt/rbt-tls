namespace Fsssl

module internal Negotiation =
    open Bytes
    open Constants
    open Extensions
    open Messages
    open AlertProtocol
    module Legacy = Dtls.Dtls12Messages

    let is13 suite =
        suite = CipherSuite.TLS_AES_128_GCM_SHA256 || suite = CipherSuite.TLS_AES_256_GCM_SHA384 ||
        suite = CipherSuite.TLS_CHACHA20_POLY1305_SHA256

    let is12 suite = List.contains suite tls12CipherSuites

    // RFC 7301 protocol identifiers are opaque byte strings. Use a one-to-one
    // mapping, so an unknown non-ASCII offer cannot alias an ASCII identifier.
    let alpn names =
        let w = Writer()
        w.WriteVector 2 (fun list ->
            for name: string in names do
                if System.String.IsNullOrEmpty name || name.Length > 255 || Seq.exists (fun c -> int c > 255) name then
                    invalidArg "applicationProtocols" "ALPN identifiers must contain 1..255 octets"
                list.WriteVectorBytes 1 (System.Text.Encoding.Latin1.GetBytes name))
        { ExtType = ExtensionType.alpn; Data = w.Bytes }

    let private protocols (ext: Extension) =
        let data = Reader(ext.Data)
        let list = data.ReadSubReader 2
        if data.HasMore || not list.HasMore then fail Alert.decodeError
        [ while list.HasMore do
              let name = list.ReadVector 1
              if name.Length = 0 then fail Alert.decodeError
              yield System.Text.Encoding.Latin1.GetString name ]

    let selectProtocol preferences extensions =
        match tryFind ExtensionType.alpn extensions with
        | None -> None
        | Some ext ->
            let offered = protocols ext
            match preferences with
            | [] -> None
            | _ ->
                match List.tryFind (fun p -> List.contains p offered) preferences with
                | Some p -> Some p
                | None -> fail Alert.noApplicationProtocol

    let selectedProtocol offered extensions =
        match tryFind ExtensionType.alpn extensions with
        | None -> None
        | Some _ when List.isEmpty offered -> fail Alert.unsupportedExtension
        | Some ext ->
            match protocols ext with
            | [ p ] when List.contains p offered -> Some p
            | _ -> fail Alert.illegalParameter

    let protocolExtension = function Some p -> [ alpn [p] ] | None -> []

    let clientExtensions enable12 enable13 =
        [ if enable13 then
              yield supportedVersionsClientHello [ tls13; if enable12 then legacyVersionTls12 ]
              yield pskKeyExchangeModes [ PskMode.pskDheKe ]
          if enable12 then
              yield Legacy.extendedMasterSecretExtension ()
              yield Legacy.emptyRenegotiationInfo ()
              yield Legacy.ecPointFormats () ]

    let selectVersion suites (ch: ClientHello) =
        let offered =
            match tryFind ExtensionType.supportedVersions ch.Extensions with
            | Some ext ->
                if ext.Data.Length < 3 || int ext.Data.[0] <> ext.Data.Length - 1 then fail Alert.decodeError
                parseSupportedVersionsClientHello ext.Data
            | None -> [legacyVersionTls12]
        if List.exists is13 suites && List.contains tls13 offered then tls13
        elif List.exists is12 suites && List.contains legacyVersionTls12 offered then legacyVersionTls12
        else fail Alert.protocolVersion

    let private downgrade = "DOWNGRD\001"B

    let private requireEms extensions =
        match tryFind ExtensionType.extendedMasterSecret extensions with
        | Some e when e.Data.Length = 0 -> ()
        | _ -> fail Alert.handshakeFailure
        match tryFind ExtensionType.ecPointFormats extensions with
        | Some e when not (Array.contains 0uy (Legacy.parseEcPointFormats e.Data)) -> fail Alert.illegalParameter
        | _ -> ()

    let serverHello12 (crypto: Crypto.CryptoProvider) suites scheme protocol (ch: ClientHello) =
        requireEms ch.Extensions
        match tryFind ExtensionType.renegotiationInfo ch.Extensions with
        | Some e when e.Data = [|0uy|] -> ()
        | None when List.contains CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV ch.CipherSuites -> ()
        | _ -> fail Alert.handshakeFailure
        let suite =
            suites |> List.tryFind (fun s -> is12 s && List.contains s ch.CipherSuites && Tls12.schemeFitsSuite s scheme)
                   |> Option.defaultWith (fun () -> fail Alert.handshakeFailure)
        let random = crypto.Random 32
        if List.exists is13 suites then Array.blit downgrade 0 random 24 8
        { Random = random; LegacySessionIdEcho = [||]; CipherSuite = suite
          Extensions = [ Legacy.extendedMasterSecretExtension (); Legacy.emptyRenegotiationInfo () ] @ protocolExtension protocol }

    let validateServerHello12 (ch: ClientHello) (sh: ServerHello) =
        if not (is12 sh.CipherSuite && List.contains sh.CipherSuite ch.CipherSuites) then fail Alert.illegalParameter
        if List.exists is13 ch.CipherSuites && (sh.Random.[31] = 0uy || sh.Random.[31] = 1uy) &&
           sh.Random.[24..30] = downgrade.[0..6] then fail Alert.illegalParameter
        requireEms sh.Extensions
        if tryFind ExtensionType.renegotiationInfo sh.Extensions <> Some (Legacy.emptyRenegotiationInfo ()) then
            fail Alert.handshakeFailure
        for ext in sh.Extensions do
            if (tryFind ext.ExtType ch.Extensions).IsNone then fail Alert.unsupportedExtension
            let t = ext.ExtType
            if t = ExtensionType.serverName then
                if ext.Data.Length <> 0 then fail Alert.decodeError
            elif t <> ExtensionType.renegotiationInfo && t <> ExtensionType.extendedMasterSecret &&
                 t <> ExtensionType.ecPointFormats && t <> ExtensionType.alpn then fail Alert.unsupportedExtension
