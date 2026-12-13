module Fsssl.NegotiationRegression

open System
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open Fsssl
open Fsssl.Connection
open Fsssl.Constants

let private require condition reason = if not condition then failwith reason

let private exchange (client: TlsConnection) (server: TlsConnection) =
    let mutable flight = client.Start()
    for _ in 1..4 do
        if flight.Length > 0 then
            let reply = server.Receive flight
            flight <- if reply.Send.Length = 0 then [||] else (client.Receive reply.Send).Send
    require (client.IsHandshakeComplete && server.IsHandshakeComplete) "incomplete handshake"
    require (server.NegotiatedCipherSuite = client.NegotiatedCipherSuite) "suite disagreement"
    let deliver (sender: TlsConnection) (receiver: TlsConnection) bytes =
        let received = receiver.Receive(sender.Send bytes)
        require (List.contains (ApplicationData bytes) received.Events) "application data mismatch"
    deliver client server "request"B
    deliver server client "response"B

let run () =
    let mutable failures = 0
    let test name f =
        try
            f ()
            printfn "  [PASS] %s" name
        with ex ->
            failures <- failures + 1
            eprintfn "  [FAIL] %s: %s" name ex.Message

    use key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
    let request = CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256)
    let now = DateTimeOffset.UtcNow
    use cert = request.CreateSelfSigned(now.AddMinutes(-1.), now.AddHours(1.))
    let leaf = cert.RawData
    let scheme = SignatureScheme.ecdsa_secp256r1_sha256
    let only12 = [ CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ]
    let only13 = [ CipherSuite.TLS_AES_128_GCM_SHA256 ]
    let both = only13 @ only12
    let store = InMemoryTicketStore() :> ITicketStore
    let client suites group session =
        let cfg =
            { AsyncStream.clientConfig "localhost" with
                VerifyCertificate = (=) [ leaf ]
                CipherSuites = suites
                SupportedGroups = [ group ]
                KeyShareGroups = None
                Resume = session }
        TlsConnection.CreateClient(BclCrypto.provider, cfg, applicationProtocols = [ "h2"; "http/1.1" ])
    let server suites group protocols =
        let cfg =
            { Certificate = [ leaf ]
              SignatureScheme = scheme
              Sign = fun data -> key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
              CipherSuites = suites
              SupportedGroups = [ group ]
              SupportedSignatureSchemes = [ scheme ]
              RequestClientCertificate = false
              VerifyClientCertificate = Policy.rejectAll
              Tickets = Some store
              MaxEarlyDataSize = 0
              AntiReplay = None }
        TlsConnection.CreateServer(BclCrypto.provider, cfg, applicationProtocols = protocols)
    let protocols = [ "http/1.1" ]
    let connect version clientSuites serverSuites group session =
        let c = client clientSuites group session
        let s = server serverSuites group protocols
        exchange c s
        for peer in [ c; s ] do
            require (peer.NegotiatedVersion = version) "wrong version"
            require (peer.NegotiatedApplicationProtocol = Some "http/1.1") "wrong ALPN"
            require (peer.Resumed = Option.isSome session) "wrong resumption status"
        c.Sessions

    let p256 = NamedGroup.secp256r1
    test "dual-version client to TLS 1.2 server" (fun () -> connect legacyVersionTls12 both only12 p256 None |> ignore)
    test "TLS 1.2 client to dual-version server" (fun () -> connect legacyVersionTls12 only12 both p256 None |> ignore)
    test "dual-version peers select TLS 1.3 and resume on reconnect" (fun () ->
        let ticket = connect tls13 both both p256 None |> List.head
        connect tls13 both both p256 (Some ticket) |> ignore)
    for version, suites in [ legacyVersionTls12, only12; tls13, only13 ] do
        test (sprintf "0x%04x ALPN mismatch" version) (fun () ->
            let c = client both p256 None
            let s = server suites p256 [ "other" ]
            let refused = s.Receive(c.Start())
            require (List.contains (LocalFatalAlert Alert.noApplicationProtocol) refused.Events) "missing ALPN rejection"
            let peer = c.Receive refused.Send
            require (List.contains (PeerAlert(AlertLevel.fatal, Alert.noApplicationProtocol)) peer.Events) "missing peer alert")
        if BclCrypto.x25519Supported then
            test (sprintf "0x%04x X25519 only" version) (fun () -> connect version both suites NamedGroup.x25519 None |> ignore)

    for suite in [ CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                   CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 ] do
        test (sprintf "0x%04x fragmented data and invalid tag" suite) (fun () ->
            let c = client [suite] NamedGroup.secp384r1 None
            let s = server [suite] NamedGroup.secp384r1 protocols
            exchange c s
            let large = Array.init (2 * Record.maxFragment + 7) byte
            let wire = c.Send large
            let data =
                wire |> Array.chunkBySize 4093
                     |> Array.collect (fun chunk ->
                         (s.Receive chunk).Events
                         |> List.collect (function ApplicationData bytes -> Array.toList bytes | _ -> [])
                         |> List.toArray)
            require (data = large) "fragmentation lost data"
            let corrupt = c.Send "changed"B
            let last = corrupt.Length - 1
            corrupt.[last] <- corrupt.[last] ^^^ 1uy
            let rejected = s.Receive corrupt
            require (rejected.Events = [LocalFatalAlert Alert.badRecordMac] && s.IsClosed) "accepted corrupt record")

    // RFC 8446 §4.1.3: both downgrade markers must abort before signature verification.
    let markerOffset = 5 + 4 + 2 + 24 // record header, handshake header, legacy_version, random prefix
    test "TLS 1.3 server marks a TLS 1.2 ServerHello" (fun () ->
        let c = client only12 p256 None
        let s = server both p256 protocols
        let hello = s.Receive(c.Start())
        require (Array.sub hello.Send markerOffset 8 = "DOWNGRD\001"B) "missing downgrade marker")
    for suffix in [ 0uy; 1uy ] do
        test (sprintf "TLS 1.3 client rejects DOWNGRD %d" suffix) (fun () ->
            let c = client both p256 None
            let s = server only12 p256 protocols
            let hello = s.Receive(c.Start())
            Array.blit "DOWNGRD"B 0 hello.Send markerOffset 7
            hello.Send.[markerOffset + 7] <- suffix
            let rejected = c.Receive hello.Send
            require (List.contains (LocalFatalAlert Alert.illegalParameter) rejected.Events) "did not reject downgrade")
    failures
