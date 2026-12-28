module Fsssl.SniRegression

open System
open System.Net
open System.Net.Sockets
open System.Security.Authentication
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open System.Threading
open Fsssl.Connection
open Fsssl.Constants
open Fsssl.TlsPipeline

let private require condition reason = if not condition then failwith reason

let private now = DateTimeOffset.UtcNow

let private ca (name: string) =
    let key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
    let req = CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256)
    req.CertificateExtensions.Add(X509BasicConstraintsExtension(true, false, 0, true))
    req

let private leafRequest (host: string) (make: string -> CertificateRequest) =
    let req = make ("CN=" + host)
    let san = SubjectAlternativeNameBuilder()
    san.AddDnsName host
    req.CertificateExtensions.Add(san.Build())
    req

let run () =
    let mutable failures = 0
    let test name f =
        try
            f ()
            printfn "  [PASS] SNI %s" name
        with ex ->
            failures <- failures + 1
            eprintfn "  [FAIL] SNI %s: %s" name ex.Message

    use root = (ca "Root").CreateSelfSigned(now.AddDays -1., now.AddDays 2.)
    use intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
    use intermediate =
        let req = CertificateRequest("CN=Intermediate", intermediateKey, HashAlgorithmName.SHA256)
        req.CertificateExtensions.Add(X509BasicConstraintsExtension(true, false, 0, true))
        use signed = req.Create(root, now.AddDays -1., now.AddDays 1.5, [| 1uy |])
        signed.CopyWithPrivateKey intermediateKey
    let mutable serial = 1uy
    let issue (req: CertificateRequest) =
        serial <- serial + 1uy
        req.Create(intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa intermediateKey, now.AddDays -1., now.AddDays 1., [| serial |])
    let ecLeaf curve hash host =
        use key = ECDsa.Create(curve: ECCurve)
        use signed = issue (leafRequest host (fun name -> CertificateRequest(name, key, hash)))
        signed.CopyWithPrivateKey key
    let rsaLeaf host =
        use key = RSA.Create 2048
        use signed = issue (leafRequest host (fun name -> CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)))
        signed.CopyWithPrivateKey key
    let p256, p384, p521 = ECCurve.NamedCurves.nistP256, ECCurve.NamedCurves.nistP384, ECCurve.NamedCurves.nistP521
    use a = ecLeaf p256 HashAlgorithmName.SHA256 "a.test"
    use renewed = ecLeaf p256 HashAlgorithmName.SHA256 "a.test"
    use b = rsaLeaf "b.test"
    use c = ecLeaf p384 HashAlgorithmName.SHA384 "c.test"
    use d = ecLeaf p521 HashAlgorithmName.SHA512 "d.test"
    let credential cert = ServerCredential.ofCertificate cert [ intermediate; root ]
    let table = Collections.Concurrent.ConcurrentDictionary<string, Credential>()
    for host, cert in [ "a.test", a; "b.test", b; "c.test", c; "d.test", d ] do table.[host] <- credential cert
    let select = function
        | Some host -> (match table.TryGetValue host with | true, found -> Some found | _ -> None)
        | None -> Some table.["a.test"]
    let context = TlsServerContext([ "imap" ], select)

    let withPair f =
        use listener = new TcpListener(IPAddress.Loopback, 0)
        listener.Start()
        use client = new Socket(SocketType.Stream, ProtocolType.Tcp)
        client.Connect(listener.LocalEndpoint)
        use server = listener.AcceptSocket()
        use cts = new CancellationTokenSource(TimeSpan.FromSeconds 15.)
        f client server cts.Token

    // The client trusts only the root, so passing also proves the chain was sent.
    let clientConfig sni host suites groups =
        { AsyncStream.clientConfig host with
            ServerName = sni
            CipherSuites = suites
            KeyShareGroups = groups
            VerifyCertificate = Policy.server host [ root.RawData ] }
    let suites13 = [ CipherSuite.TLS_AES_128_GCM_SHA256 ]
    let handshake sni host suites groups =
        withPair (fun client server ct ->
            let accepting = context.AcceptAsync(server, ReadOnlyMemory.Empty, ct)
            let conn = TlsConnection.CreateClient(BclCrypto.provider, clientConfig sni host suites groups, applicationProtocols = [ "imap" ])
            use tls = (authenticateSocketAsync conn client ReadOnlyMemory.Empty ct).GetAwaiter().GetResult()
            use peer = accepting.GetAwaiter().GetResult()
            require (peer.NegotiatedApplicationProtocol = Some "imap") "wrong ALPN"
            peer.WritePlaintextAsync(ReadOnlyMemory("* OK"B), ct).AsTask().GetAwaiter().GetResult()
            let got = Buffers.ArrayBufferWriter<byte>()
            let count = tls.FillPlaintextAsync(got, ct).AsTask().GetAwaiter().GetResult()
            require (count = 4 && got.WrittenSpan.SequenceEqual(ReadOnlySpan("* OK"B))) "data mismatch")

    for version, suites in [ "1.3", suites13; "1.2", tls12CipherSuites ] do
        for host in [ "a.test"; "b.test"; "c.test"; "d.test" ] do
            test $"{host} over TLS {version}" (fun () -> handshake (Some host) host suites None)
        test $"ignores host case over TLS {version}" (fun () -> handshake (Some "B.Test") "b.test" suites None)
        test $"without a host name over TLS {version}" (fun () -> handshake None "a.test" suites None)

    test "kept across HelloRetryRequest" (fun () ->
        // No key share offered, so the server must ask for one.
        handshake (Some "b.test") "b.test" suites13 (Some []))

    test "unknown host is refused" (fun () ->
        withPair (fun client server ct ->
            let accepting = context.AcceptAsync(server, ReadOnlyMemory.Empty, ct)
            let conn = TlsConnection.CreateClient(BclCrypto.provider, clientConfig (Some "x.test") "x.test" suites13 None)
            let refused =
                try
                    authenticateSocketAsync conn client ReadOnlyMemory.Empty ct |> fun t -> t.GetAwaiter().GetResult() |> ignore
                    false
                with :? AuthenticationException as ex -> ex.Message.Contains "112"
            require refused "client did not see unrecognized_name"
            let failed = try accepting.GetAwaiter().GetResult() |> ignore; false with :? AuthenticationException -> true
            require failed "server accepted an unknown host"
            require server.Connected "server socket was taken from its owner"))

    test "selected once, before resumption" (fun () ->
        let store = InMemoryTicketStore() :> ITicketStore
        let mutable calls = 0
        let mutable served = true
        let serverConfig: ServerConfig =
            { Certificate = []; SignatureScheme = 0; Sign = id; CipherSuites = suites13
              SupportedGroups = [ NamedGroup.secp256r1 ]; SupportedSignatureSchemes = []
              RequestClientCertificate = false; VerifyClientCertificate = Policy.rejectAll
              Tickets = Some store; MaxEarlyDataSize = 0; AntiReplay = None }
        let connect groups session =
            calls <- 0
            let server =
                TlsConnection.CreateServer(BclCrypto.provider, serverConfig, fun host ->
                    calls <- calls + 1
                    if served then select host else None)
            let client =
                TlsConnection.CreateClient(BclCrypto.provider, { clientConfig (Some "a.test") "a.test" suites13 groups with Resume = session })
            let mutable flight = client.Start()
            for _ in 1..4 do
                if flight.Length > 0 then
                    let reply = server.Receive flight
                    flight <- if reply.Send.Length = 0 then [||] else (client.Receive reply.Send).Send
            require (calls = 1) $"selected {calls} times"
            client, server
        let first, _ = connect (Some []) None
        require first.IsHandshakeComplete "full handshake with retry failed"
        let ticket = List.head first.Sessions
        let resumed, _ = connect None (Some ticket)
        require (resumed.IsHandshakeComplete && resumed.Resumed) "did not resume"
        served <- false
        let refused, server = connect None (Some ticket)
        require (not refused.IsHandshakeComplete && server.IsClosed) "resumed a host no longer served")

    test "renewal applies to the next connection" (fun () ->
        let presented () =
            let mutable seen = [||]
            let cfg = { clientConfig (Some "a.test") "a.test" suites13 None with VerifyCertificate = fun chain -> seen <- chain.Head; true }
            withPair (fun client server ct ->
                let accepting = context.AcceptAsync(server, ReadOnlyMemory.Empty, ct)
                use _tls = (authenticateSocketAsync (TlsConnection.CreateClient(BclCrypto.provider, cfg)) client ReadOnlyMemory.Empty ct).GetAwaiter().GetResult()
                use _peer = accepting.GetAwaiter().GetResult()
                ())
            seen
        require (presented () = a.RawData) "wrong first certificate"
        table.["a.test"] <- credential renewed
        require (presented () = renewed.RawData) "renewed certificate not used")

    test "credential leaves out the root" (fun () ->
        require ((credential a).Chain = [ a.RawData; intermediate.RawData ]) "wrong chain")
    test "certificate without a key is rejected" (fun () ->
        use bare = X509CertificateLoader.LoadCertificate a.RawData
        let rejected = try ServerCredential.ofCertificate bare [] |> ignore; false with :? ArgumentException -> true
        require rejected "accepted a certificate without a key")
    failures
