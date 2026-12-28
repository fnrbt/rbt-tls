module Fsssl.Program

/// Demo / test driver. The probe modes use loopback and explicit trust for interop/negotiation.sh.
///   (no args)            in-memory loopback smoke test (client <-> server)
///   client <host> <port> TLS client over TCP (interop: vs `openssl s_server`)
///   server <port>        TLS server over TCP   (interop: vs `openssl s_client`)

open System
open System.Net
open System.Net.Sockets
open System.Text
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open Fsssl
open Fsssl.Connection
open Fsssl.Stream

let private allSuites =
    [ Constants.CipherSuite.TLS_AES_128_GCM_SHA256
      Constants.CipherSuite.TLS_AES_256_GCM_SHA384
      Constants.CipherSuite.TLS_CHACHA20_POLY1305_SHA256 ]

let private clientSchemes =
    [ Constants.SignatureScheme.ecdsa_secp256r1_sha256
      Constants.SignatureScheme.rsa_pss_rsae_sha256
      Constants.SignatureScheme.rsa_pss_rsae_sha384
      Constants.SignatureScheme.ecdsa_secp384r1_sha384 ]

let private crypto = DefaultCrypto.provider

let private ecServerConfig suites der (key: ECDsa) =
    { Certificate = [ der ]
      SignatureScheme = Constants.SignatureScheme.ecdsa_secp256r1_sha256
      Sign = fun data -> key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
      CipherSuites = suites
      SupportedGroups = [ Constants.NamedGroup.secp256r1 ]
      SupportedSignatureSchemes = [ Constants.SignatureScheme.ecdsa_secp256r1_sha256 ]
      RequestClientCertificate = false
      VerifyClientCertificate = Policy.rejectAll
      Tickets = None
      MaxEarlyDataSize = 0
      AntiReplay = None }

/// Server config backed by a freshly minted self-signed P-256 certificate.
let private makeServerConfig suites =
    let key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
    let req = CertificateRequest("CN=fsssl.example", key, HashAlgorithmName.SHA256)
    use cert =
        req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddYears(1))
    ecServerConfig suites cert.RawData key

let private makeClientConfig () =
    { ServerName = Some "fsssl.example"
      CipherSuites = allSuites
      SupportedGroups = [ Constants.NamedGroup.secp256r1 ]
      SupportedSignatureSchemes = clientSchemes
      VerifyCertificate = Policy.acceptAny // demo only; use Policy.systemDefault host for real server authentication
      ClientCertificate = None
      KeyShareGroups = None
      Resume = None
      EarlyData = None }

let private str (b: byte[]) = Encoding.UTF8.GetString b

// =====================================================================
// In-memory loopback smoke test
// =====================================================================

let private pumpEvents label (r: IoResult) =
    r.Events
    |> List.iter (function
        | ApplicationData d -> printfn "    %s recv: %s" label ((str d).Replace("\r\n", " "))
        | PeerClosed -> printfn "    %s saw close_notify" label
        | PeerAlert(l, d) -> printfn "    %s peer alert level=%d desc=%d" label l d
        | LocalFatalAlert d -> printfn "    %s local fatal alert desc=%d" label d
        | HandshakeComplete
        | EarlyDataAccepted
        | EarlyDataRejected
        | SessionTicket _ -> ())

let private handshake (server: TlsConnection) (client: TlsConnection) =
    let ch = client.Start()
    let s1 = server.Receive ch
    let c1 = client.Receive s1.Send
    server.Receive c1.Send |> ignore
    client.IsHandshakeComplete
    && server.IsHandshakeComplete
    && client.NegotiatedCipherSuite = server.NegotiatedCipherSuite

let mutable private failures = 0

let private check name ok =
    printfn "  [%s] %s" (if ok then "PASS" else "FAIL") name
    if not ok then failures <- failures + 1

let private runLoopback () =
    printfn "== Per-suite handshakes =="
    for suite in allSuites do
        let server = TlsConnection.CreateServer(crypto, makeServerConfig [ suite ])
        let client = TlsConnection.CreateClient(crypto, makeClientConfig ())
        let ok = handshake server client
        check (sprintf "handshake negotiated 0x%04x" suite) (ok && client.NegotiatedCipherSuite = suite)

    printfn "== Full feature flow (app data, KeyUpdate, close) =="
    let server = TlsConnection.CreateServer(crypto, makeServerConfig allSuites)
    let client = TlsConnection.CreateClient(crypto, makeClientConfig ())
    check "handshake" (handshake server client)

    let req = Encoding.UTF8.GetBytes "GET / HTTP/1.1\r\nHost: fsssl.example\r\n\r\n"
    let sRecv = server.Receive(client.Send req)
    sRecv |> pumpEvents "server"
    check "client->server app data" (sRecv.Events |> List.exists (function ApplicationData d -> str d = str req | _ -> false))

    let resp = Encoding.UTF8.GetBytes "HTTP/1.1 200 OK body=hi"
    let cRecv = client.Receive(server.Send resp)
    cRecv |> pumpEvents "client"
    check "server->client app data" (cRecv.Events |> List.exists (function ApplicationData d -> str d = str resp | _ -> false))

    let serverKu = server.Receive(client.SendKeyUpdate true)
    client.Receive serverKu.Send |> ignore
    let afterKu = server.Receive(client.Send(Encoding.UTF8.GetBytes "after key update"))
    check "app data after KeyUpdate" (afterKu.Events |> List.exists (function ApplicationData d -> str d = "after key update" | _ -> false))

    let closeR = server.Receive(client.Close())
    check "close_notify delivered" (closeR.Events |> List.contains PeerClosed && server.IsClosed)

    printfn "== Tamper detection (bad_record_mac) =="
    let server2 = TlsConnection.CreateServer(crypto, makeServerConfig allSuites)
    let client2 = TlsConnection.CreateClient(crypto, makeClientConfig ())
    check "handshake" (handshake server2 client2)
    let good = client2.Send(Encoding.UTF8.GetBytes "tamper me")
    let tampered = Array.copy good
    tampered.[tampered.Length - 1] <- tampered.[tampered.Length - 1] ^^^ 0xFFuy
    let tr = server2.Receive tampered
    check
        "forged record rejected with bad_record_mac"
        (tr.Events |> List.exists (function LocalFatalAlert d -> d = Constants.Alert.badRecordMac | _ -> false))

    printfn "== PSK resumption + 0-RTT (in-memory) =="
    let store = InMemoryTicketStore() :> ITicketStore
    let srvCfg = { makeServerConfig allSuites with Tickets = Some store; MaxEarlyDataSize = 16384 }
    // initial full handshake; capture the issued ticket on the client
    let c1 = TlsConnection.CreateClient(crypto, makeClientConfig ())
    let s1srv = TlsConnection.CreateServer(crypto, srvCfg)
    let h1 = c1.Start()
    let a = s1srv.Receive h1
    let b = c1.Receive a.Send
    let cc = s1srv.Receive b.Send // server sends NewSessionTicket here
    c1.Receive cc.Send |> ignore // client stores the ticket
    let session = c1.Sessions |> List.tryHead
    check "client obtained a resumable session" session.IsSome

    // resume (1-RTT PSK)
    let c2 = TlsConnection.CreateClient(crypto, { makeClientConfig () with Resume = session })
    let s2 = TlsConnection.CreateServer(crypto, srvCfg)
    let r1 = s2.Receive(c2.Start())
    let r2 = c2.Receive r1.Send
    s2.Receive r2.Send |> ignore
    check "resumed handshake completed" (c2.IsHandshakeComplete && s2.IsHandshakeComplete)
    check "both sides used the PSK" (c2.Resumed && s2.Resumed)

    // resume with 0-RTT early data
    let early = Encoding.UTF8.GetBytes "early-data-payload"
    let c3 = TlsConnection.CreateClient(crypto, { makeClientConfig () with Resume = session; EarlyData = Some early })
    let s3 = TlsConnection.CreateServer(crypto, srvCfg)
    let e1 = s3.Receive(c3.Start()) // ClientHello + 0-RTT data in one flight
    check "server accepted + decrypted 0-RTT early data"
        (e1.Events |> List.exists (function ApplicationData d -> str d = str early | _ -> false))
    let e2 = c3.Receive e1.Send
    s3.Receive e2.Send |> ignore
    check "0-RTT handshake completed" (c3.IsHandshakeComplete && s3.IsHandshakeComplete && c3.EarlyDataWasAccepted)

    printfn "== HelloRetryRequest =="
    // Client advertises secp384r1 + secp256r1 but only sends a secp384r1 share;
    // a P-256-only server must HelloRetryRequest for secp256r1.
    let hrrClientCfg =
        { makeClientConfig () with
            SupportedGroups = [ Constants.NamedGroup.secp384r1; Constants.NamedGroup.secp256r1 ]
            KeyShareGroups = Some [ Constants.NamedGroup.secp384r1 ] }
    let hrrServerCfg = { makeServerConfig allSuites with SupportedGroups = [ Constants.NamedGroup.secp256r1 ] }
    let chr = TlsConnection.CreateClient(crypto, hrrClientCfg)
    let shr = TlsConnection.CreateServer(crypto, hrrServerCfg)
    let m1 = shr.Receive(chr.Start()) // -> HelloRetryRequest
    let m2 = chr.Receive m1.Send // -> ClientHello2 (secp256r1 share)
    let m3 = shr.Receive m2.Send // -> ServerHello .. Finished
    let m4 = chr.Receive m3.Send // -> client Finished
    shr.Receive m4.Send |> ignore
    check "HelloRetryRequest then full handshake" (chr.IsHandshakeComplete && shr.IsHandshakeComplete)

    // HRR while resuming: the PSK must survive with a re-bound binder. First
    // warm up a session against the P-256-only server.
    let cWarm = TlsConnection.CreateClient(crypto, makeClientConfig ())
    let sWarm = TlsConnection.CreateServer(crypto, { hrrServerCfg with Tickets = Some store })
    let w1 = sWarm.Receive(cWarm.Start())
    let w2 = cWarm.Receive w1.Send
    let w3 = sWarm.Receive w2.Send
    cWarm.Receive w3.Send |> ignore
    let warmSession = cWarm.Sessions |> List.tryHead
    let cpr = TlsConnection.CreateClient(crypto, { hrrClientCfg with Resume = warmSession })
    let spr = TlsConnection.CreateServer(crypto, { hrrServerCfg with Tickets = Some store })
    let p1 = spr.Receive(cpr.Start()) // -> HelloRetryRequest
    let p2 = cpr.Receive p1.Send // -> ClientHello2 with re-bound PSK
    let p3 = spr.Receive p2.Send // -> ServerHello (accepts PSK) .. Finished
    let p4 = cpr.Receive p3.Send
    spr.Receive p4.Send |> ignore
    check "HelloRetryRequest + PSK resumption" (cpr.IsHandshakeComplete && spr.IsHandshakeComplete && cpr.Resumed && spr.Resumed)

    printfn "== 0-RTT anti-replay (RFC 8446 §8.2) =="
    let cache = InMemoryAntiReplayCache 60_000L :> IAntiReplayCache
    let arCfg = { srvCfg with AntiReplay = Some cache }
    let hasEarly (r: IoResult) = r.Events |> List.exists (function ApplicationData d -> str d = str early | _ -> false)
    // capture a genuine 0-RTT first flight (ClientHello + early data)
    let cAr = TlsConnection.CreateClient(crypto, { makeClientConfig () with Resume = session; EarlyData = Some early })
    let flight = cAr.Start()
    // first delivery: accepted by a server sharing the anti-replay cache
    let firstSrv = TlsConnection.CreateServer(crypto, arCfg)
    let first = firstSrv.Receive flight
    check "first 0-RTT flight accepted" (hasEarly first && List.contains EarlyDataAccepted first.Events)
    // replay the identical bytes to another connection sharing the cache
    let replaySrv = TlsConnection.CreateServer(crypto, arCfg)
    let replay = replaySrv.Receive flight
    check "replayed 0-RTT flight rejected (early data not delivered)"
        (not (hasEarly replay) && List.contains EarlyDataRejected replay.Events)

    printfn "== Security regressions =="
    failures <- failures + WireRegression.run() + ProtocolRegression.run() + BoundaryRegression.run()
    failures <- failures + NegotiationRegression.run() + SniRegression.run() + X509Regression.run()

    printfn "\nRESULT: %s (%d failure(s))" (if failures = 0 then "OK" else "FAILED") failures
    if failures = 0 then 0 else 1

// =====================================================================
// TCP interop modes
// =====================================================================

/// Load an EC P-256 credential (cert + key PEM) for client authentication.
let private loadEcCredential (certPem: string) (keyPem: string) : Credential =
    let cert = X509Certificate2.CreateFromPemFile(certPem, keyPem)
    let der = cert.Export(X509ContentType.Cert)
    let ec = cert.GetECDsaPrivateKey()
    { Chain = [ der ]
      SignatureScheme = Constants.SignatureScheme.ecdsa_secp256r1_sha256
      Sign = fun data -> ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence) }

let private runClient (host: string) (port: int) (cred: Credential option) =
    use tcp = new TcpClient(host, port)
    use net = tcp.GetStream()
    let conn = TlsConnection.CreateClient(crypto, { makeClientConfig () with ClientCertificate = cred })
    use tls = new TlsStream(conn, net, true)
    tls.DoHandshake()
    eprintfn "[client] handshake complete, suite=0x%04x" conn.NegotiatedCipherSuite
    let request = Encoding.ASCII.GetBytes "GET / HTTP/1.0\r\n\r\n"
    tls.Write(request, 0, request.Length)
    let buf = Array.zeroCreate 8192
    let sb = StringBuilder()
    let mutable n = tls.Read(buf, 0, buf.Length)
    while n > 0 do
        sb.Append(Encoding.ASCII.GetString(buf, 0, n)) |> ignore
        n <- tls.Read(buf, 0, buf.Length)
    let body = sb.ToString()
    eprintfn "[client] received %d bytes from server" body.Length
    printfn "%s" (body.Substring(0, min 200 body.Length))
    0

/// modes: "plain" | "require" (client-auth) | "tickets" (resumption) | "earlydata" (0-RTT)
/// Client that advertises secp384r1+secp256r1 but only shares secp384r1, so a
/// P-256-only server is forced to send a HelloRetryRequest.
let private runClientHrr (host: string) (port: int) =
    use tcp = new TcpClient(host, port)
    use net = tcp.GetStream()
    let cfg =
        { makeClientConfig () with
            SupportedGroups = [ Constants.NamedGroup.secp384r1; Constants.NamedGroup.secp256r1 ]
            KeyShareGroups = Some [ Constants.NamedGroup.secp384r1 ] }
    let conn = TlsConnection.CreateClient(crypto, cfg)
    use tls = new TlsStream(conn, net, true)
    tls.DoHandshake()
    eprintfn "[client-hrr] handshake complete after retry, suite=0x%04x" conn.NegotiatedCipherSuite
    let request = Encoding.ASCII.GetBytes "GET / HTTP/1.0\r\n\r\n"
    tls.Write(request, 0, request.Length)
    let buf = Array.zeroCreate 8192
    let mutable n = tls.Read(buf, 0, buf.Length)
    let sb = StringBuilder()
    while n > 0 do
        sb.Append(Encoding.ASCII.GetString(buf, 0, n)) |> ignore
        n <- tls.Read(buf, 0, buf.Length)
    printfn "%s" (sb.ToString().Substring(0, min 120 sb.Length))
    0

let private runServer (port: int) (mode: string) (count: int) =
    let store = InMemoryTicketStore() :> ITicketStore
    let cfg =
        match mode with
        | "require" ->
            { makeServerConfig allSuites with
                RequestClientCertificate = true
                VerifyClientCertificate = Policy.acceptAny }
        | "tickets" -> { makeServerConfig allSuites with Tickets = Some store }
        | "earlydata" ->
            { makeServerConfig allSuites with
                Tickets = Some store
                MaxEarlyDataSize = 16384
                AntiReplay = Some(InMemoryAntiReplayCache 60_000L :> IAntiReplayCache) }
        | _ -> makeServerConfig allSuites
    let listener = new TcpListener(IPAddress.Loopback, port)
    listener.Start()
    eprintfn "[server] listening on 127.0.0.1:%d (mode=%s, connections=%d)" port mode count
    for i in 1..count do
        use tcp = listener.AcceptTcpClient()
        use net = tcp.GetStream()
        let conn = TlsConnection.CreateServer(crypto, cfg)
        use tls = new TlsStream(conn, net, false)
        tls.DoHandshake()
        eprintfn "[server] conn %d handshake complete, suite=0x%04x resumed=%b" i conn.NegotiatedCipherSuite conn.Resumed
        let buf = Array.zeroCreate 4096
        let n = tls.Read(buf, 0, buf.Length)
        eprintfn "[server] conn %d received %d bytes: %s" i n ((Encoding.ASCII.GetString(buf, 0, max 0 n)).Replace("\n", " "))
        let resp = Encoding.ASCII.GetBytes "hello from fsssl server\n"
        tls.Write(resp, 0, resp.Length)
        tls.Shutdown()
    listener.Stop()
    0

/// Two connections to the same server: obtain a ticket, then resume (optionally
/// with 0-RTT). Used to interop-test resumption against `openssl s_server`.
let private runClientResume (host: string) (port: int) (useEarly: bool) =
    let connect (cfg: ClientConfig) =
        let tcp = new TcpClient(host, port)
        let conn = TlsConnection.CreateClient(crypto, cfg)
        let tls = new TlsStream(conn, tcp.GetStream(), true)
        tls.DoHandshake()
        let req = Encoding.ASCII.GetBytes "GET / HTTP/1.0\r\n\r\n"
        tls.Write(req, 0, req.Length)
        if useEarly then
            // The early-data interop peer uses s_server's interactive mode;
            // -www cannot be combined with -early_data. Its relay acknowledges
            // each request after session tickets have been sent.
            let response = StringBuilder()
            let mutable finished = false
            while not finished do
                let b = tls.ReadByte()
                if b < 0 then failwith "early-data interop peer closed before acknowledgement"
                elif b = int '\n' then finished <- true
                else response.Append(char b) |> ignore
            if response.ToString() <> "fsssl-interop-response" then
                failwith "unexpected early-data interop acknowledgement"
            tls.Shutdown()
        else
            let buf = Array.zeroCreate 8192
            let mutable n = tls.Read(buf, 0, buf.Length)
            while n > 0 do
                n <- tls.Read(buf, 0, buf.Length) // drain (also processes NewSessionTickets)
        let sessions = conn.Sessions
        tls.Dispose()
        tcp.Dispose()
        conn, sessions

    let conn1, sessions = connect (makeClientConfig ())
    eprintfn "[client] conn 1 complete, tickets obtained=%d" (List.length sessions)
    match List.tryHead sessions with
    | None -> eprintfn "[client] no ticket received; cannot resume"; 1
    | Some session ->
        let cfg2 =
            { makeClientConfig () with
                Resume = Some session
                EarlyData = if useEarly then Some(Encoding.ASCII.GetBytes "fsssl-0rtt-payload") else None }
        let conn2, _ = connect cfg2
        eprintfn "[client] conn 2 resumed=%b earlyAccepted=%b (offered 0-RTT=%b, ticket max_early=%d)"
            conn2.Resumed conn2.EarlyDataWasAccepted useEarly session.MaxEarlyDataSize
        if conn2.Resumed && (not useEarly || conn2.EarlyDataWasAccepted) then 0 else 1

let private probeProtocols = [ "http/1.1" ]

let private reportProbe (conn: TlsConnection) =
    if conn.NegotiatedApplicationProtocol <> Some "http/1.1" then failwith "ALPN negotiation failed"
    printfn "version=%04x suite=%04x alpn=http/1.1 resumed=%b" conn.NegotiatedVersion conn.NegotiatedCipherSuite conn.Resumed

let private probeClient (port: int) (anchor: string) reconnect =
    use root = X509CertificateLoader.LoadCertificateFromFile anchor
    let connect session =
        let cfg =
            { AsyncStream.clientConfig "localhost" with
                VerifyCertificate = Policy.server "localhost" [ root.RawData ]
                Resume = session }
        use tcp = new TcpClient()
        tcp.Connect(IPAddress.Loopback, port)
        use net = tcp.GetStream()
        let conn = TlsConnection.CreateClient(crypto, cfg, applicationProtocols = probeProtocols)
        use tls = new TlsStream(conn, net, true)
        tls.DoHandshake()
        reportProbe conn
        if conn.Resumed <> Option.isSome session then failwith "unexpected PSK status"
        let request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"B
        tls.Write(request, 0, request.Length)
        use reader = new IO.StreamReader(tls, Encoding.ASCII)
        match reader.ReadLine() with
        | line when not (isNull line) && (line.StartsWith("HTTP/1.0 200 ") || line.StartsWith("HTTP/1.1 200 ")) -> ()
        | line -> failwithf "unexpected OpenSSL response: %s" line
        while reader.ReadLine() <> null do ()
        conn.Sessions
    let sessions = connect None
    if reconnect then connect (Some(List.head sessions)) |> ignore
    0

let private probeServer (certPem: string) (keyPem: string) =
    use cert = X509Certificate2.CreateFromPemFile(certPem, keyPem)
    use key = cert.GetECDsaPrivateKey()
    let cfg =
        { ecServerConfig (allSuites @ Constants.tls12CipherSuites) cert.RawData key with
            SupportedGroups = (AsyncStream.clientConfig "localhost").SupportedGroups }
    use listener = new TcpListener(IPAddress.Loopback, 0)
    listener.Start()
    printfn "port=%d" (listener.LocalEndpoint :?> IPEndPoint).Port
    use tcp = listener.AcceptTcpClient()
    use net = tcp.GetStream()
    let conn = TlsConnection.CreateServer(crypto, cfg, applicationProtocols = probeProtocols)
    use tls = new TlsStream(conn, net, false)
    tls.DoHandshake()
    reportProbe conn
    let request = "ping\n"B
    let buf = Array.zeroCreate request.Length
    tls.ReadExactly(buf, 0, buf.Length)
    if buf <> request then failwith "wrong probe request"
    let response = "pong\n"B
    tls.Write(response, 0, response.Length)
    0

/// Serve `connections` handshakes, choosing <dir>/<host>.pem by requested name.
let private probeServerSni (dir: string) (connections: int) =
    let select (host: string option) =
        host
        |> Option.filter (fun name -> name |> Seq.forall (fun c -> Char.IsAsciiLetterOrDigit c || c = '.'))
        |> Option.map (fun name -> IO.Path.Combine(dir, name))
        |> Option.filter (fun path -> IO.File.Exists(path + ".pem"))
        |> Option.map (fun path ->
            ServerCredential.ofCertificate (X509Certificate2.CreateFromPemFile(path + ".pem", path + ".key")) [])
    let context = TlsPipeline.TlsServerContext([], select)
    use listener = new TcpListener(IPAddress.Loopback, 0)
    listener.Start()
    printfn "port=%d" (listener.LocalEndpoint :?> IPEndPoint).Port
    for _ in 1..connections do
        use socket = listener.AcceptSocket()
        try
            use tls = context.AcceptAsync(socket, ReadOnlyMemory.Empty, Threading.CancellationToken.None).GetAwaiter().GetResult()
            tls.WritePlaintextAsync(ReadOnlyMemory("pong\n"B), Threading.CancellationToken.None).AsTask().GetAwaiter().GetResult()
            tls.CloseAsync(Threading.CancellationToken.None).AsTask().GetAwaiter().GetResult()
        with :? Security.Authentication.AuthenticationException as ex -> printfn "refused: %s" ex.Message
    0

[<EntryPoint>]
let main argv =
    match argv with
    | [| "probe-server-sni"; dir; n |] -> probeServerSni dir (int n)
    | [| "probe-client"; port; anchor |] -> probeClient (int port) anchor false
    | [| "probe-client"; port; anchor; "reconnect" |] -> probeClient (int port) anchor true
    | [| "probe-server"; certPem; keyPem |] -> probeServer certPem keyPem
    | [| "probe-groups" |] ->
        printfn "%s" (if DefaultCrypto.x25519Supported then "X25519" else "P-256")
        0
    | [| "client"; host; port |] -> runClient host (int port) None
    | [| "client"; host; port; certPem; keyPem |] -> runClient host (int port) (Some(loadEcCredential certPem keyPem))
    | [| "clienthrr"; host; port |] -> runClientHrr host (int port)
    | [| "resume"; host; port |] -> runClientResume host (int port) false
    | [| "resume"; host; port; "early" |] -> runClientResume host (int port) true
    | [| "server"; port |] -> runServer (int port) "plain" 1
    | [| "server"; port; mode |] -> runServer (int port) mode 1
    | [| "server"; port; mode; n |] -> runServer (int port) mode (int n)
    | _ -> runLoopback ()
