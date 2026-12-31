namespace Fsssl

module ProtocolRegression =
    open System
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates
    open Connection
    open Constants
    open Crypto
    open Extensions
    open Messages
    open Record
    open RecordProtection
    open KeySchedule

    let private suite = CipherSuite.TLS_AES_128_GCM_SHA256
    let private otherSuite = CipherSuite.TLS_AES_256_GCM_SHA384
    let private group = NamedGroup.secp256r1
    let private otherGroup = NamedGroup.secp384r1
    let private scheme = SignatureScheme.ecdsa_secp256r1_sha256
    let private crypto = BclCrypto.provider

    type private MutableStore() =
        let mutable ticket: StoredTicket option = None
        member _.Ticket with get() = ticket and set v = ticket <- v
        interface ITicketStore with
            member _.Issue(_, t) =
                ticket <- Some t
                [| 1uy; 2uy; 3uy |]
            member _.TryGet id = if id = [| 1uy; 2uy; 3uy |] then ticket else None

    let private clientConfig () : ClientConfig =
        { ServerName = None
          CipherSuites = [ suite; otherSuite ]
          SupportedGroups = [ group; otherGroup ]
          SupportedSignatureSchemes = [ scheme ]
          VerifyCertificate = fun _ -> true
          ClientCertificate = None
          KeyShareGroups = Some [ group ]
          Resume = None
          EarlyData = None }

    let private firstRecord (bytes: byte[]) =
        let len = 5 + (int bytes.[3] <<< 8) + int bytes.[4]
        Array.sub bytes 0 len

    let private fragment (record: byte[]) = Array.sub record 5 (record.Length - 5)
    let private body (raw: byte[]) = Array.sub raw 4 (raw.Length - 4)
    let private fatal desc (r: IoResult) = List.contains (LocalFatalAlert desc) r.Events
    let private dataCount (r: IoResult) =
        r.Events |> List.sumBy (function ApplicationData b -> b.Length | _ -> 0)

    let private finish (server: TlsConnection) (client: TlsConnection) =
        let a = server.Receive(client.Start())
        let b = client.Receive a.Send
        let c = server.Receive b.Send
        client.Receive c.Send |> ignore
        client.IsHandshakeComplete && server.IsHandshakeComplete

    let private replaceServerHello (flight: byte[]) transform =
        let record = firstRecord flight
        let sh = parseServerHello (fragment record |> body)
        let changed = transform sh |> serializeServerHello |> frameHandshake HandshakeType.serverHello
        encodePlaintext ContentType.handshake changed

    let run () =
        let mutable failures = 0
        let check name condition =
            printfn "  [%s] protocol: %s" (if condition then "PASS" else "FAIL") name
            if not condition then failures <- failures + 1
        use key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        let req = System.Security.Cryptography.X509Certificates.CertificateRequest("CN=protocol-regression", key, HashAlgorithmName.SHA256)
        use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddDays(1.0))
        let store = MutableStore()
        let cfg : ServerConfig =
            { Certificate = [ cert.Export(X509ContentType.Cert) ]
              SignatureScheme = scheme
              Sign = fun data -> key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
              CipherSuites = [ suite; otherSuite ]
              SupportedGroups = [ group ]
              SupportedSignatureSchemes = [ scheme ]
              RequestClientCertificate = false
              VerifyClientCertificate = fun _ -> true
              Tickets = Some(store :> ITicketStore)
              MaxEarlyDataSize = 300000
              AntiReplay = None }
        let initialClient = TlsConnection.CreateClient(crypto, clientConfig ())
        let initialServer = TlsConnection.CreateServer(crypto, cfg)
        let initialOk = finish initialServer initialClient
        check "ticket issuance handshake" (initialOk && initialClient.Sessions.Length > 0 && store.Ticket.IsSome)
        if initialClient.Sessions.Length > 0 && store.Ticket.IsSome then
            let session = initialClient.Sessions.Head
            let stored = store.Ticket.Value
            let resuming early = { clientConfig () with Resume = Some session; EarlyData = early }

            // A genuine server share is retained, but the server asserts a PSK
            // that this rejecting-certificate client never offered.
            let rejectClient = TlsConnection.CreateClient(crypto, { clientConfig () with VerifyCertificate = fun _ -> false })
            let peer = TlsConnection.CreateServer(crypto, cfg)
            let flight = peer.Receive(rejectClient.Start())
            let forged = replaceServerHello flight.Send (fun sh -> { sh with Extensions = sh.Extensions @ [ preSharedKeyServerHello 0 ] })
            let result = rejectClient.Receive forged
            check "unsolicited PSK cannot bypass rejecting certificate policy" (fatal Alert.illegalParameter result && not rejectClient.Resumed && not rejectClient.IsHandshakeComplete)

            for name, ext in [ "out-of-range PSK identity", preSharedKeyServerHello 1
                               "malformed PSK identity", { ExtType = ExtensionType.preSharedKey; Data = [| 0uy; 0uy; 0uy |] } ] do
                let c = TlsConnection.CreateClient(crypto, resuming None)
                let s = TlsConnection.CreateServer(crypto, cfg)
                let f = s.Receive(c.Start())
                let changed = replaceServerHello f.Send (fun sh ->
                    { sh with Extensions = (sh.Extensions |> List.filter (fun e -> e.ExtType <> ExtensionType.preSharedKey)) @ [ ext ] })
                check name (fatal Alert.illegalParameter (c.Receive changed) && not c.Resumed)

            let badHashClient = TlsConnection.CreateClient(crypto, resuming None)
            let badHashServer = TlsConnection.CreateServer(crypto, cfg)
            let badHashFlight = badHashServer.Receive(badHashClient.Start())

            // Use a deterministic key exchange so the test peer can construct
            // an authenticated but inconsistent EncryptedExtensions record.
            let shared = Array.create 32 0x5auy
            let testCrypto =
                { crypto with
                    Kex = fun _ ->
                        { GenerateKeyPair = fun () -> [| 1uy |], [| 2uy |]
                          DeriveSharedSecret = fun _ _ -> shared } }
            let forgedEarlyExtension resume early extension =
                let config = { clientConfig () with Resume = resume; EarlyData = early }
                let c = TlsConnection.CreateClient(testCrypto, config)
                let s = TlsConnection.CreateServer(testCrypto, cfg)
                let ch = c.Start() |> firstRecord |> fragment
                let serverFlight = s.Receive(encodePlaintext ContentType.handshake ch)
                let sh = firstRecord serverFlight.Send |> fragment
                c.Receive(encodePlaintext ContentType.handshake sh) |> ignore
                let h = hashFor testCrypto suite
                let aead = testCrypto.Aead suite
                let psk = resume |> Option.map (fun session -> session.Psk)
                let hs = handshakeSecret h (earlySecret h psk) shared
                let traffic = deriveSecret h hs "s hs traffic" (h.Hash(Array.append ch sh))
                let k, iv = trafficKeyIv h aead traffic
                let message = serializeEncryptedExtensions [ extension ] |> frameHandshake HandshakeType.encryptedExtensions
                c.Receive(protect (create aead k iv) ContentType.handshake message)
            check "unsolicited early acceptance is rejected"
                (fatal Alert.illegalParameter (forgedEarlyExtension None None (earlyDataIndication ())))
            check "early acceptance requires an early offer"
                (fatal Alert.illegalParameter (forgedEarlyExtension (Some session) None (earlyDataIndication ())))
            check "early acceptance extension must be empty"
                (fatal Alert.illegalParameter (forgedEarlyExtension (Some session) (Some [| 1uy |]) { ExtType = ExtensionType.earlyData; Data = [| 1uy |] }))
            let badHash = replaceServerHello badHashFlight.Send (fun sh -> { sh with CipherSuite = otherSuite })
            check "selected PSK hash must match suite" (fatal Alert.illegalParameter (badHashClient.Receive badHash))

            let closeClient = TlsConnection.CreateClient(crypto, clientConfig ())
            let closeServer = TlsConnection.CreateServer(crypto, cfg)
            let closeFlight = closeServer.Receive(closeClient.Start())
            closeClient.Receive(firstRecord closeFlight.Send) |> ignore
            let plainClose = encodePlaintext ContentType.alert [| byte AlertLevel.warning; byte Alert.closeNotify |]
            let closeResult = closeClient.Receive plainClose
            check "plaintext close_notify after keys is fatal" (fatal Alert.unexpectedMessage closeResult && not (List.contains PeerClosed closeResult.Events))

            let stale = { session with ObtainedAtUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 7200001L; LifetimeSeconds = 7200u }
            let staleClient = TlsConnection.CreateClient(crypto, { clientConfig () with Resume = Some stale })
            let staleServer = TlsConnection.CreateServer(crypto, cfg)
            check "expired client ticket is not offered" (finish staleServer staleClient && not staleClient.Resumed && not staleServer.Resumed)
            store.Ticket <- Some { stored with IssuedAtUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 7200001L; LifetimeSeconds = 7200u }
            let expiredClient = TlsConnection.CreateClient(crypto, resuming None)
            let expiredServer = TlsConnection.CreateServer(crypto, cfg)
            check "expired external-store ticket falls back" (finish expiredServer expiredClient && not expiredClient.Resumed && not expiredServer.Resumed)
            store.Ticket <- Some stored
            let disabledClient = TlsConnection.CreateClient(crypto, resuming None)
            let disabledServer = TlsConnection.CreateServer(crypto, { cfg with CipherSuites = [ otherSuite ] })
            check "disabled ticket cipher falls back to enabled suite" (finish disabledServer disabledClient && not disabledServer.Resumed && disabledServer.NegotiatedCipherSuite = otherSuite)

            let badEarly s bytes =
                try
                    let c = TlsConnection.CreateClient(crypto, { clientConfig () with Resume = Some s; EarlyData = Some bytes })
                    c.Start() |> ignore
                    false
                with :? ArgumentException -> true
            check "client refuses early data above ticket limit" (badEarly { session with MaxEarlyDataSize = 2 } [| 1uy; 2uy; 3uy |])
            check "client refuses ticket without early allowance" (badEarly { session with MaxEarlyDataSize = 0 } [| 1uy |])
            check "client refuses early data with expired ticket" (badEarly stale [| 1uy |])

            store.Ticket <- Some { stored with MaxEarlyDataSize = 0 }
            let noAllowanceClient = TlsConnection.CreateClient(crypto, resuming (Some [| 1uy |]))
            let noAllowanceServer = TlsConnection.CreateServer(crypto, cfg)
            let noAllowance = noAllowanceServer.Receive(noAllowanceClient.Start())
            check "server rejects early data on ticket without allowance" (List.contains EarlyDataRejected noAllowance.Events && dataCount noAllowance = 0 && noAllowanceServer.Resumed)
            store.Ticket <- Some stored

            // Re-encrypt several early records with the real ticket key to test
            // cumulative server limits independently of client-side checking.
            let overLimit currentLimit ticketLimit =
                store.Ticket <- Some { stored with MaxEarlyDataSize = ticketLimit }
                let c = TlsConnection.CreateClient(crypto, resuming (Some [| 42uy |]))
                let flight = c.Start()
                let chRecord = firstRecord flight
                let ch = fragment chRecord
                let h = hashFor crypto session.CipherSuite
                let aead = crypto.Aead session.CipherSuite
                let secret = clientEarlyTrafficSecret h (earlySecret h (Some session.Psk)) (h.Hash ch)
                let k, iv = trafficKeyIv h aead secret
                let keys = create aead k iv
                let records = Array.concat [ protect keys ContentType.applicationData [| 1uy; 2uy |]; protect keys ContentType.applicationData [| 3uy; 4uy |] ]
                let s = TlsConnection.CreateServer(crypto, { cfg with MaxEarlyDataSize = currentLimit })
                let first = s.Receive chRecord
                let second = s.Receive records
                List.contains EarlyDataAccepted first.Events && dataCount second = 2 && fatal Alert.unexpectedMessage second
            check "ticket early-data limit is cumulative" (overLimit 10 3)
            check "current early-data limit is cumulative" (overLimit 3 10)
            store.Ticket <- Some stored

            let large = Array.create (17 * maxFragment) 7uy
            let manyClient = TlsConnection.CreateClient(crypto, resuming (Some large))
            let manyServer = TlsConnection.CreateServer(crypto, { cfg with MaxEarlyDataSize = 0 })
            let many = manyServer.Receive(manyClient.Start())
            let manyReply = manyClient.Receive many.Send
            let manyEnd = manyServer.Receive manyReply.Send
            check "rejected early data over 16 records is skipped" (List.contains EarlyDataRejected many.Events && not manyServer.IsClosed && manyServer.IsHandshakeComplete && not (List.exists (function LocalFatalAlert _ -> true | _ -> false) manyEnd.Events))
            let garbage = encodePlaintext ContentType.applicationData (Array.create 32 0uy)
            check "rejected early skipping ends at handshake decryption" (fatal Alert.badRecordMac (manyServer.Receive garbage))
            store.Ticket <- Some stored

            let boundedClient = TlsConnection.CreateClient(crypto, resuming (Some [| 1uy |]))
            let boundedServer = TlsConnection.CreateServer(crypto, { cfg with MaxEarlyDataSize = 0 })
            let boundedFlight = boundedClient.Start()
            let junk = encodePlaintext ContentType.applicationData (Array.create maxFragment 0uy)
            let tooMuch = Array.concat (firstRecord boundedFlight :: List.replicate 65 junk)
            check "rejected early data is byte bounded" (fatal Alert.unexpectedMessage (boundedServer.Receive tooMuch))

            let hrrClient = TlsConnection.CreateClient(crypto, { resuming (Some large) with KeyShareGroups = Some [ otherGroup ] })
            let hrrServer = TlsConnection.CreateServer(crypto, cfg)
            let hrr = hrrServer.Receive(hrrClient.Start())
            let ch2 = hrrClient.Receive hrr.Send
            let sf = hrrServer.Receive ch2.Send
            let cf = hrrClient.Receive sf.Send
            hrrServer.Receive cf.Send |> ignore
            check "HRR discards first-flight early records and completes" (hrrClient.IsHandshakeComplete && hrrServer.IsHandshakeComplete && not hrrServer.EarlyDataWasAccepted)

            let memory = InMemoryTicketStore() :> ITicketStore
            let old = { stored with IssuedAtUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 7200001L; LifetimeSeconds = 7200u }
            let id = memory.Issue(crypto.Random, old)
            check "default store evicts expired ticket on lookup" ((memory.TryGet id).IsNone)

            // Anti-replay cache retains entries for 2 * windowMs
            let replayCache = InMemoryAntiReplayCache(10000L) :> IAntiReplayCache
            let binder = [| 1uy; 2uy; 3uy; 4uy |]
            check "anti-replay accepts first sighting" (replayCache.CheckAndAdd(binder, 100000L))
            check "anti-replay rejects replay in second half of 2*windowMs" (not (replayCache.CheckAndAdd(binder, 115000L)))
            check "anti-replay evicts only after 2*windowMs" (replayCache.CheckAndAdd(binder, 120001L))

            // ReceiveInto catches DecodeEndOfStream as local fatal decode_error
            let truncServer = TlsConnection.CreateServer(crypto, cfg)
            let truncCh = encodePlaintext ContentType.handshake [| HandshakeType.clientHello; 0uy; 0uy; 2uy; 3uy; 3uy |]
            let plainW = System.Buffers.ArrayBufferWriter<byte>()
            let sendW = System.Buffers.ArrayBufferWriter<byte>()
            let truncRes = truncServer.ReceiveInto(ReadOnlySpan<byte>(truncCh), plainW, sendW)
            check "ReceiveInto catches DecodeEndOfStream as decode_error" (truncRes.LocalFatal && truncRes.FatalAlert = ValueSome Alert.decodeError)

            // Oversized handshake header (> 256 KiB) rejected before buffering 16 MiB
            let bigHsServer = TlsConnection.CreateServer(crypto, cfg)
            let bigHs = encodePlaintext ContentType.handshake [| HandshakeType.clientHello; 0x05uy; 0x00uy; 0x00uy; 0uy; 0uy |]
            check "oversized handshake message rejected with decode_error" (fatal Alert.decodeError (bigHsServer.Receive bigHs))
        failures
