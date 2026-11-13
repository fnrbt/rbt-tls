namespace Fsssl

module BoundaryRegression =

    open System
    open System.IO
    open System.Net
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates
    open System.Text
    open Fsssl.Connection
    open Fsssl.Constants

    let private check label condition =
        if not condition then failwith label

    let private createRoot (name: string) (key: ECDsa) =
        let req = CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256)
        req.CertificateExtensions.Add(X509BasicConstraintsExtension(true, false, 0, true))
        req.CertificateExtensions.Add(X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign ||| X509KeyUsageFlags.CrlSign, true))
        req.CertificateExtensions.Add(X509SubjectKeyIdentifierExtension(req.PublicKey, false))
        req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30))

    let private createLeaf (root: X509Certificate2) (key: ECDsa) =
        let req = CertificateRequest("CN=ignored.example", key, HashAlgorithmName.SHA256)
        req.CertificateExtensions.Add(X509BasicConstraintsExtension(false, false, 0, true))
        req.CertificateExtensions.Add(X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true))
        let eku = OidCollection()
        eku.Add(Oid("1.3.6.1.5.5.7.3.1")) |> ignore
        req.CertificateExtensions.Add(X509EnhancedKeyUsageExtension(eku, false))
        let san = SubjectAlternativeNameBuilder()
        san.AddDnsName("host.example")
        san.AddIpAddress(IPAddress.Parse("127.0.0.1"))
        req.CertificateExtensions.Add(san.Build())
        req.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7), [| 1uy; 2uy; 3uy; 4uy |])

    let private certificatePolicies () =
        use rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use root = createRoot "private test root" rootKey
        use otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use other = createRoot "unrelated root" otherKey
        use leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use leaf = createLeaf root leafKey
        let leafDer, rootDer = leaf.Export(X509ContentType.Cert), root.Export(X509ContentType.Cert)
        let actual = [ leafDer; rootDer ]
        check "private root accepted" (Policy.server "host.example" [ rootDer ] actual)
        check "system default does not trust private root" (not (Policy.systemDefault "host.example" actual))
        check "unrelated anchor does not confer trust" (not (Policy.server "host.example" [ other.Export(X509ContentType.Cert) ] actual))
        check "DNS mismatch rejected" (not (Policy.server "wrong.example" [ rootDer ] actual))
        check "IP SAN accepted" (Policy.server "127.0.0.1" [ rootDer ] actual)
        check "IP mismatch rejected" (not (Policy.server "127.0.0.2" [ rootDer ] actual))
        check "CN ignored when DNS SAN present" (not (Policy.server "ignored.example" [ rootDer ] actual))
        check "chain-only client auth accepts configured root" (Policy.chain [ rootDer ] false actual)
        check "chain-only rejects untrusted root" (not (Policy.chain [ other.Export(X509ContentType.Cert) ] false actual))
        check "bad cert returns false" (not (Policy.server "host.example" [ rootDer ] [ [| 0uy |] ]))

    let private signatureAndShares () =
        use key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        let req = CertificateRequest("CN=test", key, HashAlgorithmName.SHA256)
        use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1))
        let der = cert.Export(X509ContentType.Cert)
        let data = Encoding.ASCII.GetBytes "tls signed content"
        let sigDer = key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
        let verify = BclCrypto.provider.VerifySignature
        check "valid ECDSA signature" (verify der SignatureScheme.ecdsa_secp256r1_sha256 data sigDer)
        check "RSA scheme with ECDSA key rejected" (not (verify der SignatureScheme.rsa_pss_rsae_sha256 data sigDer))
        let wrongCurveSignature = key.SignData(data, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence)
        check "ECDSA curve mismatch rejected" (not (verify der SignatureScheme.ecdsa_secp384r1_sha384 data wrongCurveSignature))
        check "malformed DER signature rejected" (not (verify der SignatureScheme.ecdsa_secp256r1_sha256 data [| 0uy |]))
        check "wrong signature rejected" (not (verify der SignatureScheme.ecdsa_secp256r1_sha256 [| 0uy |] sigDer))
        check "malformed certificate rejected" (not (verify [| 0uy |] SignatureScheme.ecdsa_secp256r1_sha256 data sigDer))
        for group, coordLen in [ NamedGroup.secp256r1, 32; NamedGroup.secp384r1, 48 ] do
            let kex = BclCrypto.provider.Kex group
            let priv, share = kex.GenerateKeyPair()
            let expectBadPoint label peer =
                let rejected =
                    try
                        kex.DeriveSharedSecret priv peer |> ignore
                        false
                    with AlertProtocol.FatalAlert description -> description = Alert.illegalParameter
                check label rejected
            check "valid ECDHE share" ((kex.DeriveSharedSecret priv share).Length = coordLen)
            expectBadPoint "empty ECDHE share" [||]
            expectBadPoint "short ECDHE share" [| 4uy |]
            let invalidPrefix = Array.copy share
            invalidPrefix.[0] <- 2uy
            expectBadPoint "compressed ECDHE point" invalidPrefix
            let offCurve = Array.zeroCreate<byte> (1 + 2 * coordLen)
            offCurve.[0] <- 4uy
            expectBadPoint "off-curve ECDHE point" offCurve

    let private finishedPair () =
        use key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        let req = CertificateRequest("CN=stream.example", key, HashAlgorithmName.SHA256)
        use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1))
        let serverConfig: ServerConfig =
            { Certificate = [ cert.Export(X509ContentType.Cert) ]
              SignatureScheme = SignatureScheme.ecdsa_secp256r1_sha256
              Sign = fun data -> key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
              CipherSuites = [ CipherSuite.TLS_AES_128_GCM_SHA256 ]
              SupportedGroups = [ NamedGroup.secp256r1 ]
              SupportedSignatureSchemes = [ SignatureScheme.ecdsa_secp256r1_sha256 ]
              RequestClientCertificate = false
              VerifyClientCertificate = Policy.rejectAll
              Tickets = None
              MaxEarlyDataSize = 0
              AntiReplay = None }
        let clientConfig: ClientConfig =
            { ServerName = None
              CipherSuites = [ CipherSuite.TLS_AES_128_GCM_SHA256 ]
              SupportedGroups = [ NamedGroup.secp256r1 ]
              SupportedSignatureSchemes = [ SignatureScheme.ecdsa_secp256r1_sha256 ]
              VerifyCertificate = Policy.acceptAny
              ClientCertificate = None
              KeyShareGroups = None
              Resume = None
              EarlyData = None }
        let client = TlsConnection.CreateClient(BclCrypto.provider, clientConfig)
        let server = TlsConnection.CreateServer(BclCrypto.provider, serverConfig)
        let mutable next = client.Start()
        let mutable rounds = 0
        while not (client.IsHandshakeComplete && server.IsHandshakeComplete) && rounds < 8 do
            let response = server.Receive next
            check "server handshake alert" (not (response.Events |> List.exists (function LocalFatalAlert _ -> true | _ -> false)))
            let reply = client.Receive response.Send
            check "client handshake alert" (not (reply.Events |> List.exists (function LocalFatalAlert _ -> true | _ -> false)))
            next <- reply.Send
            rounds <- rounds + 1
        check "handshake did not complete" (client.IsHandshakeComplete && server.IsHandshakeComplete)
        client, server

    let private streamEof () =
        let readOnce (client: TlsConnection) (wire: byte[]) =
            use transport = new MemoryStream(wire, false)
            use tls = new Stream.TlsStream(client, transport, true)
            let buffer = Array.zeroCreate<byte> 64
            tls.Read(buffer, 0, buffer.Length)
        let expectTruncation label wire =
            let client, _ = finishedPair ()
            let threw =
                try
                    readOnce client wire |> ignore
                    false
                with :? IOException -> true
            check label threw
        expectTruncation "bare TCP EOF is not clean TLS EOF" [||]
        let client, server = finishedPair ()
        let partial = server.Send(Encoding.ASCII.GetBytes "pending")
        let shortRecord = Array.sub partial 0 (min 8 partial.Length)
        let threw =
            try
                readOnce client shortRecord |> ignore
                false
            with :? IOException -> true
        check "partial TLS record plus EOF rejected" threw
        let client, server = finishedPair ()
        let data = Encoding.ASCII.GetBytes "hello"
        let wire = Array.append (server.Send data) (server.Close())
        use transport = new MemoryStream(wire, false)
        use tls = new Stream.TlsStream(client, transport, true)
        let buffer = Array.zeroCreate<byte> 32
        let n = tls.Read(buffer, 0, buffer.Length)
        check "application data before close" (n = data.Length && buffer.[0 .. n - 1] = data)
        check "authenticated close_notify yields clean EOF" (tls.Read(buffer, 0, buffer.Length) = 0 && tls.PeerClosed)

    let run () : int =
        let mutable failures = 0
        for label, test in [ "certificate policies", certificatePolicies; "crypto boundaries", signatureAndShares; "stream EOF", streamEof ] do
            try
                test ()
                eprintfn "[boundary] %s: ok" label
            with ex ->
                failures <- failures + 1
                eprintfn "[boundary] %s: FAILED: %s" label (ex.ToString())
        failures
