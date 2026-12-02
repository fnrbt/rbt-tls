module Dtls.Tests.InteropTests

/// In-process interop against BouncyCastle's DTLS 1.2, both roles. BC runs
/// its blocking protocol on a worker thread; our sans-IO connection is driven
/// from the test thread on the real clock. Links can be impaired.

open System
open System.Collections.Generic
open System.Collections.Concurrent
open System.Text
open System.Threading
open System.Threading.Tasks
open Org.BouncyCastle.Security
open Org.BouncyCastle.Tls
open Org.BouncyCastle.Tls.Crypto.Impl.BC
open Fsssl
open Fsssl.Dtls
open Fsssl.Dtls.Dtls12
open Dtls.Tests.Harness
open Dtls.Tests.BcPeers

let private crypto = BclCrypto.provider
let private utf8 (s: string) = Encoding.UTF8.GetBytes s
let private now () = Environment.TickCount64

/// Pump our connection: one datagram or timer tick per iteration.
let private pump (conn: DtlsConnection) (inbox: BlockingCollection<byte[]>) (send: byte[] -> unit) (events: List<DtlsEvent>) =
    let wait =
        match conn.NextTimeout with
        | Some t -> int (max 0L (min 20L (t - now ())))
        | None -> 20
    let out =
        match tryTake inbox wait with
        | Some d -> conn.Receive d
        | None -> conn.HandleTimeout()
    for d in out.Datagrams do
        send d
    events.AddRange out.Events
    out.Events

/// BC side of the application exchange: answer every "ping" with "pong"
/// until told to stop (so the exchange survives loss in either direction).
let private bcEchoLoop (dt: DtlsTransport) (stop: CancellationToken) =
    let buf = Array.zeroCreate 2048
    let mutable pings = 0
    while not stop.IsCancellationRequested do
        let n = dt.Receive(buf, 0, buf.Length, 50)
        if n > 0 && Encoding.UTF8.GetString(buf, 0, n) = "ping from fsssl" then
            pings <- pings + 1
            let pong = utf8 "pong from bc"
            dt.Send(pong, 0, pong.Length)
    pings

type Impairment =
    { Loss: float
      Dup: float
      Reorder: float
      Mtu: int }

let private clean = { Loss = 0.0; Dup = 0.0; Reorder = 0.0; Mtu = 1200 }
let private lossy = { Loss = 0.15; Dup = 0.05; Reorder = 0.10; Mtu = 400 }

let private ourConfig (own: Identity) (peer: Identity) (imp: Impairment) =
    { defaultConfig own.Credential (DtlsFingerprint.verifier crypto [ DtlsFingerprint.sha256 crypto peer.Der ]) with
        Mtu = imp.Mtu
        InitialRetransmitMs = 150
        MaxRetransmissions = 10 }

let private timeoutMs = 45000L

/// our client <-> BC server
let ourClientVsBcServer (label: string) (clientId: Identity) (serverId: Identity) (imp: Impairment) seed =
    let toBc, toUs = new BlockingCollection<byte[]>(), new BlockingCollection<byte[]>()
    let linkToBc = LossyLink(seed, imp.Loss, imp.Dup, imp.Reorder, toBc.Add)
    let linkToUs = LossyLink(seed + 1, imp.Loss, imp.Dup, imp.Reorder, toUs.Add)
    use stop = new CancellationTokenSource()
    let bcServer = BcServer(BcTlsCrypto(SecureRandom()), serverId)
    let bcTask =
        Task.Run(fun () ->
            let dt = DtlsServerProtocol().Accept(bcServer, QueueTransport(toBc, linkToUs.Send, imp.Mtu))
            let pings = bcEchoLoop dt stop.Token
            dt.Close()
            pings)
    let conn = DtlsConnection.CreateClient(crypto, ourConfig clientId serverId imp)
    let events = List<DtlsEvent>()
    let start = conn.Start()
    start.Datagrams |> List.iter linkToBc.Send
    let deadline = now () + timeoutMs
    let mutable gotPong = false
    let mutable lastPing = 0L
    while not gotPong && not conn.IsClosed && not bcTask.IsFaulted && now () < deadline do
        if conn.IsHandshakeComplete && now () - lastPing > 250L then
            linkToBc.Send(conn.Send(utf8 "ping from fsssl"))
            lastPing <- now ()
        for e in pump conn toUs linkToBc.Send events do
            match e with
            | ApplicationData d when Encoding.UTF8.GetString d = "pong from bc" -> gotPong <- true
            | _ -> ()
        linkToBc.Flush()
        linkToUs.Flush()
    stop.Cancel()
    let bcOk = try bcTask.Wait(5000) && bcTask.Result > 0 with ex -> printfn "    BC server: %s" (ex.GetBaseException().Message); false
    check (sprintf "%s: handshake (ours: %s)" label conn.State) conn.IsHandshakeComplete
    check (label + ": app data round trip") (gotPong && bcOk)
    if conn.IsHandshakeComplete && not (isNull bcServer.Exported) then
        let ours = conn.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", None, 60)
        check (label + ": SRTP exporter matches BC") (ours = bcServer.Exported)
        check (label + ": SRTP profile + keys") (conn.SrtpProfile = Some 1 && conn.SrtpKeys.Value.ClientWriteKey = Array.sub bcServer.Exported 0 16)
        check (label + ": suite agrees") (conn.NegotiatedCipherSuite = bcServer.SelectedSuite)
        check (label + ": certificates exchanged") (bcServer.PeerCertificate = clientId.Der && conn.PeerCertificateChain = [ serverId.Der ])
    if imp.Loss > 0.0 then
        printfn "    (link: %d/%d datagrams dropped to BC, %d/%d to us)" linkToBc.Dropped linkToBc.Sent linkToUs.Dropped linkToUs.Sent

/// BC client <-> our server
let bcClientVsOurServer (label: string) (clientId: Identity) (serverId: Identity) (imp: Impairment) seed =
    let toBc, toUs = new BlockingCollection<byte[]>(), new BlockingCollection<byte[]>()
    let linkToBc = LossyLink(seed, imp.Loss, imp.Dup, imp.Reorder, toBc.Add)
    let linkToUs = LossyLink(seed + 1, imp.Loss, imp.Dup, imp.Reorder, toUs.Add)
    let bcClient = BcClient(BcTlsCrypto(SecureRandom()), clientId)
    let bcTask =
        Task.Run(fun () ->
            let dt = DtlsClientProtocol().Connect(bcClient, QueueTransport(toBc, linkToUs.Send, imp.Mtu))
            let buf = Array.zeroCreate 2048
            let ping = utf8 "ping from bc"
            let mutable got = false
            let started = now ()
            while not got && now () - started < 20000L do
                dt.Send(ping, 0, ping.Length)
                let mutable n = dt.Receive(buf, 0, buf.Length, 250)
                while n > 0 && not got do
                    got <- Encoding.UTF8.GetString(buf, 0, n) = "pong from fsssl"
                    if not got then n <- dt.Receive(buf, 0, buf.Length, 10)
            dt.Close()
            got)
    let conn = DtlsConnection.CreateServer(crypto, ourConfig serverId clientId imp)
    let events = List<DtlsEvent>()
    let deadline = now () + timeoutMs
    let mutable pings = 0
    while not bcTask.IsCompleted && not conn.IsClosed && now () < deadline do
        for e in pump conn toUs linkToBc.Send events do
            match e with
            | ApplicationData d when Encoding.UTF8.GetString d = "ping from bc" ->
                pings <- pings + 1
                linkToBc.Send(conn.Send(utf8 "pong from fsssl"))
            | _ -> ()
        linkToBc.Flush()
        linkToUs.Flush()
    let bcOk = try bcTask.Wait(5000) && bcTask.Result with ex -> printfn "    BC client: %O" (ex.GetBaseException()); false
    check (sprintf "%s: handshake (ours: %s)" label conn.State) conn.IsHandshakeComplete
    check (label + ": app data round trip") (bcOk && pings > 0)
    if conn.IsHandshakeComplete && not (isNull bcClient.Exported) then
        let ours = conn.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", None, 60)
        check (label + ": SRTP exporter matches BC") (ours = bcClient.Exported)
        check (label + ": SRTP profile + keys") (conn.SrtpProfile = Some 1 && conn.SrtpKeys.Value.ServerWriteSalt = Array.sub bcClient.Exported 46 14)
        check (label + ": suite agrees") (conn.NegotiatedCipherSuite = bcClient.SelectedSuite)
        check (label + ": certificates exchanged") (bcClient.PeerCertificate = serverId.Der && conn.PeerCertificateChain = [ clientId.Der ])
    if imp.Loss > 0.0 then
        printfn "    (link: %d/%d datagrams dropped to BC, %d/%d to us)" linkToBc.Dropped linkToBc.Sent linkToUs.Dropped linkToUs.Sent

let run () =
    printfn "[interop] BouncyCastle DTLS 1.2"
    let ec1, ec2, rsa = ecdsaIdentity (), ecdsaIdentity (), rsaIdentity ()
    ourClientVsBcServer "our client -> BC server, ECDSA" ec1 ec2 clean 1
    ourClientVsBcServer "our client -> BC server, RSA server cert" ec1 rsa clean 2
    ourClientVsBcServer "our RSA client -> BC server, ECDSA" rsa ec2 clean 3
    bcClientVsOurServer "BC client -> our server, ECDSA" ec1 ec2 clean 4
    bcClientVsOurServer "BC client -> our server, RSA server cert" ec1 rsa clean 5
    bcClientVsOurServer "BC RSA client -> our server, ECDSA" rsa ec2 clean 6
    for seed in [ 11; 12; 13 ] do
        ourClientVsBcServer (sprintf "lossy our client -> BC server (seed %d)" seed) ec1 rsa lossy seed
        bcClientVsOurServer (sprintf "lossy BC client -> our server (seed %d)" seed) ec1 rsa lossy seed
