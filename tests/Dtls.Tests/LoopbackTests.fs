module Dtls.Tests.LoopbackTests

/// Our client <-> our server on a virtual clock, optionally through an
/// impaired (lossy / duplicating / reordering) link. Deterministic per seed.

open System.Collections.Generic
open System.Text
open Fsssl
open Fsssl.Constants
open Fsssl.Dtls
open Fsssl.Dtls.Dtls12
open Dtls.Tests.Harness

let private crypto = BclCrypto.provider

type Pair =
    { Client: DtlsConnection
      Server: DtlsConnection
      Clock: int64 ref
      ToServer: Queue<byte[]>
      ToClient: Queue<byte[]>
      ClientEvents: List<DtlsEvent>
      ServerEvents: List<DtlsEvent>
      LinkToServer: LossyLink
      LinkToClient: LossyLink }

let makePair seed (loss, dup, reorder) (clientId: Identity) (serverId: Identity) (tweak: DtlsConfig -> DtlsConfig) =
    let clock = ref 0L
    let qs, qc = Queue<byte[]>(), Queue<byte[]>()
    let cfg (own: Identity) (peer: Identity) =
        { defaultConfig own.Credential (DtlsFingerprint.verifier crypto [ DtlsFingerprint.sha256 crypto peer.Der ]) with
            Clock = fun () -> clock.Value
            InitialRetransmitMs = 100
            MaxRetransmissions = 12 }
        |> tweak
    { Client = DtlsConnection.CreateClient(crypto, cfg clientId serverId)
      Server = DtlsConnection.CreateServer(crypto, cfg serverId clientId)
      Clock = clock
      ToServer = qs
      ToClient = qc
      ClientEvents = List()
      ServerEvents = List()
      LinkToServer = LossyLink(seed, loss, dup, reorder, qs.Enqueue)
      LinkToClient = LossyLink(seed + 7919, loss, dup, reorder, qc.Enqueue) }

let private deliver (p: Pair) toServer (out: DtlsOutput) =
    let link = if toServer then p.LinkToServer else p.LinkToClient
    for d in out.Datagrams do
        link.Send d
    (if toServer then p.ClientEvents else p.ServerEvents).AddRange out.Events

/// Run until both sides are connected (or something closes / stalls).
let runHandshake (p: Pair) =
    deliver p true (p.Client.Start())
    let mutable steps = 0
    let mutable stalled = false
    let finished () =
        p.ToServer.Count = 0 && p.ToClient.Count = 0
        && ((p.Client.IsHandshakeComplete && p.Server.IsHandshakeComplete) || p.Client.IsClosed || p.Server.IsClosed)
    while not (finished ()) && not stalled && steps < 20000 do
        steps <- steps + 1
        if p.ToServer.Count > 0 then deliver p false (p.Server.Receive(p.ToServer.Dequeue()))
        elif p.ToClient.Count > 0 then deliver p true (p.Client.Receive(p.ToClient.Dequeue()))
        else
            p.LinkToServer.Flush()
            p.LinkToClient.Flush()
            if p.ToServer.Count = 0 && p.ToClient.Count = 0 then
                let deadlines = [ p.Client.NextTimeout; p.Server.NextTimeout ] |> List.choose id
                if deadlines.IsEmpty then stalled <- true
                else
                    p.Clock.Value <- max p.Clock.Value (List.min deadlines)
                    deliver p true (p.Client.HandleTimeout())
                    deliver p false (p.Server.HandleTimeout())
    p.Client.IsHandshakeComplete && p.Server.IsHandshakeComplete

let private hasApp (events: List<DtlsEvent>) (s: string) =
    events |> Seq.exists (function ApplicationData d -> Encoding.UTF8.GetString d = s | _ -> false)

let basic () =
    printfn "[loopback] handshakes on a clean link"
    for (name, cId, sId, hvr) in
        [ "ECDSA/ECDSA + HelloVerifyRequest", ecdsaIdentity (), ecdsaIdentity (), true
          "ECDSA/ECDSA no cookie", ecdsaIdentity (), ecdsaIdentity (), false
          "RSA server (ECDHE_RSA), ECDSA client", ecdsaIdentity (), rsaIdentity (), true
          "RSA client, ECDSA server", rsaIdentity (), ecdsaIdentity (), true ] do
        let p = makePair 1 (0.0, 0.0, 0.0) cId sId (fun c -> { c with HelloVerifyRequest = hvr })
        let ok = runHandshake p
        check (name + ": handshake") ok
        if ok then
            let expectedSuite =
                if sId.IsRsa then CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                else CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            check (name + ": suite") (p.Client.NegotiatedCipherSuite = expectedSuite && p.Server.NegotiatedCipherSuite = expectedSuite)
            check (name + ": EMS + SRTP profile 0x0001") (p.Client.ExtendedMasterSecret && p.Server.SrtpProfile = Some 1 && p.Client.SrtpProfile = Some 1)
            check (name + ": SRTP keys agree") (p.Client.SrtpKeys.IsSome && p.Client.SrtpKeys = p.Server.SrtpKeys)
            check (name + ": peer chains") (p.Client.PeerCertificateChain = [ sId.Der ] && p.Server.PeerCertificateChain = [ cId.Der ])
            check (name + ": one HandshakeComplete each")
                ((p.ClientEvents |> Seq.filter ((=) HandshakeComplete) |> Seq.length) = 1
                 && (p.ServerEvents |> Seq.filter ((=) HandshakeComplete) |> Seq.length) = 1)

    let p = makePair 1 (0.0, 0.0, 0.0) (ecdsaIdentity ()) (ecdsaIdentity ()) id
    runHandshake p |> ignore
    let r = p.Server.Receive(p.Client.Send(Encoding.UTF8.GetBytes "ping"))
    check "client -> server app data" (r.Events = [ ApplicationData(Encoding.UTF8.GetBytes "ping") ])
    let pong = p.Server.Send(Encoding.UTF8.GetBytes "pong")
    check "server -> client app data" ((p.Client.Receive pong).Events = [ ApplicationData(Encoding.UTF8.GetBytes "pong") ])
    check "replayed record discarded silently" ((p.Client.Receive pong).Events.IsEmpty && not p.Client.IsClosed)
    let tampered = p.Server.Send(Encoding.UTF8.GetBytes "tamper")
    tampered.[tampered.Length - 1] <- tampered.[tampered.Length - 1] ^^^ 1uy
    let tr = p.Client.Receive tampered
    check "tampered record discarded silently" (tr.Events.IsEmpty && tr.Datagrams.IsEmpty && not p.Client.IsClosed)
    check "large record keeps message boundary" ((p.Server.Receive(p.Client.Send(Array.create 4000 7uy))).Events = [ ApplicationData(Array.create 4000 7uy) ])
    let closeR = p.Server.Receive(p.Client.Close().Head)
    check "close_notify delivered" (List.contains PeerClosed closeR.Events && p.Server.IsClosed && p.Client.IsClosed)
    check "close_notify answered" (closeR.Datagrams.Length = 1)

let failures () =
    printfn "[loopback] authentication failures"
    let cId, sId, other = ecdsaIdentity (), ecdsaIdentity (), ecdsaIdentity ()
    // Client expects a different server fingerprint.
    let p = makePair 1 (0.0, 0.0, 0.0) cId sId id
    let p =
        { p with
            Client =
                DtlsConnection.CreateClient(
                    crypto,
                    { defaultConfig cId.Credential (DtlsFingerprint.verifier crypto [ DtlsFingerprint.sha256 crypto other.Der ]) with
                        Clock = fun () -> p.Clock.Value }
                ) }
    check "wrong server fingerprint fails" (not (runHandshake p))
    check "client raised bad_certificate" (p.ClientEvents.Contains(LocalFatalAlert Alert.badCertificate))
    check "server saw the fatal alert" (p.ServerEvents.Contains(PeerAlert(AlertLevel.fatal, Alert.badCertificate)))

    // Server expects a different client fingerprint.
    let q = makePair 1 (0.0, 0.0, 0.0) cId sId id
    let q =
        { q with
            Server =
                DtlsConnection.CreateServer(
                    crypto,
                    { defaultConfig sId.Credential (DtlsFingerprint.verifier crypto [ DtlsFingerprint.sha256 crypto other.Der ]) with
                        Clock = fun () -> q.Clock.Value }
                ) }
    check "wrong client fingerprint fails" (not (runHandshake q))
    check "server raised bad_certificate" (q.ServerEvents.Contains(LocalFatalAlert Alert.badCertificate))

    // No common SRTP profile: handshake completes without SRTP.
    let s = makePair 1 (0.0, 0.0, 0.0) cId sId id
    let s =
        { s with
            Server =
                DtlsConnection.CreateServer(
                    crypto,
                    { defaultConfig sId.Credential (DtlsFingerprint.verifier crypto [ DtlsFingerprint.sha256 crypto cId.Der ]) with
                        Clock = fun () -> s.Clock.Value
                        SrtpProfiles = [ SrtpProfile.AEAD_AES_128_GCM ] }
                ) }
    check "no common SRTP profile: handshake still completes" (runHandshake s)
    check "no common SRTP profile: none negotiated" (s.Client.SrtpProfile.IsNone && s.Client.SrtpKeys.IsNone)

    // A silent peer: the client gives up after MaxRetransmissions.
    let t = makePair 1 (1.0, 0.0, 0.0) cId sId (fun c -> { c with MaxRetransmissions = 3 })
    check "black-holed link: no handshake" (not (runHandshake t))
    check "black-holed link: HandshakeTimedOut" (t.ClientEvents.Contains HandshakeTimedOut && t.Client.IsClosed)
    check "black-holed link: 1 + 3 transmissions" (t.LinkToServer.Sent = 4)

let lossy () =
    printfn "[loopback] impaired link fuzz (drop 20%%, dup 10%%, reorder 15%%, MTU 300)"
    let cId, sId, rsaId = ecdsaIdentity (), ecdsaIdentity (), rsaIdentity ()
    let mutable ok = 0
    let mutable keysOk = 0
    let mutable retransmitted = 0
    let seeds = [ 1..300 ]
    for seed in seeds do
        let serverId = if seed % 3 = 0 then rsaId else sId
        let p = makePair seed (0.20, 0.10, 0.15) cId serverId (fun c -> { c with Mtu = 300 })
        if runHandshake p then
            ok <- ok + 1
            if p.Client.SrtpKeys.IsSome && p.Client.SrtpKeys = p.Server.SrtpKeys then keysOk <- keysOk + 1
            if p.LinkToServer.Dropped + p.LinkToClient.Dropped > 0 then retransmitted <- retransmitted + 1
        else
            printfn "    seed %d failed: client %s server %s, events %A / %A" seed p.Client.State p.Server.State
                (List.ofSeq p.ClientEvents) (List.ofSeq p.ServerEvents)
    check (sprintf "all %d impaired handshakes completed (%d)" seeds.Length ok) (ok = seeds.Length)
    check "SRTP keys agree on every run" (keysOk = seeds.Length)
    check (sprintf "loss actually exercised (%d runs with drops)" retransmitted) (retransmitted > seeds.Length / 2)

let run () =
    basic ()
    failures ()
    lossy ()
