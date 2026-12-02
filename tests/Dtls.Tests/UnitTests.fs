module Dtls.Tests.UnitTests

open System
open System.Text
open Org.BouncyCastle.Security
open Org.BouncyCastle.Tls
open Org.BouncyCastle.Tls.Crypto.Impl.BC
open Fsssl
open Fsssl.Constants
open Fsssl.Dtls
open Fsssl.Dtls.DtlsRecord
open Fsssl.Dtls.DtlsFlight
open Dtls.Tests.Harness

let private crypto = BclCrypto.provider
let private sha256 = crypto.Hash SHA256

let prfVectors () =
    printfn "[unit] TLS 1.2 PRF"
    // TLS 1.2 PRF-SHA256 test vector (published by J. Birr-Pixton on the IETF
    // TLS list; also used by Go, rustls and others).
    let secret = hex "9b be 43 6b a9 40 f0 17 b1 76 52 84 9a 71 db 35"
    let seed = hex "a0 ba 9f 93 6c da 31 18 27 a6 f7 96 ff d5 19 8c"
    let expected =
        hex
            "e3 f2 29 ba 72 7b e1 7b 8d 12 26 20 55 7c d4 53 c2 aa b2 1d 07 c3 d4 95 32 9b 52 d4 e6 1e db 5a
             6b 30 17 91 e9 0d 35 c9 c9 a4 6b 4e 14 ba f9 af 0f a0 22 f7 07 7d ef 17 ab fd 37 97 c0 56 4b
             ab 4f bc 91 66 6e 9d ef 9b 97 fc e3 4f 79 67 89 ba a4 80 82 d1 22 ee 42 c5 a7 2e 5a 51 10 ff
             f7 01 87 34 7b 66"
    checkEq "PRF-SHA256 known vector (100 bytes)" (Bytes.toHex expected) (Bytes.toHex (Tls12KeySchedule.prf sha256 secret "test label" seed 100))

    // Cross-check against BouncyCastle's independent PRF for assorted sizes.
    let bc = BcTlsCrypto(SecureRandom())
    let rnd = Random(7)
    let mutable allMatch = true
    for len in [ 1; 12; 31; 32; 33; 48; 60; 64; 100; 257 ] do
        let s = Array.zeroCreate (1 + rnd.Next 64)
        let sd = Array.zeroCreate (rnd.Next 80)
        rnd.NextBytes s
        rnd.NextBytes sd
        let ours = Tls12KeySchedule.prf sha256 s "key expansion" sd len
        let theirs = bc.CreateSecret(s).DeriveUsingPrf(PrfAlgorithm.tls_prf_sha256, "key expansion", sd, len).Extract()
        if ours <> theirs then allMatch <- false
    check "PRF matches BouncyCastle for 10 lengths" allMatch

    // RFC 5705 exporter layout: context changes the seed; None != Some [||].
    let cr, sr, ms = Array.create 32 1uy, Array.create 32 2uy, Array.create 48 3uy
    let a = Tls12KeySchedule.exportKeyingMaterial sha256 ms cr sr "EXTRACTOR-dtls_srtp" None 60
    let b = Tls12KeySchedule.exportKeyingMaterial sha256 ms cr sr "EXTRACTOR-dtls_srtp" (Some [||]) 60
    checkEq "exporter without context = PRF(ms, label, cr||sr)" a (Tls12KeySchedule.prf sha256 ms "EXTRACTOR-dtls_srtp" (Array.append cr sr) 60)
    check "exporter empty context differs from no context" (a <> b)

let replayWindow () =
    printfn "[unit] anti-replay window"
    let w = ReplayWindow()
    let accept s =
        if w.Check s then
            w.Mark s
            true
        else false
    check "first record accepted" (accept 5UL)
    check "duplicate rejected" (not (accept 5UL))
    check "older within window accepted" (accept 3UL)
    check "older duplicate rejected" (not (accept 3UL))
    check "jump ahead accepted" (accept 100UL)
    check "63 behind top still accepted" (accept 37UL)
    check "64 behind top rejected (outside window)" (not (accept 36UL))
    check "far jump clears bitmap" (accept 1000UL && accept 999UL && not (accept 999UL))
    check "unmarked check does not consume" (w.Check 998UL && w.Check 998UL)

let recordFraming () =
    printfn "[unit] record framing"
    let layer = RecordLayer()
    let a = layer.Seal(0, ContentType.handshake, [| 1uy; 2uy; 3uy |])
    let b = layer.Seal(0, ContentType.alert, [| 1uy; 0uy |])
    let recs = parseDatagram (Array.append a b)
    check "two records in one datagram" (recs.Length = 2)
    check "sequence numbers 0 and 1" (recs |> List.map (fun r -> r.Header.Sequence) = [ 0UL; 1UL ])
    let truncated = Array.append a (Array.sub b 0 (b.Length - 1))
    check "truncated trailing record dropped" ((parseDatagram truncated).Length = 1)
    check "header epoch/seq encoding"
        (epochAndSequence 1 0x0000_0102_0304_0506UL = [| 0uy; 1uy; 1uy; 2uy; 3uy; 4uy; 5uy; 6uy |])
    // replays are discarded by the layer
    let rx = RecordLayer()
    check "open fresh record" (rx.Open recs.Head |> Option.isSome)
    check "replayed record discarded" (rx.Open recs.Head |> Option.isNone)

let fragmentation () =
    printfn "[unit] handshake fragmentation / reassembly"
    let rnd = Random(3)
    let bodies = [ for n in [ 0; 10; 700; 2500 ] -> Array.init n (fun _ -> byte (rnd.Next 256)) ]
    let items = bodies |> List.mapi (fun i b -> HandshakeItem(0, byte (11 + i), i, b))
    let layer = RecordLayer()
    let datagrams = packFlight layer 256 items
    check "every datagram within MTU" (datagrams |> List.forall (fun d -> d.Length <= 256))
    check "flight spread over several datagrams" (datagrams.Length > 10)
    // deliver in reverse, with every datagram duplicated
    let r = Reassembler()
    for d in List.rev datagrams @ datagrams do
        for rc in parseDatagram d do
            for f in parseFragments rc.Fragment do
                r.Add(0, f) |> ignore
    let out = [ for _ in bodies do match r.TryNext() with Some m -> yield m | None -> () ]
    check "all messages reassembled in order" (out |> List.map (fun m -> m.Body) = bodies)
    check "message seq preserved" (out |> List.map (fun m -> m.MessageSeq) = [ 0; 1; 2; 3 ])
    check "old seq reported as Old"
        (r.Add(0, { MsgType = 11uy; Length = 0; MessageSeq = 0; FragmentOffset = 0; Body = [||] }) = Old)
    check "far-future seq dropped"
        (r.Add(0, { MsgType = 11uy; Length = 0; MessageSeq = 400; FragmentOffset = 0; Body = [||] }) = Dropped)
    // inconsistent fragment (length mismatch) is dropped
    let r2 = Reassembler()
    r2.Add(0, { MsgType = 1uy; Length = 10; MessageSeq = 0; FragmentOffset = 0; Body = Array.zeroCreate 5 }) |> ignore
    check "conflicting fragment length dropped"
        (r2.Add(0, { MsgType = 1uy; Length = 11; MessageSeq = 0; FragmentOffset = 5; Body = Array.zeroCreate 6 }) = Dropped)
    check "incomplete message not released" (r2.TryNext().IsNone)

let timer () =
    printfn "[unit] retransmission timer"
    let t = RetransmitTimer(1000L, 60000L, 3)
    t.Start 0L
    check "initial deadline" (t.Deadline = Some 1000L)
    t.Backoff 1000L
    check "doubles" (t.Deadline = Some 3000L)
    t.Backoff 3000L
    t.Backoff 7000L
    check "exhausted after max retransmissions" t.Exhausted
    let capped = RetransmitTimer(40000L, 60000L, 10)
    capped.Start 0L
    capped.Backoff 0L
    check "capped at max" (capped.Deadline = Some 60000L)

let fingerprint () =
    printfn "[unit] fingerprints"
    let der = Encoding.ASCII.GetBytes "not really a certificate"
    let fp = DtlsFingerprint.sha256 crypto der
    check "format sha-256 AB:CD" (fp.StartsWith "sha-256 " && fp.Length = 8 + 32 * 3 - 1)
    check "matches itself" (DtlsFingerprint.matches crypto fp der)
    check "case / separator insensitive" (DtlsFingerprint.matches crypto ("SHA-256 " + fp.Substring(8).ToLowerInvariant()) der)
    check "rejects other cert" (not (DtlsFingerprint.matches crypto fp (Array.append der [| 0uy |])))
    check "rejects unknown hash" (not (DtlsFingerprint.matches crypto ("md5 " + fp.Substring 8) der))
    check "verifier needs a leaf" (not (DtlsFingerprint.verifier crypto [ fp ] []))

let run () =
    prfVectors ()
    replayWindow ()
    recordFraming ()
    fragmentation ()
    timer ()
    fingerprint ()
