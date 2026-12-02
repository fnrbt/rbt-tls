namespace Fsssl.Dtls

/// The DTLS handshake transport (RFC 6347 §4.2.2 – §4.2.4), independent of the
/// handshake *contents*: the 12-byte handshake header with message_seq and
/// fragment offset/length, reassembly of fragmented and reordered messages,
/// MTU-aware fragmentation and datagram packing, and flight retransmission on
/// a caller-driven timer (no threads, no clock of its own).
///
/// DTLS 1.2 drives it from `Dtls12`; a DTLS 1.3 state machine could reuse the
/// reassembler, packer and timer unchanged (adding ACK handling on top).
module DtlsFlight =

    open System.Collections.Generic
    open Fsssl
    open Fsssl.Bytes
    open Fsssl.Constants
    open Fsssl.Dtls.DtlsRecord

    /// msg_type(1) length(3) message_seq(2) fragment_offset(3) fragment_length(3)
    [<Literal>]
    let handshakeHeaderLength = 12

    /// Upper bound on a single reassembled handshake message.
    [<Literal>]
    let maxHandshakeMessage = 131072

    type HandshakeFragment =
        { MsgType: byte
          Length: int
          MessageSeq: int
          FragmentOffset: int
          Body: byte[] }

    let encodeFragment (msgType: byte) (length: int) (messageSeq: int) (offset: int) (body: byte[]) =
        let w = Writer()
        w.WriteByte msgType
        w.WriteU24 length
        w.WriteU16 messageSeq
        w.WriteU24 offset
        w.WriteVectorBytes 3 body
        w.Bytes

    /// A whole message as it enters the transcript: a single fragment with
    /// offset 0 and fragment_length = length (RFC 6347 §4.2.6).
    let encodeMessage (msgType: byte) (messageSeq: int) (body: byte[]) =
        encodeFragment msgType body.Length messageSeq 0 body

    /// Parse every handshake fragment in a handshake record's plaintext.
    let parseFragments (payload: byte[]) : HandshakeFragment list =
        let r = Reader(payload)
        [ while r.HasMore do
              let t = r.ReadByte()
              let length = r.ReadU24()
              let seq = r.ReadU16()
              let off = r.ReadU24()
              let body = r.ReadVector 3
              if length > maxHandshakeMessage || off + body.Length > length then
                  AlertProtocol.fail Alert.decodeError
              yield
                  { MsgType = t
                    Length = length
                    MessageSeq = seq
                    FragmentOffset = off
                    Body = body } ]

    /// A fully reassembled handshake message plus the epoch it arrived under
    /// (the state machine needs that to insist e.g. Finished is protected).
    type HandshakeMessage =
        { MsgType: byte
          MessageSeq: int
          Epoch: int
          Body: byte[] }

    type private Partial =
        { MsgType: byte
          Epoch: int
          Buffer: byte[]
          Covered: bool[]
          mutable Missing: int }

    type AddResult =
        /// message_seq below the next expected one: a retransmission of a
        /// message already processed (the peer's previous flight).
        | Old
        | Accepted
        /// too far ahead of next expected, or inconsistent with earlier fragments
        | Dropped

    /// In-order reassembly of handshake messages (RFC 6347 §4.2.2). Messages
    /// may arrive fragmented, duplicated, overlapping and out of order; they
    /// are released strictly by message_seq.
    type Reassembler(?window: int) =
        let window = defaultArg window 16
        let pending = Dictionary<int, Partial>()
        let mutable next = 0

        /// next message_seq the handshake will consume
        member _.NextSeq
            with get () = next
            and set v =
                next <- v
                for k in List.ofSeq pending.Keys do
                    if k < v then pending.Remove k |> ignore

        member _.Add(epoch: int, f: HandshakeFragment) =
            if f.MessageSeq < next then Old
            elif f.MessageSeq >= next + window then Dropped
            else
                let p =
                    match pending.TryGetValue f.MessageSeq with
                    | true, p -> Some p
                    | _ ->
                        let p =
                            { MsgType = f.MsgType
                              Epoch = epoch
                              Buffer = Array.zeroCreate f.Length
                              Covered = Array.zeroCreate f.Length
                              Missing = f.Length }
                        pending.[f.MessageSeq] <- p
                        Some p
                match p with
                | Some p when p.MsgType = f.MsgType && p.Buffer.Length = f.Length && p.Epoch = epoch ->
                    for i in 0 .. f.Body.Length - 1 do
                        let at = f.FragmentOffset + i
                        if not p.Covered.[at] then
                            p.Covered.[at] <- true
                            p.Buffer.[at] <- f.Body.[i]
                            p.Missing <- p.Missing - 1
                    Accepted
                | _ -> Dropped

        /// Release the next complete in-order message, if any.
        member _.TryNext() : HandshakeMessage option =
            match pending.TryGetValue next with
            | true, p when p.Missing = 0 ->
                pending.Remove next |> ignore
                let m =
                    { MsgType = p.MsgType
                      MessageSeq = next
                      Epoch = p.Epoch
                      Body = p.Buffer }
                next <- next + 1
                Some m
            | _ -> None

    /// One element of an outgoing flight. Handshake messages are kept whole
    /// and re-fragmented at (re)transmission time; other records (CCS) are
    /// re-sealed with fresh sequence numbers under their original epoch.
    type FlightItem =
        | HandshakeItem of epoch: int * msgType: byte * messageSeq: int * body: byte[]
        | RecordItem of epoch: int * contentType: byte * payload: byte[]

    /// Serialize a flight into datagrams of at most `mtu` bytes, packing several
    /// records per datagram and fragmenting handshake messages as needed.
    let packFlight (layer: RecordLayer) (mtu: int) (items: FlightItem list) : byte[] list =
        let datagrams = List<byte[]>()
        let current = List<byte>()
        let flush () =
            if current.Count > 0 then
                datagrams.Add(current.ToArray())
                current.Clear()
        let room () = mtu - current.Count
        for item in items do
            match item with
            | RecordItem(epoch, ct, payload) ->
                if room () < layer.Overhead epoch + payload.Length then flush ()
                current.AddRange(layer.Seal(epoch, ct, payload))
            | HandshakeItem(epoch, msgType, seq, body) ->
                let perRecord = layer.Overhead epoch + handshakeHeaderLength
                let mutable off = 0
                let mutable first = true
                while first || off < body.Length do
                    let remaining = body.Length - off
                    // Start a new datagram unless a useful piece fits here.
                    if room () - perRecord < min remaining 64 || room () <= perRecord then flush ()
                    let n = min remaining (room () - perRecord)
                    if n < 0 || (n = 0 && remaining > 0) then
                        invalidOp "DTLS MTU too small for a handshake fragment"
                    let fragment = encodeFragment msgType body.Length seq off (Array.sub body off n)
                    current.AddRange(layer.Seal(epoch, ContentType.handshake, fragment))
                    off <- off + n
                    first <- false
        flush ()
        List.ofSeq datagrams

    /// RFC 6347 §4.2.4.1 retransmission timer: start at `initialMs`, double on
    /// every expiry up to `maxMs`, give up after `maxRetransmissions`.
    /// Time is whatever monotonic millisecond clock the caller uses.
    type RetransmitTimer(initialMs: int64, maxMs: int64, maxRetransmissions: int) =
        let mutable deadline: int64 option = None
        let mutable interval = initialMs
        let mutable count = 0

        member _.Deadline = deadline
        member _.Retransmissions = count
        member _.Exhausted = count >= maxRetransmissions

        /// A new flight was sent: restart from the initial interval.
        member _.Start(now: int64) =
            interval <- initialMs
            count <- 0
            deadline <- Some(now + interval)

        /// The timer fired and the flight was resent: back off.
        member _.Backoff(now: int64) =
            interval <- min maxMs (interval * 2L)
            count <- count + 1
            deadline <- Some(now + interval)

        member _.Stop() = deadline <- None

    /// The handshake side of the datagram layer: message_seq allocation, the
    /// flight under construction, the last flight sent (kept for retransmission)
    /// and the retransmission timer.
    type FlightTransport(layer: RecordLayer, mtu: int, timer: RetransmitTimer) =
        let building = List<FlightItem>()
        let mutable lastFlight: FlightItem list = []
        let mutable sendSeq = 0
        // first message_seq of the peer flight our last flight answers; older
        // messages arriving again mean the peer never saw our last flight.
        let mutable replyStart = 0

        member _.Layer = layer
        member _.Timer = timer
        member val Reassembler = Reassembler()

        member _.NextSendSeq
            with get () = sendSeq
            and set v = sendSeq <- v

        /// Append a handshake message to the flight being built; returns its
        /// transcript encoding (whole-message DTLS header).
        member _.AddMessage(epoch: int, msgType: byte, body: byte[]) =
            let seq = sendSeq
            sendSeq <- sendSeq + 1
            building.Add(HandshakeItem(epoch, msgType, seq, body))
            encodeMessage msgType seq body

        member _.AddRecord(epoch: int, contentType: byte, payload: byte[]) =
            building.Add(RecordItem(epoch, contentType, payload))

        /// Close the flight, remember it and emit it. If a reply is expected the
        /// retransmission timer is (re)started; a final flight is only resent
        /// when the peer's retransmission shows it was lost.
        member this.SendFlight(now: int64, expectReply: bool) =
            replyStart <- this.Reassembler.NextSeq
            lastFlight <- List.ofSeq building
            building.Clear()
            if expectReply then timer.Start now else timer.Stop()
            packFlight layer mtu lastFlight

        member _.HasFlight = not lastFlight.IsEmpty

        member _.Retransmit() = packFlight layer mtu lastFlight

        /// Forget the stored flight (e.g. once the peer proved receipt).
        member _.DropFlight() =
            lastFlight <- []
            timer.Stop()

        /// Feed one plaintext handshake record. `admit = false` only inspects it
        /// (records of a superseded epoch, which may carry retransmissions but
        /// must never contribute new messages). Returns true if the record
        /// repeated the peer flight that our last flight responded to — the
        /// RFC 6347 §4.2.4 cue to retransmit.
        member this.ReceiveRecord(epoch: int, payload: byte[], admit: bool) =
            let mutable sawPrevious = false
            for f in parseFragments payload do
                if f.MessageSeq < replyStart then sawPrevious <- true
                elif admit then this.Reassembler.Add(epoch, f) |> ignore
            sawPrevious && not lastFlight.IsEmpty

        /// Caller-driven timeout: Some datagrams to resend if the timer expired,
        /// None if nothing is due. Raises `TimeoutException` once exhausted.
        member _.OnTimeout(now: int64) =
            match timer.Deadline with
            | Some d when now >= d ->
                if timer.Exhausted then
                    timer.Stop()
                    raise (System.TimeoutException "DTLS handshake retransmissions exhausted")
                timer.Backoff now
                Some(packFlight layer mtu lastFlight)
            | _ -> None
