namespace Fsssl.Dtls

/// The DTLS record layer (RFC 6347 §4.1): explicit epoch + 48-bit sequence
/// number per record, several records per datagram, per-epoch protection and
/// the anti-replay sliding window.
///
/// This module knows nothing about the handshake or about which protocol
/// version derives the keys: record protection is injected per epoch through
/// `IRecordCipher`, so a DTLS 1.3 implementation can reuse the epoch / replay
/// bookkeeping and plug in its own cipher (and header form) later.
module DtlsRecord =

    open System.Collections.Generic
    open Fsssl
    open Fsssl.Bytes

    /// DTLSPlaintext header: type(1) version(2) epoch(2) sequence_number(6) length(2).
    [<Literal>]
    let headerLength = 13

    [<Literal>]
    let dtls10 = 0xFEFF

    [<Literal>]
    let dtls12 = 0xFEFD

    /// Largest record sequence number (2^48 - 1).
    let maxSequence = (1UL <<< 48) - 1UL

    /// Plaintext limit 2^14; ciphertext may add up to 2048 bytes (RFC 6347 §4.1).
    [<Literal>]
    let maxPlaintext = 16384

    [<Literal>]
    let maxCiphertext = 18432

    type RecordHeader =
        { ContentType: byte
          Version: int
          Epoch: int
          Sequence: uint64
          Length: int }

    /// The 8-byte epoch || sequence_number used in AEAD nonces / additional data.
    let epochAndSequence (epoch: int) (seq: uint64) =
        let v = (uint64 epoch <<< 48) ||| (seq &&& maxSequence)
        Array.init 8 (fun i -> byte (v >>> (8 * (7 - i))))

    let writeHeader (h: RecordHeader) =
        let w = Writer()
        w.WriteByte h.ContentType
        w.WriteU16 h.Version
        w.WriteBytes(epochAndSequence h.Epoch h.Sequence)
        w.WriteU16 h.Length
        w.Bytes

    /// One record as it appeared in a datagram (fragment still protected).
    type RawRecord =
        { Header: RecordHeader
          Fragment: byte[] }

    /// Split a datagram into records. DTLS silently discards malformed input
    /// (RFC 6347 §4.1.2.7), so a truncated or oversized record ends parsing and
    /// the remainder of the datagram is dropped rather than raising an alert.
    let parseDatagram (datagram: byte[]) : RawRecord list =
        let out = List<RawRecord>()
        let mutable pos = 0
        let mutable ok = true
        while ok && datagram.Length - pos >= headerLength do
            let r = Reader(datagram, pos, headerLength)
            let ct = r.ReadByte()
            let version = r.ReadU16()
            let epoch = r.ReadU16()
            let hi = uint64 (r.ReadU16())
            let lo = uint64 (r.ReadU32())
            let length = r.ReadU16()
            if length > maxCiphertext || pos + headerLength + length > datagram.Length then
                ok <- false
            else
                out.Add
                    { Header =
                        { ContentType = ct
                          Version = version
                          Epoch = epoch
                          Sequence = (hi <<< 32) ||| lo
                          Length = length }
                      Fragment = Array.sub datagram (pos + headerLength) length }
                pos <- pos + headerLength + length
        List.ofSeq out

    /// Record protection for one epoch, injected by the version-specific layer.
    /// `Seal` receives the header the record will carry (Length = plaintext
    /// length) and returns the protected fragment; `Open` returns None on any
    /// authentication failure.
    type IRecordCipher =
        /// bytes added to the plaintext by Seal (explicit nonce + tag, ...)
        abstract Overhead: int
        abstract Seal: header: RecordHeader * plaintext: byte[] -> byte[]
        abstract Open: header: RecordHeader * fragment: byte[] -> byte[] option

    /// Epoch 0: no protection.
    let nullCipher =
        { new IRecordCipher with
            member _.Overhead = 0
            member _.Seal(_, p) = p
            member _.Open(_, f) = Some f }

    /// 64-record anti-replay window (RFC 6347 §4.1.2.6, after RFC 4303 §3.4.3).
    /// `Check` before authenticating a record; `Mark` only after it verified.
    type ReplayWindow() =
        let mutable top = 0UL // highest sequence number accepted so far
        let mutable bitmap = 0UL // bit i set => (top - i) was received
        let mutable any = false

        [<Literal>]
        let size = 64UL

        member _.Check(seq: uint64) =
            if not any || seq > top then true
            else
                let diff = top - seq
                diff < size && (bitmap &&& (1UL <<< int diff)) = 0UL

        member _.Mark(seq: uint64) =
            if not any then
                any <- true
                top <- seq
                bitmap <- 1UL
            elif seq > top then
                let shift = seq - top
                bitmap <- (if shift >= size then 0UL else bitmap <<< int shift) ||| 1UL
                top <- seq
            else
                let diff = top - seq
                if diff < size then bitmap <- bitmap ||| (1UL <<< int diff)

    type private WriteState =
        { Cipher: IRecordCipher
          mutable NextSeq: uint64 }

    type private ReadState =
        { Cipher: IRecordCipher
          Window: ReplayWindow }

    /// Per-epoch read/write state. Old write epochs are kept so a flight that
    /// spans an epoch change (e.g. ... CCS | Finished) can be retransmitted with
    /// each record in the epoch it was originally sent under.
    type RecordLayer() =
        let writes = Dictionary<int, WriteState>()
        let reads = Dictionary<int, ReadState>()

        do
            writes.[0] <- { Cipher = nullCipher; NextSeq = 0UL }
            reads.[0] <- { Cipher = nullCipher; Window = ReplayWindow() }

        /// Version stamped on outgoing records.
        member val Version = dtls12 with get, set

        member _.InstallWrite(epoch: int, cipher: IRecordCipher) =
            writes.[epoch] <- { Cipher = cipher; NextSeq = 0UL }

        member _.InstallRead(epoch: int, cipher: IRecordCipher) =
            reads.[epoch] <- { Cipher = cipher; Window = ReplayWindow() }

        member _.HasRead(epoch: int) = reads.ContainsKey epoch
        member _.HasWrite(epoch: int) = writes.ContainsKey epoch

        member _.Overhead(epoch: int) = headerLength + writes.[epoch].Cipher.Overhead

        /// Protect `payload` under `epoch` and return the complete record.
        member this.Seal(epoch: int, contentType: byte, payload: byte[]) =
            let st = writes.[epoch]
            if st.NextSeq > maxSequence then
                // Sequence exhaustion: DTLS 1.2 without renegotiation must stop.
                AlertProtocol.fail Constants.Alert.internalError
            let header =
                { ContentType = contentType
                  Version = this.Version
                  Epoch = epoch
                  Sequence = st.NextSeq
                  Length = payload.Length }
            st.NextSeq <- st.NextSeq + 1UL
            let fragment = st.Cipher.Seal(header, payload)
            Array.append (writeHeader { header with Length = fragment.Length }) fragment

        /// Authenticate + decrypt a record under its epoch. None means "discard":
        /// unknown epoch, replayed sequence number or authentication failure.
        member _.Open(record: RawRecord) : byte[] option =
            match reads.TryGetValue record.Header.Epoch with
            | true, st when st.Window.Check record.Header.Sequence ->
                match st.Cipher.Open(record.Header, record.Fragment) with
                | Some plaintext when plaintext.Length <= maxPlaintext ->
                    st.Window.Mark record.Header.Sequence
                    Some plaintext
                | _ -> None
            | _ -> None
