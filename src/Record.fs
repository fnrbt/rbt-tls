namespace Fsssl

/// The record layer framing (RFC 8446 §5.1): TLSPlaintext on the wire, plus an
/// incremental reader that yields whole records as bytes arrive. AEAD
/// protection of records lives in RecordProtection; this module is only framing.
module Record =

#if !RBT
    open System
#endif
    open System.Collections.Generic
    open Bytes
    open Constants

    /// Largest TLSPlaintext.fragment / TLSInnerPlaintext content per record.
    [<Literal>]
    let maxFragment = 16384 // 2^14

#if !RBT
    /// Zero-copy check for a complete record at the start of `data`.
    /// Returns ValueSome (contentType, legacyVersion, fragmentLength) if the
    /// entire 5 + fragmentLength bytes are present; ValueNone if more data is
    /// needed. Raises FatalAlert recordOverflow on oversized length fields.
    let inline tryPeekHeader (data: ReadOnlySpan<byte>) : ValueOption<struct (byte * int * int)> =
        if data.Length < 5 then
            ValueNone
        else
            let contentType = data.[0]
            let length = (int data.[3] <<< 8) ||| int data.[4]
            let maximum =
                if contentType = ContentType.applicationData then maxFragment + 256
                else maxFragment
            if length > maximum then AlertProtocol.fail Alert.recordOverflow
            if data.Length < 5 + length then
                ValueNone
            else
                let legacyVersion = (int data.[1] <<< 8) ||| int data.[2]
                ValueSome(struct (contentType, legacyVersion, length))
#endif

    /// A decoded record header + its fragment bytes (still possibly encrypted).
    type RawRecord =
        { ContentType: byte
          LegacyVersion: int
          /// The 5-byte record header exactly as received (used as AEAD aad).
          Header: byte[]
          Fragment: byte[] }

    /// Encode a TLSPlaintext record. `fragment` must already be <= maxFragment.
    let encodePlaintext (contentType: byte) (fragment: byte[]) =
        let w = Writer()
        w.WriteByte contentType
        w.WriteU16 legacyVersionTls12
        w.WriteVectorBytes 2 fragment
        w.Bytes

    /// Split a payload into one or more plaintext records of <= maxFragment.
    let encodePlaintextFragmented (contentType: byte) (payload: byte[]) =
        if payload.Length = 0 then
            encodePlaintext contentType payload
        else
            let out = Writer()
            let mutable off = 0
            while off < payload.Length do
                let n = min maxFragment (payload.Length - off)
                out.WriteBytes(encodePlaintext contentType (Array.sub payload off n))
                off <- off + n
            out.Bytes

    /// Accumulates incoming bytes and produces complete records. Records may be
    /// split across or coalesced within transport reads, so we buffer.
    type RecordReader() =
        let buf = List<byte>()

        member _.Feed(bytes: byte[]) = buf.AddRange bytes

        /// Pull the next complete record, or None if more bytes are needed.
        member _.TryRead() : RawRecord option =
            if buf.Count < 5 then
                None
            else
                let length = (int buf.[3] <<< 8) ||| int buf.[4]
                let maximum =
                    if buf.[0] = ContentType.applicationData then maxFragment + 256
                    else maxFragment
                if length > maximum then AlertProtocol.fail Alert.recordOverflow
                if buf.Count < 5 + length then
                    None
                else
                    let header = Array.init 5 (fun i -> buf.[i])
                    let fragment = Array.init length (fun i -> buf.[5 + i])
                    buf.RemoveRange(0, 5 + length)
                    Some
                        { ContentType = header.[0]
                          LegacyVersion = (int header.[1] <<< 8) ||| int header.[2]
                          Header = header
                          Fragment = fragment }

    /// A bare change_cipher_spec record (value 0x01), sent for middlebox
    /// compatibility (RFC 8446 §5) and ignored on receipt.
    let changeCipherSpecRecord =
        encodePlaintext ContentType.changeCipherSpec [| 1uy |]
