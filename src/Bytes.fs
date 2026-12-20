namespace Fsssl

/// Big-endian byte (de)serialization primitives used across the wire format.
/// TLS encodes everything as network-order integers and length-prefixed
/// "vectors", so these two helpers cover almost all of the framing.
module Bytes =

    open System
    open System.Collections.Generic

    /// Append-only big-endian writer backed by a growable buffer.
    type Writer() =
        let buf = List<byte>()

        member _.Length = buf.Count
        member _.Bytes = buf.ToArray()

        member _.WriteByte(b: byte) = buf.Add b
        member _.WriteBytes(bs: byte[]) = buf.AddRange bs

        member this.WriteU8(v: int) =
            if v < 0 || v > 0xFF then invalidArg "v" "u8 out of range"
            buf.Add(byte v)

        member _.WriteU16(v: int) =
            if v < 0 || v > 0xFFFF then invalidArg "v" "u16 out of range"
            buf.Add(byte (v >>> 8))
            buf.Add(byte v)

        member _.WriteU24(v: int) =
            if v < 0 || v > 0xFFFFFF then invalidArg "v" "u24 out of range"
            buf.Add(byte (v >>> 16))
            buf.Add(byte (v >>> 8))
            buf.Add(byte v)

        member _.WriteU32(v: uint32) =
            buf.Add(byte (v >>> 24))
            buf.Add(byte (v >>> 16))
            buf.Add(byte (v >>> 8))
            buf.Add(byte v)

        /// Write a length-prefixed vector. `lenBytes` is the width of the length
        /// header (1..4); `body` writes the contents into a nested writer.
        member this.WriteVector (lenBytes: int) (body: Writer -> unit) =
            let inner = Writer()
            body inner
            let bs = inner.Bytes
            match lenBytes with
            | 1 -> this.WriteU8 bs.Length
            | 2 -> this.WriteU16 bs.Length
            | 3 -> this.WriteU24 bs.Length
            | 4 -> this.WriteU32(uint32 bs.Length)
            | _ -> invalidArg "lenBytes" "must be 1..4"
            buf.AddRange bs

        member this.WriteVectorBytes (lenBytes: int) (bs: byte[]) =
            this.WriteVector lenBytes (fun w -> w.WriteBytes bs)

    exception DecodeEndOfStream of message: string

    /// Bounds-checked big-endian reader over a slice of a byte array.
    type Reader(data: byte[], offset: int, length: int) =
        let mutable pos = offset
        let limit = offset + length

        new(data: byte[]) = Reader(data, 0, data.Length)

        member _.Position = pos
        member _.Remaining = limit - pos
        member _.HasMore = pos < limit

        member private _.Ensure(n: int) =
            if pos + n > limit then
                raise (DecodeEndOfStream "TLS decode: unexpected end of data")

        member this.ReadByte() =
            this.Ensure 1
            let b = data.[pos]
            pos <- pos + 1
            b

        member this.ReadU8() = int (this.ReadByte())

        member this.ReadU16() =
            this.Ensure 2
            let v = (int data.[pos] <<< 8) ||| int data.[pos + 1]
            pos <- pos + 2
            v

        member this.ReadU24() =
            this.Ensure 3
            let v = (int data.[pos] <<< 16) ||| (int data.[pos + 1] <<< 8) ||| int data.[pos + 2]
            pos <- pos + 3
            v

        member this.ReadU32() =
            this.Ensure 4
            let v =
                (uint32 data.[pos] <<< 24)
                ||| (uint32 data.[pos + 1] <<< 16)
                ||| (uint32 data.[pos + 2] <<< 8)
                ||| uint32 data.[pos + 3]
            pos <- pos + 4
            v

        member this.ReadBytes(n: int) =
            this.Ensure n
            let r = Array.sub data pos n
            pos <- pos + n
            r

        /// Read a length-prefixed vector and return its raw contents.
        member this.ReadVector(lenBytes: int) =
            let n =
                match lenBytes with
                | 1 -> this.ReadU8()
                | 2 -> this.ReadU16()
                | 3 -> this.ReadU24()
                | 4 -> int (this.ReadU32())
                | _ -> invalidArg "lenBytes" "must be 1..4"
            this.ReadBytes n

        /// Read a length-prefixed vector and return a reader scoped to it.
        member this.ReadSubReader(lenBytes: int) = Reader(this.ReadVector lenBytes)

        member this.ReadToEnd() = this.ReadBytes(limit - pos)

    /// Decode a vector body that is a packed list of u16 values.
    let readU16List (bytes: byte[]) =
        let r = Reader(bytes)
        [ while r.HasMore do
              yield r.ReadU16() ]

    let toHex (bs: byte[]) =
        let hex = "0123456789abcdef"
        let chars = Array.zeroCreate<char> (bs.Length * 2)
        for i = 0 to bs.Length - 1 do
            let b = int bs.[i]
            chars.[i * 2] <- hex.[b >>> 4]
            chars.[i * 2 + 1] <- hex.[b &&& 0xF]
        System.String(chars)

    let asciiBytes (s: string) : byte[] =
        let out = Array.zeroCreate<byte> s.Length
        for i = 0 to s.Length - 1 do
            let c = int s.[i]
            out.[i] <- if c < 128 then byte c else 63uy
        out

    let asciiString (bs: byte[]) : string =
        let chars = Array.zeroCreate<char> bs.Length
        for i = 0 to bs.Length - 1 do
            let b = int bs.[i]
            chars.[i] <- if b < 128 then char b else '?'
        System.String(chars)

    let latin1Bytes (s: string) : byte[] =
        let out = Array.zeroCreate<byte> s.Length
        for i = 0 to s.Length - 1 do
            let c = int s.[i]
            out.[i] <- if c <= 255 then byte c else 63uy
        out

    let latin1String (bs: byte[]) : string =
        let chars = Array.zeroCreate<char> bs.Length
        for i = 0 to bs.Length - 1 do
            chars.[i] <- char bs.[i]
        System.String(chars)

    /// Constant-time comparison for MACs / verify_data.
    let constantTimeEquals (a: byte[]) (b: byte[]) =
        if a.Length <> b.Length then
            false
        else
            let mutable diff = 0
            for i in 0 .. a.Length - 1 do
                diff <- diff ||| int (a.[i] ^^^ b.[i])
            diff = 0
