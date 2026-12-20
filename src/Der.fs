namespace Fsssl

/// Strict DER (Distinguished Encoding Rules) zero-copy slice reader and minimal
/// canonical encoder. Written in pure portable F# with no BCL ASN.1, Span,
/// ReadOnlyMemory, or BigInteger dependencies so the exact same code runs on
/// .NET and compiles under rbtc for rbt-os.
module Der =

    [<Struct>]
    type Slice = { Buf: byte[]; Off: int; Len: int }

    let emptySlice = { Buf = [||]; Off = 0; Len = 0 }

    let sliceOf (buf: byte[]) = { Buf = buf; Off = 0; Len = buf.Length }

    let sliceByte (s: Slice) (i: int) : byte =
        if i < 0 || i >= s.Len then invalidArg "i" "DER slice index out of range"
        s.Buf.[s.Off + i]

    let toBytes (s: Slice) : byte[] =
        if s.Len = 0 then [||]
        else
            let dst = Array.zeroCreate<byte> s.Len
            for i = 0 to s.Len - 1 do
                dst.[i] <- s.Buf.[s.Off + i]
            dst

    let sliceEqual (a: Slice) (b: Slice) : bool =
        if a.Len <> b.Len then false
        else
            let mutable eq = true
            let mutable i = 0
            while eq && i < a.Len do
                if a.Buf.[a.Off + i] <> b.Buf.[b.Off + i] then eq <- false
                i <- i + 1
            eq

    let TagBoolean = 0x01
    let TagInteger = 0x02
    let TagBitString = 0x03
    let TagOctetString = 0x04
    let TagNull = 0x05
    let TagOid = 0x06
    let TagUtf8String = 0x0C
    let TagPrintableString = 0x13
    let TagIA5String = 0x16
    let TagUtcTime = 0x17
    let TagGeneralizedTime = 0x18
    let TagSequence = 0x30
    let TagSet = 0x31

    let tagCtxPrim (n: int) = 0x80 ||| n
    let tagCtxCons (n: int) = 0xA0 ||| n

    /// Result computation expression for readable spec-mirroring DER parsers.
    type DerBuilder() =
        member _.Bind(m: Result<'a, string>, f: 'a -> Result<'b, string>) : Result<'b, string> =
            match m with
            | Ok v -> f v
            | Error e -> Error e
        member _.Return(v: 'a) : Result<'a, string> = Ok v
        member _.ReturnFrom(m: Result<'a, string>) : Result<'a, string> = m
        member _.Zero() : Result<unit, string> = Ok ()
        member _.Combine(a: Result<unit, string>, b: unit -> Result<'b, string>) : Result<'b, string> =
            match a with
            | Ok () -> b ()
            | Error e -> Error e
        member _.Delay(f: unit -> Result<'a, string>) = f
        member _.Run(f: unit -> Result<'a, string>) = f ()

    let der = DerBuilder()

    /// Strict DER reader advancing over a byte slice without copying.
    type Reader(buf: byte[], startOff: int, totalLen: int) =
        let endOff = startOff + totalLen
        let mutable pos = startOff

        member _.HasMore = pos < endOff
        member _.Remaining = endOff - pos
        member _.Position = pos

        member _.PeekTag() : int option =
            if pos < endOff then Some (int buf.[pos]) else None

        member _.ReadRawTlv() : Result<int * Slice * Slice, string> =
            if pos >= endOff then Error "DER: unexpected end of input"
            else
                let tlvStart = pos
                let tag = int buf.[pos]
                pos <- pos + 1
                // Reject high-tag-number form (not used in TLS/X.509).
                if (tag &&& 0x1F) = 0x1F then
                    Error "DER: high-tag-number form unsupported"
                elif pos >= endOff then
                    Error "DER: truncated length"
                else
                    let b0 = int buf.[pos]
                    pos <- pos + 1
                    let lenRes =
                        if b0 < 0x80 then
                            Ok b0
                        elif b0 = 0x80 then
                            Error "DER: indefinite length forbidden"
                        else
                            let n = b0 &&& 0x7F
                            if n > 4 then
                                Error "DER: length exceeds 4 bytes"
                            elif pos + n > endOff then
                                Error "DER: truncated length bytes"
                            elif buf.[pos] = 0uy then
                                Error "DER: non-minimal length encoding"
                            else
                                let mutable v = 0L
                                for i = 0 to n - 1 do
                                    v <- (v <<< 8) ||| int64 buf.[pos + i]
                                pos <- pos + n
                                if v < 128L then
                                    Error "DER: non-canonical long-form length"
                                elif v > int64 (endOff - pos) then
                                    Error "DER: length exceeds remaining input"
                                else
                                    Ok (int v)
                    match lenRes with
                    | Error e -> Error e
                    | Ok len ->
                        if len > endOff - pos then
                            Error "DER: content exceeds remaining input"
                        else
                            let contentStart = pos
                            pos <- pos + len
                            let full = { Buf = buf; Off = tlvStart; Len = pos - tlvStart }
                            let content = { Buf = buf; Off = contentStart; Len = len }
                            Ok (tag, full, content)

        member this.ReadTag(expected: int) : Result<Slice * Slice, string> =
            match this.ReadRawTlv() with
            | Error e -> Error e
            | Ok (tag, full, content) ->
                if tag <> expected then
                    Error (sprintf "DER: expected tag 0x%02x, got 0x%02x" expected tag)
                else
                    Ok (full, content)

        member this.Skip() : Result<unit, string> =
            match this.ReadRawTlv() with
            | Ok _ -> Ok ()
            | Error e -> Error e

        member this.ReadSequenceWithRaw(f: Reader -> Result<'T, string>) : Result<Slice * 'T, string> =
            match this.ReadTag TagSequence with
            | Error e -> Error e
            | Ok (full, content) ->
                let sub = Reader(content.Buf, content.Off, content.Len)
                match f sub with
                | Error e -> Error e
                | Ok v ->
                    if sub.HasMore then Error "DER: trailing bytes inside SEQUENCE"
                    else Ok (full, v)

        member this.ReadSequence(f: Reader -> Result<'T, string>) : Result<'T, string> =
            match this.ReadSequenceWithRaw f with
            | Ok (_, v) -> Ok v
            | Error e -> Error e

        member this.ReadSet(f: Reader -> Result<'T, string>) : Result<'T, string> =
            match this.ReadTag TagSet with
            | Error e -> Error e
            | Ok (_, content) ->
                let sub = Reader(content.Buf, content.Off, content.Len)
                match f sub with
                | Error e -> Error e
                | Ok v ->
                    if sub.HasMore then Error "DER: trailing bytes inside SET"
                    else Ok v

        member this.ReadRawSequence() : Result<Slice, string> =
            match this.ReadTag TagSequence with
            | Ok (full, _) -> Ok full
            | Error e -> Error e

        member this.ReadBoolean() : Result<bool, string> =
            match this.ReadTag TagBoolean with
            | Error e -> Error e
            | Ok (_, c) ->
                if c.Len <> 1 then Error "DER: invalid BOOLEAN length"
                else
                    let v = sliceByte c 0
                    if v = 0uy then Ok false
                    elif v = 0xFFuy then Ok true
                    else Error "DER: non-canonical BOOLEAN value"

        member this.ReadNull() : Result<unit, string> =
            match this.ReadTag TagNull with
            | Error e -> Error e
            | Ok (_, c) ->
                if c.Len <> 0 then Error "DER: non-empty NULL"
                else Ok ()

        member this.ReadOctetString() : Result<Slice, string> =
            match this.ReadTag TagOctetString with
            | Ok (_, c) -> Ok c
            | Error e -> Error e

        /// Read a strict DER BIT STRING returning (unusedBits, contentSlice).
        member this.ReadBitString() : Result<int * Slice, string> =
            match this.ReadTag TagBitString with
            | Error e -> Error e
            | Ok (_, c) ->
                if c.Len < 1 then Error "DER: empty BIT STRING"
                else
                    let unused = int (sliceByte c 0)
                    if unused > 7 then Error "DER: BIT STRING unused bits > 7"
                    elif c.Len = 1 && unused <> 0 then Error "DER: empty BIT STRING with unused bits"
                    else
                        let badPad =
                            if unused > 0 then
                                let last = int (sliceByte c (c.Len - 1))
                                let mask = (1 <<< unused) - 1
                                (last &&& mask) <> 0
                            else false
                        if badPad then Error "DER: non-zero padding bits in BIT STRING"
                        else Ok (unused, { Buf = c.Buf; Off = c.Off + 1; Len = c.Len - 1 })

        /// Read a strict byte-aligned DER BIT STRING (unusedBits = 0).
        member this.ReadBitStringAligned() : Result<Slice, string> =
            match this.ReadBitString() with
            | Error e -> Error e
            | Ok (0, bits) -> Ok bits
            | Ok _ -> Error "DER: expected byte-aligned BIT STRING"

        /// Read a strict DER non-negative INTEGER, stripping a single sign-guard 0x00 byte.
        member this.ReadIntegerUnsigned(maxBytes: int) : Result<byte[], string> =
            match this.ReadTag TagInteger with
            | Error e -> Error e
            | Ok (_, c) ->
                if c.Len < 1 then Error "DER: empty INTEGER"
                else
                    let b0 = sliceByte c 0
                    if b0 >= 0x80uy then Error "DER: negative INTEGER where unsigned expected"
                    elif c.Len > 1 && b0 = 0uy && sliceByte c 1 < 0x80uy then
                        Error "DER: non-minimal INTEGER leading zero"
                    else
                        let start = if b0 = 0uy && c.Len > 1 then 1 else 0
                        let n = c.Len - start
                        if n > maxBytes then Error "DER: INTEGER exceeds maximum width"
                        else
                            let out = Array.zeroCreate<byte> n
                            for i = 0 to n - 1 do
                                out.[i] <- c.Buf.[c.Off + start + i]
                            Ok out

        /// Read a strict DER signed INTEGER that fits in int64.
        member this.ReadIntegerInt64() : Result<int64, string> =
            match this.ReadTag TagInteger with
            | Error e -> Error e
            | Ok (_, c) ->
                if c.Len < 1 || c.Len > 8 then Error "DER: INTEGER out of int64 range"
                else
                    let b0 = sliceByte c 0
                    if c.Len > 1 then
                        let b1 = sliceByte c 1
                        if b0 = 0uy && b1 < 0x80uy then Error "DER: non-minimal INTEGER leading zero"
                        elif b0 = 0xFFuy && b1 >= 0x80uy then Error "DER: non-minimal INTEGER leading 0xFF"
                        else
                            let mutable v = if b0 >= 0x80uy then -1L else 0L
                            for i = 0 to c.Len - 1 do
                                v <- (v <<< 8) ||| int64 c.Buf.[c.Off + i]
                            Ok v
                    else
                        let mutable v = if b0 >= 0x80uy then -1L else 0L
                        v <- (v <<< 8) ||| int64 b0
                        Ok v

        /// Read a strict DER OBJECT IDENTIFIER as a canonical dotted string.
        member this.ReadOid() : Result<string, string> =
            match this.ReadTag TagOid with
            | Error e -> Error e
            | Ok (_, c) ->
                if c.Len < 1 then Error "DER: empty OID"
                else
                    let mutable i = 0
                    let mutable ok = true
                    let mutable err = ""
                    let parts = ResizeArray<string>()
                    let readArc () =
                        if i >= c.Len then
                            ok <- false; err <- "DER: truncated OID arc"; 0UL
                        elif sliceByte c i = 0x80uy then
                            ok <- false; err <- "DER: non-minimal OID arc"; 0UL
                        else
                            let mutable v = 0UL
                            let mutable more = true
                            let mutable digits = 0
                            while ok && more do
                                if i >= c.Len then
                                    ok <- false; err <- "DER: truncated OID arc"
                                else
                                    let b = sliceByte c i
                                    i <- i + 1
                                    if digits >= 9 then
                                        ok <- false; err <- "DER: OID arc too large"
                                    else
                                        v <- (v <<< 7) ||| uint64 (b &&& 0x7Fuy)
                                        digits <- digits + 1
                                        if (b &&& 0x80uy) = 0uy then more <- false
                            v
                    let first = readArc ()
                    if ok then
                        let a, b =
                            if first < 40UL then 0UL, first
                            elif first < 80UL then 1UL, first - 40UL
                            else 2UL, first - 80UL
                        parts.Add(string a)
                        parts.Add(string b)
                        while ok && i < c.Len do
                            let arc = readArc ()
                            if ok then parts.Add(string arc)
                    if not ok then Error err
                    else
                        let mutable s = parts.[0]
                        for k = 1 to parts.Count - 1 do
                            s <- s + "." + parts.[k]
                        Ok s

        member this.TryExplicit(ctxNum: int) (f: Reader -> Result<'T, string>) : Result<'T option, string> =
            match this.PeekTag() with
            | Some t when t = tagCtxCons ctxNum ->
                match this.ReadTag t with
                | Error e -> Error e
                | Ok (_, c) ->
                    let sub = Reader(c.Buf, c.Off, c.Len)
                    match f sub with
                    | Error e -> Error e
                    | Ok v ->
                        if sub.HasMore then Error (sprintf "DER: trailing bytes inside [%d]" ctxNum)
                        else Ok (Some v)
            | _ -> Ok None

        member this.TryImplicit(ctxNum: int) : Result<Slice option, string> =
            match this.PeekTag() with
            | Some t when t = tagCtxPrim ctxNum ->
                match this.ReadTag t with
                | Ok (_, c) -> Ok (Some c)
                | Error e -> Error e
            | _ -> Ok None

    let parseExact (buf: byte[]) (f: Reader -> Result<'T, string>) : Result<'T, string> =
        if isNull buf then Error "DER: null input"
        else
            let r = Reader(buf, 0, buf.Length)
            match f r with
            | Error e -> Error e
            | Ok v ->
                if r.HasMore then Error "DER: trailing bytes after top-level value"
                else Ok v

    // -----------------------------------------------------------------------
    // Canonical DER encoder helpers
    // -----------------------------------------------------------------------

    let private writeLength (out: ResizeArray<byte>) (len: int) =
        if len < 0x80 then
            out.Add(byte len)
        elif len <= 0xFF then
            out.Add 0x81uy; out.Add(byte len)
        elif len <= 0xFFFF then
            out.Add 0x82uy; out.Add(byte (len >>> 8)); out.Add(byte len)
        elif len <= 0xFFFFFF then
            out.Add 0x83uy; out.Add(byte (len >>> 16)); out.Add(byte (len >>> 8)); out.Add(byte len)
        else
            out.Add 0x84uy
            out.Add(byte (len >>> 24)); out.Add(byte (len >>> 16))
            out.Add(byte (len >>> 8)); out.Add(byte len)

    let writeTlv (tag: int) (content: byte[]) : byte[] =
        let out = ResizeArray<byte>(content.Length + 6)
        out.Add(byte tag)
        writeLength out content.Length
        for i = 0 to content.Length - 1 do out.Add content.[i]
        out.ToArray()

    /// Encode an unsigned big-endian byte array as a canonical positive DER INTEGER.
    let writeIntegerUnsigned (raw: byte[]) (off: int) (len: int) : byte[] =
        let mutable start = off
        let endPos = off + len
        while start < endPos - 1 && raw.[start] = 0uy do
            start <- start + 1
        let sigLen = endPos - start
        let needPad = sigLen > 0 && raw.[start] >= 0x80uy
        let contentLen = sigLen + (if needPad then 1 else 0)
        let out = ResizeArray<byte>(contentLen + 6)
        out.Add(byte TagInteger)
        writeLength out contentLen
        if needPad then out.Add 0uy
        for i = 0 to sigLen - 1 do out.Add raw.[start + i]
        out.ToArray()

    let writeSequence (items: byte[] list) : byte[] =
        let mutable total = 0
        for item in items do total <- total + item.Length
        let out = ResizeArray<byte>(total + 6)
        out.Add(byte TagSequence)
        writeLength out total
        for item in items do
            for i = 0 to item.Length - 1 do out.Add item.[i]
        out.ToArray()

    /// Decode a DER-encoded ECDSA signature SEQUENCE { r, s } into fixed-width
    /// big-endian r || s (2 * coordBytes bytes).
    let decodeEcdsaSignature (coordBytes: int) (sigDer: byte[]) : Result<byte[], string> =
        parseExact sigDer (fun r ->
            r.ReadSequence(fun seq -> der {
                let! rBytes = seq.ReadIntegerUnsigned coordBytes
                let! sBytes = seq.ReadIntegerUnsigned coordBytes
                let raw = Array.zeroCreate<byte> (2 * coordBytes)
                let copyPart (src: byte[]) (dstEnd: int) =
                    for i = 0 to src.Length - 1 do
                        raw.[dstEnd - src.Length + i] <- src.[i]
                copyPart rBytes coordBytes
                copyPart sBytes (2 * coordBytes)
                return raw
            }))

    /// Encode fixed-width big-endian r || s (2 * coordBytes bytes) as canonical DER.
    let encodeEcdsaSignature (coordBytes: int) (raw: byte[]) : byte[] =
        let rDer = writeIntegerUnsigned raw 0 coordBytes
        let sDer = writeIntegerUnsigned raw coordBytes coordBytes
        writeSequence [ rDer; sDer ]
