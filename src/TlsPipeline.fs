namespace Fsssl

/// Zero-copy, pooled-buffer TLS pipeline directly over System.Net.Sockets.Socket.
/// Eliminates the Stream wrapper, per-record byte[] copies, and extra queuing
/// layer while preserving identical authentication, ALPN, close_notify, and
/// TLS 1.3 session-resumption semantics as AsyncStream.
module TlsPipeline =

    open System
    open System.Buffers
    open System.Collections.Generic
    open System.Globalization
    open System.IO
    open System.Net
    open System.Net.Sockets
    open System.Security.Authentication
    open System.Security.Cryptography
    open System.Security.Cryptography.X509Certificates
    open System.Threading
    open System.Threading.Tasks
    open Connection
    open Constants
    open Record

    let private defaultSuites =
        CipherSuite.TLS_AES_128_GCM_SHA256 :: CipherSuite.TLS_AES_256_GCM_SHA384 ::
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256 :: tls12CipherSuites

    let private defaultGroups =
        [ if BclCrypto.x25519Supported then NamedGroup.x25519
          NamedGroup.secp256r1
          NamedGroup.secp384r1 ]

    let private defaultSchemes =
        [ SignatureScheme.ecdsa_secp256r1_sha256; SignatureScheme.ecdsa_secp384r1_sha384; SignatureScheme.ecdsa_secp521r1_sha512
          SignatureScheme.rsa_pss_rsae_sha256; SignatureScheme.rsa_pss_rsae_sha384; SignatureScheme.rsa_pss_rsae_sha512
          SignatureScheme.rsa_pkcs1_sha256; SignatureScheme.rsa_pkcs1_sha384; SignatureScheme.rsa_pkcs1_sha512 ]

    let private makeClientConfig (host: string) onVerified resume : ClientConfig =
        let name, sni =
            match IPAddress.TryParse host with
            | true, ip -> ip.ToString(), None
            | _ ->
                let dns = IdnMapping().GetAscii(host).TrimEnd('.')
                dns, Some dns
        { ServerName = sni
          CipherSuites = defaultSuites
          SupportedGroups = defaultGroups
          SupportedSignatureSchemes = defaultSchemes
          VerifyCertificate = Policy.serverWithChain name [] onVerified
          ClientCertificate = None
          KeyShareGroups = None
          Resume = resume
          EarlyData = None }

    [<Literal>]
    let private maxPooledBufferBytes = 64 * 1024 * 1024

    /// Pooled contiguous read/write buffer implementing IBufferWriter<byte>.
    /// Sensitive by default: zeroes rented arrays before returning to ArrayPool.
    type internal PooledBuffer(initialCapacity: int, ?sensitive: bool) =
        let isSensitive = defaultArg sensitive true
        let mutable buf = ArrayPool<byte>.Shared.Rent(max 4096 initialCapacity)
        let mutable readPos = 0
        let mutable writePos = 0
        let mutable disposed = false

        let returnBuffer (old: byte[]) =
            if old.Length > 0 then
                if isSensitive then
                    CryptographicOperations.ZeroMemory(Span<byte>(old))
                ArrayPool<byte>.Shared.Return(old, false)

        let ensureFree (minBytes: int) =
            if disposed || buf.Length = 0 then
                raise (ObjectDisposedException("PooledBuffer"))
            if minBytes < 0 then
                raise (ArgumentOutOfRangeException("minBytes"))
            let free = buf.Length - writePos
            if free < minBytes then
                let live = writePos - readPos
                let needed64 = int64 live + int64 minBytes
                if needed64 > int64 maxPooledBufferBytes then
                    raise (InvalidOperationException("PooledBuffer maximum size exceeded"))
                if readPos > 0 && int64 buf.Length - int64 live >= int64 minBytes then
                    Buffer.BlockCopy(buf, readPos, buf, 0, live)
                    if isSensitive && writePos > live then
                        CryptographicOperations.ZeroMemory(Span<byte>(buf, live, writePos - live))
                    readPos <- 0
                    writePos <- live
                else
                    let mutable nextSize64 = max 4096L (int64 buf.Length * 2L)
                    while nextSize64 < needed64 do
                        nextSize64 <- nextSize64 * 2L
                    if nextSize64 > int64 maxPooledBufferBytes then
                        nextSize64 <- int64 maxPooledBufferBytes
                    let next = ArrayPool<byte>.Shared.Rent(int nextSize64)
                    if live > 0 then
                        Buffer.BlockCopy(buf, readPos, next, 0, live)
                    let old = buf
                    buf <- next
                    readPos <- 0
                    writePos <- live
                    returnBuffer old

        member _.ReadableLength = writePos - readPos
        member _.ReadableMemory = ReadOnlyMemory<byte>(buf, readPos, writePos - readPos)
        member _.ReadableSpan = ReadOnlySpan<byte>(buf, readPos, writePos - readPos)

        member _.Consume(count: int) =
            readPos <- readPos + count
            if readPos >= writePos then
                readPos <- 0
                writePos <- 0

        member _.Clear() =
            readPos <- 0
            writePos <- 0

        member _.GetWritableMemory(minBytes: int) =
            ensureFree minBytes
            Memory<byte>(buf, writePos, buf.Length - writePos)

        member _.Write(data: ReadOnlySpan<byte>) =
            if data.Length > 0 then
                ensureFree data.Length
                data.CopyTo(Span<byte>(buf, writePos, data.Length))
                writePos <- writePos + data.Length

        interface IBufferWriter<byte> with
            member _.GetMemory(sizeHint) =
                ensureFree (max 256 sizeHint)
                Memory<byte>(buf, writePos, buf.Length - writePos)
            member _.GetSpan(sizeHint) =
                ensureFree (max 256 sizeHint)
                Span<byte>(buf, writePos, buf.Length - writePos)
            member _.Advance(count) =
                if count < 0 || writePos + count > buf.Length then
                    raise (ArgumentOutOfRangeException("count"))
                writePos <- writePos + count

        interface IDisposable with
            member _.Dispose() =
                if not disposed then
                    disposed <- true
                    let old = buf
                    buf <- Array.empty<byte>
                    readPos <- 0
                    writePos <- 0
                    returnBuffer old

    /// Full-duplex zero-copy TLS transport over a connected Socket.
    /// Reads and writes acquire independent gates so concurrent Send and Receive
    /// (e.g. WebSockets) never deadlock.
    type TlsTransport internal (conn: TlsConnection, socket: Socket, onSession: (ResumableSession -> unit) option) =
        let readGate = new SemaphoreSlim(1, 1)
        let writeGate = new SemaphoreSlim(1, 1)
        let readBufLock = obj()
        let writeBufLock = obj()
        let mutable readInUse = 0
        let mutable writeInUse = 0
        let cipherIn = new PooledBuffer(maxFragment + 2048)
        let cipherOut = new PooledBuffer(maxFragment + 2048)
        let controlOut = new PooledBuffer(4096)
        let earlyPlain = new PooledBuffer(4096)
        let mutable peerClosed = false
        let mutable authenticated = false
        let mutable disposed = 0

        let isDisposed () = Volatile.Read(&disposed) <> 0
        let checkOpen () = ObjectDisposedException.ThrowIf(isDisposed(), typeof<TlsTransport>)

        let tryDisposeReadBuffers () =
            lock readBufLock (fun () ->
                if isDisposed () && readInUse = 0 then
                    (cipherIn :> IDisposable).Dispose()
                    (earlyPlain :> IDisposable).Dispose())

        let tryDisposeWriteBuffers () =
            lock writeBufLock (fun () ->
                if isDisposed () && writeInUse = 0 then
                    (cipherOut :> IDisposable).Dispose())

        let disposeBuffers () =
            lock conn (fun () ->
                (conn :> IDisposable).Dispose()
                (controlOut :> IDisposable).Dispose())
            tryDisposeReadBuffers ()
            tryDisposeWriteBuffers ()

        let acquireReadBuffers () =
            lock readBufLock (fun () ->
                checkOpen ()
                readInUse <- readInUse + 1)

        let releaseReadBuffers () =
            lock readBufLock (fun () ->
                readInUse <- readInUse - 1
                if isDisposed () && readInUse = 0 then
                    (cipherIn :> IDisposable).Dispose()
                    (earlyPlain :> IDisposable).Dispose())

        let acquireWriteBuffers () =
            lock writeBufLock (fun () ->
                checkOpen ()
                writeInUse <- writeInUse + 1)

        let releaseWriteBuffers () =
            lock writeBufLock (fun () ->
                writeInUse <- writeInUse - 1
                if isDisposed () && writeInUse = 0 then
                    (cipherOut :> IDisposable).Dispose())

        let abortInternal () =
            if Interlocked.Exchange(&disposed, 1) = 0 then
                try socket.Dispose() with _ -> ()
                disposeBuffers ()

        let fail (message: string) =
            if authenticated then
                abortInternal ()
                raise (IOException(message))
            else
                raise (AuthenticationException(message))

        let collectTickets () =
            match onSession with
            | None -> ()
            | Some store ->
                lock conn (fun () ->
                    if not (isDisposed ()) && conn.IsHandshakeComplete && conn.NegotiatedVersion = tls13 then
                        conn.TakeSession() |> Option.iter store)

        let sendAllAsync (data: ReadOnlyMemory<byte>) (ct: CancellationToken) : Task =
            task {
                let mutable remaining = data
                while not remaining.IsEmpty do
                    let! sent = socket.SendAsync(remaining, SocketFlags.None, ct).ConfigureAwait(false)
                    if sent <= 0 then
                        raise (IOException("TLS transport closed during send"))
                    remaining <- remaining.Slice(sent)
            }

        let flushControlAsync (bytes: ReadOnlyMemory<byte>) (ct: CancellationToken) : Task =
            task {
                if not bytes.IsEmpty then
                    do! writeGate.WaitAsync(ct).ConfigureAwait(false)
                    try
                        checkOpen ()
                        let mutable sent = false
                        try
                            do! sendAllAsync bytes ct
                            sent <- true
                        finally
                            if not sent && authenticated then abortInternal ()
                    finally
                        writeGate.Release() |> ignore
            }

        let processBufferedCiphertext (plaintextOut: IBufferWriter<byte>) =
            lock conn (fun () ->
                checkOpen ()
                let res = conn.ReceiveInto(cipherIn.ReadableSpan, plaintextOut, controlOut)
                if res.BytesConsumed > 0 then
                    cipherIn.Consume(res.BytesConsumed)
                let reply =
                    if controlOut.ReadableLength > 0 then
                        let copy = controlOut.ReadableSpan.ToArray()
                        controlOut.Clear()
                        copy
                    else
                        Array.empty<byte>
                struct (res, reply))

        let handleSpanResult (res: ReceiveSpanResult) (reply: byte[]) (ct: CancellationToken) : Task =
            task {
                if reply.Length > 0 then
                    do! flushControlAsync (ReadOnlyMemory<byte>(reply)) ct
                if res.PeerClosed then
                    peerClosed <- true
                match res.FatalAlert with
                | ValueSome code ->
                    if res.LocalFatal then fail $"TLS local fatal alert {code}"
                    else fail $"TLS peer fatal alert {code}"
                | ValueNone -> ()
                if res.HasSessionTicket && authenticated then
                    collectTickets ()
            }

        let readMoreFromSocketAsync (ct: CancellationToken) : Task<int> =
            task {
                let dst = cipherIn.GetWritableMemory(maxFragment + 256)
                let! count = socket.ReceiveAsync(dst, SocketFlags.None, ct).ConfigureAwait(false)
                if count = 0 then
                    fail "TLS transport closed without close_notify"
                (cipherIn :> IBufferWriter<byte>).Advance(count)
                return count
            }

        member _.NegotiatedVersion = lock conn (fun () -> conn.NegotiatedVersion)
        member _.NegotiatedApplicationProtocol = lock conn (fun () -> conn.NegotiatedApplicationProtocol)
        member _.Resumed = lock conn (fun () -> conn.Resumed)
        member _.IsClosed = isDisposed () || peerClosed || lock conn (fun () -> conn.IsClosed)

        member internal _.DisposeWithoutSocket() =
            if Interlocked.Exchange(&disposed, 1) = 0 then
                disposeBuffers ()

        member internal this.AuthenticateAsync(preReadBytes: ReadOnlyMemory<byte>, ct: CancellationToken) : Task<TlsTransport> =
            task {
                ct.ThrowIfCancellationRequested()
                acquireReadBuffers ()
                try
                    if not preReadBytes.IsEmpty then
                        cipherIn.Write(preReadBytes.Span)
                    if conn.Role = Role.Client then
                        let hello = conn.Start()
                        if hello.Length > 0 then
                            do! sendAllAsync (ReadOnlyMemory<byte>(hello)) ct
                    while not conn.IsHandshakeComplete && not conn.IsClosed do
                        if cipherIn.ReadableLength = 0 then
                            let! _ = readMoreFromSocketAsync ct
                            ()
                        let struct (res, reply) = processBufferedCiphertext earlyPlain
                        do! handleSpanResult res reply ct
                        if not conn.IsHandshakeComplete && not conn.IsClosed && res.BytesConsumed = 0 then
                            let! _ = readMoreFromSocketAsync ct
                            ()
                    if not conn.IsHandshakeComplete then
                        fail "TLS peer closed during handshake"
                    ct.ThrowIfCancellationRequested()
                    authenticated <- true
                    collectTickets ()
                    return this
                finally
                    releaseReadBuffers ()
            }

        /// Decrypt available/incoming records directly into `plaintextOut`.
        /// Returns plaintext bytes written (> 0), or 0 only on authenticated close_notify.
        member _.FillPlaintextAsync(plaintextOut: IBufferWriter<byte>, ct: CancellationToken) : ValueTask<int> =
            ValueTask<int>(task {
                do! readGate.WaitAsync(ct).ConfigureAwait(false)
                try
                    acquireReadBuffers ()
                    try
                        let mutable written = 0
                        if earlyPlain.ReadableLength > 0 then
                            let n = earlyPlain.ReadableLength
                            let dst = plaintextOut.GetSpan(n)
                            earlyPlain.ReadableSpan.CopyTo(dst)
                            plaintextOut.Advance(n)
                            earlyPlain.Clear()
                            written <- n
                        let mutable keepGoing = written = 0
                        while keepGoing && written = 0 && not peerClosed do
                            if cipherIn.ReadableLength > 0 then
                                let struct (res, reply) = processBufferedCiphertext plaintextOut
                                do! handleSpanResult res reply ct
                                written <- res.PlaintextWritten
                                if written > 0 || peerClosed then
                                    keepGoing <- false
                                elif res.BytesConsumed = 0 then
                                    let! _ = readMoreFromSocketAsync ct
                                    ()
                            else
                                let! _ = readMoreFromSocketAsync ct
                                ()
                        return written
                    finally
                        releaseReadBuffers ()
                finally
                    readGate.Release() |> ignore
            })

        /// Encrypt and send plaintext using pooled ciphertext scratch and cached IAeadCipher.
        member _.WritePlaintextAsync(data: ReadOnlyMemory<byte>, ct: CancellationToken) : ValueTask =
            ValueTask(task {
                do! writeGate.WaitAsync(ct).ConfigureAwait(false)
                try
                    acquireWriteBuffers ()
                    try
                        let mutable sent = false
                        try
                            lock conn (fun () ->
                                checkOpen ()
                                if conn.IsClosed then raise (IOException("TLS connection closed"))
                                cipherOut.Clear()
                                conn.SendInto(data.Span, cipherOut))
                            if cipherOut.ReadableLength > 0 then
                                do! sendAllAsync cipherOut.ReadableMemory ct
                                cipherOut.Clear()
                            sent <- true
                        finally
                            if not sent && authenticated then abortInternal ()
                    finally
                        releaseWriteBuffers ()
                finally
                    writeGate.Release() |> ignore
            })

        /// Encrypt and send a header segment followed by optional body segments
        /// without flattening the body into a single temporary array.
        member _.WritePlaintextSegmentsAsync(first: ReadOnlyMemory<byte>, rest: ReadOnlyMemory<byte> list, ct: CancellationToken) : ValueTask =
            ValueTask(task {
                do! writeGate.WaitAsync(ct).ConfigureAwait(false)
                try
                    acquireWriteBuffers ()
                    try
                        let mutable sent = false
                        try
                            let sealAndSend (chunk: ReadOnlyMemory<byte>) =
                                task {
                                    if not chunk.IsEmpty then
                                        lock conn (fun () ->
                                            checkOpen ()
                                            if conn.IsClosed then raise (IOException("TLS connection closed"))
                                            cipherOut.Clear()
                                            conn.SendInto(chunk.Span, cipherOut))
                                        if cipherOut.ReadableLength > 0 then
                                            do! sendAllAsync cipherOut.ReadableMemory ct
                                            cipherOut.Clear()
                                }
                            do! sealAndSend first
                            for seg in rest do
                                do! sealAndSend seg
                            sent <- true
                        finally
                            if not sent && authenticated then abortInternal ()
                    finally
                        releaseWriteBuffers ()
                finally
                    writeGate.Release() |> ignore
            })

        /// Send authenticated close_notify if open.
        member _.CloseAsync(ct: CancellationToken) : ValueTask =
            ValueTask(task {
                if not (isDisposed ()) then
                    do! writeGate.WaitAsync(ct).ConfigureAwait(false)
                    try
                        if not (isDisposed ()) then
                            let mutable acquired = false
                            try
                                acquireWriteBuffers ()
                                acquired <- true
                                lock conn (fun () ->
                                    if not (isDisposed ()) && not conn.IsClosed then
                                        cipherOut.Clear()
                                        conn.CloseInto(cipherOut))
                                if cipherOut.ReadableLength > 0 then
                                    try do! sendAllAsync cipherOut.ReadableMemory ct
                                    with _ -> ()
                                    cipherOut.Clear()
                            with
                            | :? ObjectDisposedException -> ()
                            if acquired then releaseWriteBuffers ()
                    finally
                        writeGate.Release() |> ignore
            })

        /// Immediately tear down the socket and release pooled buffers.
        member _.Abort() = abortInternal ()

        interface IDisposable with
            member _.Dispose() = abortInternal ()

    type private CachedSession =
        { Session: ResumableSession
          Expires: int64 }

    /// Isolated TLS client context: owns a host+port-scoped, single-use TLS 1.3
    /// session ticket cache and ALPN list. One instance per FetchClient/pool.
    type TlsClientContext(applicationProtocols: string list) =
        let sessions = Dictionary<struct (string * int), CachedSession>()
        let now () = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()

        let take origin =
            lock sessions (fun () ->
                let mutable entry = Unchecked.defaultof<CachedSession>
                if sessions.Remove(origin, &entry) then
                    let time = now ()
                    if entry.Session.ObtainedAtUnixMs <= time && time < entry.Expires then Some entry else None
                else None)

        let store origin deadline (session: ResumableSession) =
            let expires = min deadline (session.ObtainedAtUnixMs + int64 session.LifetimeSeconds * 1000L)
            if session.LifetimeSeconds > 0u && session.LifetimeSeconds <= 604800u && expires > now ()
               && session.Ticket.Length > 0 && session.Ticket.Length <= maxFragment then
                lock sessions (fun () ->
                    if sessions.Count >= 256 && not (sessions.ContainsKey origin) then
                        let earliest = sessions |> Seq.minBy (fun kv -> kv.Value.Expires)
                        sessions.Remove earliest.Key |> ignore
                    sessions.[origin] <- { Session = session; Expires = expires })

        member _.ApplicationProtocols = applicationProtocols

        /// Authenticate over a connected Socket (optionally passing bytes already
        /// read past a proxy CONNECT header). On failure, caller still owns `socket`.
        member _.ConnectAsync(host: string, port: int, socket: Socket, preReadBytes: ReadOnlyMemory<byte>, ct: CancellationToken) : Task<TlsTransport> =
            if ct.IsCancellationRequested then Task.FromCanceled<TlsTransport>(ct)
            else
                let origin = struct (host, port)
                let offered = take origin
                let mutable verifiedUntil = 0L
                let onVerified (path: X509Chain) =
                    verifiedUntil <- now () + 86400000L
                    for element in path.ChainElements do
                        verifiedUntil <- min verifiedUntil (DateTimeOffset(element.Certificate.NotAfter).ToUnixTimeMilliseconds())
                let config = makeClientConfig host onVerified (offered |> Option.map (fun entry -> entry.Session))
                let conn = TlsConnection.CreateClient(BclCrypto.provider, config, applicationProtocols = applicationProtocols)
                let remember session =
                    let deadline =
                        match offered with
                        | Some entry when conn.Resumed -> entry.Expires
                        | _ -> verifiedUntil
                    store origin deadline session
                let transport = new TlsTransport(conn, socket, Some remember)
                task {
                    try
                        return! transport.AuthenticateAsync(preReadBytes, ct)
                    with ex ->
                        // On handshake failure caller still owns the socket; only dispose TLS state and pooled buffers.
                        transport.DisposeWithoutSocket()
                        return raise ex
                }

    /// Low-level authenticate over a Socket for custom client or server configs.
    let authenticateSocketAsync (conn: TlsConnection) (socket: Socket) (preReadBytes: ReadOnlyMemory<byte>) (ct: CancellationToken) : Task<TlsTransport> =
        let transport = new TlsTransport(conn, socket, None)
        task {
            try
                return! transport.AuthenticateAsync(preReadBytes, ct)
            with ex ->
                transport.DisposeWithoutSocket()
                return raise ex
        }

    /// TLS 1.3 and 1.2 server, choosing its identity by requested host name on
    /// every connection, so a renewed certificate applies to the next one.
    ///
    /// `selectCredential` gets the host name in lower case, or None when the
    /// client sent none; None refuses the connection. No client certificates,
    /// session tickets or early data: use TlsConnection.CreateServer for those.
    type TlsServerContext(applicationProtocols: string list, selectCredential: string option -> Credential option) =
        let config: ServerConfig =
            { Certificate = []
              SignatureScheme = 0
              Sign = fun _ -> invalidOp "No server credential was selected"
              CipherSuites = defaultSuites
              SupportedGroups = defaultGroups
              SupportedSignatureSchemes = defaultSchemes
              RequestClientCertificate = false
              VerifyClientCertificate = Policy.rejectAll
              Tickets = None
              MaxEarlyDataSize = 0
              AntiReplay = None }

        let select (host: string option) =
            selectCredential (host |> Option.map (fun name -> name.ToLowerInvariant()))

        /// One identity for every host name.
        new(applicationProtocols: string list, credential: Credential) =
            TlsServerContext(applicationProtocols, fun (_: string option) -> Some credential)

        member _.ApplicationProtocols = applicationProtocols

        member private _.CreateConnection() =
            TlsConnection.CreateServer(BclCrypto.provider, config, select, applicationProtocols = applicationProtocols)

        /// Authenticate an accepted Socket. `preReadBytes` is TLS data already
        /// read from it; after STARTTLS it must be empty, since anything read
        /// with the command was sent in the clear. On failure the caller still
        /// owns `socket`.
        member this.AcceptAsync(socket: Socket, preReadBytes: ReadOnlyMemory<byte>, ct: CancellationToken) : Task<TlsTransport> =
            authenticateSocketAsync (this.CreateConnection()) socket preReadBytes ct

        /// Authenticate over any duplex Stream. On failure the caller still owns it.
        member this.AcceptAsync(stream: Stream, ct: CancellationToken) : Task<Stream> =
            AsyncStream.authenticate (this.CreateConnection()) stream ct
