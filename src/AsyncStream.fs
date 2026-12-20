namespace Fsssl

/// Duplex System.IO.Stream adapter for a TLS connection.
module AsyncStream =

    open System
    open System.Collections.Generic
    open System.Globalization
    open System.IO
    open System.Net
    open System.Runtime.InteropServices
    open System.Security.Authentication
    open System.Security.Cryptography.X509Certificates
    open System.Threading
    open System.Threading.Tasks
    open Connection
    open Constants
    open Record

    let private suites =
        CipherSuite.TLS_AES_128_GCM_SHA256 :: CipherSuite.TLS_AES_256_GCM_SHA384 ::
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256 :: tls12CipherSuites

    let private groups =
        [ if DefaultCrypto.x25519Supported then NamedGroup.x25519
          NamedGroup.secp256r1
          NamedGroup.secp384r1 ]

    let private schemes =
        [ SignatureScheme.ecdsa_secp256r1_sha256; SignatureScheme.ecdsa_secp384r1_sha384; SignatureScheme.ecdsa_secp521r1_sha512
          SignatureScheme.rsa_pss_rsae_sha256; SignatureScheme.rsa_pss_rsae_sha384; SignatureScheme.rsa_pss_rsae_sha512
          SignatureScheme.rsa_pkcs1_sha256; SignatureScheme.rsa_pkcs1_sha384; SignatureScheme.rsa_pkcs1_sha512 ]

    let private makeConfig (host: string) onVerified resume : ClientConfig =
        let name, sni =
            match IPAddress.TryParse host with
            | true, ip -> ip.ToString(), None
            | _ ->
                let dns = IdnMapping().GetAscii(host).TrimEnd('.')
                dns, Some dns
        { ServerName = sni
          CipherSuites = suites
          SupportedGroups = groups
          SupportedSignatureSchemes = schemes
          VerifyCertificate = Policy.serverWithChain name [] onVerified
          ClientCertificate = None
          KeyShareGroups = None
          Resume = resume
          EarlyData = None }

    /// TLS 1.3 and 1.2 with OS trust, DNS/IP identity checks and no early data.
    let clientConfig (host: string) : ClientConfig = makeConfig host ignore None

    // TlsConnection accepts whole arrays, not slices.
    let private payload (data: ReadOnlyMemory<byte>) =
        let mutable segment = Unchecked.defaultof<ArraySegment<byte>>
        if MemoryMarshal.TryGetArray(data, &segment) && segment.Array.Length = data.Length then segment.Array
        else data.ToArray()

    type private TlsStream(conn: TlsConnection, inner: Stream, onSession: (ResumableSession -> unit) option) =
        inherit Stream()

        let readers = new SemaphoreSlim(1, 1)
        let writers = new SemaphoreSlim(1, 1)
        let scratch = Array.zeroCreate<byte> maxFragment
        let inbound = Queue<byte[]>()
        let mutable offset = 0
        let mutable peerClosed = false
        let mutable authenticated = false
        let mutable disposed = 0
        let mutable wire = Task.CompletedTask

        let isDisposed () = Volatile.Read(&disposed) <> 0
        let checkOpen () = ObjectDisposedException.ThrowIf(isDisposed(), typeof<TlsStream>)
        let abort () =
            if Interlocked.Exchange(&disposed, 1) = 0 then inner.Dispose()

        // Under the connection lock, append ciphertext in generation order.
        // Receive can rotate write keys and emit a KeyUpdate. Never await a
        // network read or a pending write under the lock.
        let send (bytes: byte[]) (ct: CancellationToken) =
            let previous = wire
            wire <- task {
                do! previous.ConfigureAwait(false)
                let mutable sent = false
                try
                    if bytes.Length > 0 then
                        do! inner.WriteAsync(ReadOnlyMemory<byte>(bytes), ct).ConfigureAwait(false)
                    do! inner.FlushAsync(ct).ConfigureAwait(false)
                    sent <- true
                finally
                    // A used sequence number cannot be retried. During the
                    // handshake the caller still owns the transport.
                    if not sent && authenticated then abort ()
            }
            wire

        let fail (message: string) =
            if authenticated then
                abort ()
                raise (IOException(message))
            else
                raise (AuthenticationException(message))

        // Only publish after the entire batch (including any response) has
        // succeeded. Low-level authenticate leaves tickets with its caller.
        let collectTickets () =
            match onSession with
            | None -> ()
            | Some store ->
                lock conn (fun () ->
                    if not (isDisposed ()) && conn.IsHandshakeComplete && conn.NegotiatedVersion = tls13 then
                        conn.TakeSession() |> Option.iter store)

        let receive (ct: CancellationToken) = task {
            let! count = inner.ReadAsync(scratch.AsMemory(), ct).ConfigureAwait(false)
            if count = 0 then fail "TLS transport closed without close_notify"
            let bytes = if count = scratch.Length then scratch else Array.sub scratch 0 count
            let struct (events, reply) =
                lock conn (fun () ->
                    checkOpen ()
                    let result = conn.Receive bytes
                    let reply = if result.Send.Length = 0 then Task.CompletedTask else send result.Send ct
                    struct (result.Events, reply))
            do! reply.ConfigureAwait(false)
            let mutable ticket = false
            for event in events do
                match event with
                | ApplicationData bytes when bytes.Length > 0 -> inbound.Enqueue bytes
                | SessionTicket _ -> ticket <- true
                | PeerClosed -> peerClosed <- true
                | LocalFatalAlert code -> fail $"TLS local fatal alert {code}"
                | PeerAlert(level, code) when level = AlertLevel.fatal || code <> Alert.userCanceled ->
                    fail $"TLS peer fatal alert {code}"
                | _ -> ()
            if ticket && authenticated then collectTickets ()
        }

        let read (buffer: Memory<byte>) (ct: CancellationToken) = task {
            do! readers.WaitAsync(ct).ConfigureAwait(false)
            try
                checkOpen ()
                // HTTP pools use empty reads as readiness probes. Process control
                // records but leave the first plaintext byte queued.
                while inbound.Count = 0 && not peerClosed do
                    do! (receive ct).ConfigureAwait(false)
                if inbound.Count = 0 || buffer.IsEmpty then return 0
                else
                    let chunk = inbound.Peek()
                    let n = min buffer.Length (chunk.Length - offset)
                    chunk.AsMemory(offset, n).CopyTo buffer
                    offset <- offset + n
                    if offset = chunk.Length then
                        inbound.Dequeue() |> ignore
                        offset <- 0
                    return n
            finally
                readers.Release() |> ignore
        }

        let write (buffer: ReadOnlyMemory<byte>) (ct: CancellationToken) : Task = task {
            do! writers.WaitAsync(ct).ConfigureAwait(false)
            try
                checkOpen ()
                let mutable remaining = buffer
                while not remaining.IsEmpty do
                    let n = min maxFragment remaining.Length
                    let chunk = payload (remaining.Slice(0, n))
                    let pending =
                        lock conn (fun () ->
                            checkOpen ()
                            if conn.IsClosed then raise (IOException("TLS connection closed"))
                            send (conn.Send chunk) ct)
                    do! pending.ConfigureAwait(false)
                    remaining <- remaining.Slice(n)
            finally
                writers.Release() |> ignore
        }

        member this.Authenticate(ct: CancellationToken) : Task<Stream> = task {
            ct.ThrowIfCancellationRequested()
            if conn.Role = Role.Client then
                do! (send (conn.Start()) ct).ConfigureAwait(false)
            while not conn.IsHandshakeComplete && not conn.IsClosed do
                do! (receive ct).ConfigureAwait(false)
            if not conn.IsHandshakeComplete then fail "TLS peer closed during handshake"
            ct.ThrowIfCancellationRequested()
            authenticated <- true
            collectTickets ()
            return this :> Stream
        }

        override _.CanRead = not (isDisposed ())
        override _.CanWrite = not (isDisposed ())
        override _.CanSeek = false
        override _.Length = raise (NotSupportedException())
        override _.Position
            with get () = raise (NotSupportedException())
            and set _ = raise (NotSupportedException())
        override _.Seek(_, _) = raise (NotSupportedException())
        override _.SetLength _ = raise (NotSupportedException())

        override _.ReadAsync(buffer: Memory<byte>, ct) = ValueTask<int>(read buffer ct)
        override _.ReadAsync(buffer, start, count, ct) = read (Memory<byte>(buffer, start, count)) ct
        override this.Read(buffer, start, count) =
            this.ReadAsync(buffer, start, count, CancellationToken.None).GetAwaiter().GetResult()

        override _.WriteAsync(buffer: ReadOnlyMemory<byte>, ct) = ValueTask(write buffer ct)
        override _.WriteAsync(buffer, start, count, ct) = write (ReadOnlyMemory<byte>(buffer, start, count)) ct
        override this.Write(buffer, start, count) =
            this.WriteAsync(buffer, start, count, CancellationToken.None).GetAwaiter().GetResult()

        override _.FlushAsync(ct) =
            lock conn (fun () ->
                checkOpen ()
                if ct.IsCancellationRequested then Task.FromCanceled(ct) else send Array.empty ct)
        override this.Flush() = this.FlushAsync(CancellationToken.None).GetAwaiter().GetResult()

        override _.Dispose(disposing) =
            if disposing then abort ()
            base.Dispose(disposing)

    /// Perform a client or server handshake. Only a successful handshake
    /// transfers ownership of inner to the returned stream.
    let authenticate (conn: TlsConnection) (inner: Stream) (ct: CancellationToken) : Task<Stream> =
        (new TlsStream(conn, inner, None)).Authenticate(ct)

    type private CachedSession =
        { Session: ResumableSession
          Expires: int64 }

    /// Use one instance per security context. Tickets never cross instances,
    /// ALPN configurations or origins and are consumed before the first write.
    type Client(applicationProtocols: string list) =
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
            // RFC 8446 §4.6.1: at most seven days. Also limit ticket size so
            // offering it cannot overflow the ClientHello extension vector.
            let expires = min deadline (session.ObtainedAtUnixMs + int64 session.LifetimeSeconds * 1000L)
            if session.LifetimeSeconds > 0u && session.LifetimeSeconds <= 604800u && expires > now ()
               && session.Ticket.Length > 0 && session.Ticket.Length <= maxFragment then
                lock sessions (fun () ->
                    if sessions.Count >= 256 && not (sessions.ContainsKey origin) then
                        let earliest = sessions |> Seq.minBy (fun kv -> kv.Value.Expires)
                        sessions.Remove earliest.Key |> ignore
                    sessions.[origin] <- { Session = session; Expires = expires })

        /// Authenticate a server over an existing transport, offering a cached
        /// TLS 1.3 session if available. On failure the caller still owns inner.
        member _.ConnectAsync(host: string, port: int, inner: Stream, ct: CancellationToken) : Task<Stream> =
            if ct.IsCancellationRequested then Task.FromCanceled<Stream>(ct)
            else
                let origin = struct (host, port)
                let offered = take origin
                let mutable verifiedUntil = 0L
                let onVerified (path: X509Chain) =
                    // Renewed tickets must not extend trust indefinitely past a
                    // full handshake or any certificate's validity period.
                    verifiedUntil <- now () + 86400000L
                    for element in path.ChainElements do
                        verifiedUntil <- min verifiedUntil (DateTimeOffset(element.Certificate.NotAfter).ToUnixTimeMilliseconds())
                let config = makeConfig host onVerified (offered |> Option.map (fun entry -> entry.Session))
                let conn = TlsConnection.CreateClient(DefaultCrypto.provider, config, applicationProtocols = applicationProtocols)
                let remember session =
                    let deadline =
                        match offered with
                        | Some entry when conn.Resumed -> entry.Expires
                        | _ -> verifiedUntil
                    store origin deadline session
                (new TlsStream(conn, inner, Some remember)).Authenticate(ct)
