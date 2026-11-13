namespace Fsssl

/// Blocking System.IO.Stream adapter over a TlsConnection. It drives the
/// handshake on an arbitrary inner stream (a TCP NetworkStream, a memory pipe,
/// ...) and then exposes ordinary Read/Write for application data. All TLS
/// framing/state lives in TlsConnection; this is just the I/O pump.
module Stream =

    open System
    open System.IO
    open System.Collections.Generic
    open Fsssl.Connection

    type TlsStream(conn: TlsConnection, inner: Stream, isClient: bool) =
        inherit Stream()

        let inbound = Queue<byte[]>() // decrypted application-data chunks
        let mutable chunk: byte[] = [||]
        let mutable chunkPos = 0
        let mutable peerClosed = false
        let mutable eof = false
        let readScratch = Array.zeroCreate 16384

        let writeOut (bytes: byte[]) =
            if bytes.Length > 0 then
                inner.Write(bytes, 0, bytes.Length)
                inner.Flush()

        let handleEvents (events: TlsEvent list) =
            for ev in events do
                match ev with
                | ApplicationData d -> if d.Length > 0 then inbound.Enqueue d
                | PeerClosed -> peerClosed <- true
                | LocalFatalAlert d -> raise (IOException(sprintf "TLS local fatal alert %d" d))
                | PeerAlert(level, d) ->
                    if level = Constants.AlertLevel.fatal then
                        raise (IOException(sprintf "TLS peer fatal alert %d" d))
                | HandshakeComplete
                | EarlyDataAccepted
                | EarlyDataRejected
                | SessionTicket _ -> ()

        /// Feed received bytes through the connection and flush its output.
        let pump (data: byte[]) =
            let r = conn.Receive data
            writeOut r.Send
            handleEvents r.Events

        let readMore () =
            let n = inner.Read(readScratch, 0, readScratch.Length)
            if n = 0 then
                eof <- true
                if not peerClosed then
                    raise (IOException "TLS transport closed without close_notify")
            else
                pump (Array.sub readScratch 0 n)

        /// Block until we have buffered plaintext or hit EOF/peer-close.
        let ensureData () =
            let mutable have = false
            let mutable stop = false
            while not have && not stop do
                if chunk.Length - chunkPos > 0 then
                    have <- true
                elif inbound.Count > 0 then
                    chunk <- inbound.Dequeue()
                    chunkPos <- 0
                elif peerClosed then
                    stop <- true
                elif eof then
                    raise (IOException "TLS transport closed without close_notify")
                else
                    readMore ()
            have

        member _.Connection = conn

        /// Run the handshake to completion (call once before Read/Write).
        member _.DoHandshake() =
            if isClient then writeOut (conn.Start())
            while not conn.IsHandshakeComplete && not eof && not conn.IsClosed do
                readMore ()
            if not conn.IsHandshakeComplete then
                raise (IOException "TLS handshake did not complete")

        /// Trigger a key update (optionally asking the peer to update too).
        member _.KeyUpdate(requestPeer: bool) = writeOut (conn.SendKeyUpdate requestPeer)

        member _.PeerClosed = peerClosed

        // ---- Stream contract ----
        override _.CanRead = true
        override _.CanWrite = true
        override _.CanSeek = false
        override _.CanTimeout = inner.CanTimeout
        override _.Length = raise (NotSupportedException())
        override _.Position
            with get () = raise (NotSupportedException())
            and set _ = raise (NotSupportedException())
        override _.Seek(_, _) = raise (NotSupportedException())
        override _.SetLength _ = raise (NotSupportedException())
        override _.Flush() = inner.Flush()

        override _.Read(buffer, offset, count) =
            if count = 0 then 0
            elif ensureData () then
                let avail = chunk.Length - chunkPos
                let n = min count avail
                Array.blit chunk chunkPos buffer offset n
                chunkPos <- chunkPos + n
                n
            else
                0 // clean EOF

        override _.Write(buffer, offset, count) = writeOut (conn.Send(Array.sub buffer offset count))

        /// Send close_notify. Safe to call once.
        member _.Shutdown() =
            if not conn.IsClosed then
                try writeOut (conn.Close()) with _ -> ()

        override this.Dispose(disposing) =
            if disposing then this.Shutdown()
            base.Dispose(disposing)
