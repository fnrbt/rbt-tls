namespace Fsssl

/// The handshake transcript (RFC 8446 §4.4.1). We retain the raw concatenation
/// of handshake messages and hash on demand, because the transcript hash
/// algorithm is only known once the cipher suite is negotiated — the
/// ClientHello must be buffered before its hash function is chosen.
module Transcript =

    open System.Collections.Generic
    open Bytes
    open Crypto

    type Transcript() =
        let buf = List<byte>()

        /// Append a complete handshake message (header + body).
        member _.Add(message: byte[]) = buf.AddRange message

        /// Transcript-Hash(messages...) under the negotiated hash.
        member _.Hash(h: HashProvider) = h.Hash(buf.ToArray())

        member _.Bytes = buf.ToArray()

        /// HelloRetryRequest replaces ClientHello1 in the transcript with a
        /// synthetic "message_hash" message (RFC 8446 §4.4.1). Must be called
        /// when the buffer holds exactly ClientHello1, before adding the HRR.
        member this.ReplaceWithMessageHash(h: HashProvider) =
            let digest = this.Hash h
            buf.Clear()
            // Handshake { msg_type = message_hash(254); length; data = digest }
            buf.Add 254uy
            buf.Add(byte (digest.Length >>> 16))
            buf.Add(byte (digest.Length >>> 8))
            buf.Add(byte digest.Length)
            buf.AddRange digest
