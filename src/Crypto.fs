namespace Fsssl

/// Abstractions for the cryptographic primitives that TLS 1.3 relies on.
///
/// This is the boundary the task draws: the protocol logic in this project is
/// implemented entirely against these records; the actual primitives (hashing,
/// AEAD, ECDHE, signatures, CSPRNG) are supplied from outside (see BclCrypto for
/// a System.Security.Cryptography-backed reference adapter). Nothing in here
/// implements a cipher — these are pure plug points.
module Crypto =

#if !RBT
    open System
#endif
    open Constants

#if !RBT
    /// Reusable keyed AEAD cipher instance for zero-allocation, span-native
    /// record sealing and opening. Owned by a single direction's RecordKeys
    /// and disposed on key rotation or connection close.
    type IAeadCipher =
        inherit IDisposable
        abstract Seal: nonce: ReadOnlySpan<byte> * aad: ReadOnlySpan<byte> * plaintext: ReadOnlySpan<byte> * ciphertext: Span<byte> * tag: Span<byte> -> unit
        abstract Open: nonce: ReadOnlySpan<byte> * aad: ReadOnlySpan<byte> * ciphertext: ReadOnlySpan<byte> * tag: ReadOnlySpan<byte> * plaintext: Span<byte> -> bool
#endif

    /// A hash function together with its HMAC. Both SHA-256 and SHA-384 are
    /// expressed through one shape; `OutputLength` is the digest size in bytes.
    type HashProvider =
        { OutputLength: int
          /// digest of a message
          Hash: byte[] -> byte[]
          /// HMAC(key, message)
          Hmac: byte[] -> byte[] -> byte[] }

    /// An AEAD (AES-GCM or ChaCha20-Poly1305). `Seal` returns ciphertext with
    /// the authentication tag appended; `Open` returns None on auth failure.
    type AeadProvider =
        { KeyLength: int
          NonceLength: int
          TagLength: int
          /// Seal key nonce aad plaintext -> ciphertext||tag
          Seal: byte[] -> byte[] -> byte[] -> byte[] -> byte[]
          /// Open key nonce aad ciphertext||tag -> plaintext option
          Open: byte[] -> byte[] -> byte[] -> byte[] -> byte[] option
#if !RBT
          /// Create a persistent, span-native keyed cipher for zero-alloc I/O.
          CreateCipher: byte[] -> IAeadCipher
#endif
        }

    /// (EC)DHE key agreement for one named group. `GenerateKeyPair` returns an
    /// opaque private key and the public key_share bytes as they go on the wire;
    /// `DeriveSharedSecret priv peerShare` returns the raw shared secret.
    type KexProvider =
        { GenerateKeyPair: unit -> byte[] * byte[]
          DeriveSharedSecret: byte[] -> byte[] -> byte[] }

    /// Everything the protocol needs, looked up by negotiated identifier so the
    /// state machine never hard-codes a concrete algorithm.
    type CryptoProvider =
        { /// cryptographically secure random bytes
          Random: int -> byte[]
          /// hash provider for a hash algorithm
          Hash: HashAlgorithm -> HashProvider
          /// AEAD provider for a cipher suite id
          Aead: int -> AeadProvider
          /// key-exchange provider for a named group id
          Kex: int -> KexProvider
          /// VerifySignature endEntityCertDer scheme signedData signature -> valid?
          VerifySignature: byte[] -> int -> byte[] -> byte[] -> bool }

    /// Convenience: get the hash provider implied by a cipher suite.
    let hashFor (crypto: CryptoProvider) (cipherSuite: int) =
        crypto.Hash(hashOfCipherSuite cipherSuite)
