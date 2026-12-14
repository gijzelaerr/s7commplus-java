package io.github.gijzelaerr.s7commplus;

/** A TLS link inside COTP: the bytes, and what the handshake established. */
interface SecureLink extends Link {
    /** The 32-byte {@code EXPERIMENTAL_OMS} exporter secret of a TLS 1.3 session, or null. */
    byte[] omsSecret();

    /** SHA-256 of the PLC's certificate, or null. */
    byte[] peerFingerprint();
}
