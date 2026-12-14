package io.github.gijzelaerr.s7commplus;

import java.nio.file.Path;

/**
 * TLS settings. As in s7commplus, without a CA and without a pinned fingerprint the PLC's
 * certificate is not verified (PLCs present self-signed certificates); pin it with {@link
 * #pinnedFingerprint(String)} or verify it with {@link #caCertificates(Path)}.
 */
public final class TlsOptions {
    Path caCertificates;
    Path clientCertificate;
    Path clientKey;
    byte[] pinnedFingerprint;

    /** PEM file of the CA certificates the PLC's certificate must chain to. */
    public TlsOptions caCertificates(Path pem) {
        caCertificates = pem;
        return this;
    }

    /** PEM client certificate and PKCS#8 PEM private key. */
    public TlsOptions clientCertificate(Path certificatePem, Path keyPem) {
        clientCertificate = certificatePem;
        clientKey = keyPem;
        return this;
    }

    /** The SHA-256 fingerprint of the PLC's certificate as hex ({@code :}, {@code -} and spaces allowed). */
    public TlsOptions pinnedFingerprint(String hex) {
        byte[] digest = ByteWriter.unhex(hex.replaceAll("[:\\-\\s]", ""));
        if (digest == null || digest.length != 32) {
            throw new IllegalArgumentException("A certificate fingerprint is 32 bytes of hex (SHA-256)");
        }
        pinnedFingerprint = digest;
        return this;
    }
}
