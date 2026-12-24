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
    Boolean bouncyCastle;

    /**
     * PEM file of the CA certificates the PLC's certificate must chain to. The certificate must
     * also name the host or IP address given to {@code connect}; pin a certificate that does not.
     */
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

    /**
     * Whether to run TLS on BouncyCastle's TLS API instead of the JDK's. By default it is used only
     * when the JDK cannot export TLS keying material (before JDK 25), no client certificate is set
     * and {@code bctls-jdk18on} is on the class path: the new password legitimation needs that
     * exporter. BouncyCastle's JSSE provider is not used, as it cannot export it either.
     */
    public TlsOptions bouncyCastle(boolean use) {
        bouncyCastle = use;
        return this;
    }
}
