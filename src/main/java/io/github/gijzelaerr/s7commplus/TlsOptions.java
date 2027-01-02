package io.github.gijzelaerr.s7commplus;

import java.nio.file.Path;

/**
 * TLS settings. They must say how to check the PLC's certificate: verify it with {@link
 * #caCertificates(Path)}, pin it with {@link #pinnedFingerprint(String)} (PLCs often present
 * self-signed certificates), or accept any with {@link #allowUntrustedCertificate(boolean)}.
 * Without one of the three, connecting throws an {@link IllegalArgumentException}.
 */
public final class TlsOptions {
    Path caCertificates;
    Path clientCertificate;
    Path clientKey;
    byte[] pinnedFingerprint;
    boolean allowUntrustedCertificate;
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
     * Accepts any certificate when neither a CA nor a fingerprint is given. The session is then
     * encrypted, but someone on the network can pose as the PLC and read the password.
     */
    public TlsOptions allowUntrustedCertificate(boolean allow) {
        allowUntrustedCertificate = allow;
        return this;
    }

    /** Throws unless the options say how to check the PLC's certificate. */
    void validate() {
        if (caCertificates == null && pinnedFingerprint == null && !allowUntrustedCertificate) {
            throw new IllegalArgumentException("TLS needs a way to check the PLC's certificate: set caCertificates or "
                    + "pinnedFingerprint, or allowUntrustedCertificate to accept any certificate");
        }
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
