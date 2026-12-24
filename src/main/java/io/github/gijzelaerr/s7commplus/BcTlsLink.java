package io.github.gijzelaerr.s7commplus;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Vector;
import java.util.logging.Logger;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.NamedGroup;
import org.bouncycastle.tls.ProtocolVersion;

import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;

/**
 * TLS inside COTP on BouncyCastle's TLS API, for JDKs before 25: the JDK's TLS cannot export
 * keying material there, and BouncyCastle's JSSE provider clears the exporter secret when the
 * handshake completes. Here the client exports the {@code EXPERIMENTAL_OMS} secret in
 * {@code notifyHandshakeComplete}, while it still exists. Only loaded when bctls-jdk18on is on
 * the class path ({@link TlsLink#useBouncyCastle}).
 */
final class BcTlsLink implements SecureLink {
    private static final Logger LOG = Logger.getLogger(BcTlsLink.class.getName());
    private static final int[] CIPHER_SUITES = {
        CipherSuite.TLS_AES_128_GCM_SHA256, CipherSuite.TLS_AES_256_GCM_SHA384, CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256, CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,
    };

    private final IsoTcpTransport transport;
    private final TlsClientProtocol protocol = new TlsClientProtocol();
    private final Client client;

    private BcTlsLink(IsoTcpTransport transport, Client client) {
        this.transport = transport;
        this.client = client;
    }

    /** The TLS client: S7 versions, suites and groups; certificate check; exporter at completion. */
    private static final class Client extends DefaultTlsClient {
        private final TlsOptions options;
        private final javax.net.ssl.X509TrustManager trust;
        private final String host;
        private byte[] omsSecret;
        private byte[] peerFingerprint;
        private boolean complete;
        private IOException certificateFailure;

        Client(TlsOptions options, javax.net.ssl.X509TrustManager trust, String host) {
            super(new BcTlsCrypto(new SecureRandom()));
            this.options = options;
            this.trust = trust;
            this.host = host;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.TLSv13.downTo(ProtocolVersion.TLSv12);
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return TlsUtils.getSupportedCipherSuites(getCrypto(), CIPHER_SUITES);
        }

        @Override
        @SuppressWarnings({"rawtypes", "unchecked"})
        protected Vector getSupportedGroups(Vector namedGroupRoles) {
            // PLCs reset the connection on groups they do not support; an S7-1500 negotiates X25519.
            Vector groups = new Vector();
            groups.add(NamedGroup.x25519);
            groups.add(NamedGroup.secp256r1);
            return groups;
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                @Override
                public void notifyServerCertificate(TlsServerCertificate serverCertificate) throws IOException {
                    TlsCertificate[] list = serverCertificate.getCertificate().getCertificateList();
                    X509Certificate[] chain = new X509Certificate[list.length];
                    try {
                        CertificateFactory factory = CertificateFactory.getInstance("X.509");
                        for (int i = 0; i < list.length; i++) {
                            chain[i] = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(list[i].getEncoded()));
                        }
                        if (chain.length == 0) {
                            throw new GeneralSecurityException("PLC presented no certificate");
                        }
                        trust.checkServerTrusted(chain, "UNKNOWN");
                        TlsLink.checkHost(options, chain[0], host);
                        peerFingerprint = Crypto.sha256(chain[0].getEncoded());
                    } catch (S7CommPlusException e) {
                        certificateFailure = e;
                        throw e;
                    } catch (GeneralSecurityException e) {
                        certificateFailure = new S7CommPlusException("PLC TLS certificate rejected: " + e.getMessage(), e);
                        throw certificateFailure;
                    }
                }

                @Override
                public org.bouncycastle.tls.TlsCredentials getClientCredentials(CertificateRequest request) {
                    return null;
                }
            };
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            complete = true;
            if (TlsUtils.isTLSv13(context)) {
                omsSecret = context.exportKeyingMaterial(TlsLink.OMS_LABEL, new byte[0], TlsLink.OMS_LENGTH);
            } else {
                LOG.warning("OMS exporter derivation needs TLS 1.3 (session is " + context.getServerVersion() + ")");
            }
        }
    }

    static BcTlsLink start(IsoTcpTransport transport, TlsOptions options, String host) throws IOException {
        javax.net.ssl.X509TrustManager trust;
        try {
            trust = TlsLink.trustManager(options);
        } catch (GeneralSecurityException e) {
            throw new S7CommPlusException("TLS setup failed: " + e.getMessage(), e);
        }
        if (options.clientCertificate != null) {
            throw new S7CommPlusException("Client certificates are not supported on BouncyCastle's TLS; use JDK 25 or later");
        }
        BcTlsLink link = new BcTlsLink(transport, new Client(options, trust, host));
        try {
            link.protocol.connect(link.client);
            link.flush();
            while (!link.client.complete) {
                link.protocol.offerInput(transport.receive());
                link.flush();
            }
        } catch (IOException e) {
            if (link.client.certificateFailure != null) {
                throw link.client.certificateFailure;
            }
            if (e instanceof S7CommPlusException) {
                throw e;
            }
            throw new S7CommPlusException("TLS handshake failed: " + e.getMessage(), e);
        }
        TlsLink.checkPin(options, link.client.peerFingerprint);
        LOG.fine("TLS session established on BouncyCastle");
        return link;
    }

    private void flush() throws IOException {
        int available = protocol.getAvailableOutputBytes();
        if (available > 0) {
            byte[] out = new byte[available];
            protocol.readOutput(out, 0, available);
            transport.send(out);
        }
    }

    @Override
    public byte[] omsSecret() {
        return client.omsSecret == null ? null : client.omsSecret.clone();
    }

    @Override
    public byte[] peerFingerprint() {
        return client.peerFingerprint == null ? null : client.peerFingerprint.clone();
    }

    @Override
    public void send(byte[] data) throws IOException {
        if (protocol.isClosed()) {
            throw new S7CommPlusException.ConnectionLostException("TLS session closed by peer");
        }
        try {
            protocol.writeApplicationData(data, 0, data.length);
            flush();
        } catch (IOException e) {
            throw lost(e);
        }
    }

    /** A TLS alert or record error ends the session; the client's own exceptions pass. */
    private IOException lost(IOException e) {
        if (e instanceof S7CommPlusException) {
            return e;
        }
        transport.close();
        return new S7CommPlusException.ConnectionLostException("TLS session failed: " + e.getMessage(), e);
    }

    @Override
    public boolean waitReadable(int millis) throws IOException {
        return protocol.getAvailableInputBytes() > 0 || transport.waitReadable(millis);
    }

    @Override
    public boolean fill() throws IOException {
        if (protocol.getAvailableInputBytes() > 0) {
            return true;
        }
        if (protocol.isClosed()) {
            throw new S7CommPlusException.ConnectionLostException("TLS session closed by peer");
        }
        byte[] records = transport.receive();
        try {
            protocol.offerInput(records);
            flush();
        } catch (IOException e) {
            throw lost(e);
        }
        return protocol.getAvailableInputBytes() > 0;
    }

    @Override
    public byte[] receive() throws IOException {
        while (true) {
            int available = protocol.getAvailableInputBytes();
            if (available > 0) {
                byte[] data = new byte[available];
                protocol.readInput(data, 0, available);
                return data;
            }
            fill();
        }
    }

    @Override
    public void setTimeout(int millis) throws IOException {
        transport.setTimeout(millis);
    }

    @Override
    public boolean connected() {
        return !protocol.isClosed() && transport.connected();
    }

    @Override
    public void close() {
        try {
            protocol.close();
            flush();
        } catch (IOException e) {
            // best effort
        }
        transport.close();
    }
}
