package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.logging.Logger;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * TLS inside COTP: S7CommPlus carries TLS records as the data of COTP data TPDUs, so the TPKT and
 * COTP headers stay outside the encryption. An {@link SSLEngine} runs over the transport.
 *
 * <p>The OMS secret that the new password legitimation needs is the RFC 8446 exporter with label
 * {@code EXPERIMENTAL_OMS}, an empty context and 32 bytes. The JDK exports keying material from
 * JDK 25 (JDK-8341346); on older JDKs the secret is unavailable and only the legacy legitimation
 * works.
 */
final class TlsLink implements Link {
    private static final Logger LOG = Logger.getLogger(TlsLink.class.getName());
    static final String OMS_LABEL = "EXPERIMENTAL_OMS";
    static final int OMS_LENGTH = 32;
    private static final String[] TLS12_SUITES = {
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_CBC_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA256",
    };

    private final IsoTcpTransport transport;
    private final SSLEngine engine;
    private ByteBuffer netIn;
    private ByteBuffer appIn;
    private byte[] omsSecret;
    private byte[] peerFingerprint;

    private TlsLink(IsoTcpTransport transport, SSLEngine engine) {
        this.transport = transport;
        this.engine = engine;
        SSLSession session = engine.getSession();
        netIn = ByteBuffer.allocate(session.getPacketBufferSize());
        netIn.flip();
        appIn = ByteBuffer.allocate(session.getApplicationBufferSize());
        appIn.flip();
    }

    static TlsLink start(IsoTcpTransport transport, TlsOptions options, String host, int port) throws IOException {
        SSLEngine engine;
        try {
            engine = context(options).createSSLEngine(host, port);
        } catch (GeneralSecurityException e) {
            throw new S7CommPlusException("TLS setup failed: " + e.getMessage(), e);
        }
        engine.setUseClientMode(true);
        List<String> protocols = new ArrayList<>();
        for (String protocol : engine.getSupportedProtocols()) {
            if (protocol.equals("TLSv1.3") || protocol.equals("TLSv1.2")) {
                protocols.add(protocol);
            }
        }
        engine.setEnabledProtocols(protocols.toArray(new String[0]));
        List<String> suites = new ArrayList<>();
        List<String> supported = Arrays.asList(engine.getSupportedCipherSuites());
        for (String suite : engine.getEnabledCipherSuites()) {
            if (suite.startsWith("TLS_AES_") || suite.startsWith("TLS_CHACHA20_")) {
                suites.add(suite);
            }
        }
        for (String suite : TLS12_SUITES) {
            if (supported.contains(suite)) {
                suites.add(suite);
            }
        }
        engine.setEnabledCipherSuites(suites.toArray(new String[0]));
        SSLParameters parameters = engine.getSSLParameters();
        try {
            // SSLParameters.setNamedGroups exists from JDK 20: PLCs reset the connection on groups they
            // do not support, and X25519 is the one an S7-1500 negotiates.
            Method setNamedGroups = SSLParameters.class.getMethod("setNamedGroups", String[].class);
            setNamedGroups.invoke(parameters, (Object) new String[] {"x25519", "secp256r1"});
        } catch (ReflectiveOperationException e) {
            LOG.fine("Cannot restrict TLS groups on this JDK; set jdk.tls.namedGroups=x25519 if the PLC refuses the handshake");
        }
        engine.setSSLParameters(parameters);
        TlsLink link = new TlsLink(transport, engine);
        link.handshake();
        link.established(options);
        return link;
    }

    private static SSLContext context(TlsOptions options) throws GeneralSecurityException, IOException {
        SSLContext context = SSLContext.getInstance("TLS");
        KeyManager[] keyManagers = null;
        if (options.clientCertificate != null && options.clientKey != null) {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            Collection<? extends Certificate> chain = readCertificates(options.clientCertificate);
            store.setKeyEntry("client", readPrivateKey(options.clientKey), new char[0], chain.toArray(new Certificate[0]));
            KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            factory.init(store, new char[0]);
            keyManagers = factory.getKeyManagers();
        }
        TrustManager[] trustManagers;
        if (options.caCertificates != null) {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            int index = 0;
            for (Certificate certificate : readCertificates(options.caCertificates)) {
                store.setCertificateEntry("ca" + index++, certificate);
            }
            TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(store);
            trustManagers = factory.getTrustManagers();
        } else {
            if (options.pinnedFingerprint == null) {
                LOG.warning("TLS without a CA or a pinned fingerprint: the PLC certificate is not verified");
            }
            trustManagers = new TrustManager[] {new AcceptingTrustManager()};
        }
        context.init(keyManagers, trustManagers, null);
        return context;
    }

    /** Accepts any certificate; the fingerprint pin, if set, is checked after the handshake. */
    private static final class AcceptingTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("not a server");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // checked by the pin after the handshake
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    private static Collection<? extends Certificate> readCertificates(java.nio.file.Path pem) throws IOException, CertificateException {
        try (InputStream in = Files.newInputStream(pem)) {
            return CertificateFactory.getInstance("X.509").generateCertificates(in);
        }
    }

    private static PrivateKey readPrivateKey(java.nio.file.Path pem) throws IOException, GeneralSecurityException {
        String text = Files.readString(pem);
        if (!text.contains("BEGIN PRIVATE KEY")) {
            throw new GeneralSecurityException("The client key must be an unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY)");
        }
        String base64 = text.replaceAll("-----[^-]+-----", "").replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(base64);
        for (String algorithm : new String[] {"RSA", "EC", "Ed25519"}) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (GeneralSecurityException e) {
                // try the next algorithm
            }
        }
        throw new GeneralSecurityException("Unsupported client key algorithm");
    }

    private void flush() throws IOException {
        ByteBuffer empty = ByteBuffer.allocate(0);
        while (true) {
            ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            SSLEngineResult result = engine.wrap(empty, out);
            out.flip();
            if (out.hasRemaining()) {
                transport.send(Arrays.copyOfRange(out.array(), 0, out.limit()));
            }
            if (result.getHandshakeStatus() != SSLEngineResult.HandshakeStatus.NEED_WRAP
                    || result.getStatus() == SSLEngineResult.Status.CLOSED) {
                return;
            }
        }
    }

    private void readNet() throws IOException {
        byte[] chunk = transport.receive();
        netIn.compact();
        if (netIn.remaining() < chunk.length) {
            ByteBuffer larger = ByteBuffer.allocate(netIn.position() + chunk.length + 1024);
            netIn.flip();
            larger.put(netIn);
            netIn = larger;
        }
        netIn.put(chunk);
        netIn.flip();
    }

    /** Unwraps what is buffered; returns false when more network bytes are needed. */
    private boolean unwrap() throws IOException {
        appIn.compact();
        SSLEngineResult result;
        try {
            result = engine.unwrap(netIn, appIn);
        } finally {
            appIn.flip();
        }
        switch (result.getStatus()) {
            case BUFFER_UNDERFLOW:
                return false;
            case BUFFER_OVERFLOW: {
                ByteBuffer larger = ByteBuffer.allocate(appIn.capacity() * 2);
                larger.put(appIn);
                larger.flip();
                appIn = larger;
                return true;
            }
            case CLOSED:
                throw new S7CommPlusException("TLS session closed by the PLC");
            default:
                return true;
        }
    }

    private void runTasks() {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null) {
            task.run();
        }
    }

    private void handshake() throws IOException {
        engine.beginHandshake();
        while (true) {
            SSLEngineResult.HandshakeStatus status = engine.getHandshakeStatus();
            switch (status) {
                case NEED_WRAP:
                    flush();
                    break;
                case NEED_UNWRAP:
                case NEED_UNWRAP_AGAIN:
                    if (!unwrap()) {
                        readNet();
                    }
                    break;
                case NEED_TASK:
                    runTasks();
                    break;
                case FINISHED:
                case NOT_HANDSHAKING:
                    return;
                default:
                    throw new SSLException("Unexpected handshake status " + status);
            }
        }
    }

    private void established(TlsOptions options) throws IOException {
        SSLSession session = engine.getSession();
        try {
            Certificate[] peer = session.getPeerCertificates();
            if (peer.length > 0) {
                peerFingerprint = Crypto.sha256(peer[0].getEncoded());
            }
        } catch (javax.net.ssl.SSLPeerUnverifiedException | java.security.cert.CertificateEncodingException e) {
            peerFingerprint = null;
        }
        if (options.pinnedFingerprint != null) {
            if (peerFingerprint == null) {
                throw new S7CommPlusException("PLC did not present a TLS certificate to pin");
            }
            if (!MessageDigest.isEqual(peerFingerprint, options.pinnedFingerprint)) {
                throw new S7CommPlusException("PLC TLS certificate does not match the pinned fingerprint (expected "
                        + ByteWriter.hex(options.pinnedFingerprint) + ", got " + ByteWriter.hex(peerFingerprint) + ")");
            }
        }
        if (!"TLSv1.3".equals(session.getProtocol())) {
            LOG.warning("OMS exporter derivation needs TLS 1.3 (session is " + session.getProtocol() + ")");
            return;
        }
        omsSecret = exportKeyingMaterial(session);
        if (omsSecret == null) {
            LOG.warning("This JDK cannot export TLS keying material (JDK 25 or later can): the new password "
                    + "legitimation is unavailable on this session");
        }
    }

    /** Whether this JDK exports TLS keying material (JDK 25 and later), which the new legitimation needs. */
    public static boolean keyingMaterialExportSupported() {
        try {
            javax.net.ssl.ExtendedSSLSession.class.getMethod("exportKeyingMaterialData", String.class, byte[].class, int.class);
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    /** The RFC 8446 exporter for the OMS label, through JDK 25's ExtendedSSLSession, or null. */
    static byte[] exportKeyingMaterial(SSLSession session) {
        if (!(session instanceof javax.net.ssl.ExtendedSSLSession)) {
            return null;
        }
        try {
            Method method = javax.net.ssl.ExtendedSSLSession.class.getMethod("exportKeyingMaterialData", String.class,
                    byte[].class, int.class);
            return (byte[]) method.invoke(session, OMS_LABEL, new byte[0], OMS_LENGTH);
        } catch (ReflectiveOperationException | RuntimeException e) {
            LOG.fine("TLS keying material export failed: " + e);
            return null;
        }
    }

    byte[] omsSecret() {
        return omsSecret == null ? null : omsSecret.clone();
    }

    byte[] peerFingerprint() {
        return peerFingerprint == null ? null : peerFingerprint.clone();
    }

    @Override
    public void send(byte[] data) throws IOException {
        ByteBuffer in = ByteBuffer.wrap(data);
        while (in.hasRemaining()) {
            ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            SSLEngineResult result = engine.wrap(in, out);
            if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
                throw new S7CommPlusException("TLS session closed");
            }
            out.flip();
            if (out.hasRemaining()) {
                transport.send(Arrays.copyOfRange(out.array(), 0, out.limit()));
            }
        }
    }

    @Override
    public byte[] receive() throws IOException {
        while (!appIn.hasRemaining()) {
            if (!netIn.hasRemaining() || !unwrap()) {
                readNet();
                continue;
            }
            if (engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                runTasks();
            }
            if (engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                flush();
            }
        }
        byte[] data = new byte[appIn.remaining()];
        appIn.get(data);
        return data;
    }

    @Override
    public void setTimeout(int millis) throws IOException {
        transport.setTimeout(millis);
    }

    @Override
    public boolean connected() {
        return transport.connected();
    }

    @Override
    public void close() {
        try {
            engine.closeOutbound();
            if (transport.connected()) {
                flush();
            }
        } catch (IOException | RuntimeException e) {
            // best effort
        }
        transport.close();
    }
}
