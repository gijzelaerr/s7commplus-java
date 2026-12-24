package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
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
final class TlsLink implements SecureLink {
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

    static SecureLink start(IsoTcpTransport transport, TlsOptions options, String host, int port) throws IOException {
        if (useBouncyCastle(options)) {
            return BcTlsLink.start(transport, options, host);
        }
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
        link.established(options, host);
        return link;
    }

    static final String BC_TLS_CLASS = "org.bouncycastle.tls.TlsClientProtocol";
    static final String BC_CRYPTO_CLASS = "org.bouncycastle.crypto.digests.SHA256Digest";

    /** Whether the JDK's own TLS exports keying material (JDK 25 and later). */
    static boolean jdkExportsKeyingMaterial() {
        try {
            javax.net.ssl.ExtendedSSLSession.class.getMethod("exportKeyingMaterialData", String.class, byte[].class, int.class);
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    /** Whether BouncyCastle's TLS ({@code bctls-jdk18on} with {@code bcprov-jdk18on}) is on the class path. */
    static boolean bouncyCastleAvailable() {
        try {
            Class.forName(BC_TLS_CLASS);
            Class.forName(BC_CRYPTO_CLASS);
            return true;
        } catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }

    /**
     * Whether a session runs on BouncyCastle's TLS: when asked to, or by default when the JDK
     * cannot export keying material and BouncyCastle is there, unless a client certificate is
     * configured (which only the JDK path supports).
     */
    static boolean useBouncyCastle(TlsOptions options) {
        if (options.bouncyCastle != null) {
            return options.bouncyCastle;
        }
        return options.clientCertificate == null && !jdkExportsKeyingMaterial() && bouncyCastleAvailable();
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
        context.init(keyManagers, new TrustManager[] {trustManager(options)}, null);
        return context;
    }

    /** The PLC certificate check: against the CA file, or none (the pin, if set, is checked after the handshake). */
    static X509TrustManager trustManager(TlsOptions options) throws GeneralSecurityException, IOException {
        if (options.caCertificates != null) {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            int index = 0;
            for (Certificate certificate : readCertificates(options.caCertificates)) {
                store.setCertificateEntry("ca" + index++, certificate);
            }
            TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(store);
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509TrustManager) {
                    return (X509TrustManager) manager;
                }
            }
            throw new GeneralSecurityException("No X.509 trust manager");
        }
        if (options.pinnedFingerprint == null) {
            LOG.warning("TLS without a CA or a pinned fingerprint: the PLC certificate is not verified");
        }
        return new AcceptingTrustManager();
    }

    /**
     * Raises unless the certificate names the host connected to, when a CA file is set: as Python's
     * {@code ssl} checks it, by the subject alternative names only.
     */
    static void checkHost(TlsOptions options, X509Certificate certificate, String host) throws S7CommPlusException {
        if (options.caCertificates == null) {
            return;
        }
        try {
            Collection<List<?>> names = certificate.getSubjectAlternativeNames();
            boolean address = host.indexOf(':') >= 0 || host.matches("\\d{1,3}(\\.\\d{1,3}){3}");
            for (List<?> name : names == null ? List.<List<?>>of() : names) {
                int type = (Integer) name.get(0);
                if (address ? type == SAN_IP && InetAddress.getByName((String) name.get(1)).equals(InetAddress.getByName(host))
                        : type == SAN_DNS && dnsMatches((String) name.get(1), host)) {
                    return;
                }
            }
        } catch (CertificateException | java.net.UnknownHostException e) {
            throw new S7CommPlusException("PLC TLS certificate rejected: " + e.getMessage(), e);
        }
        throw new S7CommPlusException("PLC TLS certificate rejected: the certificate is not for " + host);
    }

    private static final int SAN_DNS = 2;
    private static final int SAN_IP = 7;

    /** Whether a certificate's DNS name, whose first label may be {@code *}, names {@code host}. */
    static boolean dnsMatches(String pattern, String host) {
        String name = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        if (pattern.startsWith("*.")) {
            int dot = name.indexOf('.');
            return dot > 0 && pattern.indexOf('.', 2) > 0 && pattern.substring(1).equalsIgnoreCase(name.substring(dot));
        }
        return pattern.equalsIgnoreCase(name);
    }

    /** Raises unless the peer certificate matches the pin, when one is set. */
    static void checkPin(TlsOptions options, byte[] peerFingerprint) throws S7CommPlusException {
        if (options.pinnedFingerprint == null) {
            return;
        }
        if (peerFingerprint == null) {
            throw new S7CommPlusException("PLC did not present a TLS certificate to pin");
        }
        if (!MessageDigest.isEqual(peerFingerprint, options.pinnedFingerprint)) {
            throw new S7CommPlusException("PLC TLS certificate does not match the pinned fingerprint (expected "
                    + ByteWriter.hex(options.pinnedFingerprint) + ", got " + ByteWriter.hex(peerFingerprint) + ")");
        }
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
                throw new S7CommPlusException.ConnectionLostException("TLS session closed by the PLC");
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

    private void established(TlsOptions options, String host) throws IOException {
        SSLSession session = engine.getSession();
        try {
            Certificate[] peer = session.getPeerCertificates();
            if (peer.length > 0) {
                peerFingerprint = Crypto.sha256(peer[0].getEncoded());
                checkHost(options, (X509Certificate) peer[0], host);
            }
        } catch (javax.net.ssl.SSLPeerUnverifiedException | java.security.cert.CertificateEncodingException e) {
            peerFingerprint = null;
        }
        checkPin(options, peerFingerprint);
        if (!"TLSv1.3".equals(session.getProtocol())) {
            LOG.warning("OMS exporter derivation needs TLS 1.3 (session is " + session.getProtocol() + ")");
            return;
        }
        omsSecret = exportKeyingMaterial(session);
        if (omsSecret == null) {
            LOG.warning("This JDK cannot export TLS keying material (JDK 25 or later can, or BouncyCastle's bctls-jdk18on "
                    + "on the class path): the new password legitimation is unavailable on this session");
        }
    }

    /**
     * Whether the new legitimation can work here: the JDK exports TLS keying material (JDK 25 and
     * later), or BouncyCastle's JSSE provider is on the class path.
     */
    public static boolean keyingMaterialExportSupported() {
        return jdkExportsKeyingMaterial() || bouncyCastleAvailable();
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

    @Override
    public byte[] omsSecret() {
        return omsSecret == null ? null : omsSecret.clone();
    }

    @Override
    public byte[] peerFingerprint() {
        return peerFingerprint == null ? null : peerFingerprint.clone();
    }

    @Override
    public void send(byte[] data) throws IOException {
        ByteBuffer in = ByteBuffer.wrap(data);
        while (in.hasRemaining()) {
            ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            SSLEngineResult result = engine.wrap(in, out);
            if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
                throw new S7CommPlusException.ConnectionLostException("TLS session closed");
            }
            out.flip();
            if (out.hasRemaining()) {
                transport.send(Arrays.copyOfRange(out.array(), 0, out.limit()));
            }
        }
    }

    @Override
    public byte[] receive() throws IOException {
        while (!pump()) {
            readNet();
        }
        byte[] data = new byte[appIn.remaining()];
        appIn.get(data);
        return data;
    }

    /** Decrypts what has been received; returns whether there is application data. */
    private boolean pump() throws IOException {
        try {
            while (!appIn.hasRemaining() && netIn.hasRemaining() && unwrap()) {
                if (engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                    runTasks();
                }
                if (engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                    flush();
                }
            }
        } catch (SSLException e) {
            transport.close();
            throw new S7CommPlusException.ConnectionLostException("TLS session failed: " + e.getMessage(), e);
        }
        return appIn.hasRemaining();
    }

    @Override
    public boolean waitReadable(int millis) throws IOException {
        return pump() || transport.waitReadable(millis);
    }

    @Override
    public boolean fill() throws IOException {
        if (pump()) {
            return true;
        }
        readNet();
        return pump();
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
