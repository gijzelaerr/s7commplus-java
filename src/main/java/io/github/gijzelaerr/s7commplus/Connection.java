package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import io.github.gijzelaerr.s7commplus.sessionkey.FragmentHmac;
import io.github.gijzelaerr.s7commplus.sessionkey.KeyFamily;
import io.github.gijzelaerr.s7commplus.sessionkey.PublicKeys;
import io.github.gijzelaerr.s7commplus.sessionkey.SessionKey;

/**
 * An S7CommPlus session: session setup, request sequencing and reply matching, as s7commplus
 * {@code connection.py} and {@code _session_core.py} run them.
 *
 * <p>The connection sequence: COTP connect, InitSSL and TLS (only with TLS), CreateObject (a V1
 * frame), then the SessionSetup that echoes the ServerSessionVersion (a V2 frame). Over TLS, data
 * requests use V2 frames and carry IntegrityIds; without TLS they use the frame version of the
 * CreateObject reply.
 *
 * <p>A V1 PLC without TLS that sends a SessionKey challenge (S7-1200 before FW V4.3, S7-1500
 * before FW V2.9) gets a SecurityKey blob in the SessionSetup. Once it accepts it, every request
 * travels in a V3 frame sealed with HMAC-SHA256 under the session key and carries an IntegrityId;
 * a password is then sent with the V1 legitimation, and the key is renewed every 25 minutes.
 */
public final class Connection implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(Connection.class.getName());
    static final int MAX_STALE_RESPONSES = 16;
    static final int MAX_QUEUED_NOTIFICATIONS = 1024;
    /** How long a wait for a notification holds the lock at a time. */
    private static final int NOTIFICATION_SLICE_MILLIS = 20;

    private final String host;
    private final int port;
    private final IsoTcpTransport.ConnectionType connectionType;
    private Link link;
    private FrameReader reader;
    private int sequence;
    private long sessionId;
    private long subscriptionContainerId;
    private int protocolVersion;
    private boolean tlsActive;
    private boolean ready;
    private boolean withIntegrityId;
    private long integrityIdRead;
    private long integrityIdWrite;
    private byte[] serverSessionVersion;
    private CreateObjectReply createObjectReply;
    private Long protectionLevel;
    private byte[] omsSecret;
    private int requestTimeout = 5000;
    private int exploreTimeout = 30000;
    private int lastResponseFunction;
    private byte[] lastRawPayload;
    private final Deque<byte[]> notifications = new ArrayDeque<>();
    private byte[] sessionKey;
    private KeyFamily keyFamily = KeyFamily.S7_1500;
    private byte[] keyPublicKey;
    private String sessionKeyFingerprint;
    private Long sessionRole;
    private boolean preLegitimized;
    private int activationKeyQualifier;
    private ScheduledExecutorService renewal;
    private byte[] testKey2;
    private volatile IOException renewalFailure;
    /** An S7-1500 order number in the device string (s7commplus {@code _S7_1500_ORDER_NUMBER}). */
    private static final Pattern S7_1500_ORDER_NUMBER = Pattern.compile("(?:^|;)\\s*(?:6ES7|6AG1) 51\\d-");

    /** A connection to {@code host:port} that {@link #connect} opens; nothing is sent yet. */
    public Connection(String host, int port, IsoTcpTransport.ConnectionType connectionType) {
        this.host = host;
        this.port = port;
        this.connectionType = connectionType;
    }

    /** Options of {@link #connect}. */
    public static final class Options {
        int timeoutMillis = 5000;
        Integer requestTimeoutMillis;
        int exploreTimeoutMillis = 30000;
        TlsOptions tls;
        String password = "";
        String sessionKeyFingerprint;
        Long sessionRole;
        byte[] sessionKeyKey2;
        Long renewalIntervalMillis = 25L * 60 * 1000;

        /** Options with the defaults. */
        public Options() {
        }

        /**
         * The ServerSession.Role to ask the PLC for; null (default) sends none. 2 is what an HMI sends; 1 is
         * what TIA Portal sends, and with it an S7-1200 was reported to refuse the client while TIA Portal
         * is online.
         */
        public Options sessionRole(Long role) {
            if (role != null && (role < 0 || role > 0xffffffffL)) {
                throw new IllegalArgumentException("sessionRole must be from 0 to 0xffffffff");
            }
            sessionRole = role;
            return this;
        }

        /** The timeout of the TCP connect and the session setup, in milliseconds (default 5000). */
        public Options timeout(int millis) {
            timeoutMillis = millis;
            return this;
        }

        /** The timeout of each request after the setup, in milliseconds (default: the connect timeout). */
        public Options requestTimeout(int millis) {
            requestTimeoutMillis = millis;
            return this;
        }

        /** The timeout of EXPLORE requests, which large programs answer slowly, in milliseconds (default 30000). */
        public Options exploreTimeout(int millis) {
            exploreTimeoutMillis = millis;
            return this;
        }

        /** Runs the session over TLS (S7-1200 from FW V4.3, S7-1500 from FW V2.9). */
        public Options tls(TlsOptions options) {
            tls = options;
            return this;
        }

        /**
         * The password a V1 SessionKey session (no TLS) legitimates with during the connect. A TLS
         * session legitimates with {@link Connection#authenticate} instead.
         */
        public Options password(String value) {
            password = value == null ? "" : value;
            return this;
        }

        /**
         * The bundled public key ({@code FF:HHHHHHHHHHHHHHHH}) to use for the SessionKey when the PLC
         * advertises only its key family, or none.
         */
        public Options sessionKeyFingerprint(String fingerprint) {
            sessionKeyFingerprint = fingerprint;
            return this;
        }

        /** Milliseconds between SessionKey renewals (25 minutes); null disables them. */
        public Options sessionKeyRenewal(Long millis) {
            if (millis != null && millis <= 0) {
                throw new IllegalArgumentException("renewal interval must be positive or null");
            }
            renewalIntervalMillis = millis;
            return this;
        }

        /** A fixed key2 for the SessionKey blob, so a test emulator knows the session key. Tests only. */
        public Options sessionKeyKey2ForTesting(byte[] key2) {
            sessionKeyKey2 = key2 == null ? null : key2.clone();
            return this;
        }
    }

    /** The PLC advertised only its key family; a bundled key of it must be tried on a fresh session. */
    public static final class FamilyOnlyFingerprintException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;
        private final KeyFamily family;

        FamilyOnlyFingerprintException(KeyFamily family) {
            super(String.format("PLC advertised only its public-key family %02X", family.id));
            this.family = family;
        }

        /** The public-key family the PLC advertised. */
        public KeyFamily family() {
            return family;
        }
    }

    /** The PLC refused the session with a SessionKey candidate key. */
    public static final class CandidateRejectedException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        CandidateRejectedException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** Whether the session is set up and its link is up. */
    public boolean connected() {
        return ready && link != null && link.connected();
    }

    /** The session id the PLC assigned in its CreateObject reply. */
    public long sessionId() {
        return sessionId;
    }

    /** The object id under which this session creates subscriptions. */
    public long subscriptionContainerId() {
        return subscriptionContainerId;
    }

    /** The negotiated S7CommPlus protocol version: 1, 2 or 3. */
    public int protocolVersion() {
        return protocolVersion;
    }

    /** Whether the session runs over TLS. */
    public boolean tlsActive() {
        return tlsActive;
    }

    /** Whether the session runs with a V1 SessionKey (V3 frames sealed with HMAC-SHA256). */
    public boolean sessionKeyActive() {
        return sessionKey != null;
    }

    /** The public key of the SessionKey in use ({@code FF:HHHHHHHHHHHHHHHH}), or null without one. */
    public String sessionKeyFingerprint() {
        return sessionKey == null ? null : sessionKeyFingerprint;
    }

    /** The SessionKey's key family, or null without a SessionKey. */
    public KeyFamily sessionKeyFamily() {
        return sessionKey == null ? null : keyFamily;
    }

    /**
     * SHA-256 of the TLS certificate the PLC presented (32 bytes), or null without TLS; its hex is
     * what {@link TlsOptions#pinnedFingerprint(String)} takes.
     */
    public byte[] peerCertificateFingerprint() {
        return link instanceof SecureLink secure ? secure.peerFingerprint() : null;
    }

    /** The effective protection level read after the setup, or null if the PLC reported none. */
    public Long protectionLevel() {
        return protectionLevel;
    }

    /** The ServerSessionVersion value the PLC sent in its CreateObject reply. */
    public byte[] serverSessionVersion() {
        return serverSessionVersion == null ? null : serverSessionVersion.clone();
    }

    /** What the CreateObject reply carried. */
    public CreateObjectReply createObjectReply() {
        return createObjectReply;
    }

    /**
     * The ObjectQualifier layout data requests (and data and alarm subscription deletes) use: V2 on
     * a V1 SessionKey session, else the negotiated protocol version (s7commplus
     * {@code object_qualifier_version} with its default V1 SessionKey profile, and
     * {@code write_delete_qualifier_version}). A CPU 1512SP F-1 PN FW V1.8.4 resets the
     * connection on a V1-layout GetMultiVariables and accepts the V2 one.
     */
    public int qualifierVersion() {
        return qualifierVersion(protocolVersion, sessionKey != null);
    }

    static int qualifierVersion(int protocolVersion, boolean sessionKeyActive) {
        return sessionKeyActive && protocolVersion == Protocol.V1 ? Protocol.V2 : protocolVersion;
    }

    byte[] omsSecret() {
        return omsSecret;
    }

    void rollOmsSecret() {
        if (omsSecret != null) {
            omsSecret = Crypto.sha256(omsSecret);
        }
    }

    int lastResponseFunction() {
        return lastResponseFunction;
    }

    /** Opens the session. */
    public void connect(Options options) throws IOException {
        if (options.tls != null) {
            options.tls.validate();
        }
        sessionRole = options.sessionRole;
        requestTimeout = options.requestTimeoutMillis != null ? options.requestTimeoutMillis : options.timeoutMillis;
        exploreTimeout = options.exploreTimeoutMillis;
        try {
            IsoTcpTransport transport = new IsoTcpTransport(host, port, connectionType);
            transport.connect(options.timeoutMillis);
            link = new PlainLink(transport);
            reader = new FrameReader(link);
            if (options.tls != null) {
                initSsl();
                SecureLink tls = TlsLink.start(transport, options.tls, host, port);
                link = tls;
                reader = new FrameReader(link);
                tlsActive = true;
                omsSecret = tls.omsSecret();
            }
            createSession();
            link.setTimeout(requestTimeout);
            String override = resolveFingerprint(createObjectReply.publicKeyFingerprint(), options.sessionKeyFingerprint);
            if (override == null && unadvertisedKeyFamily() != null) {
                throw new FamilyOnlyFingerprintException(unadvertisedKeyFamily());
            }
            if (tlsActive) {
                protocolVersion = Protocol.V2;
            }
            if (serverSessionVersion == null) {
                throw new S7CommPlusException(
                        "PLC did not provide a usable ServerSessionVersion attribute; S7CommPlus session setup cannot continue");
            }
            testKey2 = options.sessionKeyKey2;
            boolean accepted;
            try {
                accepted = setupSession(override, options.sessionKeyKey2);
            } catch (IOException e) {
                if (override != null) {
                    throw new CandidateRejectedException("Session failed while trying SessionKey candidate " + override, e);
                }
                throw e;
            }
            if (!accepted) {
                if (override != null) {
                    throw new CandidateRejectedException("PLC rejected SessionKey candidate " + override, null);
                }
                throw new S7CommPlusException("S7CommPlus session setup was rejected by the PLC");
            }
            ready = true;
            if (protocolVersion == Protocol.V2) {
                if (!tlsActive) {
                    throw new S7CommPlusException("PLC reports V2 protocol but TLS is not active. V2 requires TLS.");
                }
                withIntegrityId = true;
                integrityIdRead = 0;
                integrityIdWrite = 0;
            } else if (protocolVersion >= Protocol.V3 && !tlsActive) {
                LOG.warning("PLC reports V3 protocol but TLS is not enabled. Connection may not work without TLS.");
            }
            if (sessionKey != null) {
                if (keyFamily != KeyFamily.S7_1200) {
                    activateSession();
                } else {
                    LOG.fine("Skipping the address-323 session activation for an S7-1200 key");
                }
                boolean legitimate = !options.password.isEmpty() && !preLegitimized;
                if (!options.password.isEmpty() && preLegitimized) {
                    LOG.info("PLC reports the session as already legitimized; the password is not used");
                }
                if (legitimate) {
                    v1Legitimation(options.password);
                }
                if (keyFamily == KeyFamily.S7_1200) {
                    // An S7-1200 expects both counters one further on (only the read counter after a
                    // password legitimation): s7commplus _skip_integrity_ids_after_legitimation.
                    integrityIdRead = (integrityIdRead + 1) & 0xffffffffL;
                    if (!legitimate) {
                        integrityIdWrite = (integrityIdWrite + 1) & 0xffffffffL;
                    }
                }
            }
            protectionLevel = readProtectionLevel();
            if (!options.password.isEmpty() && preLegitimized && protectionLevel != null && protectionLevel > 1) {
                LOG.warning("PLC reported the session as already legitimized, so the password was not sent, but it "
                        + "restricts access (protection level " + protectionLevel + ")");
            }
            scheduleRenewal(options.renewalIntervalMillis);
        } catch (IOException | RuntimeException e) {
            close();
            throw e;
        }
    }

    /**
     * The key candidate to use, given what the PLC advertised: null when it advertised a whole
     * fingerprint (that wins), the override when it advertised none, and the override when it
     * advertised only a family the override belongs to (s7commplus {@code _resolve_session_key_fingerprint}).
     */
    static String resolveFingerprint(String advertised, String override) throws S7CommPlusException {
        if (advertised == null) {
            return override;
        }
        if (advertised.contains(":")) {
            return null;
        }
        KeyFamily family;
        try {
            family = PublicKeys.parseFamily(advertised);
        } catch (IllegalArgumentException e) {
            throw new S7CommPlusException(e.getMessage(), e);
        }
        if (override == null) {
            throw new FamilyOnlyFingerprintException(family);
        }
        if (PublicKeys.parse(override).family() != family) {
            throw new S7CommPlusException(String.format("SessionKey candidate %s does not belong to PLC family %02X", override,
                    family.id));
        }
        return override;
    }

    /**
     * The family to probe when the PLC sends a challenge but no key id: an S7-1500 (a CPU 1512SP
     * F-1 PN on FW V1.8.4 does, and accepts the S7-1500 key TIA Portal sends; s7commplus
     * {@code _unadvertised_key_family}) or an S7-1200 (a CPU 1215C on FW V4.0; see {@link #blobKeySigns}).
     */
    private KeyFamily unadvertisedKeyFamily() {
        if (tlsActive || createObjectReply.publicKeyFingerprint() != null || createObjectReply.sessionChallenge() == null
                || serverSessionVersion == null) {
            return null;
        }
        String device = Legitimation.sessionVersionString(serverSessionVersion);
        if (device == null) {
            return null;
        }
        if (S7_1500_ORDER_NUMBER.matcher(device).find()) {
            return KeyFamily.S7_1500;
        }
        return Alarms.S7_1200_ORDER_NUMBER.matcher(device).find() ? KeyFamily.S7_1200 : null;
    }

    /**
     * Whether the key inside the SecurityKey blob signs the V3 frames, not the one derived from it: on
     * an S7-1200 that advertises no key. A CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0 resets the
     * connection on the derived key (gijzelaerr/s7commplus-python#335); the only CPU seen to do so.
     */
    private boolean blobKeySigns() {
        return unadvertisedKeyFamily() == KeyFamily.S7_1200;
    }

    private SessionKey.Handshake authenticate(byte[] challenge, String fingerprint, byte[] key2) {
        return blobKeySigns() ? SessionKey.authenticateBlobKey(challenge, fingerprint, key2)
                : SessionKey.authenticate(challenge, fingerprint, key2);
    }

    private int nextSequence() {
        int value = sequence;
        sequence = (sequence + 1) & 0xffff;
        return value;
    }

    static byte[] frame(int version, byte[] data) {
        return new ByteWriter().u8(Protocol.PROTOCOL_ID).u8(version).u16(data.length).bytes(data)
                .u8(Protocol.PROTOCOL_ID).u8(version).u16(0).toByteArray();
    }

    static byte[] requestHeader(int function, int sequence, long sessionId, int transportFlags) {
        return new ByteWriter().u8(Protocol.OPCODE_REQUEST).u16(0).u16(function).u16(0).u16(sequence).u32(sessionId)
                .u8(transportFlags).toByteArray();
    }

    private void initSsl() throws IOException {
        int seq = nextSequence();
        byte[] request = ByteWriter.concat(requestHeader(Protocol.Function.INIT_SSL, seq, 0, 0x30), new byte[4]);
        link.send(frame(Protocol.V1, request));
        // Real PLCs answer a session without TLS with ERROR2, the emulator with INIT_SSL: not checked.
        FrameReader.Message reply = reader.read(null);
        if (reply.data().length < 10) {
            throw new S7CommPlusException("InitSSL response too short");
        }
    }

    private void createSession() throws IOException {
        int seq = nextSequence();
        byte[] request = ByteWriter.concat(requestHeader(Protocol.Function.CREATE_OBJECT, seq,
                Protocol.Ids.OBJECT_NULL_SERVER_SESSION, 0x36), Requests.createObjectPayload(sessionRole));
        link.send(frame(Protocol.V1, request));
        FrameReader.Message reply = reader.read(null);
        byte[] data = reply.data();
        if (data.length < 10) {
            throw new S7CommPlusException("CreateObject response too short");
        }
        try {
            createObjectReply = CreateObjectReply.decode(Arrays.copyOfRange(data, 10, data.length));
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed CreateObject response: " + e.getMessage(), e);
        }
        if (createObjectReply.objectIds().isEmpty()) {
            throw new S7CommPlusException("CreateObject response carries no session id (return value "
                    + ReturnValue.of(createObjectReply.returnValue()) + ")");
        }
        List<Long> ids = createObjectReply.objectIds();
        sessionId = ids.get(0);
        subscriptionContainerId = ids.size() > 1 ? ids.get(1) : 0;
        protocolVersion = reply.version();
        serverSessionVersion = createObjectReply.serverSessionVersion();
        long createReturn = createObjectReply.returnValue();
        preLegitimized = createReturn != 0 && ReturnValue.of(createReturn).code() == ReturnValue.SESSION_PRE_LEGITIMIZED;
        if (serverSessionVersion == null && ReturnValue.of(createObjectReply.returnValue()).failed()) {
            throw new S7CommPlusException("PLC refused the session: return value "
                    + ReturnValue.of(createObjectReply.returnValue()));
        }
        LOG.fine(() -> String.format("Session created: id=0x%08X version=V%d", sessionId, protocolVersion));
    }

    /**
     * The SessionKey handshake for this session, or null: only V1 sessions without TLS whose
     * CreateObject reply carried a challenge, with a key to use (s7commplus {@code _try_session_key_auth}).
     */
    private SessionKey.Handshake sessionKeyHandshake(String override, byte[] key2) {
        byte[] challenge = createObjectReply.sessionChallenge();
        if (tlsActive || protocolVersion != Protocol.V1 || challenge == null) {
            return null;
        }
        String fingerprint = override != null ? override : createObjectReply.publicKeyFingerprint();
        if (fingerprint == null) {
            return null;
        }
        if (PublicKeys.get(fingerprint) == null) {
            LOG.info("SessionKey auth: no bundled public key for " + fingerprint);
            return null;
        }
        SessionKey.Handshake handshake = authenticate(challenge, fingerprint, key2);
        sessionKeyFingerprint = fingerprint;
        keyPublicKey = handshake.publicKey();
        keyFamily = handshake.family();
        return handshake;
    }

    private static byte[] securityKey(SessionKey.Handshake handshake) {
        return Requests.securityKeyStruct(SessionKey.keyId(handshake.publicKey()), SessionKey.publicKeyFlags(handshake.family()),
                SessionKey.keyId(handshake.sessionKey()), SessionKey.symmetricKeyFlags(handshake.family()), handshake.blob());
    }

    private boolean setupSession(String override, byte[] key2) throws IOException {
        SessionKey.Handshake handshake;
        try {
            handshake = sessionKeyHandshake(override, key2);
        } catch (IllegalArgumentException e) {
            LOG.warning("SessionKey auth failed: " + e.getMessage());
            handshake = null;
        }
        byte[] version = serverSessionVersion;
        if (handshake != null && handshake.family() == KeyFamily.PLCSIM) {
            version = Requests.patchPlcsimSessionVersion(version);
        }
        // TIA Portal sends the V2 qualifier when the blob's key signs; that CPU is only tested with it.
        int qualifierVersion = handshake != null && blobKeySigns() ? Protocol.V2 : protocolVersion;
        int seq = nextSequence();
        byte[] request = ByteWriter.concat(requestHeader(Protocol.Function.SET_MULTI_VARIABLES, seq, sessionId, 0x34),
                Requests.sessionSetupPayload(sessionId, version, qualifierVersion, handshake == null ? null : securityKey(handshake)));
        link.send(frame(Protocol.V2, request));
        byte[] payload = receiveReply(Protocol.Function.SET_MULTI_VARIABLES, seq);
        if (payload.length == 0) {
            return false;
        }
        try {
            long returnValue = Vlq.decodeUInt64(payload, 0).value();
            if (returnValue != 0) {
                LOG.warning("SetupSession: PLC returned " + ReturnValue.of(returnValue));
                return false;
            }
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed SetupSession response", e);
        }
        if (handshake != null) {
            sessionKey = handshake.sessionKey();
            withIntegrityId = true;
            integrityIdRead = 0;
            integrityIdWrite = 0;
            LOG.info("SecurityKey accepted by PLC, IntegrityId tracking enabled");
        }
        return true;
    }

    /** The address-323 SetVariable that activates a SessionKey session (not sent to an S7-1200). */
    private void activateSession() throws IOException {
        activationKeyQualifier = sequence;
        sendRequest(Protocol.Function.SET_VARIABLE, Requests.sessionActivatePayload(sessionId, sequence), 3);
        if (lastResponseFunction == Protocol.Function.ERROR) {
            LOG.warning("Session activation answered with the generic error function");
            return;
        }
        if (keyFamily == KeyFamily.S7_1500) {
            // The next write-class IntegrityId follows the activation's key qualifier: TIA Portal and a
            // WinCC panel activate with 4 and write with 5.
            integrityIdWrite = (activationKeyQualifier + 1) & 0xffffffffL;
        }
    }

    /**
     * The password legitimation of a V1 SessionKey session: read the challenge (address 303),
     * answer it with the blob for the key family (address 1846), as HarpoS7's proof of concept does.
     */
    private void v1Legitimation(String password) throws IOException {
        boolean s71200 = keyFamily == KeyFamily.S7_1200;
        byte[] reply = sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED,
                Requests.v1GetVarSubstreamedPayload(s71200, sessionId, Protocol.Ids.SERVER_SESSION_REQUEST, sequence), s71200 ? 3 : 4);
        byte[] challenge;
        try {
            challenge = Legitimation.decodeChallenge(reply);
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed GetVarSubStreamed response: " + e.getMessage(), e);
        }
        if (challenge.length != 20) {
            throw new S7CommPlusException("Post-auth legitimation failed: expected a 20-byte challenge");
        }
        byte[] blob = SessionKey.legitimationBlob(challenge, keyPublicKey, keyFamily, sessionKey, password);
        byte[] response = sendRequest(Protocol.Function.SET_VAR_SUBSTREAMED, Requests.v1LegitimationPayload(sessionId, blob), 4);
        checkV1LegitimationReply(response, lastRawPayload);
        LOG.info("Post-auth legitimation completed");
    }

    private static boolean legitimationRejectedCode(long code) {
        return code == ReturnValue.SERVICE_SESSION_DELEGITIMATED || code == ReturnValue.SERVICE_SESSION_DELEGITIMATED_LEGACY;
    }

    /** s7commplus {@code _check_v1_legitimation_response}: the reply as received and with its leading IntegrityId removed. */
    static void checkV1LegitimationReply(byte[] payload, byte[] rawPayload) throws S7CommPlusException {
        Long payloadSigned = null;
        long payloadValue = 0;
        for (byte[] candidate : new byte[][] {rawPayload, payload}) {
            if (candidate == null || candidate.length == 0) {
                continue;
            }
            long value;
            try {
                value = Vlq.decodeUInt64(candidate, 0).value();
            } catch (DecodeException e) {
                continue;
            }
            if (candidate == payload) {
                payloadSigned = value;
                payloadValue = value;
            }
            ReturnValue decoded = ReturnValue.of(value);
            if (decoded.source() == ReturnValue.SOURCE_OMS && decoded.generic() == ReturnValue.GENERIC_SESSION_DELEGITIMATED
                    && legitimationRejectedCode(decoded.code())) {
                throw new S7CommPlusException.AuthenticationException(
                        String.format("Post-auth legitimation rejected by PLC (wrong password): return_value=0x%X", value));
            }
            if (value < 0) {
                if (legitimationRejectedCode((short) value)) {
                    throw new S7CommPlusException.AuthenticationException(
                            String.format("Post-auth legitimation rejected by PLC (wrong password): return_value=0x%X", value));
                }
                throw new S7CommPlusException(String.format("Post-auth legitimation rejected by PLC: return_value=0x%X", value));
            }
        }
        if (payloadSigned != null && legitimationRejectedCode(payloadSigned)) {
            throw new S7CommPlusException.AuthenticationException(
                    String.format("Post-auth legitimation rejected by PLC (wrong password): return_value=0x%X", payloadValue));
        }
    }

    private void scheduleRenewal(Long intervalMillis) {
        if (intervalMillis == null || sessionKey == null) {
            return;
        }
        if (keyFamily != KeyFamily.S7_1200 && keyFamily != KeyFamily.S7_1500) {
            LOG.info("Automatic SessionKey renewal is not sent for key family " + keyFamily
                    + ", which refuses it; the PLC ends the session when the key expires, so reconnect before then");
            return;
        }
        renewal = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "s7commplus-sessionkey-renewal");
            thread.setDaemon(true);
            return thread;
        });
        renewal.scheduleWithFixedDelay(() -> {
            try {
                renewSessionKey();
            } catch (IOException | RuntimeException e) {
                renewalFailure = new S7CommPlusException("SessionKey renewal failed: " + e.getMessage(), e);
                LOG.warning("SessionKey renewal failed: " + e.getMessage());
                synchronized (this) {
                    closeLink();
                }
                renewal.shutdown();
            }
        }, intervalMillis, intervalMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Renews the SessionKey while the old one is active: read a fresh challenge, write a new
     * SecurityKey to address 1830, switch keys once the PLC accepts it (s7commplus
     * {@code _renew_session_key_locked}).
     */
    public synchronized void renewSessionKey() throws IOException {
        if (sessionKey == null || keyPublicKey == null) {
            throw new S7CommPlusException("Legacy SessionKey renewal prerequisites are unavailable");
        }
        byte[] reply = sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED,
                Requests.getVarSubstreamedPayload(sessionId, Protocol.Ids.SERVER_SESSION_REQUEST), 4);
        byte[] challenge;
        try {
            challenge = Legitimation.decodeChallenge(reply);
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed GetVarSubStreamed response: " + e.getMessage(), e);
        }
        if (challenge.length != 20) {
            throw new S7CommPlusException("SessionKey renewal returned an unexpected " + challenge.length + "-byte challenge");
        }
        SessionKey.Handshake handshake = authenticate(challenge, sessionKeyFingerprint, testKey2);
        byte[] answer = sendRequest(Protocol.Function.SET_VARIABLE,
                Requests.setVariablePayload(sessionId, Protocol.Ids.SESSION_SETUP_LEGITIMATION, securityKey(handshake)), 4);
        checkSetVariableReply(answer, false);
        sessionKey = handshake.sessionKey();
        LOG.info("Legacy SessionKey renewed");
    }

    private Long readProtectionLevel() throws IOException {
        try {
            byte[] reply = sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED,
                    Requests.getVarSubstreamedPayload(sessionId, Protocol.Ids.EFFECTIVE_PROTECTION_LEVEL), 4);
            return Legitimation.decodeProtectionLevel(reply);
        } catch (DecodeException | S7CommPlusException e) {
            if (link == null || !link.connected()) {
                throw e instanceof IOException ? (IOException) e : new S7CommPlusException(e.getMessage(), e);
            }
            LOG.warning("PLC did not report a protection level: " + e.getMessage());
            return null;
        }
    }

    /**
     * Legitimates the session with a password (and a user name, on a controller with user
     * management), as s7commplus {@code authenticate} does over TLS: the firmware picks the legacy
     * or the new exchange, and the protection level read afterwards must have dropped.
     */
    public synchronized void authenticate(String password, String username) throws IOException {
        if (!ready) {
            throw new S7CommPlusException("Not connected");
        }
        if (!tlsActive) {
            throw new S7CommPlusException("Legitimation requires TLS. Connect with TLS options.");
        }
        Long before = protectionLevel;
        if (before == null) {
            throw new S7CommPlusException("PLC does not report a protection level, so legitimation cannot be verified");
        }
        if (before <= 1) {
            LOG.info("PLC already grants full access, legitimation is not required");
            return;
        }
        if (password == null || password.isEmpty()) {
            LOG.warning("PLC restricts access (level " + before + ") but no password was provided");
            return;
        }
        Legitimation.Mode mode = Legitimation.decideMode(Legitimation.sessionVersionString(serverSessionVersion));
        if (mode == null) {
            throw new S7CommPlusException("PLC firmware version does not support legitimation");
        }
        if (!username.isEmpty() && mode == Legitimation.Mode.LEGACY) {
            throw new S7CommPlusException("PLC firmware supports only the legacy legitimation, which has no user name; "
                    + "log in with the access-level password and no username");
        }
        byte[] challenge;
        try {
            challenge = Legitimation.decodeChallenge(sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED,
                    Requests.getVarSubstreamedPayload(sessionId, Protocol.Ids.SERVER_SESSION_REQUEST), 4));
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed GetVarSubStreamed response: " + e.getMessage(), e);
        }
        byte[] response;
        long address;
        if (mode == Legitimation.Mode.LEGACY) {
            if (challenge.length != 20) {
                throw new S7CommPlusException("Unexpected legacy challenge length: " + challenge.length);
            }
            response = Legitimation.legacyResponse(password, challenge);
            address = Protocol.Ids.SERVER_SESSION_RESPONSE;
        } else {
            if (omsSecret == null) {
                throw new S7CommPlusException("New legitimation requires the TLS OMS exporter secret, which could not be "
                        + "derived from this TLS session (it needs JDK 25 or later).");
            }
            if (challenge.length < 16) {
                throw new S7CommPlusException("Unexpected new-mode challenge length: " + challenge.length);
            }
            response = Legitimation.newResponse(password, username, challenge, omsSecret);
            address = Protocol.Ids.LEGITIMATE;
        }
        byte[] reply = sendRequest(Protocol.Function.SET_VARIABLE,
                Requests.setVariablePayload(sessionId, address, Legitimation.responseValue(mode, response)), 4);
        if (mode == Legitimation.Mode.NEW) {
            rollOmsSecret();
        }
        checkSetVariableReply(reply, true);
        protectionLevel = readProtectionLevel();
        if (protectionLevel == null) {
            throw new S7CommPlusException("Legitimation outcome is unverifiable: the PLC stopped reporting its protection level");
        }
        if (protectionLevel >= before) {
            throw new S7CommPlusException.AuthenticationException("Legitimation failed, protection level unchanged at "
                    + protectionLevel + ": the password was refused");
        }
    }

    /** Raises when a SetVariable reply reports a refused write (s7commplus {@code _check_set_variable_response}). */
    void checkSetVariableReply(byte[] reply, boolean legitimation) throws S7CommPlusException {
        if (lastResponseFunction == Protocol.Function.ERROR) {
            throw new S7CommPlusException("SetVariable answered with the generic error function");
        }
        if (reply.length == 0) {
            throw new S7CommPlusException("SetVariable response is empty");
        }
        long value;
        try {
            value = Vlq.decodeUInt64(reply, 0).value();
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed SetVariable response", e);
        }
        if (legitimation && Legitimation.credentialsRefused(value)) {
            throw new S7CommPlusException.AuthenticationException(
                    String.format("Legitimation rejected by PLC (wrong password): return_value=0x%X", value));
        }
        if ((value & 0x8000) != 0) {
            throw new S7CommPlusException.ReturnValueException(String.format("SetVariable refused by PLC: return_value=0x%X", value), value);
        }
    }

    /** Re-reads the effective protection level. */
    public Long refreshProtectionLevel() throws IOException {
        protectionLevel = readProtectionLevel();
        return protectionLevel;
    }

    /**
     * Bytes a request frame adds to its payload, for sizing requests: the 4-byte frame header and
     * trailer, the 14-byte request header, the IntegrityId at its longest (5 bytes) when the
     * session sends one, and the HMAC (33 bytes) with a SessionKey. TLS, COTP and TPKT are not counted.
     */
    public int requestFrameOverhead() {
        return 4 + 14 + (usesIntegrityId() ? 5 : 0) + (sessionKey != null ? 33 : 0) + 4;
    }

    boolean usesIntegrityId() {
        return withIntegrityId && (protocolVersion >= Protocol.V2 || sessionKey != null);
    }

    /** A request frame: V3 sealed with HMAC-SHA256 under the SessionKey, else the session's version. */
    private byte[] requestFrame(byte[] request) {
        if (sessionKey != null) {
            byte[] digest = Crypto.hmacSha256(Arrays.copyOf(sessionKey, 24), request);
            return frame(Protocol.V3, ByteWriter.concat(new byte[] {0x20}, digest, request));
        }
        return frame(protocolVersion, request);
    }

    /**
     * Sends a request and returns the reply payload after its 10-byte header.
     *
     * @param integrityTail how many trailing payload bytes the IntegrityId goes before: 4 for most
     *     requests, 5 for EXPLORE
     */
    public byte[] sendRequest(int function, byte[] payload, int integrityTail) throws IOException {
        return sendRequests(function, List.of(payload), integrityTail, 1).get(0);
    }

    /**
     * Sends requests of one function, up to {@code parallel} of them before the first reply, and returns the reply
     * payloads in order. The PLC answers requests in the order it got them.
     */
    synchronized List<byte[]> sendRequests(int function, List<byte[]> payloads, int integrityTail, int parallel)
            throws IOException {
        if (renewalFailure != null) {
            throw renewalFailure;
        }
        if (!ready || link == null) {
            throw new S7CommPlusException("Not connected");
        }
        List<byte[]> replies = new ArrayList<>(payloads.size());
        Deque<Integer> waiting = new ArrayDeque<>();
        int next = 0;
        try {
            while (replies.size() < payloads.size()) {
                while (next < payloads.size() && waiting.size() < Math.max(1, parallel)) {
                    waiting.addLast(sendOnly(function, payloads.get(next++), integrityTail));
                }
                link.setTimeout(function == Protocol.Function.EXPLORE ? exploreTimeout : requestTimeout);
                replies.add(receiveReply(function, waiting.removeFirst()));
            }
            link.setTimeout(requestTimeout);
            return replies;
        } catch (IOException | RuntimeException e) {
            // Where the next reply starts in the stream, or whether one still comes, is unknown.
            closeLink();
            throw e;
        }
    }

    /** Sends a request and returns its sequence number. */
    private int sendOnly(int function, byte[] payload, int integrityTail) throws IOException {
        int seq = nextSequence();
        int flags = sessionKey != null || Protocol.Function.usesFlags34(function) ? 0x34 : 0x36;
        byte[] header = requestHeader(function, seq, sessionId, flags);
        byte[] body = payload;
        Boolean reads = null;
        if (usesIntegrityId()) {
            reads = Protocol.Function.isRead(function);
            byte[] id = Vlq.encodeUInt32(reads ? integrityIdRead : integrityIdWrite);
            if (payload.length >= integrityTail) {
                body = ByteWriter.concat(Arrays.copyOf(payload, payload.length - integrityTail), id,
                        Arrays.copyOfRange(payload, payload.length - integrityTail, payload.length));
            } else {
                body = ByteWriter.concat(id, payload);
            }
        }
        link.send(requestFrame(ByteWriter.concat(header, body)));
        if (Boolean.TRUE.equals(reads)) {
            integrityIdRead = (integrityIdRead + 1) & 0xffffffffL;
        } else if (Boolean.FALSE.equals(reads)) {
            integrityIdWrite = (integrityIdWrite + 1) & 0xffffffffL;
        }
        return seq;
    }

    /** What a message that arrives while the client waits for a reply is. */
    enum Incoming {
        /** The reply, or a message too short for a response header, which its check refuses. */
        REPLY,
        /** A reply to one of the 32767 requests before the awaited one, to skip. */
        STALE,
        /** A subscription or alarm notification, to queue. */
        NOTIFICATION
    }

    /**
     * Sorts a message that arrives while the client waits for the reply with sequence number
     * {@code seq} (s7commplus {@code _sort_incoming}, s7commplus-lean {@code sortIncoming}).
     *
     * @throws S7CommPlusException for an opcode that is neither a response nor a notification
     */
    static Incoming sortIncoming(byte[] data, int seq) throws S7CommPlusException {
        if (data.length < 10) {
            return Incoming.REPLY;
        }
        int opcode = data[0] & 0xff;
        if (opcode == Protocol.OPCODE_NOTIFICATION) {
            return Incoming.NOTIFICATION;
        }
        if (opcode != Protocol.OPCODE_RESPONSE && opcode != Protocol.OPCODE_RESPONSE2) {
            throw new S7CommPlusException(String.format("Unexpected S7CommPlus opcode 0x%02X while waiting for a response", opcode));
        }
        int replySequence = ((data[7] & 0xff) << 8) | (data[8] & 0xff);
        int distance = (seq - replySequence) & 0xffff;
        return distance > 0 && distance < 0x8000 ? Incoming.STALE : Incoming.REPLY;
    }

    /** Receives the reply with this function and sequence number, queueing notifications on the way. */
    private byte[] receiveReply(int function, int seq) throws IOException {
        int stale = 0;
        while (true) {
            byte[] data = readMessage();
            Incoming kind = sortIncoming(data, seq);
            if (kind == Incoming.NOTIFICATION) {
                if (notifications.size() >= MAX_QUEUED_NOTIFICATIONS) {
                    notifications.removeFirst();
                }
                notifications.addLast(data);
                continue;
            }
            if (kind == Incoming.STALE) {
                LOG.warning("Ignoring stale S7CommPlus response sequence " + (((data[7] & 0xff) << 8) | (data[8] & 0xff))
                        + " while waiting for " + seq);
                if (++stale > MAX_STALE_RESPONSES) {
                    throw new S7CommPlusException("Too many stale S7CommPlus responses while waiting for sequence " + seq);
                }
                continue;
            }
            if (data.length < 10) {
                throw new S7CommPlusException("Response too short");
            }
            int replyFunction = ((data[3] & 0xff) << 8) | (data[4] & 0xff);
            int replySequence = ((data[7] & 0xff) << 8) | (data[8] & 0xff);
            if (replyFunction != function && replyFunction != Protocol.Function.ERROR) {
                throw new S7CommPlusException(String.format(
                        "Response function mismatch: expected function=0x%04X, got function=0x%04X", function, replyFunction));
            }
            if (replySequence != seq) {
                throw new S7CommPlusException("Response sequence mismatch: expected seq=" + seq + ", got seq=" + replySequence);
            }
            lastResponseFunction = replyFunction;
            return responsePayload(function, Arrays.copyOfRange(data, 10, data.length));
        }
    }

    /**
     * Reads the next message and returns its application data. In a SessionKey session every
     * fragment must be a V3 frame whose HMAC checks out; a failure closes the session, whose stream
     * can no longer be trusted.
     */
    private byte[] readMessage() throws IOException {
        return readMessage(false);
    }

    /** As {@link #readMessage()}; with {@code unsolicited}, null when only SystemEvents had arrived. */
    private byte[] readMessage(boolean unsolicited) throws IOException {
        if (sessionKey == null) {
            FrameReader.Message message = unsolicited ? reader.readUnsolicited(null) : reader.read(null);
            return message == null ? null : applicationData(message);
        }
        FragmentHmac verifier = new FragmentHmac(sessionKey, keyFamily);
        try {
            FrameReader.FragmentCheck check = (version, fragment) -> {
                if (version != Protocol.V3) {
                    throw new S7CommPlusException.IntegrityException(
                            "Authenticated response used unauthenticated frame version V" + version + "; reconnect");
                }
                try {
                    return verifier.verify(fragment);
                } catch (FragmentHmac.IntegrityFailure e) {
                    throw new S7CommPlusException.IntegrityException("S7CommPlus response integrity check failed: " + e.getMessage());
                }
            };
            FrameReader.Message message = unsolicited ? reader.readUnsolicited(check) : reader.read(check);
            return message == null ? null : message.data();
        } catch (S7CommPlusException.IntegrityException e) {
            closeLink();
            throw e;
        }
    }

    /**
     * Whether a SessionKey reply carries its IntegrityId after the body rather than before it
     * (s7commplus {@code _integrity_id_follows_body}): every PLCSIM reply, GetVarSubstreamed and
     * SetVarSubstreamed on both real families, the S7-1500's write-class replies, and an S7-1200's CreateObject,
     * SetMultiVariables and SetVariable replies.
     */
    static boolean integrityIdFollowsBody(KeyFamily family, int function) {
        if (family == KeyFamily.PLCSIM) {
            return true;
        }
        if (function == Protocol.Function.GET_VAR_SUBSTREAMED || function == Protocol.Function.SET_VAR_SUBSTREAMED) {
            return true;
        }
        if (family == KeyFamily.S7_1500) {
            return function == Protocol.Function.SET_MULTI_VARIABLES || function == Protocol.Function.SET_VARIABLE
                    || function == Protocol.Function.CREATE_OBJECT || function == Protocol.Function.DELETE_OBJECT;
        }
        return function == Protocol.Function.CREATE_OBJECT || function == Protocol.Function.SET_MULTI_VARIABLES
                || function == Protocol.Function.SET_VARIABLE;
    }

    /**
     * The reply payload the parsers read: in a SessionKey session without the IntegrityId that
     * leads it, where it leads (s7commplus {@code _response_payload}). GetMultiVariables and
     * EXPLORE replies keep it after the body, where the parsers ignore it.
     */
    private byte[] responsePayload(int function, byte[] payload) {
        lastRawPayload = payload;
        if (sessionKey == null || integrityIdFollowsBody(keyFamily, function)
                || function == Protocol.Function.GET_MULTI_VARIABLES || function == Protocol.Function.EXPLORE
                || payload.length <= 1) {
            return payload;
        }
        try {
            return Arrays.copyOfRange(payload, Vlq.decodeUInt32(payload, 0).consumed(), payload.length);
        } catch (DecodeException e) {
            return payload;
        }
    }

    /** A message's application data: after the integrity envelope of a V3 frame. */
    static byte[] applicationData(FrameReader.Message message) throws S7CommPlusException {
        byte[] data = message.data();
        if (message.version() == Protocol.V3 && data.length > 0) {
            int hashLength = data[0] & 0xff;
            if (data.length <= 1 + hashLength) {
                throw new S7CommPlusException("Truncated S7CommPlus V3 integrity envelope");
            }
            return Arrays.copyOfRange(data, 1 + hashLength, data.length);
        }
        return data;
    }

    /**
     * The next notification: a queued one, else the next that arrives within {@code timeoutMillis}
     * (0: only one that has arrived). A {@link S7CommPlusException.TimeoutException} leaves the
     * session open. Other threads can send requests, and close the connection, during the wait.
     *
     * @return the notification from its opcode on
     */
    public synchronized byte[] receiveNotification(int timeoutMillis) throws IOException {
        if (timeoutMillis < 0) {
            throw new IllegalArgumentException("the timeout must be 0 or more");
        }
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        while (true) {
            long remaining = (deadline - System.nanoTime()) / 1_000_000L;
            byte[] data = nextArrived((int) Math.max(0, Math.min(remaining, NOTIFICATION_SLICE_MILLIS)));
            if (data != null) {
                return data;
            }
            if (remaining <= 0) {
                throw new S7CommPlusException.TimeoutException("No notification within " + timeoutMillis + " ms");
            }
            try {
                wait(1); // gives up the lock, to a request or close() that waits for it
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new java.io.InterruptedIOException("Interrupted while waiting for a notification");
            }
        }
    }

    /** A notification that is queued or starts to arrive within {@code millis}, or null. */
    private byte[] nextArrived(int millis) throws IOException {
        while (true) {
            byte[] data = notifications.pollFirst();
            if (data != null) {
                return data;
            }
            if (renewalFailure != null) {
                throw renewalFailure;
            }
            if (!ready || link == null) {
                throw new S7CommPlusException.ConnectionLostException("Not connected");
            }
            try {
                if (reader.drained()) {
                    if (!link.waitReadable(millis)) {
                        return null;
                    }
                    link.setTimeout(requestTimeout);
                    if (!link.fill()) {
                        continue;
                    }
                }
                link.setTimeout(requestTimeout);
                data = readMessage(true);
            } catch (IOException | RuntimeException e) {
                closeLink();
                throw e;
            }
            if (data != null && data.length > 0 && (data[0] & 0xff) == Protocol.OPCODE_NOTIFICATION) {
                return data;
            }
            LOG.log(Level.FINE, "Ignoring a frame that is not a notification");
        }
    }

    /**
     * Replenishes a subscription's notification credits: a SetVariable of its credit limit that
     * the PLC does not answer (s7commplus {@code send_subscription_credit}), with flags
     * {@code 0x74} and the write IntegrityId.
     */
    public synchronized void sendSubscriptionCredit(long subscriptionId, int creditLimit) throws IOException {
        if (creditLimit < 1 || creditLimit > 255) {
            throw new IllegalArgumentException("credit limit must be between 1 and 255");
        }
        if (!ready || link == null) {
            throw new S7CommPlusException("Not connected");
        }
        byte[] payload = Requests.setVariablePayload(subscriptionId, Protocol.Ids.SUBSCRIPTION_CREDIT_LIMIT,
                new ByteWriter().u8(0).u8(DataType.INT).u16(creditLimit).toByteArray());
        int seq = nextSequence();
        byte[] header = requestHeader(Protocol.Function.SET_VARIABLE, seq, sessionId, 0x74);
        byte[] body = payload;
        boolean integrity = usesIntegrityId();
        if (integrity) {
            body = ByteWriter.concat(Arrays.copyOf(payload, payload.length - 4), Vlq.encodeUInt32(integrityIdWrite),
                    Arrays.copyOfRange(payload, payload.length - 4, payload.length));
        }
        link.send(requestFrame(ByteWriter.concat(header, body)));
        if (integrity) {
            integrityIdWrite = (integrityIdWrite + 1) & 0xffffffffL;
        }
    }

    /** Ends the session with a DeleteObject and closes the connection. */
    @Override
    public synchronized void close() {
        if (renewal != null) {
            renewal.shutdownNow();
            renewal = null;
        }
        if (link != null && ready && sessionId != 0) {
            try {
                int seq = nextSequence();
                byte[] request = ByteWriter.concat(requestHeader(Protocol.Function.DELETE_OBJECT, seq, sessionId, 0x34), new byte[4]);
                link.send(frame(protocolVersion, request));
                link.setTimeout(1000);
                reader.read(null);
            } catch (IOException | RuntimeException e) {
                // best effort
            }
        }
        if (link != null) {
            link.close();
        }
        link = null;
        reader = null;
        ready = false;
        tlsActive = false;
        sessionId = 0;
        sequence = 0;
        protocolVersion = 0;
        withIntegrityId = false;
        integrityIdRead = 0;
        integrityIdWrite = 0;
        omsSecret = null;
        notifications.clear();
        sessionKey = null;
        keyPublicKey = null;
        keyFamily = KeyFamily.S7_1500;
        sessionKeyFingerprint = null;
        preLegitimized = false;
        activationKeyQualifier = 0;
    }

    /** Drops the transport without a DeleteObject, after an integrity failure or a failed renewal. */
    private void closeLink() {
        if (link != null) {
            link.close();
        }
        ready = false;
    }
}
