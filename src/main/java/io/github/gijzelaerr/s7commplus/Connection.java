package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * An S7CommPlus session: session setup, request sequencing and reply matching, as s7commplus
 * {@code connection.py} and {@code _session_core.py} run them.
 *
 * <p>The connection sequence: COTP connect, InitSSL and TLS (only with TLS), CreateObject (a V1
 * frame), then the SessionSetup that echoes the ServerSessionVersion (a V2 frame). Over TLS, data
 * requests use V2 frames and carry IntegrityIds; without TLS they use the frame version of the
 * CreateObject reply.
 */
public final class Connection implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(Connection.class.getName());
    static final int MAX_STALE_RESPONSES = 16;
    static final int MAX_QUEUED_NOTIFICATIONS = 1024;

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
    private final Deque<FrameReader.Message> notifications = new ArrayDeque<>();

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

        public Options timeout(int millis) {
            timeoutMillis = millis;
            return this;
        }

        public Options requestTimeout(int millis) {
            requestTimeoutMillis = millis;
            return this;
        }

        public Options exploreTimeout(int millis) {
            exploreTimeoutMillis = millis;
            return this;
        }

        /** Runs the session over TLS (S7-1200 from FW V4.3, S7-1500 from FW V2.9). */
        public Options tls(TlsOptions options) {
            tls = options;
            return this;
        }
    }

    public boolean connected() {
        return ready && link != null && link.connected();
    }

    public long sessionId() {
        return sessionId;
    }

    public long subscriptionContainerId() {
        return subscriptionContainerId;
    }

    public int protocolVersion() {
        return protocolVersion;
    }

    public boolean tlsActive() {
        return tlsActive;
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

    /** The ObjectQualifier layout data requests use: the negotiated protocol version. */
    public int qualifierVersion() {
        return protocolVersion;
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
        requestTimeout = options.requestTimeoutMillis != null ? options.requestTimeoutMillis : options.timeoutMillis;
        exploreTimeout = options.exploreTimeoutMillis;
        try {
            IsoTcpTransport transport = new IsoTcpTransport(host, port, connectionType);
            transport.connect(options.timeoutMillis);
            link = new PlainLink(transport);
            reader = new FrameReader(link);
            if (options.tls != null) {
                initSsl();
                TlsLink tls = TlsLink.start(transport, options.tls, host, port);
                link = tls;
                reader = new FrameReader(link);
                tlsActive = true;
                omsSecret = tls.omsSecret();
            }
            createSession();
            link.setTimeout(requestTimeout);
            if (tlsActive) {
                protocolVersion = Protocol.V2;
            }
            if (serverSessionVersion == null) {
                throw new S7CommPlusException(
                        "PLC did not provide a usable ServerSessionVersion attribute; S7CommPlus session setup cannot continue");
            }
            if (!setupSession()) {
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
            protectionLevel = readProtectionLevel();
        } catch (IOException | RuntimeException e) {
            close();
            throw e;
        }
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
                Protocol.Ids.OBJECT_NULL_SERVER_SESSION, 0x36), Requests.createObjectPayload());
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
        if (serverSessionVersion == null && ReturnValue.of(createObjectReply.returnValue()).failed()) {
            throw new S7CommPlusException("PLC refused the session: return value "
                    + ReturnValue.of(createObjectReply.returnValue()));
        }
        LOG.fine(() -> String.format("Session created: id=0x%08X version=V%d", sessionId, protocolVersion));
    }

    private boolean setupSession() throws IOException {
        int seq = nextSequence();
        byte[] request = ByteWriter.concat(requestHeader(Protocol.Function.SET_MULTI_VARIABLES, seq, sessionId, 0x34),
                Requests.sessionSetupPayload(sessionId, serverSessionVersion, protocolVersion, null));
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
            return true;
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed SetupSession response", e);
        }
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

    private boolean usesIntegrityId() {
        return withIntegrityId && protocolVersion >= Protocol.V2;
    }

    /**
     * Sends a request and returns the reply payload after its 10-byte header.
     *
     * @param integrityTail how many trailing payload bytes the IntegrityId goes before: 4 for most
     *     requests, 5 for EXPLORE
     */
    public synchronized byte[] sendRequest(int function, byte[] payload, int integrityTail) throws IOException {
        if (!ready || link == null) {
            throw new S7CommPlusException("Not connected");
        }
        int seq = nextSequence();
        int flags = Protocol.Function.usesFlags34(function) ? 0x34 : 0x36;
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
        link.send(frame(protocolVersion, ByteWriter.concat(header, body)));
        if (Boolean.TRUE.equals(reads)) {
            integrityIdRead = (integrityIdRead + 1) & 0xffffffffL;
        } else if (Boolean.FALSE.equals(reads)) {
            integrityIdWrite = (integrityIdWrite + 1) & 0xffffffffL;
        }
        int timeout = function == Protocol.Function.EXPLORE ? exploreTimeout : requestTimeout;
        link.setTimeout(timeout);
        try {
            return receiveReply(function, seq);
        } finally {
            link.setTimeout(requestTimeout);
        }
    }

    /** Receives the reply with this function and sequence number, queueing notifications on the way. */
    private byte[] receiveReply(int function, int seq) throws IOException {
        int stale = 0;
        while (true) {
            FrameReader.Message message = reader.read(null);
            byte[] data = applicationData(message);
            if (data.length < 10) {
                throw new S7CommPlusException("Response too short");
            }
            int opcode = data[0] & 0xff;
            if (opcode == Protocol.OPCODE_NOTIFICATION) {
                if (notifications.size() >= MAX_QUEUED_NOTIFICATIONS) {
                    notifications.removeFirst();
                }
                notifications.addLast(message);
                continue;
            }
            if (opcode != Protocol.OPCODE_RESPONSE && opcode != Protocol.OPCODE_RESPONSE2) {
                throw new S7CommPlusException(String.format("Unexpected S7CommPlus opcode 0x%02X while waiting for a response", opcode));
            }
            int replyFunction = ((data[3] & 0xff) << 8) | (data[4] & 0xff);
            int replySequence = ((data[7] & 0xff) << 8) | (data[8] & 0xff);
            int distance = (seq - replySequence) & 0xffff;
            if (distance > 0 && distance < 0x8000) {
                LOG.warning("Ignoring stale S7CommPlus response sequence " + replySequence + " while waiting for " + seq);
                if (++stale > MAX_STALE_RESPONSES) {
                    throw new S7CommPlusException("Too many stale S7CommPlus responses while waiting for sequence " + seq);
                }
                continue;
            }
            if (replyFunction != function && replyFunction != Protocol.Function.ERROR) {
                throw new S7CommPlusException(String.format(
                        "Response function mismatch: expected function=0x%04X, got function=0x%04X", function, replyFunction));
            }
            if (replySequence != seq) {
                throw new S7CommPlusException("Response sequence mismatch: expected seq=" + seq + ", got seq=" + replySequence);
            }
            lastResponseFunction = replyFunction;
            return Arrays.copyOfRange(data, 10, data.length);
        }
    }

    /** A message's application data: after the integrity envelope of a V3 frame. */
    private static byte[] applicationData(FrameReader.Message message) throws S7CommPlusException {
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
     * The next notification: a queued one, else the next frame within {@code timeoutMillis}.
     *
     * @return the notification from its opcode on
     */
    public synchronized byte[] receiveNotification(int timeoutMillis) throws IOException {
        if (link == null) {
            throw new S7CommPlusException("Not connected");
        }
        while (true) {
            FrameReader.Message message = notifications.pollFirst();
            if (message == null) {
                link.setTimeout(timeoutMillis);
                try {
                    message = reader.read(null);
                } finally {
                    if (link != null) {
                        link.setTimeout(requestTimeout);
                    }
                }
            }
            byte[] data = applicationData(message);
            if (data.length > 0 && (data[0] & 0xff) == Protocol.OPCODE_NOTIFICATION) {
                return data;
            }
            LOG.log(Level.FINE, "Ignoring a frame that is not a notification");
        }
    }

    /** Sends one notification credit frame (no reply is expected). */
    public synchronized void sendWithoutReply(int function, byte[] payload) throws IOException {
        int seq = nextSequence();
        byte[] header = requestHeader(function, seq, sessionId, 0x34);
        link.send(frame(protocolVersion, ByteWriter.concat(header, payload)));
    }

    /** Ends the session with a DeleteObject and closes the connection. */
    @Override
    public synchronized void close() {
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
    }
}
