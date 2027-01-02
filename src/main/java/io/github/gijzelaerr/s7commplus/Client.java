package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import io.github.gijzelaerr.s7commplus.sessionkey.PublicKeys;

/**
 * An S7CommPlus client for S7-1200 and S7-1500 PLCs.
 *
 * <pre>{@code
 * try (Client client = new Client()) {
 *     client.connect("192.168.1.10", 102);
 *     byte[] data = client.dbRead(1, 0, 4);
 *     client.dbWrite(1, 0, new byte[] {1, 2, 3, 4});
 * }
 * }</pre>
 *
 * <p>This is an unofficial implementation: test it only against an isolated, non-safety-critical
 * controller.
 */
public class Client implements AutoCloseable {
    /** The most items one GetMultiVariables or SetMultiVariables request carries by default (as s7commplus). */
    public static final int MAX_ITEMS_PER_REQUEST = 50;
    /** The largest request frame a multi-item read or write, or a subscription, sends by default (as s7commplus). */
    public static final int MAX_REQUEST_BYTES = 900;
    private int maxItemsPerRequest = MAX_ITEMS_PER_REQUEST;
    private int maxRequestBytes = MAX_REQUEST_BYTES;
    private int maxParallel = 8;
    private static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger(Client.class.getName());

    private Connection connection;

    /** Creates a client; {@link #connect(String, int)} opens the session. */
    public Client() {
    }
    private Map<String, Tag> catalog;
    // What the catalog was built from, for refreshCachesIfProgramChanged()
    private List<String> blockSignature;
    private Map<Long, byte[]> typeInfoTimes = new LinkedHashMap<>();
    // Type-info objects whose time the PLC does not answer with a filtered EXPLORE: checked by
    // the block list only
    private final java.util.Set<Long> unansweredTypeInfo = new java.util.HashSet<>();
    private volatile boolean autoRefreshTags;
    private long lastAutoRefreshCheck;
    private boolean autoRefreshChecked;
    /** Least nanoseconds between two automatic program-change checks (each costs 1 + N requests). */
    private static final long AUTO_REFRESH_MIN_INTERVAL_NANOS = 10_000_000_000L;
    private final Subscriptions.Registry subscriptions = new Subscriptions.Registry();
    private int subscriptionChangeCounter = 1;
    private long subscriptionRelationId = 0x7fffc001L;
    private final java.util.Set<Long> alarmSubscriptions = new java.util.HashSet<>();
    private final java.util.Set<Long> retiredAlarmSubscriptions = new java.util.HashSet<>();
    private final java.util.Deque<byte[]> alarmFrames = new java.util.ArrayDeque<>();
    private static final int MAX_QUEUED_ALARM_FRAMES = 100;
    private final Map<Long, BlockWatch> blockWatches = new java.util.concurrent.ConcurrentHashMap<>();
    private IsoTcpTransport.ConnectionType connectionType = IsoTcpTransport.ConnectionType.HMI;
    // What the last connect() was given, for reconnect(); null before connect() and after close()
    private ConnectParams params;
    private int generation;
    private final Object reconnectLock = new Object();
    private volatile boolean autoReconnect;
    private long autoReconnectMinIntervalNanos = 1_000_000_000L;
    private long lastAutoReconnect;
    private boolean autoReconnected;
    // Reads with auto-reconnect in progress on this thread, so a read called from another
    // (readTag -> readTags) leaves a drop to the outermost call
    private final ThreadLocal<Integer> retryDepth = ThreadLocal.withInitial(() -> 0);

    private record ConnectParams(String host, int port, Connection.Options options, String password, String username) {}

    /** An operation that may be run once more on a fresh session. */
    @FunctionalInterface
    private interface Read<T> {
        T run() throws IOException;
    }

    /** The COTP identity to present (HMI by default). */
    public Client connectionType(IsoTcpTransport.ConnectionType type) {
        connectionType = type;
        return this;
    }

    /** Connects without TLS. */
    public void connect(String host, int port) throws IOException {
        connect(host, port, new Connection.Options());
    }

    /**
     * Connects with the given options. When a V1 PLC advertises only its key family, each bundled
     * key of that family is tried on a fresh session until the PLC accepts one.
     */
    public void connect(String host, int port, Connection.Options options) throws IOException {
        // Options.password is that of a V1 SessionKey session; over TLS it is not used.
        establish(new ConnectParams(host, port, options, options.tls == null ? options.password : null, null));
    }

    private void establish(ConnectParams p) throws IOException {
        if (p.options().tls != null) {
            p.options().tls.validate(); // before the current session is closed
        }
        close();
        params = p;
        open(p);
    }

    /** Opens a session and legitimates it; when that fails no session stays open. */
    private void open(ConnectParams p) throws IOException {
        boolean withPassword = p.password() != null && !p.password().isEmpty();
        if (p.options().tls == null) {
            String previous = p.options().password;
            p.options().password(withPassword ? p.password() : "");
            try {
                openSession(p.host(), p.port(), p.options());
            } finally {
                p.options().password(previous);
            }
            return;
        }
        openSession(p.host(), p.port(), p.options());
        if (withPassword) {
            try {
                connection.authenticate(p.password(), p.username() == null ? "" : p.username());
            } catch (IOException | RuntimeException e) {
                dropSession();
                throw e;
            }
        }
    }

    private void openSession(String host, int port, Connection.Options options) throws IOException {
        try {
            connection = open(host, port, options, null);
        } catch (Connection.FamilyOnlyFingerprintException e) {
            List<String> candidates = PublicKeys.fingerprintsFor(e.family());
            for (String candidate : candidates) {
                try {
                    connection = open(host, port, options, candidate);
                    return;
                } catch (Connection.CandidateRejectedException rejected) {
                    // try the next key
                }
            }
            throw new S7CommPlusException(String.format("PLC rejected all %d bundled SessionKey candidates for public-key family %02X",
                    candidates.size(), e.family().id), e);
        }
    }

    private Connection open(String host, int port, Connection.Options options, String candidate) throws IOException {
        Connection fresh = new Connection(host, port, connectionType);
        String previous = options.sessionKeyFingerprint;
        if (candidate != null) {
            options.sessionKeyFingerprint(candidate);
        }
        try {
            fresh.connect(options);
        } finally {
            options.sessionKeyFingerprint(previous);
        }
        return fresh;
    }

    /**
     * Connects and legitimates with {@code password}: a TLS session afterwards with
     * {@link #authenticate}, a V1 SessionKey session during the connect.
     */
    public void connect(String host, int port, Connection.Options options, String password, String username)
            throws IOException {
        boolean withPassword = password != null && !password.isEmpty();
        if (options.tls == null && withPassword && username != null && !username.isEmpty()) {
            throw new S7CommPlusException("A user name login requires TLS");
        }
        establish(new ConnectParams(host, port, options, password, username));
    }

    /**
     * Legitimates the TLS session with a password (and a user name for user management). Once the
     * PLC accepts them, {@link #reconnect} uses them too.
     */
    public void authenticate(String password, String username) throws IOException {
        Connection c = require();
        Long before = c.protectionLevel();
        c.authenticate(password, username);
        Long after = c.protectionLevel();
        // The level only drops when the PLC accepted a legitimation.
        ConnectParams p = params;
        if (p != null && before != null && after != null && after < before) {
            params = new ConnectParams(p.host(), p.port(), p.options(), password, username);
        }
    }

    /** Whether a session is open and its connection is up. */
    public boolean connected() {
        return connection != null && connection.connected();
    }

    /** The underlying session, for requests this class does not wrap. */
    public Connection connection() throws S7CommPlusException {
        return require();
    }

    /** Most items in one multi-item read or write request (50 by default; 0 or less: no cap). */
    public Client maxItemsPerRequest(int items) {
        maxItemsPerRequest = items;
        return this;
    }

    /** The most items one multi-item request carries. */
    public int maxItemsPerRequest() {
        return maxItemsPerRequest;
    }

    /**
     * Largest request frame a multi-item read or write, or a subscription, sends (900 by default;
     * 0 or less disables the check). The frame runs from the S7CommPlus frame header to its
     * trailer (see {@link Connection#requestFrameOverhead}). A larger batch is split; an item too
     * large for one request raises {@link IllegalArgumentException} before anything is sent.
     */
    public Client maxRequestBytes(int bytes) {
        maxRequestBytes = bytes;
        return this;
    }

    /**
     * How many of the requests a large read is split into may be on their way at once (8 by default). 1 waits for each
     * reply before the next request, as writes always do.
     */
    public Client maxParallel(int requests) {
        if (requests < 1) {
            throw new IllegalArgumentException("At least one request must be on its way, got " + requests);
        }
        maxParallel = requests;
        return this;
    }

    /** How many read requests may be on their way at once. */
    public int maxParallel() {
        return maxParallel;
    }

    /** The values of all chunks, in order. */
    private <T> List<byte[]> readChunks(Connection c, List<RequestPlanner.Chunk<T>> chunks) throws IOException {
        List<byte[]> payloads = new ArrayList<>();
        for (RequestPlanner.Chunk<T> chunk : chunks) {
            payloads.add(chunk.payload());
        }
        List<byte[]> replies = c.sendRequests(Protocol.Function.GET_MULTI_VARIABLES, payloads, 4, maxParallel);
        List<byte[]> results = new ArrayList<>();
        for (int i = 0; i < replies.size(); i++) {
            results.addAll(Replies.readValues(replies.get(i), chunks.get(i).items().size()));
        }
        return results;
    }

    /** The largest request frame a batch is split to fit. */
    public int maxRequestBytes() {
        return maxRequestBytes;
    }

    private <T> List<RequestPlanner.Chunk<T>> plan(Connection c, List<T> items, java.util.function.Function<List<T>, byte[]> build) {
        return RequestPlanner.plan(items, maxItemsPerRequest, maxRequestBytes, c.requestFrameOverhead(), build);
    }

    /** The ServerSession.Role bit that marks a secured session (TIA Portal captures; unverified on a live PLC). */
    public static final long SERVER_SESSION_ROLE_SECURED_BIT = 0x20000000L;

    /** The session id the PLC assigned, or 0 when not connected. */
    public long sessionId() {
        return connection == null ? 0 : connection.sessionId();
    }

    /** The negotiated protocol version (1, 2 or 3), or 0 when not connected. */
    public int protocolVersion() {
        return connection == null ? 0 : connection.protocolVersion();
    }

    /** Whether TLS is active on the connection. */
    public boolean tlsActive() {
        return connection != null && connection.tlsActive();
    }

    /**
     * Whether the PLC advertised a secured session: bit 0x20000000 of the ServerSession.Role in
     * its CreateObject reply (seen on secured PLCs in TIA Portal captures, not verified against a
     * live PLC). False when the PLC sent no role.
     */
    public boolean securedSession() {
        Long role = connection == null || connection.createObjectReply() == null ? null
                : connection.createObjectReply().serverSessionRole();
        return role != null && (role & SERVER_SESSION_ROLE_SECURED_BIT) != 0;
    }

    /** The ServerSession.Roles mask (attribute 305), not decoded, or null when the PLC sent none. */
    public Long serverSessionRoles() {
        return connection == null || connection.createObjectReply() == null ? null
                : connection.createObjectReply().serverSessionRoles();
    }

    /**
     * (SystemOMS, ProjectOMS) negotiated for the session: SystemOMS is the OMS session version
     * (64 to 448 for V1 to V7); ProjectOMS, the second entry, is the loaded project's version, 0
     * when no project is loaded, and missing when the PLC did not send it. Null before connect or
     * when the ServerSessionVersion carries no SystemOMS.
     */
    public long[] sessionOmsVersion() {
        return connection == null ? null : Legitimation.sessionOmsVersion(connection.serverSessionVersion());
    }

    /**
     * Order number, firmware and module name from the device string the PLC sent at connect
     * (e.g. {@code 1;6ES7 512-1SK01-0AB0;V1.8}), or null; no request is made.
     */
    public DeviceInfo deviceInfo() {
        byte[] version = connection == null ? null : connection.serverSessionVersion();
        String device = version == null ? null : Legitimation.sessionVersionString(version);
        return device == null ? null : DeviceInfo.parse(device);
    }

    /**
     * SHA-256 of the PLC's TLS certificate (32 bytes), or null without TLS; its hex is what
     * {@link TlsOptions#pinnedFingerprint(String)} takes.
     */
    public byte[] peerCertificateFingerprint() {
        return connection == null ? null : connection.peerCertificateFingerprint();
    }

    /** The public key of the V1 SessionKey in use ({@code FF:HHHHHHHHHHHHHHHH}), or null on TLS or without one. */
    public String sessionKeyFingerprint() {
        return connection == null ? null : connection.sessionKeyFingerprint();
    }

    /** The effective protection level: 0 none, 1 full access, 2 read, 3 HMI, 4 no access. */
    public Long protectionLevel() throws S7CommPlusException {
        return require().protectionLevel();
    }

    private Connection require() throws S7CommPlusException {
        if (connection == null && params == null) {
            throw new S7CommPlusException("Not connected");
        }
        if (connection == null || !connection.connected()) {
            // closed under us: by the peer, a reset or a timeout
            throw new S7CommPlusException.ConnectionLostException("Connection lost");
        }
        return connection;
    }

    /**
     * Whether a read that finds the connection lost reconnects and runs once more (off by
     * default). Writes are never retried, as a lost write may have been applied; nor is a read
     * that timed out, but the next call finds the session closed and reconnects. While data or
     * alarm subscriptions depend on the session, a read raises instead: call {@link #reconnect}
     * and {@link #resubscribe}. Automatic reconnects are at least a second apart.
     */
    public Client autoReconnect(boolean enabled) {
        autoReconnect = enabled;
        return this;
    }

    /** Whether reads reconnect once and run again when the connection was lost. */
    public boolean autoReconnect() {
        return autoReconnect;
    }

    /** The least time between two automatic reconnects (1 s by default). */
    public Client autoReconnectMinInterval(java.time.Duration interval) {
        autoReconnectMinIntervalNanos = interval.toNanos();
        return this;
    }

    /** How many times the client rebuilt its session; a change means the session was replaced. */
    public int connectionGeneration() {
        return generation;
    }

    /**
     * Replaces the session with a new one, with the parameters (and password) of the last
     * connect. Live data subscriptions are remembered for {@link #resubscribe}; alarm
     * subscriptions must be created again, and notifications from the gap are lost. A failed
     * attempt keeps the parameters, so it can be repeated once the PLC is back.
     *
     * @throws S7CommPlusException if connect was never called or the client was closed
     */
    public void reconnect() throws IOException {
        synchronized (reconnectLock) {
            rebuildSession();
        }
    }

    /** The caller holds the reconnect lock. */
    private void rebuildSession() throws IOException {
        ConnectParams p = params;
        if (p == null) {
            throw new S7CommPlusException("Not connected");
        }
        dropSession();
        open(p);
        generation++;
    }

    /** Recreates the data subscriptions lost with the previous session; see {@link Subscriptions.RestoreResult}. */
    public Subscriptions.RestoreResult resubscribe() {
        Map<Long, Long> restored = new LinkedHashMap<>();
        Map<Long, Exception> failed = new LinkedHashMap<>();
        for (Subscriptions.Spec spec : subscriptions.pendingRestore()) {
            long id;
            try {
                id = createSubscription(spec.items(), spec.cycleMs(), spec.creditLimit(), spec.creditStep(), spec.queueSize());
            } catch (IOException | RuntimeException e) {
                LOG.warning(String.format("Could not restore subscription 0x%x: %s", spec.subscriptionId(), e.getMessage()));
                failed.put(spec.subscriptionId(), e);
                continue;
            }
            spec.callbacks().forEach(callback -> subscriptions.addCallback(id, callback));
            subscriptions.markRestored(spec);
            restored.put(spec.subscriptionId(), id);
        }
        return new Subscriptions.RestoreResult(restored, failed);
    }

    /** The data subscriptions lost with the last session that {@link #resubscribe} would recreate. */
    public List<Subscriptions.Spec> lostSubscriptions() {
        return subscriptions.pendingRestore();
    }

    /** Stops remembering the subscriptions lost with the previous session. */
    public void forgetLostSubscriptions() {
        subscriptions.forgetPendingRestore();
    }

    private <T> T retrying(Read<T> read) throws IOException {
        if (!autoReconnect || retryDepth.get() > 0) {
            return read.run();
        }
        retryDepth.set(1);
        try {
            int started = generation;
            try {
                return read.run();
            } catch (S7CommPlusException.ConnectionLostException e) {
                if (!recover(started, e)) {
                    throw e;
                }
            }
            LOG.info("Retrying the read on the new session");
            return read.run();
        } finally {
            retryDepth.set(0);
        }
    }

    /** Whether to run a read again after it found the connection lost; reconnects if needed. */
    private boolean recover(int started, S7CommPlusException.ConnectionLostException lost) throws IOException {
        synchronized (reconnectLock) {
            if (generation != started) {
                return true; // another call rebuilt the session already
            }
            if (params == null) {
                return false;
            }
            if (!subscriptions.isEmpty() || !subscriptions.pendingRestore().isEmpty() || !alarmSubscriptions.isEmpty()
                    || !blockWatches.isEmpty()) {
                throw new S7CommPlusException.ConnectionLostException("Connection lost while subscriptions or block watches "
                        + "depend on the session; auto-reconnect does not rebuild it silently. Call reconnect(), then "
                        + "resubscribe() (or forgetLostSubscriptions()) and create alarm subscriptions and block watches again.", lost);
            }
            long now = System.nanoTime();
            if (autoReconnected && now - lastAutoReconnect < autoReconnectMinIntervalNanos) {
                LOG.fine("Connection lost; the last automatic reconnect was too recent to try again");
                return false;
            }
            LOG.info("Connection lost (" + lost.getMessage() + "); reconnecting");
            try {
                rebuildSession();
            } finally {
                lastAutoReconnect = System.nanoTime();
                autoReconnected = true;
            }
            return true;
        }
    }

    /** One region of a data block. */
    public record DbRange(int db, long start, int size) {}

    /** One region of a data block to write. */
    public record DbWrite(int db, long start, byte[] data) {}

    /** Reads bytes from a data block. */
    public byte[] dbRead(int db, long start, int size) throws IOException {
        return retrying(() -> {
            byte[] value = dbReadMulti(List.of(new DbRange(db, start, size))).get(0);
            if (value == null) {
                throw new S7CommPlusException("Read failed: PLC returned error for item");
            }
            return value;
        });
    }

    /** Reads several data block regions in one request; a region the PLC could not read is null. */
    public List<byte[]> dbReadMulti(List<DbRange> ranges) throws IOException {
        return retrying(() -> {
            Connection c = require();
            List<byte[]> values = readChunks(c, plan(c, ranges, part -> {
                List<Requests.Address> addresses = new ArrayList<>();
                for (DbRange range : part) {
                    addresses.add(Requests.rangeAddress(Requests.dbArea(range.db()), Protocol.Ids.DB_VALUE_ACTUAL, range.start(),
                            range.size()));
                }
                return Requests.readPayload(addresses, c.qualifierVersion());
            }));
            for (int i = 0; i < values.size(); i++) {
                checkSize(values.get(i), ranges.get(i).size());
            }
            return values;
        });
    }

    /** Refuses a value that is not the size that was asked for; null is a region the PLC could not read. */
    static void checkSize(byte[] value, int size) throws S7CommPlusException {
        if (value != null && value.length != size) {
            throw new S7CommPlusException("The PLC returned " + value.length + " bytes for a read of " + size);
        }
    }

    /** Writes bytes to a data block. */
    public void dbWrite(int db, long start, byte[] data) throws IOException {
        dbWriteMulti(List.of(new DbWrite(db, start, data)));
    }

    /**
     * Writes several data block regions, in as many requests as {@link #maxItemsPerRequest} and
     * {@link #maxRequestBytes} need, in order (so not atomically).
     *
     * @throws S7CommPlusException.WriteInterruptedException if a failure stops the batch after its
     *     first request
     */
    public void dbWriteMulti(List<DbWrite> writes) throws IOException {
        Connection c = require();
        List<RequestPlanner.Chunk<DbWrite>> chunks = plan(c, writes, part -> {
            List<Requests.Address> addresses = new ArrayList<>();
            List<byte[]> values = new ArrayList<>();
            for (DbWrite write : part) {
                addresses.add(Requests.rangeAddress(Requests.dbArea(write.db()), Protocol.Ids.DB_VALUE_ACTUAL, write.start(),
                        write.data().length));
                values.add(Requests.blobValue(write.data()));
            }
            return Requests.writePayload(addresses, values, c.qualifierVersion());
        });
        for (RequestPlanner.Chunk<DbWrite> chunk : chunks) {
            try {
                byte[] reply = c.sendRequest(Protocol.Function.SET_MULTI_VARIABLES, chunk.payload(), 4);
                Replies.checkWrite(reply, chunk.items().size());
            } catch (S7CommPlusException.ReturnValueException e) {
                throw e; // the PLC answered: refused items, not an interruption
            } catch (IOException e) {
                if (chunk.start() == 0) {
                    throw e;
                }
                throw new S7CommPlusException.WriteInterruptedException(Map.of(), chunk.start(), chunk.items().size(),
                        writes.size(), e);
            }
        }
    }

    /**
     * Reads bytes from a controller area by its native RID: {@link Protocol.Ids#NATIVE_THE_M_AREA_RID}
     * (82) for markers, 80 inputs, 81 outputs, 83 counters, 84 timers.
     */
    public byte[] readArea(long areaRid, long start, int size) throws IOException {
        return retrying(() -> {
            Connection c = require();
            Requests.Address address = Requests.rangeAddress(areaRid, Protocol.Ids.CONTROLLER_AREA_VALUE_ACTUAL, start, size);
            byte[] reply = c.sendRequest(Protocol.Function.GET_MULTI_VARIABLES, Requests.readPayload(List.of(address), c.qualifierVersion()), 4);
            byte[] value = Replies.readValues(reply, 1).get(0);
            if (value == null) {
                throw new S7CommPlusException("Area read failed");
            }
            checkSize(value, size);
            return value;
        });
    }

    /** Writes bytes to a controller area by its native RID. */
    public void writeArea(long areaRid, long start, byte[] data) throws IOException {
        Connection c = require();
        Requests.Address address = Requests.rangeAddress(areaRid, Protocol.Ids.CONTROLLER_AREA_VALUE_ACTUAL, start, data.length);
        byte[] reply = c.sendRequest(Protocol.Function.SET_MULTI_VARIABLES,
                Requests.writePayload(List.of(address), List.of(Requests.blobValue(data)), c.qualifierVersion()), 4);
        Replies.checkWrite(reply, 1);
    }

    /**
     * EXPLOREs an object's children with the given attributes (all when empty) and returns the raw
     * reply payload, return value first.
     */
    public byte[] explore(long exploreId, List<Long> attributes) throws IOException {
        Connection c = require();
        byte[] reply = c.sendRequest(Protocol.Function.EXPLORE, Requests.explorePayload(exploreId, attributes), 5);
        Replies.checkReturnValue(reply, String.format("EXPLORE of 0x%08X", exploreId));
        return reply;
    }

    /**
     * An object of the PLC program: its RelationId, class, name, the block number it sent (null
     * for objects that are not blocks), and the language, know-how protection and unlinked flag
     * when the reply carries them ({@link #programObjects} asks only for the name and number).
     *
     * @param rid the RelationId
     * @param classId the ClassId
     * @param name the ObjectVariableTypeName, or "" when the object has none
     * @param blockNumber Block.BlockNumber as sent, or null
     * @param languageCode the Block.BlockLanguage code ({@link BlockProperties#languageName}), or null
     * @param knowhowProtected whether Block.KnowhowProtected marks the block protected: a non-zero
     *     integer, or another form
     * @param unlinked the first byte of Block.Unlinked is non-zero
     * @param classFlags the flags of the object's class, as sent
     */
    public record ProgramObject(long rid, long classId, String name, Long blockNumber, Long languageCode,
            boolean knowhowProtected, boolean unlinked, long classFlags) {
        /** An object without class flags. */
        public ProgramObject(long rid, long classId, String name, Long blockNumber, Long languageCode, boolean knowhowProtected,
                boolean unlinked) {
            this(rid, classId, name, blockNumber, languageCode, knowhowProtected, unlinked, 0);
        }

        /**
         * An object without language, protection or unlinked flag.
         *
         * @param rid the RelationId
         * @param classId the ClassId
         * @param name the ObjectVariableTypeName
         * @param blockNumber Block.BlockNumber, or null
         */
        public ProgramObject(long rid, long classId, String name, Long blockNumber) {
            this(rid, classId, name, blockNumber, null, false, false, 0);
        }

        /** {@code DB}, {@code FB}, {@code FC}, {@code OB}, {@code SFB} or {@code SFC}, or null for an object that is no block. */
        public String blockType() {
            return BlockProperties.blockType(classId, rid);
        }

        /** Whether it is a block of a safety program. */
        public boolean isFailsafe() {
            return (classFlags & BlockProperties.FAILSAFE_CLASS_FLAG) != 0;
        }

        /** The block language name, or null when the reply did not carry it. */
        public String language() {
            return languageCode == null ? null : BlockProperties.languageName(languageCode);
        }

        /**
         * A data block: class {@link Protocol.Ids#DB_CLASS_RID}, or {@link Protocol.Ids#TECHNOLOGY_OBJECT_CLASS_RID} for a
         * technology object's DB, and a RelationId in the DB area.
         */
        public boolean isDatablock() {
            return (classId == Protocol.Ids.DB_CLASS_RID || classId == Protocol.Ids.TECHNOLOGY_OBJECT_CLASS_RID)
                    && (rid >>> 16) == 0x8a0e;
        }

        /** The block number, or for a data block without one the low 16 bits of its RelationId. */
        public Long number() {
            if (blockNumber != null) {
                return blockNumber;
            }
            return isDatablock() ? rid & 0xffff : null;
        }
    }

    /** The objects of the PLC program, from an EXPLORE of thePLCProgram (name and block number). */
    public List<ProgramObject> programObjects() throws IOException {
        byte[] reply = explore(Protocol.Ids.NATIVE_THE_PLC_PROGRAM_RID,
                List.of(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, Protocol.Ids.BLOCK_BLOCK_NUMBER));
        return Replies.programObjects(reply);
    }

    /** The data blocks of the PLC program. */
    public List<ProgramObject> listDatablocks() throws IOException {
        List<ProgramObject> result = new ArrayList<>();
        for (ProgramObject object : programObjects()) {
            if (object.isDatablock()) {
                result.add(object);
            }
        }
        return result;
    }

    /**
     * EXPLOREs an object and decompresses the first zlib stream in the reply (s7commplus
     * {@code explore_xml}): the XML metadata of a block or the program. Experimental.
     *
     * @return the document, or null when the reply holds no zlib stream that decodes
     */
    public String exploreXml(long exploreId, List<Long> attributes) throws IOException {
        return Blobs.findAndDecompress(explore(exploreId, attributes));
    }

    private static final List<String> BLOCK_TYPES = List.of("DB", "FB", "FC", "OB", "SFB", "SFC");

    private static void checkBlockType(String blockType) {
        if (!BLOCK_TYPES.contains(blockType)) {
            throw new IllegalArgumentException("Block type " + blockType + " is not one of DB, FB, FC, OB, SFB, SFC");
        }
    }

    private static void checkBlockNumber(int number, String blockType) {
        if (number < 1 || number > 0xffff) {
            throw new IllegalArgumentException(
                    (blockType.equals("DB") ? "Data block" : blockType) + " number " + number + " is not 1 to 65535");
        }
    }

    /** The RelationId of the block with {@code name}, or with {@code number} when the name is null. */
    static long findBlock(List<ProgramObject> objects, String blockType, String name, int number) throws S7CommPlusException {
        for (String wanted : List.of(blockType, "S" + blockType)) {
            for (ProgramObject object : objects) {
                boolean type = wanted.equals("DB") ? object.isDatablock() : wanted.equals(object.blockType());
                if (type && (name != null ? name.equals(object.name())
                        : object.blockNumber() != null && object.blockNumber() == number)) {
                    return object.rid();
                }
            }
        }
        throw new S7CommPlusException("No " + (blockType.equals("DB") ? "data block" : blockType)
                + (name != null ? " named " + name : " numbered " + number));
    }

    /**
     * The RelationId of a block by name, from {@link #programObjects()}. A system block is also
     * found as an FB or FC when no other block has the name.
     *
     * @param blockType {@code DB}, {@code FB}, {@code FC}, {@code OB}, {@code SFB} or {@code SFC}
     * @throws IllegalArgumentException if the block type is not one of those
     * @throws S7CommPlusException if no such block exists
     */
    public long findBlock(String name, String blockType) throws IOException {
        checkBlockType(blockType);
        return findBlock(programObjects(), blockType, name, 0);
    }

    /** {@link #findBlock(String, String)} by number. A data block's is built from its number, without asking the PLC. */
    public long findBlock(int number, String blockType) throws IOException {
        checkBlockType(blockType);
        checkBlockNumber(number, blockType);
        return blockType.equals("DB") ? Protocol.Ids.DB_ACCESS_AREA_BASE | number
                : findBlock(programObjects(), blockType, null, number);
    }

    /** {@link #blockProperties(String, String)} of a data block. */
    public BlockProperties blockProperties(String name) throws IOException {
        return blockProperties(name, "DB");
    }

    /** {@link #blockProperties(int, String)} of a data block. */
    public BlockProperties blockProperties(int number) throws IOException {
        return blockProperties(number, "DB");
    }

    /**
     * The properties TIA Portal shows for a block given by name (s7commplus
     * {@code block_properties}): sizes, times, title, comment, header and, for a data block, its
     * kind. Looks the block up with {@link #programObjects()} first, then sends one EXPLORE of it.
     * An OB is found only if its class is a program-cycle (2647), cyclic-interrupt (2640), MC_Servo
     * (4637) or MC_Interpolator (4639) OB.
     * Experimental; s7commplus verified it on S7-1500 only.
     *
     * @param blockType {@code DB}, {@code FB}, {@code FC}, {@code OB}, {@code SFB} or {@code SFC}
     * @throws IllegalArgumentException if the block type is not one of those
     * @throws S7CommPlusException if no such block exists, or the reply is malformed or an error
     */
    public BlockProperties blockProperties(String name, String blockType) throws IOException {
        return blockProperties(findBlock(name, blockType));
    }

    /**
     * The properties of a block given by number; see {@link #blockProperties(String, String)}. A
     * data block's RID is built from its number; an FB, FC or OB is looked up first, as FBs sit
     * in more than one RID area.
     *
     * @throws IllegalArgumentException if the block type is not one of those, or the number
     *     is not 1 to 65535
     */
    public BlockProperties blockProperties(int number, String blockType) throws IOException {
        return blockProperties(findBlock(number, blockType));
    }

    /** {@link #getComments(int, int)} with at most 1000000 comments and 64 levels. */
    public Comments getComments() throws IOException {
        return getComments(1_000_000, 64);
    }

    /**
     * The comments typed in TIA Portal for every data block and process area, keyed by the names
     * {@link #browse()} returns (s7commplus {@code get_comments}). One EXPLORE of the program
     * fetches every block's name, interface and comments. Every member typed with a UDT or an FB
     * gets a copy of that block's comments; the limits stop a program that expands without bound.
     * Experimental; s7commplus verified it on S7-1200 and S7-1500 TLS sessions only.
     *
     * @throws S7CommPlusException if the PLC refuses the EXPLORE, the reply is malformed or the
     *     comments exceed the limits
     */
    public Comments getComments(int maxComments, int maxDepth) throws IOException {
        Comments.Collector collector = new Comments.Collector();
        collector.add(explore(Protocol.Ids.NATIVE_THE_PLC_PROGRAM_RID, Comments.ATTRIBUTES));
        return collector.resolve(maxComments, maxDepth);
    }

    private BlockProperties blockProperties(long rid) throws IOException {
        byte[] reply = require().sendRequest(Protocol.Function.EXPLORE,
                Requests.explorePayload(rid, BlockProperties.ATTRIBUTES), 5);
        Replies.checkReturnValue(reply, String.format("Block properties of 0x%08X", rid));
        return BlockProperties.parse(reply, rid);
    }

    /** A symbolic item to read: an access area, its LID path and a symbol CRC (0: no layout check). */
    public record SymbolicItem(long accessArea, List<Long> lids, long symbolCrc) {
        public SymbolicItem {
            lids = List.copyOf(lids);
        }
    }

    /**
     * A symbolic item to write: the value's big-endian bytes and the PValue datatype to send, as
     * an array of that element type when {@code array}.
     */
    public record SymbolicWrite(long accessArea, List<Long> lids, byte[] data, int datatype, boolean array, long symbolCrc) {
        public SymbolicWrite {
            lids = List.copyOf(lids);
            data = data.clone();
        }

        @Override
        public byte[] data() {
            return data.clone();
        }

        byte[] value() {
            return array ? Requests.arrayValue(datatype, data) : Requests.typedValue(datatype, data);
        }
    }

    /**
     * Reads one variable by its LID path (symbolic access, for optimized data blocks and the
     * native areas). Experimental, as in s7commplus.
     */
    public byte[] readSymbolic(long accessArea, List<Long> lids, long symbolCrc) throws IOException {
        return retrying(() -> {
            byte[] value = readSymbolicMulti(List.of(new SymbolicItem(accessArea, lids, symbolCrc))).get(0);
            if (value == null) {
                throw new S7CommPlusException("Symbolic read failed");
            }
            return value;
        });
    }

    /**
     * Reads several variables by their LID paths; an item the PLC could not read is null. More
     * than fit one request ({@link #maxItemsPerRequest}, {@link #maxRequestBytes}) go out in several requests, in order.
     */
    public List<byte[]> readSymbolicMulti(List<SymbolicItem> items) throws IOException {
        return retrying(() -> {
            Connection c = require();
            return readChunks(c, plan(c, items, part -> {
                List<Requests.Address> addresses = new ArrayList<>();
                for (SymbolicItem item : part) {
                    addresses.add(Requests.symbolicAddress(item.accessArea(), item.lids(), item.symbolCrc()));
                }
                return Requests.readPayload(addresses, c.qualifierVersion());
            }));
        });
    }

    /** Writes one variable by its LID path. */
    public void writeSymbolic(SymbolicWrite write) throws IOException {
        Map<Long, Long> errors = writeSymbolicMulti(List.of(write));
        if (!errors.isEmpty()) {
            throw new S7CommPlusException(String.format("Symbolic write failed: return value 0x%016X", errors.values().iterator().next()));
        }
    }

    /**
     * Writes several variables by their LID paths and returns the error of each item the PLC
     * refused, by its position (0-based). More items than fit one request go out
     * in several requests, in order, so the batch is not atomic.
     *
     * @throws IllegalArgumentException if a value does not fit its datatype; nothing is sent
     */
    public Map<Long, Long> writeSymbolicMulti(List<SymbolicWrite> writes) throws IOException {
        Connection c = require();
        List<RequestPlanner.Chunk<SymbolicWrite>> chunks = plan(c, writes, part -> {
            List<Requests.Address> addresses = new ArrayList<>();
            List<byte[]> values = new ArrayList<>();
            for (SymbolicWrite write : part) {
                addresses.add(Requests.symbolicAddress(write.accessArea(), write.lids(), write.symbolCrc()));
                values.add(write.value());
            }
            return Requests.writePayload(addresses, values, c.qualifierVersion());
        });
        Map<Long, Long> errors = new LinkedHashMap<>();
        for (RequestPlanner.Chunk<SymbolicWrite> chunk : chunks) {
            int start = chunk.start();
            int count = chunk.items().size();
            Map<Long, Long> itemErrors;
            try {
                byte[] reply = c.sendRequest(Protocol.Function.SET_MULTI_VARIABLES, chunk.payload(), 4);
                itemErrors = Replies.writeErrors(reply, count);
                if (itemErrors == null) {
                    Replies.checkWrite(reply, count); // the PLC refused the request as a whole: raises
                    throw new S7CommPlusException("Symbolic write refused");
                }
            } catch (S7CommPlusException.ReturnValueException e) {
                throw e;
            } catch (IOException e) {
                if (start == 0) {
                    throw e;
                }
                throw new S7CommPlusException.WriteInterruptedException(errors, start, count, writes.size(), e);
            }
            for (Map.Entry<Long, Long> error : itemErrors.entrySet()) {
                errors.put(start + error.getKey() - 1, error.getValue());
            }
        }
        return errors;
    }

    /**
     * Lists every tag of the data blocks and native areas (s7commplus {@code browse()}): the data
     * blocks, their type-info RIDs (a read of LID 1 of each), then an EXPLORE of the type-info
     * container, combined into the symbol tree and flattened. Also refreshes the tag catalog the
     * named reads and writes use. Experimental, as in s7commplus.
     */
    public List<Tag> browse() throws IOException {
        return retrying(() -> {
            List<TypeInfoTree.Node> roots = new ArrayList<>();
            List<ProgramObject> blocks = listDatablocks();
            List<ProgramObject> numbered = blocks.stream()
                    .filter(block -> block.number() != null && block.number() != 0 && block.rid() != 0).toList();
            List<Long> typeInfoRids = typeInfoRids(numbered.stream().map(ProgramObject::rid).toList());
            for (int i = 0; i < numbered.size(); i++) {
                if (typeInfoRids.get(i) != 0) { // 0: a data block in load memory only
                    roots.add(TypeInfoTree.Node.root(numbered.get(i).name(), numbered.get(i).rid(), typeInfoRids.get(i)));
                }
            }
            for (TypeInfoTree.ProcessArea area : TypeInfoTree.PROCESS_AREAS) {
                roots.add(TypeInfoTree.Node.root(area.name(), area.accessRid(), area.typeInfoRid()));
            }
            byte[] reply = explore(Protocol.Ids.OBJECT_OMS_TYPE_INFO_CONTAINER, List.of());
            List<TypeInfoTree.PObject> typeObjects = TypeInfoTree.extractTypeInfoObjects(reply);
            TypeInfoTree.buildTree(roots, typeObjects);
            List<Tag> tags = TypeInfoTree.flatten(roots);
            Map<String, Tag> byName = new LinkedHashMap<>();
            for (Tag tag : tags) {
                if (byName.putIfAbsent(tag.name(), tag) != null) {
                    throw new S7CommPlusException("Duplicate symbolic tag name: " + tag.name());
                }
            }
            catalog = byName;
            blockSignature = signature(blocks);
            Map<Long, byte[]> times = new LinkedHashMap<>();
            java.util.Set<Long> rootRids = new java.util.HashSet<>();
            roots.forEach(root -> rootRids.add(root.relationId));
            for (TypeInfoTree.PObject object : typeObjects) {
                byte[] time = object.attributes.get(VARIABLE_TYPE_STRUCT_MODIFICATION_TIME);
                if (rootRids.contains(object.relationId) && time != null && !unansweredTypeInfo.contains(object.relationId)) {
                    times.put(object.relationId, time);
                }
            }
            typeInfoTimes = times;
            return tags;
        });
    }

    /** VARIABLE_TYPE_STRUCT_MODIFICATION_TIME: when a type-info object last changed. */
    private static final long VARIABLE_TYPE_STRUCT_MODIFICATION_TIME = 529;

    /** The identity of a data-block list, for detecting a program change. */
    private static List<String> signature(List<ProgramObject> blocks) {
        List<String> out = new ArrayList<>();
        for (ProgramObject block : blocks) {
            out.add(block.name() + "\u0000" + (block.number() == null ? 0 : block.number()) + "\u0000" + block.rid());
        }
        java.util.Collections.sort(out);
        return out;
    }

    /** Browses the PLC and replaces the cached tag catalog. */
    public List<Tag> refreshTagCatalog() throws IOException {
        return browse();
    }

    /**
     * Refreshes the tag catalog when the PLC program changed, and returns whether it did. Named
     * reads and writes send symbol CRC 0, so the PLC does not check that a cached address still
     * names the same variable. This compares the data-block list with the one the catalog was
     * built from and, when that is unchanged, the type-info modification time of every cached
     * data block (one small EXPLORE each); a recorded time that no longer answers counts as a
     * change. Without a catalog it browses one. As in s7commplus, this narrows the window in
     * which a stale address is used but does not close it (a change in a nested UDT or the PLC
     * tag table may not show).
     */
    public boolean refreshCachesIfProgramChanged() throws IOException {
        require();
        if (!signature(listDatablocks()).equals(blockSignature)) {
            LOG.info("The PLC data-block list changed; refreshing the tag catalog");
            refreshTagCatalog();
            return true;
        }
        for (Map.Entry<Long, byte[]> entry : new ArrayList<>(typeInfoTimes.entrySet())) {
            long rid = entry.getKey();
            byte[] seen = entry.getValue();
            byte[] current = readTypeInfoTime(rid);
            if (!java.util.Arrays.equals(current, seen)) {
                LOG.info(String.format("Type info 0x%x changed or no longer answers; refreshing the tag catalog", rid));
                refreshTagCatalog();
                if (current == null && java.util.Arrays.equals(typeInfoTimes.get(rid), seen)) {
                    // unchanged, but the PLC does not answer the filtered EXPLORE for it: check
                    // that block by its list entry only rather than browse every time. Remembered
                    // across refreshes, which record its time again (s7commplus forgets it there,
                    // so with two such blocks it reports a change on every call).
                    unansweredTypeInfo.add(rid);
                    typeInfoTimes.remove(rid);
                }
                return true;
            }
        }
        return false;
    }

    /** One type-info object's modification time, or null when the PLC does not report it. */
    private byte[] readTypeInfoTime(long rid) throws IOException {
        byte[] reply = require().sendRequest(Protocol.Function.EXPLORE,
                Requests.explorePayload(rid, List.of(VARIABLE_TYPE_STRUCT_MODIFICATION_TIME)), 5);
        return TypeInfoTree.findObjectAttribute(reply, rid, VARIABLE_TYPE_STRUCT_MODIFICATION_TIME);
    }

    /**
     * Whether an unknown name, or a tag that fails to read, checks (at most every 10 s) whether
     * the program changed and, if it did, resolves and reads again once; off by default. A write
     * to a stale address is not detected: call {@link #refreshCachesIfProgramChanged} before
     * writing after a possible download.
     */
    public Client autoRefreshTags(boolean enabled) {
        autoRefreshTags = enabled;
        return this;
    }

    /** Whether an unknown tag name or a failed read rebrowses the tags once. */
    public boolean autoRefreshTags() {
        return autoRefreshTags;
    }

    /** Runs the automatic program-change check unless one ran recently; true if it refreshed. */
    private boolean autoRefreshCheck() throws IOException {
        if (!autoRefreshTags) {
            return false;
        }
        long now = System.nanoTime();
        if (autoRefreshChecked && now - lastAutoRefreshCheck < AUTO_REFRESH_MIN_INTERVAL_NANOS) {
            LOG.fine("Skipping the automatic program-change check; the last one ran recently");
            return false;
        }
        autoRefreshChecked = true;
        lastAutoRefreshCheck = now;
        return refreshCachesIfProgramChanged();
    }

    /** The type-info RID of each data block: its LID 1 (0 for one that has no readable value). */
    private List<Long> typeInfoRids(List<Long> dbRids) throws IOException {
        List<Long> rids = new ArrayList<>();
        int most = maxItemsPerRequest > 0 ? maxItemsPerRequest : Math.max(1, dbRids.size());
        for (int start = 0; start < dbRids.size(); start += most) {
            List<SymbolicItem> items = dbRids.subList(start, Math.min(dbRids.size(), start + most)).stream()
                    .map(dbRid -> new SymbolicItem(dbRid, List.of(1L), 0)).toList();
            List<byte[]> values = readSymbolicMulti(items);
            if (items.size() > 1 && values.stream().allMatch(java.util.Objects::isNull)) {
                // The PLC may have refused the request as a whole: ask for each data block alone.
                values = new ArrayList<>();
                for (SymbolicItem item : items) {
                    values.addAll(readSymbolicMulti(List.of(item)));
                }
            }
            values.forEach(raw -> rids.add(typeInfoRid(raw)));
        }
        return rids;
    }

    private static long typeInfoRid(byte[] raw) {
        if (raw == null || raw.length < 4) {
            return 0;
        }
        return (raw[0] & 0xffL) << 24 | (raw[1] & 0xffL) << 16 | (raw[2] & 0xffL) << 8 | (raw[3] & 0xffL);
    }

    /** Drops the cached tag catalog, for example after a download changed the program. */
    public void invalidateTagCatalog() {
        catalog = null;
        blockSignature = null;
        typeInfoTimes = new LinkedHashMap<>();
        unansweredTypeInfo.clear();
    }

    /** A tag by its browsed name, browsing first when there is no catalog yet. */
    public Tag resolveTag(String name) throws IOException {
        if (catalog == null || catalog.isEmpty()) {
            browse();
        }
        Tag tag = catalog.get(name);
        if (tag == null) {
            throw new S7CommPlusException.UnknownTagException("Unknown symbolic tag: " + name);
        }
        return tag;
    }

    private List<Tag> resolveTags(Collection<String> names) throws IOException {
        List<Tag> tags = new ArrayList<>();
        for (String name : names) {
            tags.add(resolveTag(name));
        }
        return tags;
    }

    /**
     * Resolves names; with auto-refresh, an unknown name checks for a program change. The second
     * entry is whether the caller may still run a check: not after one ran here, nor when
     * resolving browsed the catalog, which is then current.
     */
    private Map.Entry<List<Tag>, Boolean> resolveTagsChecking(Collection<String> names) throws IOException {
        boolean mayCheck = catalog != null && !catalog.isEmpty();
        try {
            return Map.entry(resolveTags(names), mayCheck);
        } catch (S7CommPlusException.UnknownTagException e) {
            if (!(mayCheck && autoRefreshCheck())) {
                throw e;
            }
        }
        return Map.entry(resolveTags(names), false);
    }

    private List<byte[]> readResolved(List<Tag> tags) throws IOException {
        List<SymbolicItem> items = new ArrayList<>();
        for (Tag tag : tags) {
            items.add(new SymbolicItem(tag.accessArea(), tag.lids(), 0));
        }
        return readSymbolicMulti(items);
    }

    /** Reads one tag by name: its raw big-endian bytes. */
    public byte[] readTag(String name) throws IOException {
        return retrying(() -> {
            byte[] value = readTags(List.of(name)).get(0);
            if (value == null) {
                throw new S7CommPlusException("Symbolic read failed for " + name);
            }
            return value;
        });
    }

    /**
     * Reads tags by name; a tag the PLC could not read is null. Requests carry symbol CRC 0, as in
     * s7commplus (real CPUs reject the browsed CRC).
     */
    public List<byte[]> readTags(List<String> names) throws IOException {
        return retrying(() -> {
            if (names.isEmpty()) {
                return new ArrayList<byte[]>();
            }
            Map.Entry<List<Tag>, Boolean> resolved = resolveTagsChecking(names);
            List<byte[]> values = readResolved(resolved.getKey());
            if (resolved.getValue() && values.contains(null) && autoRefreshCheck()) {
                values = readResolved(resolveTags(names));
            }
            return values;
        });
    }

    /** Writes one tag by name; see {@link #writeTags}. */
    public void writeTag(String name, byte[] data) throws IOException {
        Map<String, byte[]> one = new LinkedHashMap<>();
        one.put(name, data);
        Map<String, Long> errors = writeTags(one);
        if (!errors.isEmpty()) {
            throw new S7CommPlusException(String.format("Write of %s refused: return value 0x%016X", name, errors.get(name)));
        }
    }

    /**
     * Writes tags by name and returns the error of each tag the PLC refused. Each value is the
     * tag's raw big-endian bytes in the layout {@link #readTags} returns: a STRING is
     * {@code [max length, length, characters...]}, a WSTRING the same as big-endian UINTs, both
     * padded to the declared length, and a DATE_AND_TIME its eight BCD bytes. A CHAR goes out as
     * a USINT and a STRING, WSTRING or DATE_AND_TIME as an array, as s7commplus sends them.
     *
     * @throws IllegalArgumentException if a tag has no writable datatype or a value does not fit;
     *     nothing is sent
     */
    public Map<String, Long> writeTags(Map<String, byte[]> values) throws IOException {
        List<String> names = new ArrayList<>(values.keySet());
        List<Tag> tags = resolveTagsChecking(names).getKey();
        List<SymbolicWrite> writes = new ArrayList<>();
        List<String> unsupported = new ArrayList<>();
        for (int i = 0; i < tags.size(); i++) {
            Tag tag = tags.get(i);
            Softdatatype.Entry entry = Softdatatype.get(tag.softdatatype());
            if (entry == null || entry.writeType() < 0) {
                unsupported.add(tag.name());
                continue;
            }
            writes.add(new SymbolicWrite(tag.accessArea(), tag.lids(), values.get(names.get(i)), entry.writeType(),
                    entry.writeArray(), 0));
        }
        if (!unsupported.isEmpty()) {
            throw new IllegalArgumentException("No S7CommPlus wire datatype mapping for: " + String.join(", ", unsupported));
        }
        Map<String, Long> errors = new LinkedHashMap<>();
        for (Map.Entry<Long, Long> error : writeSymbolicMulti(writes).entrySet()) {
            errors.put(names.get(error.getKey().intValue()), error.getValue());
        }
        return errors;
    }

    /**
     * The leaf tags inside the struct, UDT, DTL or array {@code name}, in catalog order (empty
     * when {@code name} is a leaf or unknown), browsing first when there is no catalog yet.
     */
    public List<Tag> members(String name) throws IOException {
        if (catalog == null || catalog.isEmpty()) {
            browse();
        }
        List<Tag> members = new ArrayList<>();
        for (Tag tag : catalog.values()) {
            if (Values.isMember(name, tag.name())) {
                members.add(tag);
            }
        }
        return members;
    }

    /** A name's leaf tags: the tag itself, or the leaves of a struct or array. */
    private record ValuePlan(String name, boolean leaf, List<Tag> tags) {}

    private List<ValuePlan> planValues(Collection<String> names) throws IOException {
        if (catalog == null || catalog.isEmpty()) {
            browse();
        }
        List<ValuePlan> plans = new ArrayList<>();
        for (String name : names) {
            Tag tag = catalog.get(name);
            if (tag != null) {
                plans.add(new ValuePlan(name, true, List.of(tag)));
                continue;
            }
            List<Tag> members = members(name);
            if (members.isEmpty()) {
                throw new S7CommPlusException("Unknown symbolic tag: " + name);
            }
            plans.add(new ValuePlan(name, false, members));
        }
        return plans;
    }

    /**
     * Reads a tag, struct or array by name as a Java value (s7commplus {@code read_value}). A leaf
     * gives its decoded value ({@link Values#decode}); a struct, UDT instance or array gives a
     * {@code Map<String, Object>} or {@code List<Object>} built from all its leaves
     * ({@link Values#assemble}), read as one batch; a DTL gives a {@link java.time.LocalDateTime}.
     *
     * @throws S7CommPlusException if the name is unknown or the PLC could not read a leaf
     */
    public Object readValue(String name) throws IOException {
        return retrying(() -> {
            return readValues(List.of(name)).get(0);
        });
    }

    /** Reads several tags, structs or arrays as one batch of leaves; see {@link #readValue}. */
    public List<Object> readValues(List<String> names) throws IOException {
        return retrying(() -> {
            List<ValuePlan> plans = planValues(names);
            List<String> leaves = new ArrayList<>();
            for (ValuePlan plan : plans) {
                for (Tag tag : plan.tags()) {
                    leaves.add(tag.name());
                }
            }
            List<byte[]> raws = readTags(leaves);
            List<Object> out = new ArrayList<>();
            int position = 0;
            for (ValuePlan plan : plans) {
                List<Map.Entry<String, Object>> decoded = new ArrayList<>();
                for (Tag tag : plan.tags()) {
                    byte[] raw = raws.get(position++);
                    if (raw == null) {
                        throw new S7CommPlusException("Symbolic read failed for " + tag.name());
                    }
                    decoded.add(Map.entry(tag.name(), tag.decodeValue(raw)));
                }
                out.add(plan.leaf() ? decoded.get(0).getValue() : Values.assemble(plan.name(), decoded));
            }
            return out;
        });
    }

    /**
     * Writes a Java value to a tag, struct or array by name (s7commplus {@code write_value}).
     * Accepts what {@link #readValue} returns; a map for a struct may give only some members, a
     * list for an array must give every element ({@link Values#split}). Every leaf is encoded
     * before anything is sent, then the leaves go out as one {@link #writeTags} batch, which is
     * split over several requests when large and is then not atomic.
     *
     * @throws IllegalArgumentException if the value does not fit; nothing is sent
     * @throws S7CommPlusException if the name is unknown or the PLC refused a leaf
     */
    public void writeValue(String name, Object value) throws IOException {
        Map<String, Object> one = new LinkedHashMap<>();
        one.put(name, value);
        writeValues(one);
    }

    /** Writes several tags, structs or arrays as one batch of leaves; see {@link #writeValue}. */
    public void writeValues(Map<String, Object> values) throws IOException {
        Map<String, byte[]> encoded = new LinkedHashMap<>();
        for (ValuePlan plan : planValues(values.keySet())) {
            Object value = values.get(plan.name());
            Map<String, Tag> byName = new LinkedHashMap<>();
            for (Tag tag : plan.tags()) {
                byName.put(tag.name(), tag);
            }
            Map<String, Object> leafValues = new LinkedHashMap<>();
            if (plan.leaf()) {
                leafValues.put(plan.name(), value);
            } else {
                leafValues = Values.split(plan.name(), value, byName.keySet());
            }
            if (leafValues.isEmpty()) {
                throw new IllegalArgumentException("Nothing to write for " + plan.name());
            }
            for (Map.Entry<String, Object> leaf : leafValues.entrySet()) {
                if (encoded.containsKey(leaf.getKey())) {
                    throw new IllegalArgumentException(leaf.getKey() + " is written twice");
                }
                try {
                    encoded.put(leaf.getKey(), byName.get(leaf.getKey()).encodeValue(leaf.getValue()));
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException(leaf.getKey() + ": " + e.getMessage(), e);
                }
            }
        }
        Map<String, Long> errors = writeTags(encoded);
        if (!errors.isEmpty()) {
            Map.Entry<String, Long> first = errors.entrySet().iterator().next();
            throw new S7CommPlusException(String.format(
                    "Write of %s refused: return value 0x%016X", first.getKey(), first.getValue()));
        }
    }

    /** {@link #createSubscription(List, long, int, int, int)} with a 100 ms cycle, 10 credits, step 5, queue 100. */
    public long createSubscription(List<Subscriptions.Item> items) throws IOException {
        return createSubscription(items, 100, 10, 5, 100);
    }

    /**
     * Creates a data change subscription; the PLC then pushes the items' initial values and their
     * changes. Experimental, as in s7commplus.
     *
     * @param cycleMs the sampling cycle
     * @param creditLimit notification credits (10 is what real S7-1500 PLCs accept; -1 unlimited)
     * @param creditStep credits added before a finite limit runs out (0 to 255)
     * @param queueSize notifications buffered for this subscription
     * @return the subscription's object id
     */
    public long createSubscription(List<Subscriptions.Item> items, long cycleMs, int creditLimit, int creditStep, int queueSize)
            throws IOException {
        Connection c = require();
        if (c.subscriptionContainerId() == 0) {
            throw new S7CommPlusException("PLC did not provide a subscription container object");
        }
        if (creditStep < 0 || creditStep > 255) {
            throw new IllegalArgumentException("credit step must be between 0 and 255");
        }
        if (queueSize <= 0) {
            throw new IllegalArgumentException("queue size must be positive");
        }
        int changeCounter = subscriptionChangeCounter;
        Subscriptions.Request request = Subscriptions.buildRequest(c.subscriptionContainerId(), items, cycleMs, creditLimit,
                changeCounter, subscriptionRelationId);
        int frame = request.payload().length + c.requestFrameOverhead();
        if (maxRequestBytes > 0 && frame > maxRequestBytes) {
            // a PLC answers an oversized CreateObject by dropping the connection
            throw new IllegalArgumentException(String.format("subscription request is %d bytes, over maxRequestBytes=%d; "
                    + "use createSubscriptions() to spread the items over several subscriptions", frame, maxRequestBytes));
        }
        byte[] reply = c.sendRequest(Protocol.Function.CREATE_OBJECT, request.payload(), request.integrityTail());
        Subscriptions.Created created = Subscriptions.parseCreated(reply);
        if (created.returnValue() != 0 || created.objectIds().isEmpty()) {
            throw new S7CommPlusException(String.format("Subscription creation failed: PLC returned 0x%X", created.returnValue()));
        }
        subscriptionChangeCounter = subscriptionChangeCounter % 0xff + 1;
        subscriptionRelationId = (subscriptionRelationId + 1) & 0xffffffffL;
        long id = created.objectIds().get(0);
        subscriptions.register(id, items, cycleMs, changeCounter, creditLimit, creditStep, queueSize);
        return id;
    }

    /**
     * Creates as many data change subscriptions as {@code items} needs: one request must fit
     * {@link #maxRequestBytes} (about 40 items with a one-level LID path at the default), so the
     * items are split, in order, into groups that fit, each subscribed with the same settings. An
     * item without a reference id gets its 1-based position in {@code items}, so ids stay unique
     * across the groups.
     *
     * @return the subscription ids, one per group, in item order
     * @throws IllegalArgumentException if items is empty, two items share a reference id, or one
     *     item alone is too large for a request; nothing is sent
     * @throws S7CommPlusException.SubscriptionsInterruptedException if a subscription after the
     *     first fails; the ones created stay active. A failure of the first propagates unchanged.
     */
    public List<Long> createSubscriptions(List<Subscriptions.Item> items, long cycleMs, int creditLimit, int creditStep,
            int queueSize) throws IOException {
        Connection c = require();
        List<RequestPlanner.Chunk<Subscriptions.Item>> groups = subscriptionGroups(items, c.subscriptionContainerId(), cycleMs,
                creditLimit, maxRequestBytes, c.requestFrameOverhead());
        List<Long> created = new ArrayList<>();
        for (RequestPlanner.Chunk<Subscriptions.Item> group : groups) {
            try {
                created.add(createSubscription(group.items(), cycleMs, creditLimit, creditStep, queueSize));
            } catch (IOException | RuntimeException e) {
                if (created.isEmpty()) {
                    throw e;
                }
                throw new S7CommPlusException.SubscriptionsInterruptedException(created, groups.size(), e);
            }
        }
        return created;
    }

    /** The groups createSubscriptions subscribes, in item order (s7commplus {@code _plan_subscription_groups}). */
    static List<RequestPlanner.Chunk<Subscriptions.Item>> subscriptionGroups(List<Subscriptions.Item> items, long containerId,
            long cycleMs, int creditLimit, int maxRequestBytes, int overhead) {
        if (items.isEmpty()) {
            throw new IllegalArgumentException("a subscription requires at least one item");
        }
        List<Subscriptions.Item> numbered = new ArrayList<>();
        java.util.Set<Long> used = new java.util.HashSet<>();
        for (int i = 0; i < items.size(); i++) {
            Subscriptions.Item item = items.get(i);
            Subscriptions.Item withId = item.referenceId() != 0 ? item : item.withReferenceId(i + 1);
            if (!used.add(withId.referenceId())) {
                throw new IllegalArgumentException("duplicate subscription reference id " + withId.referenceId());
            }
            numbered.add(withId);
        }
        // the default change counter and relation id encode at least as long as the ones sent
        return RequestPlanner.plan(numbered, 0, maxRequestBytes, overhead,
                group -> Subscriptions.buildRequest(containerId, group, cycleMs, creditLimit, 1, 0x7fffc001L).payload());
    }

    /** {@link #createSubscriptions(List, long, int, int, int)} with a 100 ms cycle, 10 credits, step 5, queue 100. */
    public List<Long> createSubscriptions(List<Subscriptions.Item> items) throws IOException {
        return createSubscriptions(items, 100, 10, 5, 100);
    }

    /** Subscribes to browsed tags by name, with the default settings. */
    public long subscribeTags(List<String> names) throws IOException {
        List<Subscriptions.Item> items = new ArrayList<>();
        for (Tag tag : resolveTags(names)) {
            items.add(Subscriptions.Item.of(tag));
        }
        return createSubscription(items);
    }

    /**
     * Waits up to {@code timeoutMillis} for a notification of {@code subscriptionId} (any
     * subscription when null), replenishing credits on the way.
     *
     * @throws S7CommPlusException.TimeoutException when none arrives in time
     */
    public Subscriptions.Notification receiveSubscriptionNotification(Long subscriptionId, int timeoutMillis) throws IOException {
        Connection c = require();
        Subscriptions.Notification waiting = subscriptionId == null ? subscriptions.popAny() : subscriptions.pop(subscriptionId);
        if (waiting != null) {
            return waiting;
        }
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        while (true) {
            long remaining = (deadline - System.nanoTime()) / 1_000_000L;
            if (remaining <= 0) {
                throw new S7CommPlusException.TimeoutException("No subscription notification within " + timeoutMillis + " ms");
            }
            byte[] frame = c.receiveNotification((int) remaining);
            long frameSubscription = Subscriptions.subscriptionId(frame);
            if (queueBlockWatchFrame(frameSubscription, frame)) {
                continue;
            }
            if (alarmSubscriptions.contains(frameSubscription)) {
                queueAlarmFrame(frame);
                continue;
            }
            if (retiredAlarmSubscriptions.contains(frameSubscription) && !subscriptions.contains(frameSubscription)) {
                continue; // a late frame of a deleted alarm subscription (the PLC reuses freed ids)
            }
            Subscriptions.Notification notification = Subscriptions.parse(frame);
            Integer credit = subscriptions.route(notification);
            if (credit == null) {
                continue;
            }
            if (credit > 0) {
                c.sendSubscriptionCredit(notification.subscriptionId(), credit);
            }
            long target = subscriptionId == null ? notification.subscriptionId() : subscriptionId;
            Subscriptions.Notification queued = subscriptions.pop(target);
            if (queued != null) {
                return queued;
            }
        }
    }

    /** Calls {@code callback} for each notification of the subscription this client receives. */
    public void addSubscriptionCallback(long subscriptionId, java.util.function.Consumer<Subscriptions.Notification> callback) {
        subscriptions.addCallback(subscriptionId, callback);
    }

    /** Stops calling {@code callback} for the notifications of a subscription. */
    public void removeSubscriptionCallback(long subscriptionId, java.util.function.Consumer<Subscriptions.Notification> callback) {
        subscriptions.removeCallback(subscriptionId, callback);
    }

    /** Queue overflow and sequence-gap counters of a subscription. */
    public Subscriptions.Diagnostics subscriptionDiagnostics(long subscriptionId) {
        return subscriptions.diagnostics(subscriptionId);
    }

    /**
     * Deletes one data subscription (the subscription object, not the session's container, so new
     * ones can still be created).
     *
     * @throws IllegalArgumentException if it is not a live subscription of this session; nothing is sent
     */
    public void deleteSubscription(long subscriptionId) throws IOException {
        Connection c = require();
        if (!subscriptions.contains(subscriptionId)) {
            throw new IllegalArgumentException(String.format("Unknown subscription 0x%x", subscriptionId));
        }
        c.sendRequest(Protocol.Function.DELETE_OBJECT, Subscriptions.deleteRequest(subscriptionId, c.qualifierVersion()), 4);
        subscriptions.unregister(subscriptionId);
    }

    private void queueAlarmFrame(byte[] frame) {
        if (alarmFrames.size() >= MAX_QUEUED_ALARM_FRAMES) {
            alarmFrames.removeFirst();
        }
        alarmFrames.addLast(frame);
    }

    /** {@link #createAlarmSubscription(Collection, Collection, int)} for every language and domain, 10 credits. */
    public long createAlarmSubscription() throws IOException {
        return createAlarmSubscription(null, null, 10);
    }

    /**
     * Subscribes to the PLC's alarm events. On an S7-1200 the request leaves out the domain filter
     * and the text attributes, which it refuses, so {@code languageIds} and {@code domains} must be
     * null there.
     *
     * @param languageIds Windows LCIDs of the texts to send, or null for every configured language
     * @param domains alarm domains to include, or null for all
     * @param creditLimit notification credits (-1 unlimited, else 0 to 255)
     * @return the subscription's object id
     */
    public long createAlarmSubscription(Collection<Long> languageIds, Collection<Integer> domains, int creditLimit)
            throws IOException {
        Connection c = require();
        if (c.subscriptionContainerId() == 0) {
            throw new S7CommPlusException("PLC did not provide a subscription container object");
        }
        boolean s71200Key = c.sessionKeyActive() && c.sessionKeyFamily() == io.github.gijzelaerr.s7commplus.sessionkey.KeyFamily.S7_1200;
        byte[] version = c.serverSessionVersion();
        String device = version == null ? null : Legitimation.sessionVersionString(version);
        byte[] payload = Alarms.subscriptionRequest(c.subscriptionContainerId(), languageIds, domains, creditLimit,
                Alarms.textsAndDomainFilter(s71200Key, device));
        byte[] reply = c.sendRequest(Protocol.Function.CREATE_OBJECT, payload, payload.length - 11);
        Subscriptions.Created created = Subscriptions.parseCreated(reply);
        if (created.returnValue() != 0 || created.objectIds().isEmpty()) {
            throw new S7CommPlusException(String.format("Alarm subscription failed: PLC returned 0x%x", created.returnValue()));
        }
        long id = created.objectIds().get(0);
        alarmSubscriptions.add(id);
        retiredAlarmSubscriptions.remove(id);
        return id;
    }

    /** Deletes one alarm subscription; its queued and late notifications are dropped. */
    public void deleteAlarmSubscription(long subscriptionId) throws IOException {
        Connection c = require();
        if (!alarmSubscriptions.contains(subscriptionId)) {
            throw new IllegalArgumentException(String.format("Unknown alarm subscription 0x%x", subscriptionId));
        }
        c.sendRequest(Protocol.Function.DELETE_OBJECT, Subscriptions.deleteRequest(subscriptionId, c.qualifierVersion()), 4);
        alarmSubscriptions.remove(subscriptionId);
        retiredAlarmSubscriptions.add(subscriptionId);
        alarmFrames.removeIf(frame -> {
            try {
                return Subscriptions.subscriptionId(frame) == subscriptionId;
            } catch (S7CommPlusException e) {
                return true;
            }
        });
    }

    /**
     * Waits up to {@code timeoutMillis} for an alarm notification, routing data notifications that
     * arrive first to their subscriptions.
     *
     * @param languageIds the languages whose texts to keep, or null for all
     * @throws S7CommPlusException.TimeoutException when none arrives in time
     */
    public Alarms.Notification receiveAlarmNotification(Collection<Long> languageIds, int timeoutMillis) throws IOException {
        return receiveAlarmNotification(languageIds, timeoutMillis, null);
    }

    /**
     * {@link #receiveAlarmNotification(Collection, int)} that also fills in the texts of text
     * lists ({@link #getTextLists}), as {@link #readAlarms(Collection, TextLists)} does.
     */
    public Alarms.Notification receiveAlarmNotification(Collection<Long> languageIds, int timeoutMillis, TextLists lists)
            throws IOException {
        Connection c = require();
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        while (true) {
            byte[] frame = alarmFrames.pollFirst();
            if (frame == null) {
                long remaining = (deadline - System.nanoTime()) / 1_000_000L;
                if (remaining <= 0) {
                    throw new S7CommPlusException.TimeoutException("No alarm notification within " + timeoutMillis + " ms");
                }
                frame = c.receiveNotification((int) remaining);
            }
            long frameSubscription = Subscriptions.subscriptionId(frame);
            if (queueBlockWatchFrame(frameSubscription, frame) || routeDataFrame(c, frameSubscription, frame)) {
                continue;
            }
            if (retiredAlarmSubscriptions.contains(frameSubscription)) {
                continue;
            }
            return Alarms.parseNotification(frame, languageIds, lists);
        }
    }

    /** Whether the frame was of a data subscription, which then has it. */
    private boolean routeDataFrame(Connection c, long subscriptionId, byte[] frame) throws IOException {
        if (!subscriptions.contains(subscriptionId)) {
            return false;
        }
        Integer credit = subscriptions.route(Subscriptions.parse(frame));
        if (credit != null && credit > 0) {
            c.sendSubscriptionCredit(subscriptionId, credit);
        }
        return true;
    }

    /**
     * The PLC's current alarms (a snapshot EXPLORE of the alarm subsystem; it does not need or
     * consume a subscription), with texts in {@code languageIds} (all when null).
     */
    public List<Alarms.Alarm> readAlarms(Collection<Long> languageIds) throws IOException {
        return readAlarms(languageIds, null);
    }

    /**
     * {@link #readAlarms(Collection)} that also fills in the texts of text lists, which
     * {@link #getTextLists} reads. Without them such a token stays in the text. An alarm whose
     * texts hold for every language then has them in each language of {@code lists}.
     */
    public List<Alarms.Alarm> readAlarms(Collection<Long> languageIds, TextLists lists) throws IOException {
        Connection c = require();
        byte[] reply = c.sendRequest(Protocol.Function.EXPLORE, Alarms.exploreRequest(), 5);
        return Alarms.parseExplore(reply, languageIds, lists);
    }

    // --- The program's texts and folders --------------------------------------------------------

    private List<Explored> exploreObjects(long exploreId, List<Long> attributes) throws IOException {
        return retrying(() -> {
            byte[] reply = explore(exploreId, attributes);
            return Explored.parse(reply, require().usesIntegrityId());
        });
    }

    private static boolean isServiceResult(S7CommPlusException.ReturnValueException e, int result) {
        ReturnValue value = ReturnValue.of(e.returnValue());
        return value.source() == ReturnValue.SOURCE_OMS && value.code() == result;
    }

    /** {@link #exploreObjects}, or null when the PLC has no such object and it is optional. */
    private List<Explored> exploreIfFound(long exploreId, List<Long> attributes, boolean optional) throws IOException {
        try {
            return exploreObjects(exploreId, attributes);
        } catch (S7CommPlusException.ReturnValueException e) {
            if (optional && isServiceResult(e, ReturnValue.SERVICE_OBJECT_NOT_FOUND)) {
                return null;
            }
            throw e;
        }
    }

    /** The Windows LCIDs of the project languages. */
    public List<Long> getLanguages() throws IOException {
        return TextLibrary.languages(exploreObjects(TextLibrary.TEXT_CONTAINER_RID, List.of(TextLibrary.LANGUAGES)));
    }

    /** {@link #getTextLists(Collection)} in every project language. */
    public TextLists getTextLists() throws IOException {
        return getTextLists(null);
    }

    /**
     * The text lists of the program and of the system diagnostics in the given languages, and
     * those of no language.
     *
     * @param languageIds Windows LCIDs, or null for every project language
     */
    public TextLists getTextLists(Collection<Long> languageIds) throws IOException {
        List<Long> languages = languageIds == null ? getLanguages() : List.copyOf(languageIds);
        java.util.Set<Long> wanted = new java.util.LinkedHashSet<>(List.of(0L));
        wanted.addAll(languages);
        List<TextLists.TextList> lists = new ArrayList<>();
        for (long language : wanted) {
            List<Explored> objects = exploreIfFound(TextLibrary.TEXT_LISTS_BASE + language, List.of(),
                    languageIds == null || language == 0);
            if (objects != null) {
                lists.addAll(TextLibrary.textLists(objects, language));
            }
        }
        Map<String, Integer> names = new LinkedHashMap<>(TextLists.PRODIAG_NAMES);
        List<Explored> diagnostics = exploreIfFound(TextLibrary.SYSTEM_DIAGNOSTICS_RID, List.of(TextLibrary.TEXT_LIST_NAMES), true);
        if (diagnostics != null) {
            names.putAll(TextLibrary.textListNames(diagnostics));
        }
        return new TextLists(languages, lists, names);
    }

    /** {@link #getAlarmTexts(Collection)} in every project language. */
    public List<Alarms.ConfiguredAlarm> getAlarmTexts() throws IOException {
        return getAlarmTexts(null);
    }

    /**
     * The texts of every alarm the PLC can raise, whether it is active or not, one language after
     * the other. Their tokens are not filled in.
     *
     * @param languageIds Windows LCIDs, or null for every project language
     */
    public List<Alarms.ConfiguredAlarm> getAlarmTexts(Collection<Long> languageIds) throws IOException {
        List<Alarms.ConfiguredAlarm> out = new ArrayList<>();
        for (long language : languageIds == null ? getLanguages() : languageIds) {
            List<Explored> objects = exploreIfFound(TextLibrary.ALARM_TEXTS_BASE + language, List.of(), languageIds == null);
            if (objects != null) {
                out.addAll(TextLibrary.alarmTexts(objects, language));
            }
        }
        return out;
    }

    /** The alarm classes of the project: the two that every project has and those the blocks of the PLC use. */
    public List<Alarms.AlarmClass> getAlarmClasses() throws IOException {
        return TextLibrary.alarmClasses(
                exploreObjects(Protocol.Ids.NATIVE_THE_PLC_PROGRAM_RID, List.of(TextLibrary.BLOCK_ALARM_DESCRIPTION)));
    }

    /**
     * The blocks, data types and tag tables of the program with the folders they are in in TIA
     * Portal. Experimental, as in s7commplus.
     */
    public ProgramStructure getProgramStructure() throws IOException {
        return ProgramStructure.parse(
                exploreObjects(ProgramStructure.ES_INFO_RID, List.of(ProgramStructure.CONSTANTS_GLOBAL_SYMBOLICS)));
    }

    // --- Cycle time, memory and limits ----------------------------------------------------------

    private Map<Integer, java.math.BigInteger> readVariables(java.util.function.IntFunction<byte[]> payload, int count,
            String operation) throws IOException {
        return retrying(() -> {
            Connection c = require();
            return CpuUsage.variables(c.sendRequest(Protocol.Function.GET_MULTI_VARIABLES, payload.apply(c.qualifierVersion()), 4),
                    count, operation);
        });
    }

    private Map<Integer, java.math.BigInteger> readVariables(long object, List<Long> variables, String operation)
            throws IOException {
        return readVariables(version -> CpuUsage.variablesPayload(object, variables, version), variables.size(), operation);
    }

    /** The cycle times that TIA Portal's "Online &amp; diagnostics" shows. */
    public CpuUsage.CycleTime getCycleTime() throws IOException {
        return CpuUsage.cycleTime(readVariables(Protocol.Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, CpuUsage.CYCLE_TIME_VARIABLES,
                "Read of the cycle time"));
    }

    /** The memories that TIA Portal's "Online &amp; diagnostics" shows. */
    public CpuUsage.MemoryUsage getMemoryUsage() throws IOException {
        return CpuUsage.memoryUsage(
                readVariables(PlcInfo.NATIVE_THE_CPU_COMMON_RID, CpuUsage.MEMORY_VARIABLES, "Read of the memory usage"),
                readVariables(CpuUsage.NATIVE_THE_CARD_READER_WRITER_RID, CpuUsage.MEMORY_CARD_VARIABLES, null));
    }

    /** How many tags a request may hold and how many subscriptions the CPU has, in use and free. */
    public CpuUsage.CommunicationLimits getCommunicationLimits() throws IOException {
        return CpuUsage.limits(readVariables(CpuUsage::limitsPayload, CpuUsage.LIMIT_COUNT, "Read of the communication limits"));
    }

    // --- Snapshots ------------------------------------------------------------------------------

    private static PValue readBlockValue(Connection c, int number, List<Long> address, int datatype, String what)
            throws IOException {
        byte[] reply = c.sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED,
                Requests.getVarSubstreamedPayload(Requests.dbArea(number), address), 4);
        return DataBlockSnapshot.value(reply, datatype, "Read of the " + what + " of DB" + number);
    }

    private static long[] readBlockLayout(Connection c, int number) throws IOException {
        return new long[] {
            readBlockValue(c, number, List.of(Protocol.Ids.DB_VALUE_ACTUAL, DataBlockSnapshot.TYPE_INFO), DataType.RID,
                    "type info").bits(),
            readBlockValue(c, number, List.of(Protocol.Ids.DB_VALUE_ACTUAL, DataBlockSnapshot.LAYOUT_STAMP), DataType.ULINT,
                    "layout stamp").bits()};
    }

    private DataBlockSnapshot readBlockValues(int number, long values) throws IOException {
        Requests.dbArea(number); // checks the number
        return retrying(() -> {
            Connection c = require();
            synchronized (c) {
                long[] layout = readBlockLayout(c, number);
                List<byte[]> parts = new ArrayList<>();
                for (DataBlockSnapshot.Part part : DataBlockSnapshot.PARTS) {
                    parts.add(readBlockValue(c, number, List.of(values, part.id()), DataType.BLOB, part.name() + " values").data());
                }
                return new DataBlockSnapshot(number, layout[0], layout[1], parts.get(0), parts.get(1), parts.get(2));
            }
        });
    }

    /** Reads every value of a data block at once. */
    public DataBlockSnapshot takeSnapshot(int number) throws IOException {
        return readBlockValues(number, Protocol.Ids.DB_VALUE_ACTUAL);
    }

    /**
     * Writes the start values the PLC holds for a data block to its actual values. It overwrites
     * every value of the block, as {@link #loadSnapshot} does, and needs the same session.
     */
    public void resetToStartValues(int number) throws IOException {
        loadSnapshot(readBlockValues(number, DataBlockSnapshot.DB_VALUE_INITIAL));
    }

    private static void setVariable(Connection c, long object, long attribute, byte[] value, String operation)
            throws IOException {
        Replies.checkReturnValue(c.sendRequest(Protocol.Function.SET_VARIABLE,
                Requests.setVariablePayload(object, attribute, value), 4), operation);
    }

    /**
     * Writes a snapshot back to its data block, over every value the block holds.
     *
     * <p>It needs a session with {@link Connection.Options#sessionRole} 1. A CPU 1511-1 PN FW
     * V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6 accept it so; a CPU 1211C FW V4.7 refuses it with
     * that role too. Nothing is written when the block no longer has the layout of the snapshot, or
     * when a part does not fit in one request of {@link #maxRequestBytes()}: loading such a block
     * has not been captured. The parts are written one after another, so a failure can leave some
     * of them written; the message says which.
     *
     * @throws IllegalArgumentException if a part does not fit in a request; nothing is sent
     */
    public void loadSnapshot(DataBlockSnapshot snapshot) throws IOException {
        Connection c = require();
        long area = Requests.dbArea(snapshot.number());
        List<byte[]> payloads = new ArrayList<>();
        for (int i = 0; i < DataBlockSnapshot.PARTS.size(); i++) {
            DataBlockSnapshot.Part part = DataBlockSnapshot.PARTS.get(i);
            byte[] data = snapshot.parts().get(i);
            byte[] payload = Requests.setVarSubstreamedPayload(area, List.of(Protocol.Ids.DB_VALUE_ACTUAL, part.id()),
                    Requests.blobValue(data));
            int size = payload.length + c.requestFrameOverhead();
            if (size > maxRequestBytes) {
                throw new IllegalArgumentException("The " + data.length + " bytes of " + part.name() + " values of DB"
                        + snapshot.number() + " need a " + size + "-byte request, over maxRequestBytes " + maxRequestBytes
                        + "; loading a block this large is not supported");
            }
            payloads.add(payload);
        }
        synchronized (c) {
            // TIA Portal brackets the writes with two writes of this variable of its session: false
            // before the first and Null after the last.
            try {
                setVariable(c, c.sessionId(), DataBlockSnapshot.SESSION_COLLABORATION_TOKEN, new byte[] {0, DataType.BOOL, 0},
                        "Start of loading data block values");
            } catch (S7CommPlusException.ReturnValueException e) {
                if (isServiceResult(e, ReturnValue.SERVICE_NOT_ALLOWED)) {
                    throw new S7CommPlusException.ReturnValueException(e.getMessage() + ". Nothing was written; loading needs a "
                            + "connection with session role 1, and a CPU 1211C FW V4.7 refuses it with that role too", e.returnValue());
                }
                throw e;
            }
            List<String> attempted = new ArrayList<>();
            try {
                loadParts(c, snapshot, payloads, attempted);
            } catch (IOException | RuntimeException e) {
                try {
                    if (c.connected()) {
                        endLoading(c);
                    }
                } catch (IOException | RuntimeException later) {
                    e.addSuppressed(later);
                }
                if (attempted.isEmpty()) {
                    throw e;
                }
                throw new S7CommPlusException(e.getMessage() + " (the " + String.join(" and ", attempted) + " values of DB"
                        + snapshot.number() + " may have been written)", e);
            }
            endLoading(c);
        }
    }

    private static void endLoading(Connection c) throws IOException {
        setVariable(c, c.sessionId(), DataBlockSnapshot.SESSION_COLLABORATION_TOKEN, new byte[] {0, DataType.NULL},
                "End of loading data block values, which were written");
    }

    private static void loadParts(Connection c, DataBlockSnapshot snapshot, List<byte[]> payloads, List<String> attempted)
            throws IOException {
        int number = snapshot.number();
        long[] layout = readBlockLayout(c, number);
        boolean same = layout[0] == snapshot.typeInfoRid() && layout[1] == snapshot.layoutStamp();
        for (int i = 0; i < payloads.size(); i++) {
            DataBlockSnapshot.Part part = DataBlockSnapshot.PARTS.get(i);
            long size = readBlockValue(c, number, List.of(Protocol.Ids.DB_VALUE_ACTUAL, part.id(), DataBlockSnapshot.SIZE),
                    DataType.UDINT, "size of the " + part.name() + " values").bits();
            same &= size == snapshot.parts().get(i).length;
        }
        if (!same) {
            throw new S7CommPlusException("DB" + number + " in the PLC no longer has the layout of the snapshot; nothing was written");
        }
        for (int i = 0; i < payloads.size(); i++) {
            String name = DataBlockSnapshot.PARTS.get(i).name();
            attempted.add(name);
            Replies.checkReturnValue(c.sendRequest(Protocol.Function.SET_VAR_SUBSTREAMED, payloads.get(i), 4),
                    "Write of the " + name + " values of DB" + number);
        }
    }

    // --- Trace jobs and block watches -----------------------------------------------------------

    /**
     * The trace jobs in the PLC, those of TIA Portal too; {@code withResults} reads their
     * recordings as well. Experimental, as everything in {@link Traces}.
     */
    public List<Traces.Trace> getTraces(boolean withResults) throws IOException {
        return Traces.traces(exploreObjects(Traces.JOB_CONTAINER_RID, Traces.traceAttributes(withResults)));
    }

    /** The trace measurements saved on the PLC's memory card; none on a PLC that saves no measurements. */
    public List<Traces.StoredTrace> getStoredTraces(boolean withResults) throws IOException {
        List<Explored> objects = exploreIfFound(Traces.MEASUREMENTS_RID, Traces.measurementAttributes(withResults), true);
        return objects == null ? List.of() : Traces.storedTraces(objects);
    }

    private static List<Long> createObjects(Connection c, byte[] payload, int count, String operation) throws IOException {
        byte[] reply = c.sendRequest(Protocol.Function.CREATE_OBJECT, payload, payload.length - 11);
        Replies.checkReturnValue(reply, operation);
        List<Long> ids = Subscriptions.parseCreated(reply).objectIds();
        if (ids.size() < count) {
            throw new S7CommPlusException(operation + ": the PLC returned " + ids.size() + " of " + count + " object ids");
        }
        return ids;
    }

    private static void deleteObject(Connection c, long id, String operation) throws IOException {
        Replies.checkReturnValue(c.sendRequest(Protocol.Function.DELETE_OBJECT,
                Subscriptions.deleteRequest(id, c.qualifierVersion()), 4), operation);
    }

    /**
     * Installs a trace job in the PLC and returns its object id. It was never run on a PLC. It
     * changes the PLC: the job uses its memory and cycle time until {@link #deleteTrace}. When the
     * trigger came, {@link #getTraces} has the recording; see {@link Traces.Trace#completed}. When
     * enabling the job fails, the message has its id, for the job is in the PLC.
     */
    public long createTrace(Traces.Job job) throws IOException {
        byte[] payload = job.payload();
        Connection c = require();
        synchronized (c) {
            long id = createObjects(c, payload, 1, "Creation of the trace").get(0);
            if (job.enabled()) {
                try {
                    setTraceEnabled(id, true);
                } catch (IOException e) {
                    throw new S7CommPlusException(String.format("%s (the trace job 0x%X is in the PLC, and was not enabled)",
                            e.getMessage(), id), e);
                }
            }
            return id;
        }
    }

    /**
     * Has a trace job wait for its trigger, again if it already recorded, or stops it. It was
     * never run on a PLC.
     */
    public void setTraceEnabled(long traceId, boolean enabled) throws IOException {
        setVariable(require(), traceId, Traces.JOB_ENABLED_CONFIGURED, new byte[] {0, DataType.BOOL, (byte) (enabled ? 1 : 0)},
                "Enabling or disabling the trace");
    }

    /**
     * Removes a trace job and its recording from the PLC. It was never run on a PLC.
     *
     * @throws S7CommPlusException if the PLC has no trace with that id; nothing is deleted
     */
    public void deleteTrace(long traceId) throws IOException {
        if (getTraces(false).stream().noneMatch(trace -> trace.objectId() == traceId)) {
            throw new S7CommPlusException(String.format("The PLC has no trace 0x%X", traceId));
        }
        deleteObject(require(), traceId, "Deletion of the trace");
    }

    /** Deletes a trace measurement from the PLC's memory card, as {@link #deleteTrace} does a trace job. */
    public void deleteStoredTrace(long traceId) throws IOException {
        if (getStoredTraces(false).stream().noneMatch(trace -> trace.objectId() == traceId)) {
            throw new S7CommPlusException(String.format("The PLC has no trace measurement 0x%X", traceId));
        }
        deleteObject(require(), traceId, "Deletion of the trace measurement");
    }

    /** The job and the subscription reference of a block watch, and its reports that wait to be read. */
    private record BlockWatch(long job, long reference, java.util.Deque<byte[]> frames) {}

    private boolean queueBlockWatchFrame(long subscriptionId, byte[] frame) {
        BlockWatch watch = blockWatches.get(subscriptionId);
        if (watch == null) {
            return false;
        }
        watch.frames().addLast(frame); // the PLC sends one report for each credit, so the queue stays short
        return true;
    }

    private static void addBlockWatchCredit(Connection c, BlockWatch watch) throws IOException {
        setVariable(c, watch.reference(), Traces.WATCH_REFERENCE_ADD_CREDIT, new byte[] {0, DataType.USINT, 1},
                "Request of a block watch report");
    }

    /**
     * Has the PLC report the values inside a running block, as TIA Portal's block editor shows them
     * online, and returns the id of the watch. It was never run on a PLC. It changes the PLC:
     * watching takes cycle time until {@link #deleteBlockWatch} or the end of the connection. When
     * the PLC refuses it, what was made before is removed again.
     *
     * @param name any name
     * @param request what to report, as TIA Portal sends it
     * @param trigger when to report it, as TIA Portal sends it
     */
    public long createBlockWatch(String name, byte[] request, byte[] trigger) throws IOException {
        Connection c = require();
        byte[] payload = Traces.watchPayload(c.sessionId(), name, request, trigger);
        if (c.subscriptionContainerId() == 0) {
            throw new S7CommPlusException("PLC did not provide a subscription container object");
        }
        synchronized (c) {
            List<Long> created = new ArrayList<>();
            try {
                long job = createObjects(c, payload, 1, "Creation of the block watch").get(0);
                created.add(job);
                List<Long> ids = createObjects(c, Traces.watchSubscriptionPayload(c.subscriptionContainerId(), c.sessionId(), job, name),
                        2, "Subscription to the block watch");
                created.add(0, ids.get(0));
                BlockWatch watch = new BlockWatch(job, ids.get(1), new java.util.concurrent.ConcurrentLinkedDeque<>());
                blockWatches.put(ids.get(0), watch);
                setVariable(c, job, Traces.JOB_ENABLED_CONFIGURED, new byte[] {0, DataType.BOOL, 1}, "Start of the block watch");
                addBlockWatchCredit(c, watch);
                return ids.get(0);
            } catch (IOException | RuntimeException e) {
                for (long id : created) {
                    blockWatches.remove(id);
                    try {
                        if (c.connected()) {
                            deleteObject(c, id, "Removal of the block watch");
                        }
                    } catch (IOException | RuntimeException later) {
                        e.addSuppressed(later);
                    }
                }
                throw e;
            }
        }
    }

    private BlockWatch blockWatch(long watchId) {
        BlockWatch watch = blockWatches.get(watchId);
        if (watch == null) {
            throw new IllegalArgumentException(String.format("Unknown block watch 0x%X", watchId));
        }
        return watch;
    }

    /**
     * Waits up to {@code timeoutMillis} for the PLC's next report on a block watch, and asks it for
     * the one after, routing other notifications that arrive first to their subscriptions.
     *
     * @throws S7CommPlusException.TimeoutException when none arrives in time
     */
    public Traces.BlockWatchResult receiveBlockWatchResult(long watchId, int timeoutMillis) throws IOException {
        Connection c = require();
        BlockWatch watch = blockWatch(watchId);
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        byte[] report;
        while ((report = watch.frames().pollFirst()) == null) {
            long remaining = (deadline - System.nanoTime()) / 1_000_000L;
            if (remaining <= 0) {
                throw new S7CommPlusException.TimeoutException("No block watch report within " + timeoutMillis + " ms");
            }
            byte[] frame = c.receiveNotification((int) remaining);
            long id = Subscriptions.subscriptionId(frame);
            if (!queueBlockWatchFrame(id, frame) && !routeDataFrame(c, id, frame) && alarmSubscriptions.contains(id)) {
                queueAlarmFrame(frame);
            }
        }
        Traces.BlockWatchResult result;
        try {
            result = Traces.watchResult(Notification.decode(new ByteReader(report)));
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed block watch report: " + e.getMessage(), e);
        }
        addBlockWatchCredit(c, watch);
        return result;
    }

    /** Stops a block watch and removes it from the PLC. */
    public void deleteBlockWatch(long watchId) throws IOException {
        Connection c = require();
        BlockWatch watch = blockWatch(watchId);
        blockWatches.remove(watchId);
        try {
            deleteObject(c, watchId, "Deletion of the subscription to the block watch");
        } catch (IOException | RuntimeException e) {
            try {
                if (c.connected()) {
                    deleteObject(c, watch.job(), "Deletion of the block watch");
                }
            } catch (IOException | RuntimeException later) {
                e.addSuppressed(later);
            }
            throw e;
        }
        deleteObject(c, watch.job(), "Deletion of the block watch");
    }

    /** "RUN", "STOP" or "UNKNOWN", from an EXPLORE of theCPUexecUnit. */
    public String getCpuState() throws IOException {
        return retrying(() -> {
            Connection c = require();
            byte[] reply = c.sendRequest(Protocol.Function.EXPLORE,
                    Requests.explorePayload(Protocol.Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, List.of()), 5);
            Replies.checkReturnValue(reply, "CPU state read");
            return PlcInfo.parseCpuState(reply);
        });
    }

    /** An operating-state request as sent and answered, without judging the answer. */
    public record OperatingStateChange(int state, byte[] request, byte[] response, long returnValue) {}

    /**
     * Sends an operating-state request ({@link PlcInfo#STOP}, {@link PlcInfo#RUN}, ...) and returns
     * the raw exchange; it does not raise on a refusal. Only STOP and RUN are confirmed on real
     * CPUs (s7commplus issue #8). This stops or starts the PLC program.
     */
    public OperatingStateChange requestOperatingState(int state) throws IOException {
        Connection c = require();
        byte[] payload = PlcInfo.operatingStatePayload(state);
        byte[] reply = c.sendRequest(Protocol.Function.SET_VARIABLE, payload, 4);
        long returnValue;
        try {
            returnValue = Vlq.decodeUInt64(reply, 0).value();
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed operating-state reply", e);
        }
        return new OperatingStateChange(state, payload, reply, returnValue);
    }

    /**
     * Changes the operating state to {@link PlcInfo#STOP} or {@link PlcInfo#RUN} and waits up to
     * {@code timeoutMillis} (none when negative) until the CPU reports it. A PLC that reports
     * "UNKNOWN" before the request is not waited for. This stops or starts the PLC program: use
     * it only where that is safe.
     *
     * @throws UnsupportedOperationException for RESET_RETENTIVE and RUN_REDUNDANT, which no PLC
     *     has confirmed; nothing is sent
     */
    public void setPlcOperatingState(int state, long timeoutMillis) throws IOException {
        String target;
        if (state == PlcInfo.STOP) {
            target = "STOP";
        } else if (state == PlcInfo.RUN) {
            target = "RUN";
        } else if (state == PlcInfo.RESET_RETENTIVE || state == PlcInfo.RUN_REDUNDANT) {
            throw new UnsupportedOperationException("Operating state " + state + " has not been validated on a PLC; only STOP and RUN are");
        } else {
            throw new IllegalArgumentException("Not an operating-state request: " + state);
        }
        boolean wait = timeoutMillis >= 0;
        boolean reportsState = wait && !getCpuState().equals("UNKNOWN");
        OperatingStateChange change = requestOperatingState(state);
        Replies.checkReturnValue(change.response(), "operating-state request " + target);
        if (!wait) {
            return;
        }
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        while (true) {
            String reached = getCpuState();
            if (reached.equals(target) || (reached.equals("UNKNOWN") && !reportsState)) {
                return;
            }
            if (System.nanoTime() >= deadline) {
                throw new java.net.SocketTimeoutException("The CPU reports " + reached + ", not " + target + ", " + timeoutMillis
                        + " ms after the request was accepted");
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new java.io.InterruptedIOException("Interrupted while waiting for the operating state");
            }
        }
    }

    /**
     * What the CPU reports about itself: its four PROFINET I&amp;M records and module name, one read
     * each, as TIA Portal's "Online &amp; diagnostics" does. A refused read leaves its fields null.
     */
    public PlcInfo.Identification readIdentification() throws IOException {
        return retrying(() -> {
            Connection c = require();
            Map<Long, byte[]> replies = new LinkedHashMap<>();
            for (Map.Entry<Long, byte[]> read : PlcInfo.identificationReads().entrySet()) {
                replies.put(read.getKey(), c.sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED, read.getValue(), 4));
            }
            return PlcInfo.identification(replies);
        });
    }

    /** The PLC clock (UTC). */
    public java.time.Instant getPlcTime() throws IOException {
        return retrying(() -> {
            Connection c = require();
            return PlcInfo.clockFromReply(c.sendRequest(Protocol.Function.GET_VAR_SUBSTREAMED, PlcInfo.clockReadPayload(), 4));
        });
    }

    /** Sets the PLC clock, as TIA Portal's "Set time" does. */
    public void setPlcTime(java.time.Instant value) throws IOException {
        byte[] payload = PlcInfo.clockWritePayload(value);
        Connection c = require();
        Replies.checkReturnValue(c.sendRequest(Protocol.Function.SET_VARIABLE, payload, 4), "Write of the PLC time");
    }

    /** Ends the session. */
    @Override
    public void close() {
        params = null;
        dropSession();
    }

    /** Ends the session, remembering its data subscriptions for {@link #resubscribe}. */
    private void dropSession() {
        catalog = null;
        subscriptions.clear();
        alarmSubscriptions.clear();
        retiredAlarmSubscriptions.clear();
        alarmFrames.clear();
        blockWatches.clear();
        if (connection != null) {
            connection.close();
            connection = null;
        }
    }

}
