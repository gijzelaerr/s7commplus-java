package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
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
    private Connection connection;
    private IsoTcpTransport.ConnectionType connectionType = IsoTcpTransport.ConnectionType.HMI;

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
        close();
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
        if (options.tls == null) {
            if (withPassword && username != null && !username.isEmpty()) {
                throw new S7CommPlusException("A user name login requires TLS");
            }
            String previous = options.password;
            options.password(withPassword ? password : "");
            try {
                connect(host, port, options);
            } finally {
                options.password(previous);
            }
            return;
        }
        connect(host, port, options);
        if (withPassword) {
            authenticate(password, username == null ? "" : username);
        }
    }

    /** Legitimates the TLS session with a password (and a user name for user management). */
    public void authenticate(String password, String username) throws IOException {
        require().authenticate(password, username);
    }

    public boolean connected() {
        return connection != null && connection.connected();
    }

    /** The underlying session, for requests this class does not wrap. */
    public Connection connection() throws S7CommPlusException {
        return require();
    }

    /** The effective protection level: 0 none, 1 full access, 2 read, 3 HMI, 4 no access. */
    public Long protectionLevel() throws S7CommPlusException {
        return require().protectionLevel();
    }

    private Connection require() throws S7CommPlusException {
        if (connection == null || !connection.connected()) {
            throw new S7CommPlusException("Not connected");
        }
        return connection;
    }

    /** One region of a data block. */
    public record DbRange(int db, long start, int size) {}

    /** One region of a data block to write. */
    public record DbWrite(int db, long start, byte[] data) {}

    /** Reads bytes from a data block. */
    public byte[] dbRead(int db, long start, int size) throws IOException {
        byte[] value = dbReadMulti(List.of(new DbRange(db, start, size))).get(0);
        if (value == null) {
            throw new S7CommPlusException("Read failed: PLC returned error for item");
        }
        return value;
    }

    /** Reads several data block regions in one request; a region the PLC could not read is null. */
    public List<byte[]> dbReadMulti(List<DbRange> ranges) throws IOException {
        Connection c = require();
        List<Requests.Address> addresses = new ArrayList<>();
        for (DbRange range : ranges) {
            addresses.add(Requests.rangeAddress(Requests.dbArea(range.db()), Protocol.Ids.DB_VALUE_ACTUAL, range.start(), range.size()));
        }
        byte[] reply = c.sendRequest(Protocol.Function.GET_MULTI_VARIABLES, Requests.readPayload(addresses, c.qualifierVersion()), 4);
        return Replies.readValues(reply, ranges.size());
    }

    /** Writes bytes to a data block. */
    public void dbWrite(int db, long start, byte[] data) throws IOException {
        dbWriteMulti(List.of(new DbWrite(db, start, data)));
    }

    /** Writes several data block regions in one request. */
    public void dbWriteMulti(List<DbWrite> writes) throws IOException {
        Connection c = require();
        List<Requests.Address> addresses = new ArrayList<>();
        List<byte[]> values = new ArrayList<>();
        for (DbWrite write : writes) {
            addresses.add(Requests.rangeAddress(Requests.dbArea(write.db()), Protocol.Ids.DB_VALUE_ACTUAL, write.start(),
                    write.data().length));
            values.add(Requests.blobValue(write.data()));
        }
        byte[] reply = c.sendRequest(Protocol.Function.SET_MULTI_VARIABLES,
                Requests.writePayload(addresses, values, c.qualifierVersion()), 4);
        Replies.checkWrite(reply, writes.size());
    }

    /**
     * Reads bytes from a controller area by its native RID: {@link Protocol.Ids#NATIVE_THE_M_AREA_RID}
     * (82) for markers, 80 inputs, 81 outputs, 83 counters, 84 timers.
     */
    public byte[] readArea(long areaRid, long start, int size) throws IOException {
        Connection c = require();
        Requests.Address address = Requests.rangeAddress(areaRid, Protocol.Ids.CONTROLLER_AREA_VALUE_ACTUAL, start, size);
        byte[] reply = c.sendRequest(Protocol.Function.GET_MULTI_VARIABLES, Requests.readPayload(List.of(address), c.qualifierVersion()), 4);
        byte[] value = Replies.readValues(reply, 1).get(0);
        if (value == null) {
            throw new S7CommPlusException("Area read failed");
        }
        return value;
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
     * An object of the PLC program: its RelationId, class, name and the block number it sent (null
     * for objects that are not blocks).
     */
    public record ProgramObject(long rid, long classId, String name, Long blockNumber) {
        /** A DataBlock: class {@link Protocol.Ids#DB_CLASS_RID} and a RelationId in the DB area. */
        public boolean isDatablock() {
            return classId == Protocol.Ids.DB_CLASS_RID && (rid >>> 16) == 0x8a0e;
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

    /** Ends the session. */
    @Override
    public void close() {
        if (connection != null) {
            connection.close();
            connection = null;
        }
    }

}
