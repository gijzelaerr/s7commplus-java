package io.github.gijzelaerr.s7commplus;

import java.util.List;

/**
 * All values of a data block at one moment, as TIA Portal's "Snapshot of the actual values" and
 * "Load snapshots as actual values" move them (s7commplus {@code snapshot.py}, which has the
 * captures this comes from). They are the PLC's own bytes, which only fit a data block with the
 * same number and layout.
 *
 * @param number the data block's number
 * @param typeInfoRid with {@code layoutStamp}, whether a block still has the layout of the snapshot
 * @param layoutStamp see {@code typeInfoRid}
 * @param classic the values with a fixed place: all of a block with standard access
 * @param retain the retentive values of a block with optimized access
 * @param volatileValues the other values of a block with optimized access
 */
public record DataBlockSnapshot(int number, long typeInfoRid, long layoutStamp, byte[] classic, byte[] retain,
        byte[] volatileValues) {
    static final long DB_VALUE_INITIAL = 2548;
    static final long SESSION_COLLABORATION_TOKEN = 1845;
    static final long TYPE_INFO = 1;
    static final long LAYOUT_STAMP = 6;
    static final long SIZE = 0xfffffff9L;

    /** The id below the block's values and the name of each part. */
    record Part(long id, String name) {}

    static final List<Part> PARTS = List.of(new Part(3, "classic"), new Part(4, "retain"), new Part(5, "volatile"));

    public DataBlockSnapshot {
        classic = classic.clone();
        retain = retain.clone();
        volatileValues = volatileValues.clone();
    }

    /** The values of each of {@link #PARTS}. */
    List<byte[]> parts() {
        return List.of(classic, retain, volatileValues);
    }

    /** The value of a GetVarSubStreamed reply: the return value, a zero byte and one scalar of {@code datatype}. */
    static PValue value(byte[] reply, int datatype, String operation) throws S7CommPlusException {
        int offset = Replies.checkReturnValue(reply, operation);
        try {
            ByteReader in = new ByteReader(reply, offset, reply.length);
            if (in.u16() != 0 || in.u8() != datatype) {
                throw DecodeException.invalid(String.format("expected datatype 0x%02X", datatype));
            }
            return PValue.decodeBody(datatype, in);
        } catch (DecodeException e) {
            throw new S7CommPlusException(operation + ": " + e.getMessage(), e);
        }
    }
}
