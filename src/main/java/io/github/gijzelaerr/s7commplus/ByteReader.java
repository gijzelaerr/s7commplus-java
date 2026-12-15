package io.github.gijzelaerr.s7commplus;

import java.util.Arrays;

/**
 * A bounded cursor over bytes. Every read checks the bounds and throws {@link DecodeException}
 * instead of reading past the end, so decoders built on it never index out of range.
 */
public final class ByteReader {
    private final byte[] data;
    private final int end;
    private int offset;

    /** A cursor over all of {@code data}. */
    public ByteReader(byte[] data) {
        this(data, 0, data.length);
    }

    /** A cursor over {@code data[offset, end)}, starting at {@code offset}. */
    public ByteReader(byte[] data, int offset, int end) {
        if (offset < 0 || end > data.length || offset > end) {
            throw new IllegalArgumentException("bad range");
        }
        this.data = data;
        this.offset = offset;
        this.end = end;
    }

    /** The position of the next read. */
    public int offset() {
        return offset;
    }

    /** Moves the position. */
    public void seek(int newOffset) {
        if (newOffset < 0 || newOffset > end) {
            throw new IllegalArgumentException("bad offset");
        }
        offset = newOffset;
    }

    /** The bytes left before the end. */
    public int remaining() {
        return end - offset;
    }

    /** Whether no bytes are left. */
    public boolean atEnd() {
        return offset >= end;
    }

    /** The underlying array. */
    public byte[] data() {
        return data;
    }

    private void need(int count) throws DecodeException {
        if (count < 0 || count > end - offset) {
            throw new DecodeException(DecodeException.Reason.TRUNCATED);
        }
    }

    /** The next byte without consuming it, or -1 at the end. */
    public int peek() {
        return offset < end ? data[offset] & 0xff : -1;
    }

    /** Reads an unsigned byte. */
    public int u8() throws DecodeException {
        need(1);
        return data[offset++] & 0xff;
    }

    /** Reads a big-endian unsigned 16-bit integer. */
    public int u16() throws DecodeException {
        need(2);
        int value = ((data[offset] & 0xff) << 8) | (data[offset + 1] & 0xff);
        offset += 2;
        return value;
    }

    /** Reads a big-endian unsigned 32-bit integer. */
    public long u32() throws DecodeException {
        need(4);
        long value = 0;
        for (int i = 0; i < 4; i++) {
            value = (value << 8) | (data[offset + i] & 0xff);
        }
        offset += 4;
        return value;
    }

    /** Reads a big-endian 64-bit integer. */
    public long u64() throws DecodeException {
        need(8);
        long value = 0;
        for (int i = 0; i < 8; i++) {
            value = (value << 8) | (data[offset + i] & 0xff);
        }
        offset += 8;
        return value;
    }

    /** Reads {@code count} bytes. */
    public byte[] bytes(long count) throws DecodeException {
        if (count > Integer.MAX_VALUE) {
            throw new DecodeException(DecodeException.Reason.TRUNCATED);
        }
        need((int) count);
        byte[] result = Arrays.copyOfRange(data, offset, offset + (int) count);
        offset += (int) count;
        return result;
    }

    /** Skips {@code count} bytes. */
    public void skip(long count) throws DecodeException {
        bytes(count);
    }

    /** Reads an unsigned 32-bit VLQ. */
    public long vlqU32() throws DecodeException {
        Vlq.Decoded d = Vlq.decodeUInt32(data, offset, end);
        offset += d.consumed();
        return d.value();
    }

    /** Reads an unsigned 64-bit VLQ. */
    public long vlqU64() throws DecodeException {
        Vlq.Decoded d = Vlq.decodeUInt64(data, offset, end);
        offset += d.consumed();
        return d.value();
    }

    /** Reads a signed 32-bit VLQ. */
    public int vlqI32() throws DecodeException {
        Vlq.Decoded d = Vlq.decodeInt32(data, offset, end);
        offset += d.consumed();
        return (int) d.value();
    }

    /** Reads a signed 64-bit VLQ. */
    public long vlqI64() throws DecodeException {
        Vlq.Decoded d = Vlq.decodeInt64(data, offset, end);
        offset += d.consumed();
        return d.value();
    }

    /** The rest of the input. */
    public byte[] rest() {
        byte[] result = Arrays.copyOfRange(data, offset, end);
        offset = end;
        return result;
    }

    /** Fails unless every byte was read. */
    public void finish() throws DecodeException {
        if (offset != end) {
            throw DecodeException.invalid("trailing bytes at offset " + offset);
        }
    }
}
