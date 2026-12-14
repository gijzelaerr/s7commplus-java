package io.github.gijzelaerr.s7commplus;

/**
 * Variable-length quantities of S7CommPlus.
 *
 * <p>The rules follow lean-s7commplus ({@code LeanS7CommPlus/Vlq.lean}, {@code VlqSigned.lean}):
 * seven-bit groups, most significant first, the high bit marking a continuation. 32-bit values
 * take at most five groups. 64-bit values take at most eight groups and then, when all eight
 * continue, a ninth byte carrying eight bits. Signed values are the two's-complement pattern
 * over the groups read, or over 64 bits for the nine-byte form.
 *
 * <p>Java has no unsigned types: {@link #decodeUInt32} returns a {@code long} and {@link
 * #decodeUInt64} the 64-bit pattern, to be read with {@link Long#toUnsignedString(long)}.
 */
public final class Vlq {
    private Vlq() {}

    /** A decoded value and the number of bytes it took. */
    public record Decoded(long value, int consumed) {}

    private static Decoded readGroups(byte[] data, int offset, int end, int limit) throws DecodeException {
        long accumulator = 0;
        for (int index = 0; index < limit; index++) {
            if (offset + index >= end) {
                throw new DecodeException(DecodeException.Reason.TRUNCATED);
            }
            int b = data[offset + index] & 0xff;
            accumulator = accumulator * 128 + (b & 0x7f);
            if (b < 0x80) {
                return new Decoded(accumulator, index + 1);
            }
        }
        throw new DecodeException(DecodeException.Reason.TOO_LONG);
    }

    private static Decoded readGroupsThenByte(byte[] data, int offset, int end) throws DecodeException {
        long accumulator = 0;
        for (int index = 0; index < 8; index++) {
            if (offset + index >= end) {
                throw new DecodeException(DecodeException.Reason.TRUNCATED);
            }
            int b = data[offset + index] & 0xff;
            accumulator = accumulator * 128 + (b & 0x7f);
            if (b < 0x80) {
                return new Decoded(accumulator, index + 1);
            }
        }
        if (offset + 8 >= end) {
            throw new DecodeException(DecodeException.Reason.TRUNCATED);
        }
        // accumulator < 2^56: the result is the 64-bit pattern, possibly negative as a long.
        return new Decoded((accumulator << 8) | (data[offset + 8] & 0xff), 9);
    }

    private static long signedOverGroups(long raw, int groups) {
        long width = 1L << (7 * groups); // at most 2^56
        return 2 * raw >= width ? raw - width : raw;
    }

    /** Decodes an unsigned 32-bit VLQ at {@code offset}; the value is 0 to 2^32 - 1. */
    public static Decoded decodeUInt32(byte[] data, int offset) throws DecodeException {
        return decodeUInt32(data, offset, data.length);
    }

    /** As {@link #decodeUInt32(byte[], int)}, reading no further than {@code end}. */
    public static Decoded decodeUInt32(byte[] data, int offset, int end) throws DecodeException {
        Decoded raw = readGroups(data, offset, end, 5);
        if (raw.value() > 0xffffffffL) {
            throw new DecodeException(DecodeException.Reason.RANGE);
        }
        return raw;
    }

    /** Decodes an unsigned 64-bit VLQ at {@code offset}; the value is the unsigned 64-bit pattern. */
    public static Decoded decodeUInt64(byte[] data, int offset) throws DecodeException {
        return decodeUInt64(data, offset, data.length);
    }

    /** As {@link #decodeUInt64(byte[], int)}, reading no further than {@code end}. */
    public static Decoded decodeUInt64(byte[] data, int offset, int end) throws DecodeException {
        return readGroupsThenByte(data, offset, end);
    }

    /** Decodes a signed 32-bit VLQ at {@code offset}. */
    public static Decoded decodeInt32(byte[] data, int offset) throws DecodeException {
        return decodeInt32(data, offset, data.length);
    }

    /** As {@link #decodeInt32(byte[], int)}, reading no further than {@code end}. */
    public static Decoded decodeInt32(byte[] data, int offset, int end) throws DecodeException {
        Decoded raw = readGroups(data, offset, end, 5);
        long value = signedOverGroups(raw.value(), raw.consumed());
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            throw new DecodeException(DecodeException.Reason.RANGE);
        }
        return new Decoded(value, raw.consumed());
    }

    /** Decodes a signed 64-bit VLQ at {@code offset}. */
    public static Decoded decodeInt64(byte[] data, int offset) throws DecodeException {
        return decodeInt64(data, offset, data.length);
    }

    /** As {@link #decodeInt64(byte[], int)}, reading no further than {@code end}. */
    public static Decoded decodeInt64(byte[] data, int offset, int end) throws DecodeException {
        Decoded raw = readGroupsThenByte(data, offset, end);
        if (raw.consumed() == 9) {
            return raw;
        }
        return new Decoded(signedOverGroups(raw.value(), raw.consumed()), raw.consumed());
    }

    private static byte[] groups(long value, int count, boolean lastFull) {
        // count groups of value (arithmetic shift keeps negative patterns), the last one
        // without the continuation bit; lastFull: eight groups of value >>> 8 then the low byte.
        if (lastFull) {
            byte[] out = new byte[9];
            long high = value >>> 8;
            for (int i = 7; i >= 0; i--) {
                out[i] = (byte) ((high & 0x7f) | 0x80);
                high >>>= 7;
            }
            out[8] = (byte) value;
            return out;
        }
        byte[] out = new byte[count];
        long v = value;
        out[count - 1] = (byte) (v & 0x7f);
        for (int i = count - 2; i >= 0; i--) {
            v >>= 7;
            out[i] = (byte) ((v & 0x7f) | 0x80);
        }
        return out;
    }

    /** The shortest VLQ of an unsigned 32-bit value (0 to 2^32 - 1). */
    public static byte[] encodeUInt32(long value) {
        if (value < 0 || value > 0xffffffffL) {
            throw new IllegalArgumentException("Value out of range for uint32 VLQ: " + value);
        }
        int count = 1;
        while (count < 5 && value >= (1L << (7 * count))) {
            count++;
        }
        return groups(value, count, false);
    }

    /** The shortest VLQ of an unsigned 64-bit value, given as its 64-bit pattern. */
    public static byte[] encodeUInt64(long value) {
        if (value < 0 || value >= (1L << 56)) {
            return groups(value, 9, true);
        }
        int count = 1;
        while (value >= (1L << (7 * count))) {
            count++;
        }
        return groups(value, count, false);
    }

    /** The shortest VLQ of a signed 32-bit value. */
    public static byte[] encodeInt32(int value) {
        return encodeSigned(value, 5);
    }

    /** The shortest VLQ of a signed 64-bit value. */
    public static byte[] encodeInt64(long value) {
        if (value < -(1L << 55) || value >= (1L << 55)) {
            return groups(value, 9, true);
        }
        return encodeSigned(value, 8);
    }

    private static byte[] encodeSigned(long value, int max) {
        int count = 1;
        while (count < max) {
            long bound = 1L << (7 * count - 1); // 64 * 128^(count-1)
            if (value >= -bound && value < bound) {
                break;
            }
            count++;
        }
        return groups(value, count, false);
    }
}
