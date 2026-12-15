package io.github.gijzelaerr.s7commplus;

import java.io.ByteArrayOutputStream;

/** Big-endian and VLQ output. */
public final class ByteWriter {
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    /** An empty writer. */
    public ByteWriter() {
    }

    /** Writes a byte. */
    public ByteWriter u8(int value) {
        out.write(value & 0xff);
        return this;
    }

    /** Writes a big-endian 16-bit integer. */
    public ByteWriter u16(int value) {
        out.write((value >>> 8) & 0xff);
        out.write(value & 0xff);
        return this;
    }

    /** Writes a big-endian 32-bit integer. */
    public ByteWriter u32(long value) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            out.write((int) (value >>> shift) & 0xff);
        }
        return this;
    }

    /** Writes a big-endian 64-bit integer. */
    public ByteWriter u64(long value) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.write((int) (value >>> shift) & 0xff);
        }
        return this;
    }

    /** Writes bytes. */
    public ByteWriter bytes(byte[] data) {
        out.write(data, 0, data.length);
        return this;
    }

    /** Writes the low byte of each value. */
    public ByteWriter bytes(int... values) {
        for (int value : values) {
            out.write(value & 0xff);
        }
        return this;
    }

    /** Writes an unsigned 32-bit VLQ. */
    public ByteWriter vlqU32(long value) {
        return bytes(Vlq.encodeUInt32(value));
    }

    /** Writes an unsigned 64-bit VLQ. */
    public ByteWriter vlqU64(long value) {
        return bytes(Vlq.encodeUInt64(value));
    }

    /** Writes a signed 32-bit VLQ. */
    public ByteWriter vlqI32(int value) {
        return bytes(Vlq.encodeInt32(value));
    }

    /** Writes a signed 64-bit VLQ. */
    public ByteWriter vlqI64(long value) {
        return bytes(Vlq.encodeInt64(value));
    }

    /** The number of bytes written. */
    public int size() {
        return out.size();
    }

    /** The bytes written. */
    public byte[] toByteArray() {
        return out.toByteArray();
    }

    /** {@code data} as lower-case hex. */
    public static String hex(byte[] data) {
        StringBuilder text = new StringBuilder(data.length * 2);
        for (byte b : data) {
            text.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        }
        return text.toString();
    }

    /** Lower- or upper-case hex as bytes, or null when it is not hex. */
    public static byte[] unhex(String text) {
        if (text.length() % 2 != 0) {
            return null;
        }
        byte[] data = new byte[text.length() / 2];
        for (int i = 0; i < data.length; i++) {
            int high = Character.digit(text.charAt(2 * i), 16);
            int low = Character.digit(text.charAt(2 * i + 1), 16);
            if (high < 0 || low < 0) {
                return null;
            }
            data[i] = (byte) (high * 16 + low);
        }
        return data;
    }

    /** The concatenation of byte arrays. */
    public static byte[] concat(byte[]... parts) {
        ByteWriter writer = new ByteWriter();
        for (byte[] part : parts) {
            writer.bytes(part);
        }
        return writer.toByteArray();
    }
}
