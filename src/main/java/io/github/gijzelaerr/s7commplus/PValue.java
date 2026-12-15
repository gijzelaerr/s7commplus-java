package io.github.gijzelaerr.s7commplus;

import java.util.Arrays;
import java.util.Objects;

/**
 * A scalar typed value: the datatype and its value, as s7commplus-lean {@code PValue.lean}
 * models it. Fixed-width and VLQ integers are kept as their bit pattern in {@link #bits()};
 * BLOB and WSTRING keep their bytes in {@link #data()} (WSTRING as UTF-8, unchecked). A BLOB
 * with root id 2 or more is type-safe and carries an eight-byte header and flags.
 */
public final class PValue {
    private final int datatype;
    private final long bits;
    private final byte[] data;
    private final long blobRoot;
    private final long blobHeader;
    private final long blobFlags;

    private PValue(int datatype, long bits, byte[] data, long blobRoot, long blobHeader, long blobFlags) {
        this.datatype = datatype;
        this.bits = bits;
        this.data = data;
        this.blobRoot = blobRoot;
        this.blobHeader = blobHeader;
        this.blobFlags = blobFlags;
    }

    /** A value of a non-BLOB, non-WSTRING datatype with the given bit pattern. */
    public static PValue of(int datatype, long bits) {
        if (datatype == DataType.BLOB || datatype == DataType.WSTRING) {
            throw new IllegalArgumentException("use blob() or wstring()");
        }
        return new PValue(datatype, bits, new byte[0], 0, 0, 0);
    }

    public static PValue nullValue() {
        return of(DataType.NULL, 0);
    }

    public static PValue udint(long value) {
        return of(DataType.UDINT, value);
    }

    public static PValue rid(long value) {
        return of(DataType.RID, value);
    }

    public static PValue usint(int value) {
        return of(DataType.USINT, value & 0xff);
    }

    public static PValue blob(long root, byte[] data) {
        if (root > 1) {
            throw new IllegalArgumentException("root id 2 or more needs typedBlob()");
        }
        return new PValue(DataType.BLOB, 0, data.clone(), root, 0, 0);
    }

    public static PValue typedBlob(long root, long header, long flags, byte[] data) {
        return new PValue(DataType.BLOB, 0, data.clone(), root, header, flags);
    }

    public static PValue wstring(byte[] utf8) {
        return new PValue(DataType.WSTRING, 0, utf8.clone(), 0, 0, 0);
    }

    public static PValue wstring(String text) {
        return wstring(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public int datatype() {
        return datatype;
    }

    /** The value's bit pattern: unsigned for unsigned types, sign-extended for DINT and LINT. */
    public long bits() {
        return bits;
    }

    public byte[] data() {
        return data.clone();
    }

    public long blobRoot() {
        return blobRoot;
    }

    public long blobHeader() {
        return blobHeader;
    }

    public long blobFlags() {
        return blobFlags;
    }

    public boolean isTypedBlob() {
        return datatype == DataType.BLOB && blobRoot > 1;
    }

    private static void encodeBytes(ByteWriter out, byte[] data) {
        out.vlqU32(data.length).bytes(data);
    }

    /** The value bytes after the flags and datatype bytes. */
    public byte[] encodeBody() {
        ByteWriter out = new ByteWriter();
        switch (datatype) {
            case DataType.NULL:
                break;
            case DataType.BOOL: case DataType.USINT: case DataType.SINT: case DataType.BYTE:
                out.u8((int) bits);
                break;
            case DataType.UINT: case DataType.INT: case DataType.WORD:
                out.u16((int) bits);
                break;
            case DataType.UDINT: case DataType.AID:
                out.vlqU32(bits & 0xffffffffL);
                break;
            case DataType.ULINT:
                out.vlqU64(bits);
                break;
            case DataType.DINT:
                out.vlqI32((int) bits);
                break;
            case DataType.LINT: case DataType.TIMESPAN:
                out.vlqI64(bits);
                break;
            case DataType.DWORD: case DataType.REAL: case DataType.RID:
                out.u32(bits);
                break;
            case DataType.LWORD: case DataType.LREAL: case DataType.TIMESTAMP:
                out.u64(bits);
                break;
            case DataType.BLOB:
                out.vlqU32(blobRoot);
                if (blobRoot > 1) {
                    out.u64(blobHeader).vlqU32(blobFlags);
                }
                encodeBytes(out, data);
                break;
            case DataType.WSTRING:
                encodeBytes(out, data);
                break;
            default:
                throw new IllegalStateException("datatype " + datatype);
        }
        return out.toByteArray();
    }

    /** The scalar PValue: flags {@code 0x00}, the datatype byte and the value bytes. */
    public byte[] encode() {
        return ByteWriter.concat(new byte[] {0x00, (byte) datatype}, encodeBody());
    }

    /**
     * The value's big-endian bytes, as s7commplus {@code decode_pvalue_to_bytes} returns them:
     * fixed-width values in their width, VLQ values widened to 4 or 8 bytes, a BLOB's or
     * WSTRING's data.
     */
    public byte[] rawBytes() {
        ByteWriter out = new ByteWriter();
        switch (datatype) {
            case DataType.NULL:
                break;
            case DataType.BOOL: case DataType.USINT: case DataType.SINT: case DataType.BYTE:
                out.u8((int) bits);
                break;
            case DataType.UINT: case DataType.INT: case DataType.WORD:
                out.u16((int) bits);
                break;
            case DataType.UDINT: case DataType.AID: case DataType.DINT: case DataType.DWORD:
            case DataType.REAL: case DataType.RID:
                out.u32(bits);
                break;
            case DataType.ULINT: case DataType.LINT: case DataType.LWORD: case DataType.LREAL:
            case DataType.TIMESTAMP: case DataType.TIMESPAN:
                out.u64(bits);
                break;
            default:
                out.bytes(data);
        }
        return out.toByteArray();
    }

    static byte[] decodeBytes(ByteReader in) throws DecodeException {
        long length = in.vlqU32();
        return in.bytes(length);
    }

    static boolean typedBlobFlags(long flags) {
        return flags == 0x02 || flags == 0x03 || flags == 0x83;
    }

    /** A BLOB after its datatype byte. */
    static PValue decodeBlobBody(ByteReader in) throws DecodeException {
        long root = in.vlqU32();
        if (root <= 1) {
            return new PValue(DataType.BLOB, 0, decodeBytes(in), root, 0, 0);
        }
        long header = in.u64();
        long flags = in.vlqU32();
        if (!typedBlobFlags(flags)) {
            throw DecodeException.invalid("unsupported type-safe BLOB flags " + flags);
        }
        return new PValue(DataType.BLOB, 0, decodeBytes(in), root, header, flags);
    }

    /** The value bytes of {@code datatype}, after the flags and datatype bytes. */
    static PValue decodeBody(int datatype, ByteReader in) throws DecodeException {
        switch (datatype) {
            case DataType.NULL:
                return nullValue();
            case DataType.BOOL: case DataType.USINT: case DataType.SINT: case DataType.BYTE:
                return of(datatype, in.u8());
            case DataType.UINT: case DataType.INT: case DataType.WORD:
                return of(datatype, in.u16());
            case DataType.UDINT: case DataType.AID:
                return of(datatype, in.vlqU32());
            case DataType.ULINT:
                return of(datatype, in.vlqU64());
            case DataType.DINT:
                return of(datatype, in.vlqI32());
            case DataType.LINT: case DataType.TIMESPAN:
                return of(datatype, in.vlqI64());
            case DataType.DWORD: case DataType.REAL: case DataType.RID:
                return of(datatype, in.u32());
            case DataType.LWORD: case DataType.LREAL: case DataType.TIMESTAMP:
                return of(datatype, in.u64());
            case DataType.BLOB:
                return decodeBlobBody(in);
            case DataType.WSTRING:
                return wstring(decodeBytes(in));
            default:
                throw DecodeException.invalid("unsupported PValue datatype " + datatype);
        }
    }

    /**
     * Decodes a scalar PValue. The flags byte is {@code 0x00}, or {@code 0x80}, which a CPU
     * 1512SP F-1 PN FW V1.8.4 sets on every value of a read reply.
     */
    public static PValue decode(ByteReader in) throws DecodeException {
        int flags = in.u8();
        if (flags != 0x00 && flags != 0x80) {
            throw DecodeException.invalid("unsupported PValue flags " + flags);
        }
        return decodeBody(in.u8(), in);
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof PValue)) {
            return false;
        }
        PValue o = (PValue) other;
        return datatype == o.datatype && bits == o.bits && Arrays.equals(data, o.data) && blobRoot == o.blobRoot
                && blobHeader == o.blobHeader && blobFlags == o.blobFlags;
    }

    @Override
    public int hashCode() {
        return Objects.hash(datatype, bits, Arrays.hashCode(data), blobRoot);
    }

    @Override
    public String toString() {
        return "PValue(" + datatype + ", " + (data.length > 0 ? ByteWriter.hex(data) : Long.toString(bits)) + ")";
    }
}
