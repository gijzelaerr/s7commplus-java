package io.github.gijzelaerr.s7commplus;

import java.util.HashSet;
import java.util.Set;

/**
 * Any PValue of a read reply as its raw big-endian bytes, as s7commplus
 * {@code codec.decode_pvalue_to_bytes} returns them: scalars in their width (VLQ integers
 * widened), BLOB and WSTRING data, the elements of fixed and dynamic arrays, the data of a sparse
 * BLOB or WSTRING array joined, the members of a struct joined, and a packed struct's bytes.
 */
public final class RawValues {
    private RawValues() {}

    /** The bytes and how many input bytes they took. */
    public record Decoded(byte[] bytes, int consumed) {}

    private static boolean packedStruct(long id) {
        return (id > 0x90000000L && id < 0x9fffffffL) || (id > 0x02000000L && id < 0x02ffffffL);
    }

    static int elementSize(int datatype) {
        switch (datatype) {
            case DataType.BOOL: case DataType.USINT: case DataType.BYTE: case DataType.SINT:
                return 1;
            case DataType.UINT: case DataType.WORD: case DataType.INT:
                return 2;
            case DataType.REAL: case DataType.DWORD: case DataType.RID:
                return 4;
            case DataType.LREAL: case DataType.TIMESTAMP: case DataType.LWORD:
                return 8;
            default:
                return 0;
        }
    }

    public static Decoded decode(byte[] data, int offset) throws DecodeException {
        ByteReader in = new ByteReader(data, offset, data.length);
        byte[] bytes = decode(in);
        return new Decoded(bytes, in.offset() - offset);
    }

    /** Deepest struct nesting decoded; a PLC cannot make the client run out of stack. */
    private static final int MAX_DEPTH = 64;

    static byte[] decode(ByteReader in) throws DecodeException {
        return decode(in, 0);
    }

    private static byte[] decode(ByteReader in, int depth) throws DecodeException {
        if (depth > MAX_DEPTH) {
            throw DecodeException.invalid("Structs nested deeper than " + MAX_DEPTH);
        }
        int flags = in.u8();
        int datatype = in.u8();
        int kind = flags & 0x70;
        ByteWriter out = new ByteWriter();
        if (kind == 0x40) {
            if (datatype != DataType.BLOB && datatype != DataType.WSTRING) {
                throw DecodeException.invalid("Unsupported sparse array PValue datatype: " + datatype);
            }
            Set<Long> keys = new HashSet<>();
            while (true) {
                long key = in.vlqU32();
                if (key == 0) {
                    return out.toByteArray();
                }
                if (!keys.add(key)) {
                    throw DecodeException.invalid("Repeated sparse array key " + key);
                }
                out.bytes(PValue.decodeBody(datatype, in).data());
            }
        }
        if (kind == 0x10 || kind == 0x20) {
            long count = in.vlqU32();
            if (datatype == DataType.BLOB) {
                for (long i = 0; i < count; i++) {
                    out.bytes(PValue.decodeBlobBody(in).data());
                }
                return out.toByteArray();
            }
            int size = elementSize(datatype);
            if (size > 0) {
                return in.bytes(count * size);
            }
            for (long i = 0; i < count; i++) {
                switch (datatype) {
                    case DataType.ULINT:
                        out.u64(in.vlqU64());
                        break;
                    case DataType.LINT: case DataType.TIMESPAN:
                        out.u64(in.vlqI64());
                        break;
                    case DataType.DINT:
                        out.u32(in.vlqI32());
                        break;
                    default:
                        out.u32(in.vlqU32());
                }
            }
            return out.toByteArray();
        }
        if (kind != 0) {
            throw DecodeException.invalid("Invalid PValue flags: " + flags);
        }
        switch (datatype) {
            case DataType.S7STRING:
                return PValue.decodeBytes(in);
            case DataType.STRUCT: {
                long id = in.u32();
                if (packedStruct(id)) {
                    in.skip(8);
                    long transport = in.vlqU32();
                    long count = in.vlqU32();
                    if ((transport & 0x400) != 0) {
                        count = in.vlqU32();
                    }
                    return in.bytes(count);
                }
                long key = in.vlqU32();
                while (key > 0) {
                    out.bytes(decode(in, depth + 1));
                    key = in.vlqU32();
                }
                return out.toByteArray();
            }
            default:
                return PValue.decodeBody(datatype, in).rawBytes();
        }
    }
}
