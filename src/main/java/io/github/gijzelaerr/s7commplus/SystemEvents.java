package io.github.gijzelaerr.s7commplus;

/** SystemEvent frames (version {@code 0xFE}): fatal ones raise, others are skipped (s7commplus {@code _check_system_event}). */
final class SystemEvents {
    private SystemEvents() {}

    static final long RETURN_VALUE_ID = 40305;

    private static int scalarSize(int datatype) {
        switch (datatype) {
            case DataType.BOOL: case DataType.USINT: case DataType.SINT: case DataType.BYTE:
                return 1;
            case DataType.UINT: case DataType.INT: case DataType.WORD:
                return 2;
            case DataType.UDINT: case DataType.DINT: case DataType.DWORD: case DataType.REAL: case DataType.RID:
            case DataType.AID:
                return 4;
            case DataType.ULINT: case DataType.LINT: case DataType.LWORD: case DataType.LREAL: case DataType.TIMESTAMP:
            case DataType.TIMESPAN:
                return 8;
            default:
                return -1;
        }
    }

    private static long u32(byte[] p, int offset) {
        return ((p[offset] & 0xffL) << 24) | ((p[offset + 1] & 0xffL) << 16) | ((p[offset + 2] & 0xffL) << 8) | (p[offset + 3] & 0xffL);
    }

    /** The fixed-width return value of an event, or null when it carries none. */
    static Long returnValue(byte[] p) throws S7CommPlusException {
        if (p.length < 16) {
            throw new S7CommPlusException("Malformed S7CommPlus SystemEvent: " + ByteWriter.hex(p));
        }
        if (p.length == 16 || p.length < 20 || u32(p, 16) != DataType.STRUCT) {
            return null;
        }
        if (p.length < 24) {
            throw new S7CommPlusException("Malformed S7CommPlus SystemEvent Struct: " + ByteWriter.hex(p));
        }
        int offset = 24;
        while (offset + 4 <= p.length) {
            long member = u32(p, offset);
            offset += 4;
            if (member == 0) {
                break;
            }
            if (offset + 4 > p.length) {
                throw new S7CommPlusException("Malformed S7CommPlus SystemEvent member: " + ByteWriter.hex(p));
            }
            int flags = p[offset + 1] & 0xff;
            int datatype = p[offset + 3] & 0xff;
            offset += 4;
            if (flags != 0) {
                throw new S7CommPlusException("Unsupported S7CommPlus SystemEvent member flags: " + ByteWriter.hex(p));
            }
            int size = scalarSize(datatype);
            if (size < 0 || offset + size > p.length) {
                throw new S7CommPlusException("Unsupported or truncated S7CommPlus SystemEvent datatype: " + ByteWriter.hex(p));
            }
            if (member == RETURN_VALUE_ID) {
                if (datatype != DataType.LINT) {
                    throw new S7CommPlusException("Malformed S7CommPlus SystemEvent ReturnValue: " + ByteWriter.hex(p));
                }
                long value = 0;
                for (int i = 0; i < 8; i++) {
                    value = (value << 8) | (p[offset + i] & 0xff);
                }
                return value;
            }
            offset += size;
        }
        throw new S7CommPlusException("S7CommPlus SystemEvent Struct has no ReturnValue: " + ByteWriter.hex(p));
    }

    static void check(byte[] payload) throws S7CommPlusException {
        Long value = returnValue(payload);
        if (value != null && value < 0) {
            throw new S7CommPlusException("Fatal S7CommPlus SystemEvent return_value=" + value + ": " + ByteWriter.hex(payload));
        }
    }
}
