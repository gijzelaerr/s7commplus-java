package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A CreateObject reply payload (after the 10-byte response header): the return value, the object
 * ids (the first is the session, the second its subscription container) and the session
 * attributes scanned from the object tree, as s7commplus {@code parse_create_object_attributes}
 * finds them:
 *
 * <ul>
 *   <li>306 ServerSessionVersion: the raw typed value, echoed back in the session setup;
 *   <li>233: a {@code FF:HHHHHHHHHHHHHHHH} public-key fingerprint (V1 SessionKey PLCs);
 *   <li>303: a 20-byte session challenge as a USINT array (V1 SessionKey PLCs);
 *   <li>299 and 305: the ServerSession role and roles.
 * </ul>
 */
public record CreateObjectReply(long returnValue, List<Long> objectIds, byte[] serverSessionVersion,
        String publicKeyFingerprint, byte[] sessionChallenge, Long serverSessionRole, Long serverSessionRoles) {
    public CreateObjectReply {
        objectIds = Collections.unmodifiableList(new ArrayList<>(objectIds));
    }

    public static CreateObjectReply decode(byte[] payload) throws DecodeException {
        ByteReader in = new ByteReader(payload);
        long returnValue = in.vlqU64();
        int count = in.atEnd() ? 0 : in.u8();
        List<Long> ids = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            ids.add(in.vlqU32());
        }
        byte[] version = null;
        String fingerprint = null;
        byte[] challenge = null;
        Long role = null;
        Long roles = null;
        int offset = in.offset();
        while (offset < payload.length) {
            int tag = payload[offset] & 0xff;
            if (tag == Protocol.Element.ATTRIBUTE) {
                offset++;
                if (offset >= payload.length) {
                    break;
                }
                Vlq.Decoded id = Vlq.decodeUInt32(payload, offset);
                offset += id.consumed();
                if (offset + 2 > payload.length) {
                    break;
                }
                int flags = payload[offset] & 0xff;
                int datatype = payload[offset + 1] & 0xff;
                if (id.value() == Protocol.Ids.SERVER_SESSION_VERSION) {
                    int end = skipTypedValue(payload, offset + 2, datatype, flags);
                    version = java.util.Arrays.copyOfRange(payload, offset, Math.min(end, payload.length));
                    offset = end;
                } else if (id.value() == Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME && datatype == DataType.WSTRING) {
                    offset += 2;
                    Vlq.Decoded length = Vlq.decodeUInt32(payload, offset);
                    offset += length.consumed();
                    int end = (int) Math.min(payload.length, offset + length.value());
                    String text = Legitimation.strictUtf8(java.util.Arrays.copyOfRange(payload, offset, end));
                    offset = end;
                    if (text != null && text.codePointCount(0, text.length()) == 19 && text.charAt(2) == ':') {
                        fingerprint = text;
                    }
                } else if (id.value() == 303 && challenge == null) {
                    offset += 2;
                    if ((flags & 0x10) != 0 && datatype == DataType.USINT) {
                        Vlq.Decoded length = Vlq.decodeUInt32(payload, offset);
                        offset += length.consumed();
                        int end = (int) Math.min(payload.length, offset + length.value());
                        challenge = java.util.Arrays.copyOfRange(payload, offset, end);
                        offset = end;
                    } else {
                        offset = skipTypedValue(payload, offset, datatype, flags);
                    }
                } else if ((id.value() == 299 || id.value() == 305) && datatype == DataType.UDINT && (flags & 0x10) == 0) {
                    offset += 2;
                    Vlq.Decoded value;
                    try {
                        value = Vlq.decodeUInt32(payload, offset);
                    } catch (DecodeException e) {
                        break;
                    }
                    offset += value.consumed();
                    if (id.value() == 299) {
                        role = value.value();
                    } else {
                        roles = value.value();
                    }
                } else {
                    offset = skipTypedValue(payload, offset + 2, datatype, flags);
                }
            } else if (tag == Protocol.Element.START_OF_OBJECT) {
                offset++;
                if (offset + 4 > payload.length) {
                    break;
                }
                offset += 4;
                for (int i = 0; i < 3; i++) {
                    offset += Vlq.decodeUInt32(payload, offset).consumed();
                }
            } else {
                offset++;
            }
        }
        return new CreateObjectReply(returnValue, ids, version, fingerprint, challenge, role, roles);
    }

    private static boolean packedStruct(long id) {
        return (id > 0x90000000L && id < 0x9fffffffL) || (id > 0x02000000L && id < 0x02ffffffL);
    }

    private static int vlqElementSkip(byte[] data, int offset, int datatype) throws DecodeException {
        switch (datatype) {
            case DataType.ULINT:
                return Vlq.decodeUInt64(data, offset).consumed();
            case DataType.LINT: case DataType.TIMESPAN:
                return Vlq.decodeInt64(data, offset).consumed();
            case DataType.DINT:
                return Vlq.decodeInt32(data, offset).consumed();
            default:
                return Vlq.decodeUInt32(data, offset).consumed();
        }
    }

    private static int arraySize(int datatype) {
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

    private static int skipBlob(byte[] data, int offset) throws DecodeException {
        ByteReader in = new ByteReader(data, offset, data.length);
        PValue.decodeBlobBody(in);
        return in.offset();
    }

    /** Best-effort skip of a typed value (s7commplus {@code codec.skip_typed_value}); returns the new offset. */
    static int skipTypedValue(byte[] data, int offset, int datatype, int flags) throws DecodeException {
        int kind = flags & 0x70;
        if (kind == 0x40) {
            if (datatype != DataType.BLOB && datatype != DataType.WSTRING) {
                return offset;
            }
            ByteReader in = new ByteReader(data, offset, data.length);
            while (true) {
                if (in.vlqU32() == 0) {
                    return in.offset();
                }
                PValue.decodeBody(datatype, in);
            }
        }
        if (kind == 0x10 || kind == 0x20) {
            if (offset >= data.length) {
                return offset;
            }
            Vlq.Decoded count = Vlq.decodeUInt32(data, offset);
            offset += count.consumed();
            if (datatype == DataType.BLOB) {
                for (long i = 0; i < count.value(); i++) {
                    offset = skipBlob(data, offset);
                }
                return offset;
            }
            int size = arraySize(datatype);
            if (size > 0) {
                return (int) Math.min(Integer.MAX_VALUE, offset + count.value() * size);
            }
            for (long i = 0; i < count.value() && offset < data.length; i++) {
                offset += vlqElementSkip(data, offset, datatype);
            }
            return offset;
        }
        if (kind != 0) {
            return offset;
        }
        switch (datatype) {
            case DataType.NULL:
                return offset;
            case DataType.BOOL: case DataType.USINT: case DataType.BYTE: case DataType.SINT:
                return offset + 1;
            case DataType.UINT: case DataType.WORD: case DataType.INT:
                return offset + 2;
            case DataType.UDINT: case DataType.AID:
                return offset + Vlq.decodeUInt32(data, offset).consumed();
            case DataType.DINT:
                return offset + Vlq.decodeInt32(data, offset).consumed();
            case DataType.ULINT: case DataType.LINT: case DataType.TIMESPAN:
                return offset + Vlq.decodeUInt64(data, offset).consumed();
            case DataType.DWORD: case DataType.REAL: case DataType.RID:
                return offset + 4;
            case DataType.LWORD: case DataType.LREAL: case DataType.TIMESTAMP:
                return offset + 8;
            case DataType.BLOB:
                return skipBlob(data, offset);
            case DataType.WSTRING: case DataType.S7STRING: {
                Vlq.Decoded length = Vlq.decodeUInt32(data, offset);
                return (int) Math.min(Integer.MAX_VALUE, offset + length.consumed() + length.value());
            }
            case DataType.STRUCT: {
                if (offset + 4 > data.length) {
                    return data.length;
                }
                long id = ((data[offset] & 0xffL) << 24) | ((data[offset + 1] & 0xffL) << 16) | ((data[offset + 2] & 0xffL) << 8)
                        | (data[offset + 3] & 0xffL);
                offset += 4;
                if (packedStruct(id)) {
                    offset += 8;
                    Vlq.Decoded transport = Vlq.decodeUInt32(data, offset);
                    offset += transport.consumed();
                    Vlq.Decoded count = Vlq.decodeUInt32(data, offset);
                    offset += count.consumed();
                    if ((transport.value() & 0x400) != 0) {
                        count = Vlq.decodeUInt32(data, offset);
                        offset += count.consumed();
                    }
                    return (int) Math.min(Integer.MAX_VALUE, offset + count.value());
                }
                while (offset < data.length) {
                    if (data[offset] == 0) {
                        offset++;
                        break;
                    }
                    offset += Vlq.decodeUInt32(data, offset).consumed();
                    if (offset + 2 > data.length) {
                        break;
                    }
                    int subFlags = data[offset] & 0xff;
                    int subType = data[offset + 1] & 0xff;
                    offset = skipTypedValue(data, offset + 2, subType, subFlags);
                }
                return offset;
            }
            default:
                return offset;
        }
    }
}
