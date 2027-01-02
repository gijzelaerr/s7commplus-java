package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.List;

/** Request payload builders, byte for byte as s7commplus builds them. */
public final class Requests {
    private Requests() {}

    /**
     * The ObjectQualifier: ParentRID RID(0), CompositionAID AID(0) and KeyQualifier UDINT. A V1
     * session sends the key qualifier as a fixed UInt32; V2 and later as a VLQ and a zero byte
     * (s7commplus {@code codec.encode_object_qualifier}).
     */
    public static byte[] objectQualifier(long keyQualifier, int protocolVersion) {
        ByteWriter out = new ByteWriter().u32(Protocol.Ids.OBJECT_QUALIFIER)
                .vlqU32(Protocol.Ids.PARENT_RID).u8(0).u8(DataType.RID).u32(0)
                .vlqU32(Protocol.Ids.COMPOSITION_AID).u8(0).u8(DataType.AID).vlqU32(0)
                .vlqU32(Protocol.Ids.KEY_QUALIFIER).u8(0).u8(DataType.UDINT);
        if (protocolVersion == Protocol.V1) {
            out.u32(keyQualifier);
        } else {
            out.vlqU32(keyQualifier).u8(0);
        }
        return out.toByteArray();
    }

    /** An ItemAddress and its field count (s7commplus {@code codec.encode_item_address}). */
    public record Address(byte[] bytes, int fieldCount) {}

    public static Address itemAddress(long accessArea, long accessSubArea, List<Long> lids, long symbolCrc) {
        ByteWriter out = new ByteWriter().vlqU32(symbolCrc).vlqU32(accessArea).vlqU32(lids.size() + 1L)
                .vlqU32(accessSubArea);
        for (long lid : lids) {
            out.vlqU32(lid);
        }
        return new Address(out.toByteArray(), 4 + lids.size());
    }

    /** The access area of a data block; a number outside 1 to 65535 raises {@code IllegalArgumentException}. */
    public static long dbArea(int dbNumber) {
        if (dbNumber < 1 || dbNumber > 0xffff) {
            throw new IllegalArgumentException("data block numbers run from 1 to 65535, not " + dbNumber);
        }
        return Protocol.Ids.DB_ACCESS_AREA_BASE + dbNumber;
    }

    /** The classic-blob address of a byte range of a DB or a controller area. */
    public static Address rangeAddress(long area, long subArea, long start, long size) {
        return itemAddress(area, subArea, List.of(Protocol.Ids.LID_OMS_STB_CLASSIC_BLOB, start, size), 0);
    }

    /** A GetMultiVariables payload for the given addresses. */
    public static byte[] readPayload(List<Address> addresses, int qualifierVersion) {
        int fields = 0;
        for (Address address : addresses) {
            fields += address.fieldCount();
        }
        ByteWriter out = new ByteWriter().u32(0).vlqU32(addresses.size()).vlqU32(fields);
        for (Address address : addresses) {
            out.bytes(address.bytes());
        }
        return out.bytes(objectQualifier(0, qualifierVersion)).u32(0).toByteArray();
    }

    /** A SetMultiVariables payload writing an encoded PValue to each address. */
    public static byte[] writePayload(List<Address> addresses, List<byte[]> values, int qualifierVersion) {
        int fields = 0;
        for (Address address : addresses) {
            fields += address.fieldCount();
        }
        ByteWriter out = new ByteWriter().u32(0).vlqU32(addresses.size()).vlqU32(fields);
        for (Address address : addresses) {
            out.bytes(address.bytes());
        }
        for (int i = 0; i < values.size(); i++) {
            out.vlqU32(i + 1L).bytes(values.get(i));
        }
        return out.u8(0).bytes(objectQualifier(0, qualifierVersion)).u32(0).toByteArray();
    }

    /** A BLOB PValue with root id 0, as raw byte-offset writes send any data. */
    public static byte[] blobValue(byte[] data) {
        return new ByteWriter().u8(0).u8(DataType.BLOB).vlqU32(0).vlqU32(data.length).bytes(data).toByteArray();
    }

    /**
     * The address of a symbolic (LID) item: a data block's value or, below the data block area
     * ({@code 0x8A0E0000}), a controller area's.
     */
    public static Address symbolicAddress(long accessArea, List<Long> lids, long symbolCrc) {
        long subArea = accessArea >= Protocol.Ids.DB_ACCESS_AREA_BASE ? Protocol.Ids.DB_VALUE_ACTUAL
                : Protocol.Ids.CONTROLLER_AREA_VALUE_ACTUAL;
        return itemAddress(accessArea, subArea, lids, symbolCrc);
    }

    private static int fixedSize(int datatype) {
        switch (datatype) {
            case DataType.BOOL: case DataType.USINT: case DataType.BYTE: case DataType.SINT:
                return 1;
            case DataType.UINT: case DataType.WORD: case DataType.INT:
                return 2;
            case DataType.UDINT: case DataType.DWORD: case DataType.DINT: case DataType.REAL: case DataType.RID:
            case DataType.AID:
                return 4;
            case DataType.ULINT: case DataType.LWORD: case DataType.LINT: case DataType.LREAL: case DataType.TIMESTAMP:
            case DataType.TIMESPAN:
                return 8;
            default:
                return -1;
        }
    }

    private static long bigEndian(byte[] data) {
        long value = 0;
        for (byte b : data) {
            value = value << 8 | (b & 0xff);
        }
        return value;
    }

    /**
     * Already-serialized big-endian value bytes as a scalar PValue of {@code datatype}
     * (s7commplus {@code codec.encode_pvalue_typed}).
     *
     * @throws IllegalArgumentException if the bytes do not fit the datatype
     */
    public static byte[] typedValue(int datatype, byte[] data) {
        int size = fixedSize(datatype);
        if (size >= 0 && data.length != size) {
            throw new IllegalArgumentException("datatype " + datatype + " requires " + size + " encoded bytes, got " + data.length);
        }
        if (datatype == DataType.NULL && data.length != 0) {
            throw new IllegalArgumentException("NULL requires an empty value");
        }
        ByteWriter out = new ByteWriter().u8(0).u8(datatype);
        if (datatype == DataType.BLOB) {
            out.vlqU32(0).vlqU32(data.length);
        } else if (datatype == DataType.WSTRING || datatype == DataType.S7STRING) {
            out.vlqU32(data.length);
        }
        switch (datatype) {
            case DataType.UDINT: case DataType.AID:
                out.vlqU32(bigEndian(data));
                break;
            case DataType.ULINT:
                out.vlqU64(bigEndian(data));
                break;
            case DataType.DINT:
                out.vlqI32((int) bigEndian(data));
                break;
            case DataType.LINT: case DataType.TIMESPAN:
                out.vlqI64(bigEndian(data));
                break;
            default:
                out.bytes(data);
        }
        return out.toByteArray();
    }

    /** Raw big-endian elements as an array PValue of fixed-size {@code element}. */
    public static byte[] arrayValue(int element, byte[] data) {
        int size = DataType.arrayElementSize(element);
        if (size == 0) {
            throw new IllegalArgumentException("arrays of datatype " + element + " are not supported for writing");
        }
        if (data.length % size != 0) {
            throw new IllegalArgumentException("array data must be a multiple of " + size + " bytes, got " + data.length);
        }
        return new ByteWriter().u8(0x10).u8(element).vlqU32(data.length / size).bytes(data).toByteArray();
    }

    /** An EXPLORE of an object's children with the given attributes (all when empty). */
    public static byte[] explorePayload(long exploreId, List<Long> attributes) {
        ByteWriter out = new ByteWriter().u32(exploreId).vlqU32(0).bytes(1, 1, 0, 0).vlqU32(attributes.size());
        for (long attribute : attributes) {
            out.vlqU32(attribute);
        }
        return out.u32(0).u8(0).toByteArray();
    }

    /** GetVarSubstreamed of one address of an object (s7commplus {@code _build_get_var_substreamed_payload}). */
    public static byte[] getVarSubstreamedPayload(long objectId, long address) {
        return getVarSubstreamedPayload(objectId, List.of(address));
    }

    private static ByteWriter substreamedAddress(long objectId, List<Long> address) {
        ByteWriter out = new ByteWriter().u32(objectId).bytes(0x20, DataType.UDINT).vlqU32(address.size());
        for (long id : address) {
            out.vlqU32(id);
        }
        return out.bytes(objectQualifier(0, Protocol.V2)).u16(1);
    }

    /**
     * {@link #getVarSubstreamedPayload(long, long)} of an address that goes on below the variable,
     * as TIA Portal reads the values of a data block.
     */
    public static byte[] getVarSubstreamedPayload(long objectId, List<Long> address) {
        return substreamedAddress(objectId, address).u32(0).toByteArray();
    }

    /** SetVarSubstreamed of an encoded value to such an address (s7commplus {@code _build_set_var_substreamed_payload}). */
    public static byte[] setVarSubstreamedPayload(long objectId, List<Long> address, byte[] value) {
        return substreamedAddress(objectId, address).bytes(value).u32(0).toByteArray();
    }

    /** SetVariable of an encoded value to an address of an object (s7commplus {@code _build_set_variable_payload}). */
    public static byte[] setVariablePayload(long objectId, long address, byte[] value) {
        return new ByteWriter().u32(objectId).vlqU32(1).vlqU32(address).bytes(value)
                .bytes(objectQualifier(0, Protocol.V2)).u8(0).u32(0).toByteArray();
    }

    private static byte[] wstringAttribute(long id, String text) {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        return new ByteWriter().u8(Protocol.Element.ATTRIBUTE).vlqU32(id).u8(0).u8(DataType.WSTRING).vlqU32(data.length)
                .bytes(data).toByteArray();
    }

    /** The CreateObject payload of the NullServerSession (s7commplus {@code _encode_create_object}), without a role. */
    public static byte[] createObjectPayload() {
        return createObjectPayload(null);
    }

    /** {@link #createObjectPayload()} asking for ServerSession.Role {@code role}; null sends none. */
    public static byte[] createObjectPayload(Long role) {
        String client = "s7commplus";
        byte[] roleAttribute = role == null ? new byte[0]
                : new ByteWriter().u8(Protocol.Element.ATTRIBUTE).vlqU32(299).u8(0).u8(DataType.UDINT).vlqU32(role).toByteArray();
        return new ByteWriter().u32(Protocol.Ids.OBJECT_SERVER_SESSION_CONTAINER).u8(0).u8(DataType.UDINT).vlqU32(0).u32(0)
                .u8(Protocol.Element.START_OF_OBJECT).u32(Protocol.Ids.GET_NEW_RID_ON_SERVER)
                .vlqU32(Protocol.Ids.CLASS_SERVER_SESSION).vlqU32(0).vlqU32(0)
                .bytes(wstringAttribute(233, client))
                .bytes(wstringAttribute(289, "1:::6.0::" + client))
                .bytes(wstringAttribute(296, client))
                .bytes(wstringAttribute(297, ""))
                .bytes(wstringAttribute(298, client))
                .bytes(roleAttribute)
                .u8(Protocol.Element.ATTRIBUTE).vlqU32(Protocol.Ids.SERVER_SESSION_CLIENT_RID).u8(0).u8(DataType.RID)
                .u32(0x80c3c901L)
                .bytes(wstringAttribute(301, ""))
                .u8(Protocol.Element.START_OF_OBJECT).u32(Protocol.Ids.GET_NEW_RID_ON_SERVER)
                .vlqU32(Protocol.Ids.CLASS_SUBSCRIPTIONS).vlqU32(0).vlqU32(0)
                .bytes(wstringAttribute(233, "SubscriptionContainer"))
                .u8(Protocol.Element.TERMINATING_OBJECT)
                .u8(Protocol.Element.TERMINATING_OBJECT)
                .u32(0).toByteArray();
    }

    /**
     * Empties element 319 (the device's PAOM string) of a ServerSessionVersion, which real PLCs
     * refuse to get back (s7commplus {@code _strip_paom_string_in_session_version}).
     */
    public static byte[] stripPaomString(byte[] version) {
        for (int i = 0; i + 4 <= version.length; i++) {
            if ((version[i] & 0xff) == 0x82 && (version[i + 1] & 0xff) == 0x3f && version[i + 2] == 0
                    && (version[i + 3] & 0xff) == 0x15) {
                int after = i + 4;
                try {
                    Vlq.Decoded length = Vlq.decodeUInt32(version, after);
                    long end = after + length.consumed() + length.value();
                    if (end > version.length) {
                        return version;
                    }
                    return ByteWriter.concat(java.util.Arrays.copyOf(version, after), new byte[] {0},
                            java.util.Arrays.copyOfRange(version, (int) end, version.length));
                } catch (DecodeException e) {
                    return version;
                }
            }
        }
        return version;
    }

    /**
     * The SessionSetup payload: SetMultiVariables on the session object writing the
     * ServerSessionVersion back to attribute 306 and, for a V1 SessionKey, the SecurityKey to
     * attribute 1830 (s7commplus {@code _build_session_setup_frame}).
     */
    public static byte[] sessionSetupPayload(long sessionId, byte[] serverSessionVersion, int protocolVersion,
            byte[] securityKey) {
        ByteWriter out = new ByteWriter().u32(sessionId);
        if (securityKey != null) {
            out.vlqU32(2).vlqU32(2).vlqU32(Protocol.Ids.SESSION_SETUP_LEGITIMATION)
                    .vlqU32(Protocol.Ids.SERVER_SESSION_VERSION).vlqU32(1).bytes(securityKey).vlqU32(2);
        } else {
            out.vlqU32(1).vlqU32(1).vlqU32(Protocol.Ids.SERVER_SESSION_VERSION).vlqU32(1);
        }
        return out.bytes(stripPaomString(serverSessionVersion)).u8(0).bytes(objectQualifier(0, protocolVersion)).u32(0)
                .toByteArray();
    }

    /**
     * The SecurityKey struct (1800) of the SessionSetup: the public and session key ids and flags,
     * and the encrypted blob (s7commplus {@code _encode_security_key_struct}).
     */
    public static byte[] securityKeyStruct(byte[] publicKeyId, int publicKeyFlags, byte[] sessionKeyId, int symmetricKeyFlags,
            byte[] blob) {
        return new ByteWriter().u8(0).u8(DataType.STRUCT).u32(Protocol.Ids.STRUCT_SECURITY_KEY)
                .vlqU32(1801).u8(0).u8(DataType.UDINT).vlqU32(0)
                .vlqU32(1802).u8(0).u8(DataType.USINT).u8(0)
                .vlqU32(1803).bytes(keyDescriptor(publicKeyId, publicKeyFlags))
                .vlqU32(1804).bytes(keyDescriptor(sessionKeyId, symmetricKeyFlags | 0x10000))
                .vlqU32(1805).u8(0).u8(DataType.BLOB).u8(0).vlqU32(blob.length).bytes(blob)
                .u8(0).toByteArray();
    }

    private static byte[] keyDescriptor(byte[] keyId, long flags) {
        long id = 0;
        for (int i = 7; i >= 0; i--) {
            id = (id << 8) | (keyId[i] & 0xff);
        }
        return new ByteWriter().u8(0).u8(DataType.STRUCT).u32(Protocol.Ids.SECURITY_KEY_ID)
                .vlqU32(1826).u8(0).u8(DataType.ULINT).vlqU64(id)
                .vlqU32(1827).u8(0).u8(DataType.UDINT).vlqU32(flags)
                .vlqU32(1828).u8(0).u8(DataType.UDINT).vlqU32(0)
                .u8(0).toByteArray();
    }

    /**
     * The SetVariable that activates a SessionKey session: address 323 = USINT 5, with the
     * request's sequence number as key qualifier (s7commplus {@code _build_session_activate_payload}).
     */
    public static byte[] sessionActivatePayload(long sessionId, int sequence) {
        return new ByteWriter().u32(sessionId).vlqU32(1).vlqU32(323).u8(0).u8(DataType.USINT).vlqU32(5)
                .bytes(objectQualifier(sequence, Protocol.V1)).bytes(new byte[3]).toByteArray();
    }

    /**
     * The GetVarSubstreamed that reads the V1 legitimation challenge (address 303): an S7-1200
     * layout with the sequence number as key qualifier, else the general one
     * (s7commplus {@code _build_v1_get_var_substreamed_payload}).
     */
    public static byte[] v1GetVarSubstreamedPayload(boolean s71200, long sessionId, long address, int sequence) {
        if (s71200) {
            return new ByteWriter().u32(sessionId).u8(0x20).u8(DataType.UDINT).vlqU32(1).vlqU32(address)
                    .bytes(objectQualifier(sequence, Protocol.V1)).vlqU32(1).bytes(new byte[3]).toByteArray();
        }
        return getVarSubstreamedPayload(sessionId, address);
    }

    /** The SetVarSubstreamed that writes the V1 legitimation blob to address 1846 (s7commplus {@code _build_v1_legitimation_payload}). */
    public static byte[] v1LegitimationPayload(long sessionId, byte[] blob) {
        return new ByteWriter().u32(sessionId).u8(0x20).u8(4).u8(1).vlqU32(Protocol.Ids.LEGITIMATE)
                .bytes(objectQualifier(1, Protocol.V1)).u8(0).u8(DataType.BLOB).u8(0).vlqU32(blob.length).bytes(blob)
                .u32(0).toByteArray();
    }

    /**
     * PLCSIM accepts the post-SessionKey legitimation only with a real PLC's values in elements
     * 315..318 of the echoed ServerSessionVersion (s7commplus {@code _patch_plcsim_server_session_version}).
     */
    public static byte[] patchPlcsimSessionVersion(byte[] struct) {
        if (struct.length < 2 || (struct[1] & 0xff) != DataType.STRUCT) {
            return struct;
        }
        ByteWriter out = new ByteWriter();
        int cursor = 0;
        int offset = 6;
        try {
            while (offset < struct.length) {
                Vlq.Decoded key = Vlq.decodeUInt32(struct, offset);
                offset += key.consumed();
                if (key.value() == 0 || offset + 2 > struct.length) {
                    break;
                }
                int flags = struct[offset] & 0xff;
                int datatype = struct[offset + 1] & 0xff;
                int valueStart = offset + 2;
                int end;
                if ((flags & 0x10) == 0 && datatype == DataType.UDINT) {
                    end = valueStart + Vlq.decodeUInt32(struct, valueStart).consumed();
                } else if ((flags & 0x10) == 0
                        && (datatype == DataType.WSTRING || datatype == DataType.BLOB || datatype == DataType.S7STRING)) {
                    Vlq.Decoded length = Vlq.decodeUInt32(struct, valueStart);
                    end = valueStart + length.consumed() + (int) length.value();
                    if (end > struct.length) {
                        break;
                    }
                } else {
                    break;
                }
                byte[] replacement = null;
                if (key.value() == 315 || key.value() == 316) {
                    replacement = new byte[] {(byte) 0x84, 0x00};
                } else if (key.value() == 317 || key.value() == 318) {
                    replacement = new byte[] {(byte) 0x84, (byte) 0x81, (byte) 0x82, 0x40};
                }
                if (replacement != null) {
                    out.bytes(java.util.Arrays.copyOfRange(struct, cursor, valueStart)).bytes(replacement);
                    cursor = end;
                }
                offset = end;
            }
        } catch (DecodeException e) {
            // keep what decoded
        }
        return out.bytes(java.util.Arrays.copyOfRange(struct, cursor, struct.length)).toByteArray();
    }
}
