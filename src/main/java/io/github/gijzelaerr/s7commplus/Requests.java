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

    /** The access area of a data block. */
    public static long dbArea(int dbNumber) {
        return Protocol.Ids.DB_ACCESS_AREA_BASE + (dbNumber & 0xffff);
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
        return new ByteWriter().u32(objectId).bytes(0x20, DataType.UDINT, 0x01).vlqU32(address)
                .bytes(objectQualifier(0, Protocol.V2)).u16(1).u32(0).toByteArray();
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

    /** The CreateObject payload of the NullServerSession (s7commplus {@code _encode_create_object}). */
    public static byte[] createObjectPayload() {
        String client = "s7commplus";
        return new ByteWriter().u32(Protocol.Ids.OBJECT_SERVER_SESSION_CONTAINER).u8(0).u8(DataType.UDINT).vlqU32(0).u32(0)
                .u8(Protocol.Element.START_OF_OBJECT).u32(Protocol.Ids.GET_NEW_RID_ON_SERVER)
                .vlqU32(Protocol.Ids.CLASS_SERVER_SESSION).vlqU32(0).vlqU32(0)
                .bytes(wstringAttribute(233, client))
                .bytes(wstringAttribute(289, "1:::6.0::" + client))
                .bytes(wstringAttribute(296, client))
                .bytes(wstringAttribute(297, ""))
                .bytes(wstringAttribute(298, client))
                .u8(Protocol.Element.ATTRIBUTE).vlqU32(299).u8(0).u8(DataType.UDINT).vlqU32(1)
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
}
