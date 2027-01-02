package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.NodeList;

/**
 * The properties TIA Portal shows for a block (sizes, times, title, comment, header and, for a
 * data block, its kind), decoded from an EXPLORE of the block's RID: a port of s7commplus
 * {@code block_properties}. A field is null when the PLC did not send its attribute or sent it
 * in a form not seen before. Times are nanoseconds since 1970-01-01 UTC, as the PLC counts them.
 *
 * <p>Verified by s7commplus on S7-1500 only (FW V1.8 without TLS, FW V2.9 and V3.0 over TLS);
 * this port is checked against s7commplus on replies captured from a CPU 1512SP F-1 PN FW V1.8.4
 * and against the emulator.
 *
 * @param name block name
 * @param number block number
 * @param language programming language code (5 for a DB, 4 for SCL; see {@link #languageName()})
 * @param loadMemory load memory in bytes
 * @param workMemory work memory in bytes
 * @param blockModifiedNs when the block's code was last changed
 * @param interfaceModifiedNs when the block interface was last changed
 * @param dataModifiedNs when the block's data was last changed
 * @param lastLoadedNs when the block was last downloaded
 * @param title title per language tag (e.g. {@code en-US}; an unknown LCID as its number)
 * @param comment comment per language tag
 * @param author header "Author"
 * @param family header "Family"
 * @param userDefinedId header "User-defined ID"
 * @param version header "Version"
 * @param blockType {@code DB}, {@code FB}, {@code FC}, {@code OB}, {@code SFB} or {@code SFC}
 * @param dbKind for a data block {@code global}, {@code instance}, {@code udt}, {@code technology_object} or
 *     {@code unknown}
 * @param dbTypeName the FB of an instance DB or the UDT of a typed DB
 * @param dbTypeNumber that FB's or UDT's number
 * @param datablockType the IdentES {@code DatablockType} type as sent, e.g. {@code SharedDB}
 * @param typeInfoRid a data block's type-info RID (attribute 7833)
 * @param isFailsafe whether it is a block of a safety program
 */
public record BlockProperties(
        String name,
        Long number,
        Long language,
        Long loadMemory,
        Long workMemory,
        Long blockModifiedNs,
        Long interfaceModifiedNs,
        Long dataModifiedNs,
        Long lastLoadedNs,
        Map<String, String> title,
        Map<String, String> comment,
        String author,
        String family,
        String userDefinedId,
        String version,
        String blockType,
        String dbKind,
        String dbTypeName,
        Long dbTypeNumber,
        String datablockType,
        Long typeInfoRid,
        boolean isFailsafe) {

    private static final Logger LOG = Logger.getLogger(BlockProperties.class.getName());

    public BlockProperties {
        title = Collections.unmodifiableMap(new LinkedHashMap<>(title));
        comment = Collections.unmodifiableMap(new LinkedHashMap<>(comment));
    }

    /** The properties of a block that is not failsafe. */
    public BlockProperties(String name, Long number, Long language, Long loadMemory, Long workMemory, Long blockModifiedNs,
            Long interfaceModifiedNs, Long dataModifiedNs, Long lastLoadedNs, Map<String, String> title,
            Map<String, String> comment, String author, String family, String userDefinedId, String version, String blockType,
            String dbKind, String dbTypeName, Long dbTypeNumber, String datablockType, Long typeInfoRid) {
        this(name, number, language, loadMemory, workMemory, blockModifiedNs, interfaceModifiedNs, dataModifiedNs, lastLoadedNs,
                title, comment, author, family, userDefinedId, version, blockType, dbKind, dbTypeName, dbTypeNumber, datablockType,
                typeInfoRid, false);
    }

    static final long BLOCK_BLOCK_LANGUAGE = 2523;
    static final long BLOCK_LOAD_MEMORY = 2454;
    static final long BLOCK_WORK_MEMORY = 2451;
    static final long BLOCK_CODE_MODIFIED = 2453;
    static final long BLOCK_INTERFACE_MODIFIED = 2543;
    static final long BLOCK_DATA_MODIFIED = 2529;
    static final long BLOCK_LAST_LOADED = 8067;
    static final long AS_OBJECT_ES_TITLE = 4287;
    static final long AS_OBJECT_ES_COMMENT = 4288;
    static final long BLOCK_IDENT_ES = 2449;
    static final long DB_TYPE_INFO_RID = 7833;

    /** The attributes {@link Client#blockProperties} asks for (s7commplus {@code BLOCK_PROPERTY_ATTRIBUTES}). */
    public static final List<Long> ATTRIBUTES = List.of(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME,
            Protocol.Ids.BLOCK_BLOCK_NUMBER, BLOCK_BLOCK_LANGUAGE, BLOCK_LOAD_MEMORY, BLOCK_WORK_MEMORY,
            BLOCK_CODE_MODIFIED, BLOCK_INTERFACE_MODIFIED, BLOCK_DATA_MODIFIED, BLOCK_LAST_LOADED, AS_OBJECT_ES_TITLE,
            AS_OBJECT_ES_COMMENT, BLOCK_IDENT_ES, DB_TYPE_INFO_RID);

    /** The block type of each ClassId seen for a block object. */
    static final Map<Long, String> BLOCK_TYPES = Map.of(
            Protocol.Ids.DB_CLASS_RID, "DB", Protocol.Ids.TECHNOLOGY_OBJECT_CLASS_RID, "DB", 2578L, "FB", 2579L, "FC",
            2640L, "OB", // a cyclic-interrupt OB, unverified
            2647L, "OB", // a program-cycle OB
            4637L, "OB", 4639L, "OB"); // MC_Servo and MC_Interpolator

    /** The flag of the class of a block of a safety program. */
    static final long FAILSAFE_CLASS_FLAG = 0x40000000L;

    /**
     * The type of a block, or null for an object that is none. A system function block or function
     * has the class of an FB or FC and a RelationId in an area of its own.
     */
    static String blockType(long classId, long rid) {
        String type = BLOCK_TYPES.get(classId);
        boolean system = "FB".equals(type) && rid >>> 16 == 0x8a20 || "FC".equals(type) && rid >>> 16 == 0x8a21;
        return system ? "S" + type : type;
    }

    // Language tags of the Windows LCIDs a TIA project is most likely to use ([MS-LCID]).
    private static final Map<Integer, String> LANGUAGE_TAGS = new HashMap<>();
    private static final Map<Integer, String> LANGUAGES = new HashMap<>();

    static {
        Object[] tags = {1028, "zh-TW", 1029, "cs-CZ", 1030, "da-DK", 1031, "de-DE", 1032, "el-GR", 1033, "en-US",
            1034, "es-ES", 1035, "fi-FI", 1036, "fr-FR", 1038, "hu-HU", 1040, "it-IT", 1041, "ja-JP", 1042, "ko-KR",
            1043, "nl-NL", 1044, "nb-NO", 1045, "pl-PL", 1046, "pt-BR", 1048, "ro-RO", 1049, "ru-RU", 1051, "sk-SK",
            1053, "sv-SE", 1055, "tr-TR", 1060, "sl-SI", 2052, "zh-CN", 2057, "en-GB", 2067, "nl-BE", 2070, "pt-PT",
            3082, "es-ES"};
        for (int i = 0; i < tags.length; i += 2) {
            LANGUAGE_TAGS.put((Integer) tags[i], (String) tags[i + 1]);
        }
        // s7commplus protocol.BlockLanguage
        Object[] languages = {0, "UNDEF", 1, "STL", 2, "LAD", 3, "FBD", 4, "SCL", 5, "DB", 6, "GRAPH", 7, "SDB",
            8, "CPU_DB", 17, "CPU_SDB", 21, "C_FOR_S7", 22, "HIGRAPH", 23, "CFC", 24, "SFC", 29, "S7_PDIAG", 31, "RSE",
            32, "F_STL", 33, "F_LAD", 34, "F_FBD", 35, "F_DB", 36, "F_CALL", 37, "TECHNO_DB", 38, "F_LAD_LIB",
            39, "F_FDB_LIB", 41, "CLASSIC_ENCRYPTION", 50, "FCP", 100, "LAD_IEC", 101, "FBD_IEC", 102, "FLD",
            201, "MOTION_DB", 300, "GRAPH_ACTIONS", 301, "GRAPH_SEQUENCE", 303, "GRAPH_ADDINFOS", 310, "GRAPH_PLUS",
            400, "MC7PLUS"};
        for (int i = 0; i < languages.length; i += 2) {
            LANGUAGES.put((Integer) languages[i], (String) languages[i + 1]);
        }
    }

    /** The language tag of a Windows LCID ({@code en-US} for 1033), or the LCID in decimal. */
    public static String languageTag(long lcid) {
        String tag = lcid >= Integer.MIN_VALUE && lcid <= Integer.MAX_VALUE ? LANGUAGE_TAGS.get((int) lcid) : null;
        return tag != null ? tag : Long.toString(lcid);
    }

    /** The name of a block language code ({@code DB} for 5), or {@code "language N"}. */
    public static String languageName(long code) {
        String name = code >= 0 && code <= Integer.MAX_VALUE ? LANGUAGES.get((int) code) : null;
        return name != null ? name : "language " + code;
    }

    /** The name of {@link #language()}, or null when the PLC did not send it. */
    public String languageName() {
        return language == null ? null : languageName(language);
    }

    private static Instant instant(Long ns) {
        return ns == null ? null : Instant.ofEpochSecond(0, ns);
    }

    /** {@link #blockModifiedNs()} as an instant. */
    public Instant blockModified() {
        return instant(blockModifiedNs);
    }

    /** {@link #interfaceModifiedNs()} as an instant. */
    public Instant interfaceModified() {
        return instant(interfaceModifiedNs);
    }

    /** {@link #dataModifiedNs()} as an instant. */
    public Instant dataModified() {
        return instant(dataModifiedNs);
    }

    /** {@link #lastLoadedNs()} as an instant. */
    public Instant lastLoaded() {
        return instant(lastLoadedNs);
    }

    // --- Parsing -------------------------------------------------------------------------------

    /** Where an attribute's PValue starts, and its header. */
    private record Found(int flags, int datatype, int offset) {}

    private record ObjectAttributes(long classId, long classFlags, Map<Long, Found> attributes) {}

    private static final int SCALAR = 0x00;
    private static final int SPARSE = 0x40;

    private static int arrayKind(int flags) {
        int kind = flags & 0x70;
        return kind == 0x00 || kind == 0x10 || kind == 0x20 || kind == 0x40 ? kind : -1;
    }

    private static final List<Integer> DECODABLE = List.of(DataType.NULL, DataType.BOOL, DataType.USINT, DataType.BYTE,
            DataType.SINT, DataType.UINT, DataType.WORD, DataType.INT, DataType.UDINT, DataType.DWORD, DataType.DINT,
            DataType.REAL, DataType.LREAL, DataType.ULINT, DataType.LWORD, DataType.LINT, DataType.TIMESTAMP,
            DataType.TIMESPAN, DataType.RID, DataType.AID, DataType.BLOB, DataType.WSTRING, DataType.S7STRING,
            DataType.STRUCT);

    private static boolean decodable(int flags, int datatype) {
        int kind = arrayKind(flags);
        if (kind < 0) {
            return false;
        }
        if (kind == SPARSE) {
            return datatype == DataType.BLOB || datatype == DataType.WSTRING;
        }
        return DECODABLE.contains(datatype);
    }

    /**
     * Decodes the reply to an EXPLORE of a block's RID that asked for {@link #ATTRIBUTES}. Only
     * the attributes of the object {@code relationId} are read, not those of objects inside it.
     *
     * @throws S7CommPlusException if the reply does not hold the object or is cut short inside it
     */
    public static BlockProperties parse(byte[] reply, long relationId) throws S7CommPlusException {
        ObjectAttributes object = objectAttributes(reply, relationId);
        Map<Long, Found> a = object.attributes();
        Document identEs = identEs(reply, a.get(BLOCK_IDENT_ES));
        String blockType = blockType(object.classId(), relationId);
        Long number = unsigned(reply, a.get(Protocol.Ids.BLOCK_BLOCK_NUMBER));
        Long typeInfoRid = rid(reply, a.get(DB_TYPE_INFO_RID));
        IdentEs details = identEs(identEs, blockType, typeInfoRid, number);
        return new BlockProperties(
                name(reply, a.get(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME)),
                number,
                unsigned(reply, a.get(BLOCK_BLOCK_LANGUAGE)),
                unsigned(reply, a.get(BLOCK_LOAD_MEMORY)),
                unsigned(reply, a.get(BLOCK_WORK_MEMORY)),
                nanoseconds(reply, a.get(BLOCK_CODE_MODIFIED)),
                nanoseconds(reply, a.get(BLOCK_INTERFACE_MODIFIED)),
                nanoseconds(reply, a.get(BLOCK_DATA_MODIFIED)),
                nanoseconds(reply, a.get(BLOCK_LAST_LOADED)),
                texts(reply, a.get(AS_OBJECT_ES_TITLE)),
                texts(reply, a.get(AS_OBJECT_ES_COMMENT)),
                details.author(),
                details.family(),
                details.userDefinedId(),
                details.version(),
                blockType,
                details.dbKind(),
                details.dbTypeName(),
                details.dbTypeNumber(),
                details.datablockType(),
                typeInfoRid,
                (object.classFlags() & FAILSAFE_CLASS_FLAG) != 0);
    }

    static String datablockKind(Map<String, String> datablock, Long typeInfoRid, Long number) {
        String type = datablock.get("type");
        if (type != null) {
            String oftype = datablock.get("oftype");
            if (type.equals("SharedDB")) {
                return "global";
            }
            if (type.equals("IDBofFB") && "FB".equals(oftype)) {
                return "instance";
            }
            if (type.equals("DBOfType") && "UDT".equals(oftype)) {
                return "udt";
            }
            if (type.equals("IDBofFBT") && "FBT".equals(oftype)) {
                return "technology_object";
            }
            return "unknown";
        }
        if (typeInfoRid == null) {
            return "unknown";
        }
        long area = typeInfoRid >>> 16;
        if (area == 0x9200 && number != null && (typeInfoRid & 0xffff) == number) {
            return "global";
        }
        if (area == 0x9300 || area == 0x0205) { // 0x0205: instance DBs of system FBs, such as the F-runtime's
            return "instance";
        }
        if (area == 0x91fd || area == 0x91ff) {
            return "udt";
        }
        if (area == 0x0204) { // a SpeedAxis, the only technology object seen
            return "technology_object";
        }
        return "unknown";
    }

    /** Python's {@code int(text)}, or null where it raises or the number does not fit a Long. */
    private static Long parseLong(String text) {
        java.math.BigInteger value = text == null ? null : BlockInterface.pyBigInt(text, 10);
        return value == null || value.bitLength() > 63 ? null : value.longValue();
    }

    /**
     * What an IdentES document says of a block: its header (author, family, user-defined id,
     * version) and, for a data block, the DatablockType type, the kind, and the FB or UDT name and
     * number. The document is null when the block has none.
     */
    record IdentEs(String author, String family, String userDefinedId, String version, String datablockType, String dbKind,
            String dbTypeName, Long dbTypeNumber) {}

    static IdentEs identEs(Document identEs, String blockType, Long typeInfoRid, Long number) {
        Map<String, String> header = elementAttributes(identEs, "HeaderData");
        String dbKind = null;
        String dbTypeName = null;
        Long dbTypeNumber = null;
        String datablockType = null;
        if ("DB".equals(blockType)) {
            Map<String, String> datablock = elementAttributes(identEs, "DatablockType");
            datablockType = datablock.get("type");
            dbKind = datablockKind(datablock, typeInfoRid, number);
            if (dbKind.equals("instance") || dbKind.equals("udt")) {
                dbTypeName = datablock.get("ofname");
                dbTypeNumber = parseLong(datablock.get("ofnumber"));
            }
        }
        return new IdentEs(header.get("Author"), header.get("Family"), header.get("Name"), header.get("Version"),
                datablockType, dbKind, dbTypeName, dbTypeNumber);
    }

    private static int find(byte[] data, byte[] needle, int from) {
        outer:
        for (int i = Math.max(from, 0); i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static ObjectAttributes objectAttributes(byte[] reply, long relationId) throws S7CommPlusException {
        int offset;
        try {
            offset = Vlq.decodeUInt64(reply, 0).consumed();
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("EXPLORE reply is truncated: " + e.getMessage(), e);
        }
        // A header byte can be 0xA1 too, so look for the object start together with the RID
        byte[] needle = {(byte) Protocol.Element.START_OF_OBJECT, (byte) (relationId >>> 24), (byte) (relationId >>> 16),
            (byte) (relationId >>> 8), (byte) relationId};
        int start = find(reply, needle, offset);
        if (start < 0) {
            throw new S7CommPlusException(String.format("EXPLORE reply holds no object 0x%08X", relationId));
        }
        Map<Long, Found> attributes = new HashMap<>();
        try {
            offset = start + 5;
            Vlq.Decoded classId = Vlq.decodeUInt32(reply, offset);
            offset += classId.consumed();
            Vlq.Decoded classFlags = Vlq.decodeUInt32(reply, offset);
            offset += classFlags.consumed();
            offset += Vlq.decodeUInt32(reply, offset).consumed(); // AttributeId
            while (true) {
                if (offset >= reply.length) {
                    throw new S7CommPlusException(String.format("EXPLORE reply ends inside object 0x%08X", relationId));
                }
                int tag = reply[offset] & 0xff;
                if (tag == Protocol.Element.TERMINATING_OBJECT) {
                    return new ObjectAttributes(classId.value(), classFlags.value(), attributes);
                }
                if (tag == Protocol.Element.ATTRIBUTE) {
                    Vlq.Decoded attribute = Vlq.decodeUInt32(reply, offset + 1);
                    offset += 1 + attribute.consumed();
                    if (offset + 2 > reply.length) {
                        throw new S7CommPlusException("EXPLORE reply ends inside attribute " + attribute.value());
                    }
                    int flags = reply[offset] & 0xff;
                    int datatype = reply[offset + 1] & 0xff;
                    if (!decodable(flags, datatype)) {
                        // where this value ends is unknown, so the rest of the object is lost
                        LOG.warning(String.format(
                                "Block properties of 0x%08X are partial: attribute %d has flags 0x%02X and datatype 0x%02X",
                                relationId, attribute.value(), flags, datatype));
                        return new ObjectAttributes(classId.value(), classFlags.value(), attributes);
                    }
                    RawValues.Decoded value;
                    try {
                        value = RawValues.decode(reply, offset);
                    } catch (DecodeException e) {
                        throw new S7CommPlusException("EXPLORE reply ends inside attribute " + attribute.value(), e);
                    }
                    attributes.putIfAbsent(attribute.value(), new Found(flags, datatype, offset));
                    offset += value.consumed();
                } else if (tag == Protocol.Element.RELATION) {
                    // a relation id and its target RID, which may hold any byte
                    offset += 1 + Vlq.decodeUInt32(reply, offset + 1).consumed() + 4;
                } else if (tag == Protocol.Element.START_OF_OBJECT) {
                    try {
                        offset = TypeInfoTree.skipObject(reply, offset);
                    } catch (DecodeException e) {
                        // an object inside the block that cannot be read hides the rest of the block
                        LOG.warning(String.format("Block properties of 0x%08X are partial: an object inside it is unreadable: %s",
                                relationId, e.getMessage()));
                        return new ObjectAttributes(classId.value(), classFlags.value(), attributes);
                    }
                } else {
                    offset++; // an element this parser does not read
                }
            }
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("EXPLORE reply is truncated or malformed: " + e.getMessage(), e);
        }
    }

    private static byte[] value(byte[] reply, Found found, int... datatypes) {
        if (found == null || arrayKind(found.flags()) != SCALAR) {
            return null;
        }
        for (int datatype : datatypes) {
            if (found.datatype() == datatype) {
                try {
                    return RawValues.decode(reply, found.offset()).bytes();
                } catch (DecodeException e) {
                    return null; // the walk decoded it already
                }
            }
        }
        LOG.fine(() -> String.format("Skipping an attribute with flags 0x%02X and datatype 0x%02X", found.flags(),
                found.datatype()));
        return null;
    }

    private static long bigEndian(byte[] value) {
        long out = 0;
        for (byte b : value) {
            out = out << 8 | (b & 0xff);
        }
        return out;
    }

    private static Long unsigned(byte[] reply, Found found) {
        byte[] value = value(reply, found, DataType.USINT, DataType.UINT, DataType.UDINT, DataType.ULINT);
        if (value == null) {
            return null;
        }
        int size = switch (found.datatype()) {
            case DataType.USINT -> 1;
            case DataType.UINT -> 2;
            case DataType.UDINT -> 4;
            default -> 8;
        };
        // a ULINT above 2^63 does not fit a Long; none is a plausible size, number or language
        return value.length == size && (size < 8 || value[0] >= 0) ? bigEndian(value) : null;
    }

    private static Long nanoseconds(byte[] reply, Found found) {
        byte[] value = value(reply, found, DataType.ULINT, DataType.TIMESTAMP);
        return value != null && value.length == 8 && value[0] >= 0 ? bigEndian(value) : null;
    }

    private static Long rid(byte[] reply, Found found) {
        byte[] value = value(reply, found, DataType.RID);
        return value != null && value.length == 4 ? bigEndian(value) : null;
    }

    private static String name(byte[] reply, Found found) {
        byte[] value = value(reply, found, DataType.WSTRING);
        // as s7commplus decode_object_name reads it (issue #325)
        return value == null ? null : Replies.blockName(value);
    }

    /** The non-empty texts of a sparse WString array keyed by LCID plus one: each LCID and the bytes sent. */
    private static List<Map.Entry<Long, byte[]>> rawTexts(byte[] reply, Found found) throws S7CommPlusException {
        List<Map.Entry<Long, byte[]>> out = new java.util.ArrayList<>();
        if (found == null || arrayKind(found.flags()) != SPARSE || found.datatype() != DataType.WSTRING) {
            return out;
        }
        ByteReader in = new ByteReader(reply, found.offset() + 2, reply.length);
        try {
            while (true) {
                long key = in.vlqU32();
                if (key == 0) {
                    return out;
                }
                byte[] text = PValue.decodeBody(DataType.WSTRING, in).rawBytes();
                if (text.length > 0) {
                    out.add(Map.entry((key - 1) & 0xffffffffL, text));
                }
            }
        } catch (DecodeException e) {
            throw new S7CommPlusException("EXPLORE reply has a malformed text array: " + e.getMessage(), e);
        }
    }

    /** A sparse WString array keyed by LCID plus one, as {language tag: text}. */
    private static Map<String, String> texts(byte[] reply, Found found) throws S7CommPlusException {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<Long, byte[]> text : rawTexts(reply, found)) {
            out.put(languageTag(text.getKey()), new String(text.getValue(), StandardCharsets.UTF_8));
        }
        return out;
    }

    /**
     * The title ({@link #AS_OBJECT_ES_TITLE}) or comment texts of the object {@code relationId} as
     * sent: each LCID and the WString's bytes, in order.
     */
    static List<Map.Entry<Long, byte[]>> rawTexts(byte[] reply, long relationId, long attribute) throws S7CommPlusException {
        return rawTexts(reply, objectAttributes(reply, relationId).attributes().get(attribute));
    }

    /** The IdentES document of the block, or null. */
    private static Document identEs(byte[] reply, Found found) {
        byte[] blob = value(reply, found, DataType.BLOB);
        if (blob == null) {
            return null;
        }
        // the PLC puts a version before the stream, so the stream is searched for
        for (Blobs.PresetStream stream : Blobs.presetStreams(blob)) {
            if (!stream.preset().kind().equals("IdentES")) {
                continue;
            }
            try {
                return stream.xml();
            } catch (S7CommPlusException e) {
                LOG.warning("IdentES document is not well-formed XML: " + e.getMessage());
                return null;
            }
        }
        LOG.warning("No IdentES document in the block's attribute " + BLOCK_IDENT_ES);
        return null;
    }

    /** The attributes of the first element {@code tag} in the document, or an empty map. */
    private static Map<String, String> elementAttributes(Document document, String tag) {
        Map<String, String> out = new LinkedHashMap<>();
        if (document == null) {
            return out;
        }
        NodeList elements = document.getElementsByTagName(tag);
        // ElementTree's .//tag searches below the root only
        for (int i = 0; i < elements.getLength(); i++) {
            Element element = (Element) elements.item(i);
            if (element == document.getDocumentElement()) {
                continue;
            }
            NamedNodeMap attributes = element.getAttributes();
            for (int j = 0; j < attributes.getLength(); j++) {
                out.put(attributes.item(j).getNodeName(), attributes.item(j).getNodeValue());
            }
            return out;
        }
        return out;
    }
}
