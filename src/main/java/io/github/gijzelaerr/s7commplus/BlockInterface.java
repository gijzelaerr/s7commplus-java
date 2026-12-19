package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * A block's interface, parsed from its {@code <BlockInterface>} document (a port of s7commplus
 * {@code block_interface}): its members, the block it copies (the FB of an instance DB, the UDT
 * of a DB declared of a UDT) and the other types it references. {@link #resolveIdPath} turns the
 * colon-joined id paths of {@code LineComm} comments into member names.
 *
 * @param members the block's top-level members, nested ones in {@link Member#fields()}
 * @param source the FB or UDT whose interface this DB copies, or null
 * @param references the other types the interface names (UDTs, FBs, library types)
 * @param kind the part kind of {@code source}: {@code BlockSource} or {@code DataTypeSource}
 */
public record BlockInterface(List<Member> members, String source, Set<String> references, String kind) {
    private static final Logger LOG = Logger.getLogger(BlockInterface.class.getName());

    public BlockInterface {
        members = Collections.unmodifiableList(new ArrayList<>(members));
        references = Collections.unmodifiableSet(new LinkedHashSet<>(references));
    }

    /** The interface-description dictionary kinds, most preferred first. */
    static final List<String> INTFDESC_KINDS = List.of("DebugInfo IntfDesc", "IntfDesc");

    /** The part kinds that embed the FB or UDT a DB is declared with. */
    private static final List<String> SOURCE_KINDS = List.of("BlockSource", "DataTypeSource");

    // A quoted UDT or FB name a member type is, bare or as the element type of an array.
    private static final Pattern TYPE_BLOCK = Pattern.compile("(?:Array\\[.*\\] of )?\"([^\"]+)\"");
    private static final Pattern ARRAY_PREFIX = Pattern.compile("Array\\[[^\\]]*\\] of ");
    private static final Pattern ID_PATH_SEGMENT = Pattern.compile("(\\d{1,10})(\\[-?\\d{1,10}(?:,-?\\d{1,10})*])?");

    // Siemens SoftDataType names as s7commplus block_interface.SOFTDATATYPE spells them.
    private static final Map<Integer, String> SOFTDATATYPE = new HashMap<>();

    static {
        Object[] names = {0, "Void", 1, "Bool", 2, "Byte", 3, "Char", 4, "Word", 5, "Int", 6, "DWord", 7, "DInt",
            8, "Real", 9, "Date", 10, "TimeOfDay", 11, "Time", 12, "S5Time", 13, "S5Count", 14, "DateAndTime",
            15, "InternetTime", 16, "Array", 17, "Struct", 18, "EndStruct", 19, "String", 20, "Pointer", 21, "MultiFB",
            22, "Any", 23, "BlockFB", 24, "BlockFC", 25, "BlockDB", 26, "BlockSDB", 28, "Counter", 29, "Timer",
            30, "IEC_COUNTER", 31, "IEC_TIMER", 37, "BlockUDT", 40, "BBool", 48, "LReal", 49, "ULInt", 50, "LInt",
            51, "LWord", 52, "USInt", 53, "UInt", 54, "UDInt", 55, "SInt", 61, "WChar", 62, "WString", 63, "Variant",
            64, "LTime", 65, "LTimeOfDay", 66, "LDT", 67, "DTL", 68, "IEC_LTIMER", 69, "IEC_SCOUNTER",
            70, "IEC_DCOUNTER", 71, "IEC_LCOUNTER", 72, "IEC_UCOUNTER", 73, "IEC_USCOUNTER", 74, "IEC_UDCOUNTER",
            75, "IEC_ULCOUNTER", 96, "Remote", 97, "ErrorStruct", 98, "NREF", 101, "CREF", 128, "AOM_IDENT",
            129, "EVENT_ANY", 130, "EVENT_ATT", 134, "EVENT_HWINT", 144, "HW_ANY", 145, "HW_IOSYSTEM",
            146, "HW_DPMASTER", 147, "HW_DEVICE", 148, "HW_DPSLAVE", 149, "HW_IO", 150, "HW_MODULE",
            151, "HW_SUBMODULE", 152, "HW_HSC", 153, "HW_PWM", 154, "HW_PTO", 155, "HW_INTERFACE", 156, "HW_IEPORT",
            160, "OB_ANY", 161, "OB_DELAY", 162, "OB_TOD", 163, "OB_CYCLIC", 164, "OB_ATT", 168, "CONN_ANY",
            169, "CONN_PRG", 170, "CONN_OUC", 171, "CONN_R_ID", 173, "PORT", 174, "RTM", 175, "PIP", 192, "OB_PCYCLE",
            193, "OB_HWINT", 195, "OB_DIAG", 196, "OB_TIMEERROR", 197, "OB_STARTUP",
            200, "OPC_UA_LocalizedTextEncodingMask", 201, "OPC_UA_ByteStringActualLength", 208, "DB_ANY",
            209, "DB_WWW", 210, "DB_DYN"};
        for (int i = 0; i < names.length; i += 2) {
            SOFTDATATYPE.put((Integer) names[i], (String) names[i + 1]);
        }
    }

    /**
     * One variable of a block interface.
     *
     * @param name member name
     * @param dataType readable type: a SoftDataType name or the type the document spells out
     * @param lid the member's LID
     * @param offset standard-access byte offset
     * @param rid raw type RID
     * @param section Input, Output, InOut, Static, Temp, Constant or Return for an FB, FC or OB; empty for a DB
     * @param fields the members of a UDT, FB or Struct the interface embeds
     * @param id interface id, unique among its siblings (0: none)
     * @param referencedType the library or system type the member references without the interface embedding it
     */
    public record Member(String name, String dataType, long lid, long offset, long rid, String section, List<Member> fields,
            long id, String referencedType) {
        public Member {
            fields = Collections.unmodifiableList(new ArrayList<>(fields));
        }

        /** The type of this member or of each element of this array, without bounds or quotes. */
        public String elementType() {
            Matcher prefix = ARRAY_PREFIX.matcher(dataType);
            String rest = prefix.lookingAt() ? dataType.substring(prefix.end()) : dataType;
            return strip(rest, '"');
        }

        /** The UDT, FB or library type this member (or each element) is declared with, or null. */
        public String typedBlock() {
            if (referencedType != null && !referencedType.isEmpty()) {
                return referencedType;
            }
            Matcher matched = TYPE_BLOCK.matcher(dataType);
            return matched.matches() ? matched.group(1) : null;
        }
    }

    private static String strip(String text, char c) {
        int start = 0;
        int end = text.length();
        while (start < end && text.charAt(start) == c) {
            start++;
        }
        while (end > start && text.charAt(end - 1) == c) {
            end--;
        }
        return text.substring(start, end);
    }

    // --- XML helpers with ElementTree's semantics ----------------------------------------------

    /** The element and its descendants named {@code tag}, in document order (ElementTree {@code iter}). */
    static List<Element> iter(Element element, String tag) {
        List<Element> out = new ArrayList<>();
        if (element.getTagName().equals(tag)) {
            out.add(element);
        }
        NodeList nodes = element.getElementsByTagName(tag);
        for (int i = 0; i < nodes.getLength(); i++) {
            out.add((Element) nodes.item(i));
        }
        return out;
    }

    /** The child elements named {@code tag} (any name for null). */
    static List<Element> children(Element element, String tag) {
        List<Element> out = new ArrayList<>();
        for (Node node = element.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element child && (tag == null || child.getTagName().equals(tag))) {
                out.add(child);
            }
        }
        return out;
    }

    /** The elements a child path such as {@code Payload/Root/Member} selects (ElementTree {@code findall}). */
    static List<Element> findall(Element element, String path) {
        List<Element> current = List.of(element);
        for (String step : path.split("/")) {
            List<Element> next = new ArrayList<>();
            for (Element e : current) {
                next.addAll(children(e, step));
            }
            current = next;
        }
        return current;
    }

    static Element find(Element element, String path) {
        List<Element> found = findall(element, path);
        return found.isEmpty() ? null : found.get(0);
    }

    /** An attribute, or null when absent (ElementTree {@code get}). */
    static String get(Element element, String name) {
        return element.hasAttribute(name) ? element.getAttribute(name) : null;
    }

    static String get(Element element, String name, String fallback) {
        return element.hasAttribute(name) ? element.getAttribute(name) : fallback;
    }

    /** ElementTree's {@code text}: the text before the first child element, or null when there is none. */
    static String text(Element element) {
        StringBuilder out = new StringBuilder();
        for (Node node = element.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node.getNodeType() == Node.TEXT_NODE || node.getNodeType() == Node.CDATA_SECTION_NODE) {
                out.append(node.getNodeValue());
            } else if (node.getNodeType() == Node.ELEMENT_NODE) {
                break;
            }
        }
        return out.length() == 0 ? null : out.toString();
    }

    private static boolean pyAsciiSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0b || c == 0x0c || (c >= 0x1c && c <= 0x1f);
    }

    /**
     * Python's {@code int(text, radix)} for radix 10 or 16 (a {@code 0x} prefix allowed in 16),
     * with single underscores between digits; null where Python raises, and for any character
     * outside ASCII (s7commplus-lean {@code pyInt}).
     */
    static java.math.BigInteger pyBigInt(String text, int radix) {
        int b = 0;
        int e = text.length();
        for (int i = 0; i < e; i++) {
            if (text.charAt(i) >= 0x80) {
                return null;
            }
        }
        while (b < e && pyAsciiSpace(text.charAt(b))) {
            b++;
        }
        while (e > b && pyAsciiSpace(text.charAt(e - 1))) {
            e--;
        }
        boolean negative = false;
        if (b < e && (text.charAt(b) == '-' || text.charAt(b) == '+')) {
            negative = text.charAt(b) == '-';
            b++;
        }
        if (radix == 16 && e - b >= 2 && text.charAt(b) == '0' && (text.charAt(b + 1) == 'x' || text.charAt(b + 1) == 'X')) {
            b += 2;
            if (b < e && text.charAt(b) == '_') {
                b++;
            }
        }
        if (b == e) {
            return null;
        }
        StringBuilder digits = new StringBuilder();
        for (int i = b; i < e; i++) {
            char c = text.charAt(i);
            if (c == '_' && i > b && i + 1 < e && text.charAt(i + 1) != '_') {
                continue;
            }
            if (Character.digit(c, radix) < 0) {
                return null;
            }
            digits.append(c);
        }
        java.math.BigInteger value = new java.math.BigInteger(digits.toString(), radix);
        return negative ? value.negate() : value;
    }

    /** {@link #pyBigInt} as a long. */
    static long pyInt(String text, int radix) throws S7CommPlusException {
        java.math.BigInteger value = pyBigInt(text, radix);
        if (value == null || value.bitLength() > 63) {
            throw new S7CommPlusException("Invalid number in a block interface: " + text);
        }
        return value.longValue();
    }

    // --- Parsing -------------------------------------------------------------------------------

    /** Caps how far one interface may expand: total members and nesting depth. */
    private static final class Limits {
        final int maxMembers;
        final int maxDepth;
        int used;

        Limits(int maxMembers, int maxDepth) {
            this.maxMembers = maxMembers;
            this.maxDepth = maxDepth;
        }

        void takeMember() throws S7CommPlusException {
            if (used == maxMembers) {
                throw new S7CommPlusException("Block interface expands to more than " + maxMembers + " members");
            }
            used++;
        }

        void checkDepth(Set<Element> path) throws S7CommPlusException {
            if (path.size() >= maxDepth) {
                throw new S7CommPlusException("Block interface nests deeper than " + maxDepth + " levels");
            }
        }
    }

    /** Parses a decompressed {@code <BlockInterface>} document, up to 250000 members and 64 levels. */
    public static BlockInterface fromXml(String xml) throws S7CommPlusException {
        return fromXml(xml, 250_000, 64);
    }

    /**
     * Parses a decompressed {@code <BlockInterface>} document (s7commplus
     * {@code BlockInterface.from_xml}).
     *
     * @throws S7CommPlusException if the XML is not well-formed, holds an invalid number, or the
     *     interface expands to more than {@code maxMembers} members or {@code maxDepth} levels
     */
    public static BlockInterface fromXml(String xml, int maxMembers, int maxDepth) throws S7CommPlusException {
        Element root;
        try {
            root = Blobs.parseXml(xml).getDocumentElement();
        } catch (S7CommPlusException e) {
            throw new S7CommPlusException("Block interface XML is not well-formed: " + e.getMessage(), e);
        }
        Set<String> references = new LinkedHashSet<>();
        for (Element part : iter(root, "Part")) {
            references.add(get(part, "Block", ""));
        }
        for (Element external : iter(root, "ExternalType")) {
            references.add(get(external, "Name", ""));
        }
        for (Element member : iter(root, "Member")) {
            Matcher matched = TYPE_BLOCK.matcher(get(member, "Type", ""));
            if (matched.matches()) {
                references.add(matched.group(1));
            }
        }
        Element primary = find(root, "Part"); // the block's own source
        if (primary != null) {
            references.remove(get(primary, "Block", ""));
        }
        references.remove("");

        String source = null;
        String kind = null;
        if (primary != null && "Values".equals(get(primary, "Kind"))) {
            // A DB declared of another type embeds it below its Values part
            primary = find(primary, "SubParts/Part");
            if (primary != null) {
                source = get(primary, "Block");
                if (source != null && source.isEmpty()) {
                    source = null;
                }
                if (source != null) {
                    String partKind = get(primary, "Kind");
                    if (SOURCE_KINDS.contains(partKind)) {
                        kind = partKind;
                        references.remove(source);
                    } else {
                        if (partKind != null && !partKind.isEmpty()) {
                            LOG.warning("Values part embeds " + source + " of unknown kind " + partKind
                                    + "; it is not taken as a source");
                        }
                        source = null;
                    }
                }
            }
        }
        List<Member> members = primary == null ? List.of()
                : parseSourcePart(primary, "", Collections.newSetFromMap(new IdentityHashMap<>()), new Limits(maxMembers, maxDepth));
        return new BlockInterface(members, source, references, kind);
    }

    /**
     * The interface among the decompressed documents of a block: the first interface dictionary
     * present ({@code DebugInfo IntfDesc}, then {@code IntfDesc}); none gives an empty interface.
     */
    public static BlockInterface fromStreams(List<Blobs.PresetStream> streams) throws S7CommPlusException {
        for (String kind : INTFDESC_KINDS) {
            for (Blobs.PresetStream stream : streams) {
                if (stream.preset().kind().equals(kind)) {
                    return fromXml(stream.text());
                }
            }
        }
        return new BlockInterface(List.of(), null, Set.of(), null);
    }

    /**
     * The {@code IntfDescTag} documents of a process area as an interface whose members are its
     * tags, each with its LID as id; a tag typed with a UDT quotes it.
     */
    public static BlockInterface fromTagXml(List<String> xmlTexts) throws S7CommPlusException {
        List<Member> tags = new ArrayList<>();
        for (String xml : xmlTexts) {
            Element root;
            try {
                root = Blobs.parseXml(xml).getDocumentElement();
            } catch (S7CommPlusException e) {
                throw new S7CommPlusException("Tag interface XML is not well-formed: " + e.getMessage(), e);
            }
            for (Element ident : iter(root, "Ident")) {
                String name = get(ident, "Name");
                String lid = get(ident, "LID", "");
                if (name == null || name.isEmpty() || lid.isEmpty() || !lid.chars().allMatch(Character::isDigit)) {
                    continue;
                }
                Element udtElement = find(ident, "UserDataType");
                String udt = udtElement == null ? null : text(udtElement);
                long id = pyInt(lid, 10);
                tags.add(new Member(name, udt != null ? "\"" + udt + "\"" : "", id, 0, 0, "", List.of(), id, null));
            }
        }
        Set<String> references = new LinkedHashSet<>();
        for (Member tag : tags) {
            if (!tag.dataType().isEmpty()) {
                references.add(tag.elementType());
            }
        }
        return new BlockInterface(tags, null, references, null);
    }

    private static String memberType(Element member, Element target) {
        String explicit = get(member, "Type");
        if (explicit != null && !explicit.isEmpty()) {
            return explicit;
        }
        if (target != null && "Structure".equals(get(target, "Kind"))) {
            return "Struct";
        }
        String text = get(member, "RID", "0");
        long rid;
        try {
            rid = pyInt(text.isEmpty() ? "0" : text, 16);
        } catch (S7CommPlusException e) {
            return "";
        }
        if ((rid & 0xffff0000L) == 0x02000000L) {
            String name = SOFTDATATYPE.get((int) (rid & 0xffff));
            return name != null ? name : "SoftType#" + (rid & 0xffff);
        }
        return String.format("0x%08X", rid);
    }

    private static List<Member> parseSourcePart(Element part, String section, Set<Element> seen, Limits limits)
            throws S7CommPlusException {
        Element subEl = find(part, "SubParts");
        List<Element> subparts = subEl != null ? children(subEl, null) : List.of();
        // Flat DB/UDT: the variables are direct <Member> children of <Payload><Root>
        List<Member> members = new ArrayList<>(buildMembers(findall(part, "Payload/Root"), section, subparts, seen, limits));
        // FB, FC and OB: Root holds one header per section
        Set<Element> read = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Element header : findall(part, "Payload/Root/Member")) {
            if (header.hasAttribute("RID")) {
                continue;
            }
            members.addAll(buildMembers(List.of(header), get(header, "Name", ""), subparts, seen, limits));
            Element target = subpart(header, subparts, seen);
            String kind = target == null ? "" : get(target, "Kind", "");
            if (target != null && !read.contains(target) && kind.endsWith("Section")) {
                read.add(target);
                members.addAll(buildMembers(findall(target, "Payload/Member"), kind.substring(0, kind.length() - 7), subparts,
                        seen, limits));
            }
        }
        // a section part no header selects is still read, after the declared ones
        for (Element sp : subparts) {
            String kind = get(sp, "Kind", "");
            if (!read.contains(sp) && kind.endsWith("Section")) {
                members.addAll(buildMembers(findall(sp, "Payload/Member"), kind.substring(0, kind.length() - 7), subparts, seen,
                        limits));
            }
        }
        return members;
    }

    private static List<Member> buildMembers(List<Element> containers, String section, List<Element> subparts,
            Set<Element> seen, Limits limits) throws S7CommPlusException {
        List<Member> out = new ArrayList<>();
        for (Element container : containers) {
            for (Element m : children(container, "Member")) {
                if (m.hasAttribute("RID")) {
                    out.add(buildMember(m, section, subparts, seen, limits));
                }
            }
        }
        return out;
    }

    private static Member buildMember(Element m, String section, List<Element> subparts, Set<Element> seen, Limits limits)
            throws S7CommPlusException {
        limits.takeMember();
        Element target = subpart(m, subparts, seen);
        String ridText = get(m, "RID", "0");
        String referenced = null;
        if (target != null && get(target, "Kind", "").isEmpty()) {
            referenced = get(target, "Block", "");
            if (referenced.isEmpty()) {
                referenced = null;
            }
        }
        return new Member(get(m, "Name", ""), memberType(m, target), pyInt(get(m, "LID", "0"), 10),
                pyInt(get(m, "StdO", "0"), 10), pyInt(ridText.isEmpty() ? "0" : ridText, 16), section,
                memberFields(target, section, subparts, seen, limits), pyInt(get(m, "ID", "0"), 10), referenced);
    }

    private static Element subpart(Element m, List<Element> subparts, Set<Element> seen) throws S7CommPlusException {
        long index = pyInt(get(m, "SubPartIndex", "-1"), 10);
        if (index < 0 || index >= subparts.size() || seen.contains(subparts.get((int) index))) {
            return null;
        }
        return subparts.get((int) index);
    }

    private static List<Member> memberFields(Element target, String section, List<Element> subparts, Set<Element> seen,
            Limits limits) throws S7CommPlusException {
        if (target == null) {
            return List.of();
        }
        limits.checkDepth(seen);
        String kind = get(target, "Kind", "");
        Set<Element> deeper = Collections.newSetFromMap(new IdentityHashMap<>());
        deeper.addAll(seen);
        deeper.add(target);
        if (kind.endsWith("Source")) {
            return parseSourcePart(target, section, deeper, limits);
        }
        if (kind.equals("Structure")) {
            return buildMembers(findall(target, "Payload/Member"), section, subparts, deeper, limits);
        }
        return List.of();
    }

    // --- Id paths ------------------------------------------------------------------------------

    /** Finds a member by id in a list, indexing each list once (the first member with an id wins). */
    static final class IdIndex {
        private final Map<List<Member>, Map<Long, Member>> indexes = new IdentityHashMap<>();

        Member find(List<Member> members, long id) {
            Map<Long, Member> index = indexes.computeIfAbsent(members, list -> {
                Map<Long, Member> built = new HashMap<>();
                for (Member member : list) {
                    built.putIfAbsent(member.id(), member);
                }
                return built;
            });
            return index.get(id);
        }
    }

    /**
     * The dotted member name a {@code LineComm} id path such as {@code "60:51[2]"} refers to, or
     * null when a segment is malformed or names no member (s7commplus {@code resolve_id_path}). A
     * member whose type the interface did not embed continues in {@code types}, by its referenced
     * type or element type.
     */
    public static String resolveIdPath(List<Member> members, String idPath, Map<String, List<Member>> types) {
        return resolveIdPath(members, idPath, types, new IdIndex());
    }

    static String resolveIdPath(List<Member> members, String idPath, Map<String, List<Member>> types, IdIndex index) {
        List<String> names = new ArrayList<>();
        List<Member> current = members;
        for (String segment : idPath.split(":", -1)) {
            Matcher matched = ID_PATH_SEGMENT.matcher(segment);
            if (!matched.matches()) {
                return null;
            }
            long memberId = Long.parseLong(matched.group(1));
            Member entry = memberId != 0 ? index.find(current, memberId) : null; // 0 names no member
            if (entry == null) {
                return null;
            }
            Matcher prefix = ARRAY_PREFIX.matcher(entry.dataType());
            boolean isArray = prefix.lookingAt();
            int dimensions = isArray ? count(prefix.group(), ',') + 1 : 0;
            String elementIndex = matched.group(2) != null ? matched.group(2) : "";
            if (!elementIndex.isEmpty() && count(elementIndex, ',') + 1 != dimensions) {
                return null;
            }
            names.add(entry.name() + elementIndex);
            String rest = entry.dataType().substring(isArray ? prefix.end() : 0);
            if (!entry.fields().isEmpty() || rest.equals("Struct")) {
                current = entry.fields();
            } else {
                String type = entry.referencedType() != null && !entry.referencedType().isEmpty() ? entry.referencedType()
                        : entry.elementType();
                current = types == null ? List.of() : types.getOrDefault(type, List.of());
            }
        }
        return String.join(".", names);
    }

    private static int count(String text, char c) {
        int n = 0;
        for (int i = 0; i < text.length(); i++) {
            n += text.charAt(i) == c ? 1 : 0;
        }
        return n;
    }
}
