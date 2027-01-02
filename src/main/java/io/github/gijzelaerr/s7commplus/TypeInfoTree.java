package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The type information of an EXPLORE of the OMS type-info container, and the tag list browse
 * builds from it: a port of s7commplus {@code typeinfo.py} (PObject stream, POffsetInfoType,
 * the symbol tree and its flattening), kept to the same tolerances so that both list the same
 * tags. Unlike {@link TypeInfo}, the corpus codec, the vartype and varname lists here read
 * elements until each block is consumed, as s7commplus does.
 */
public final class TypeInfoTree {
    private TypeInfoTree() {}

    static final int START_OF_OBJECT = 0xa1;
    static final int TERMINATING_OBJECT = 0xa2;
    static final int ATTRIBUTE = 0xa3;
    static final int VARTYPE_LIST = 0xab;
    static final int VARNAME_LIST = 0xac;
    /** The class id of the container object holding the per-type objects. */
    static final long CLASS_OMS_TYPE_INFO_CONTAINER = 534;
    /** The attribute with a struct's byte size (TI_TComSize), a big-endian u32. */
    static final long TI_TCOM_SIZE = 1502;
    /** Nesting deeper than this is refused (Python stops at its recursion limit). */
    private static final int MAX_DEPTH = 256;

    /** A native process area: its tag-name prefix, access RID and synthetic type-info id. */
    public record ProcessArea(String name, long accessRid, long typeInfoRid) {}

    public static final List<ProcessArea> PROCESS_AREAS = List.of(
            new ProcessArea("IArea", Protocol.Ids.NATIVE_THE_I_AREA_RID, 0x90010000L),
            new ProcessArea("QArea", Protocol.Ids.NATIVE_THE_Q_AREA_RID, 0x90020000L),
            new ProcessArea("MArea", Protocol.Ids.NATIVE_THE_M_AREA_RID, 0x90030000L),
            new ProcessArea("S7Timers", Protocol.Ids.NATIVE_THE_S7_TIMERS_RID, 0x90050000L),
            new ProcessArea("S7Counters", Protocol.Ids.NATIVE_THE_S7_COUNTERS_RID, 0x90060000L));

    /** A bounds-checked cursor; little-endian unless the method says otherwise. */
    private static final class Cursor {
        final byte[] data;
        int offset;

        Cursor(byte[] data, int offset) {
            this.data = data;
            this.offset = offset;
        }

        private void need(int n) throws DecodeException {
            if (offset < 0 || n > data.length - offset) {
                throw DecodeException.invalid("type information truncated at offset " + offset);
            }
        }

        int u8() throws DecodeException {
            need(1);
            return data[offset++] & 0xff;
        }

        int u16be() throws DecodeException {
            need(2);
            int v = (data[offset] & 0xff) << 8 | (data[offset + 1] & 0xff);
            offset += 2;
            return v;
        }

        long u32be() throws DecodeException {
            need(4);
            long v = (data[offset] & 0xffL) << 24 | (data[offset + 1] & 0xffL) << 16 | (data[offset + 2] & 0xffL) << 8
                    | (data[offset + 3] & 0xffL);
            offset += 4;
            return v;
        }

        int u16() throws DecodeException {
            need(2);
            int v = (data[offset] & 0xff) | (data[offset + 1] & 0xff) << 8;
            offset += 2;
            return v;
        }

        long u32() throws DecodeException {
            need(4);
            long v = (data[offset] & 0xffL) | (data[offset + 1] & 0xffL) << 8 | (data[offset + 2] & 0xffL) << 16
                    | (data[offset + 3] & 0xffL) << 24;
            offset += 4;
            return v;
        }

        long i32() throws DecodeException {
            return (int) u32();
        }

        void skip(int n) throws DecodeException {
            need(n);
            offset += n;
        }

        long vlq() throws DecodeException {
            need(1);
            Vlq.Decoded d = Vlq.decodeUInt32(data, offset);
            offset += d.consumed();
            return d.value();
        }
    }

    /** The address and dimension information of a vartype element (POffsetInfoType). */
    public static final class OffsetInfo {
        public int code;
        public long optAddr;
        public long nonoptAddr;
        public int unspecified1;
        public int unspecified2;
        public long arrayLowerBound;
        public long arrayElementCount;
        public long[] mdimLowerBounds = new long[6];
        public long[] mdimElementCount = new long[6];
        public long nonoptStructSize;
        public long optStructSize;
        public long relationId;
        public boolean oneDim;
        public boolean multiDim;
        public boolean hasRelation;
    }

    private static void readMdim(Cursor in, OffsetInfo oi) throws DecodeException {
        for (int i = 0; i < 6; i++) {
            oi.mdimLowerBounds[i] = in.i32();
        }
        for (int i = 0; i < 6; i++) {
            oi.mdimElementCount[i] = in.u32();
        }
    }

    private static void readArrayHead(Cursor in, OffsetInfo oi) throws DecodeException {
        oi.unspecified1 = in.u16();
        oi.unspecified2 = in.u16();
        oi.optAddr = in.u32();
        oi.nonoptAddr = in.u32();
        oi.arrayLowerBound = in.i32();
        oi.arrayElementCount = in.u32();
    }

    static OffsetInfo parseOffsetInfo(Cursor in, int type) throws DecodeException {
        OffsetInfo oi = new OffsetInfo();
        oi.code = type;
        switch (type) {
            case 1: case 8: {
                int a = in.u16();
                int b = in.u16();
                if (type == 8) {
                    oi.optAddr = a;
                    oi.nonoptAddr = b;
                } else {
                    oi.nonoptAddr = a;
                    oi.optAddr = b;
                }
                return oi;
            }
            case 2: case 9: {
                int a = in.u16();
                int b = in.u16();
                oi.optAddr = in.u32();
                oi.nonoptAddr = in.u32();
                // The struct-member form (2) sends the declared length second, like Std (1).
                oi.unspecified1 = type == 2 ? b : a;
                oi.unspecified2 = type == 2 ? a : b;
                return oi;
            }
            case 3: case 10:
                readArrayHead(in, oi);
                oi.oneDim = true;
                return oi;
            case 4: case 11:
                readArrayHead(in, oi);
                readMdim(in, oi);
                oi.multiDim = true;
                return oi;
            case 5: case 12:
                oi.unspecified1 = in.u16();
                oi.unspecified2 = in.u16();
                oi.optAddr = in.u32();
                oi.nonoptAddr = in.u32();
                oi.relationId = in.u32();
                in.skip(16);
                oi.hasRelation = true;
                return oi;
            case 6: case 13:
                readArrayHead(in, oi);
                oi.nonoptStructSize = in.u32();
                oi.optStructSize = in.u32();
                oi.relationId = in.u32();
                in.skip(16);
                oi.hasRelation = true;
                oi.oneDim = true;
                return oi;
            case 7: case 14:
                readArrayHead(in, oi);
                readMdim(in, oi);
                oi.nonoptStructSize = in.u32();
                oi.optStructSize = in.u32();
                oi.relationId = in.u32();
                in.skip(16);
                oi.hasRelation = true;
                oi.multiDim = true;
                return oi;
            case 15:
                oi.unspecified1 = in.u16();
                oi.unspecified2 = in.u16();
                oi.optAddr = in.u32();
                oi.nonoptAddr = in.u32();
                oi.relationId = in.u32();
                in.skip(24);
                oi.hasRelation = true;
                return oi;
            case 0: {
                oi.unspecified1 = in.u16();
                oi.unspecified2 = in.u16();
                oi.optAddr = in.u32();
                oi.nonoptAddr = in.u32();
                oi.relationId = in.u32();
                in.skip(16);
                in.skip(8);
                oi.arrayElementCount = in.u32();
                in.skip(12);
                readMdim(in, oi);
                oi.hasRelation = true;
                return oi;
            }
            default:
                throw DecodeException.invalid("unsupported offset info type " + type);
        }
    }

    /** One member of a type: its LID, CRC, software datatype, flags and offset information. */
    public static final class VartypeElement {
        public long lid;
        public long symbolCrc;
        public int softdatatype;
        public int attributeFlags;
        public int bitOffsetFlags;
        public OffsetInfo offsetInfo;

        int offsetInfoType() {
            return (attributeFlags >>> 12) & 0x0f;
        }

        int attributeBitOffset() {
            return attributeFlags & 0x07;
        }

        int nonoptBitOffset() {
            return (bitOffsetFlags & 0x70) >>> 4;
        }

        int optBitOffset() {
            return bitOffsetFlags & 0x07;
        }

        boolean classic() {
            return (bitOffsetFlags & 0x08) != 0;
        }
    }

    private static VartypeElement parseVartypeElement(Cursor in) throws DecodeException {
        VartypeElement el = new VartypeElement();
        el.lid = in.u32();
        el.symbolCrc = in.u32();
        el.softdatatype = in.u8();
        el.attributeFlags = in.u16be();
        el.bitOffsetFlags = in.u8();
        el.offsetInfo = parseOffsetInfo(in, el.offsetInfoType());
        return el;
    }

    private static List<VartypeElement> parseVartypeList(Cursor in) throws DecodeException {
        List<VartypeElement> elements = new ArrayList<>();
        boolean first = true;
        while (true) {
            int length = in.u16be();
            if (length == 0) {
                return elements;
            }
            int end = in.offset + length;
            if (first) {
                in.skip(4); // FirstId
                first = false;
            }
            while (in.offset < end) {
                elements.add(parseVartypeElement(in));
            }
        }
    }

    /** The members of a type from its vartype and varname lists, each from its first block on. */
    static PObject type(long relationId, byte[] vartypes, byte[] varnames) throws DecodeException {
        PObject type = new PObject();
        type.relationId = relationId;
        type.vartypes = parseVartypeList(new Cursor(vartypes, 0));
        type.varnames = parseVarnameList(new Cursor(varnames, 0));
        return type;
    }

    private static List<String> parseVarnameList(Cursor in) throws DecodeException {
        List<String> names = new ArrayList<>();
        while (true) {
            int length = in.u16be();
            if (length == 0) {
                return names;
            }
            int end = in.offset + length;
            while (in.offset < end) {
                int n = in.u8();
                int start = in.offset;
                in.skip(n);
                names.add(new String(in.data, start, n, StandardCharsets.UTF_8));
                in.skip(1);
            }
        }
    }

    /** A node of the object tree: one type, container or nested object. */
    public static final class PObject {
        public long relationId;
        public long classId;
        public final Map<Long, byte[]> attributes = new HashMap<>();
        public List<VartypeElement> vartypes = new ArrayList<>();
        public List<String> varnames = new ArrayList<>();
        public final List<PObject> objects = new ArrayList<>();
    }

    private static PObject parseObject(Cursor in, int depth) throws DecodeException {
        if (depth > MAX_DEPTH) {
            throw DecodeException.invalid("type information nested too deeply");
        }
        if (in.u8() != START_OF_OBJECT) {
            throw DecodeException.invalid("expected an object start at offset " + (in.offset - 1));
        }
        PObject obj = new PObject();
        obj.relationId = in.u32be();
        obj.classId = in.vlq();
        in.vlq(); // class flags
        in.vlq(); // attribute id
        while (in.offset < in.data.length) {
            int tag = in.data[in.offset] & 0xff;
            if (tag == TERMINATING_OBJECT) {
                in.offset++;
                break;
            }
            if (tag == ATTRIBUTE) {
                in.offset++;
                long id = in.vlq();
                RawValues.Decoded value = RawValues.decode(in.data, in.offset);
                in.offset += value.consumed();
                obj.attributes.put(id, value.bytes());
            } else if (tag == VARTYPE_LIST) {
                in.offset++;
                obj.vartypes = parseVartypeList(in);
            } else if (tag == VARNAME_LIST) {
                in.offset++;
                obj.varnames = parseVarnameList(in);
            } else if (tag == START_OF_OBJECT) {
                obj.objects.add(parseObject(in, depth + 1));
            } else {
                in.offset++; // unknown tag, skipped as s7commplus does
            }
        }
        return obj;
    }

    /** The objects starting at {@code offset}, one after another (s7commplus {@code typeinfo.parse_object_list}). */
    static List<PObject> parseObjects(byte[] data, int offset) throws DecodeException {
        return parseObjectList(new Cursor(data, offset));
    }

    /**
     * One attribute of the object {@code relationId} in an EXPLORE reply, or null when the PLC
     * reported an error, the object or attribute is absent, or the reply does not parse (as
     * s7commplus {@code find_object_attribute}: the first 8 object starts are tried).
     */
    static byte[] findObjectAttribute(byte[] reply, long relationId, long attributeId) {
        int offset;
        try {
            Vlq.Decoded returnValue = Vlq.decodeUInt32(reply, 0);
            if (returnValue.value() != 0) {
                return null;
            }
            offset = returnValue.consumed();
        } catch (DecodeException | RuntimeException e) {
            return null;
        }
        for (int candidate = 0; candidate < 8; candidate++) {
            while (offset < reply.length && (reply[offset] & 0xff) != Protocol.Element.START_OF_OBJECT) {
                offset++;
            }
            if (offset >= reply.length) {
                break;
            }
            java.util.Deque<PObject> pending = new java.util.ArrayDeque<>();
            try {
                pending.addAll(parseObjects(reply, offset));
            } catch (DecodeException | RuntimeException | StackOverflowError e) {
                pending.clear();
            }
            while (!pending.isEmpty()) {
                PObject obj = pending.removeLast();
                if (obj.relationId == relationId && obj.attributes.containsKey(attributeId)) {
                    return obj.attributes.get(attributeId);
                }
                pending.addAll(obj.objects);
            }
            offset++;
        }
        return null;
    }

    /** Where the object starting at {@code offset} ends (s7commplus {@code typeinfo.parse_object}). */
    static int skipObject(byte[] data, int offset) throws DecodeException {
        Cursor in = new Cursor(data, offset);
        parseObject(in, 0);
        return in.offset;
    }

    private static List<PObject> parseObjectList(Cursor in) throws DecodeException {
        List<PObject> objects = new ArrayList<>();
        while (in.offset < in.data.length && (in.data[in.offset] & 0xff) == START_OF_OBJECT) {
            objects.add(parseObject(in, 0));
        }
        return objects;
    }

    private static PObject findContainer(List<PObject> objects, long classId) {
        for (PObject obj : objects) {
            if (obj.classId == classId) {
                return obj;
            }
            PObject found = findContainer(obj.objects, classId);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    /**
     * The per-type objects of an EXPLORE reply of the type-info container: the children of the
     * container object, or an empty list without one.
     */
    public static List<PObject> extractTypeInfoObjects(byte[] reply) throws S7CommPlusException {
        try {
            Cursor in = new Cursor(reply, 0);
            in.vlq(); // return value
            while (in.offset < reply.length && (reply[in.offset] & 0xff) != START_OF_OBJECT) {
                in.offset++;
            }
            if (in.offset >= reply.length) {
                return List.of();
            }
            PObject container = findContainer(parseObjectList(in), CLASS_OMS_TYPE_INFO_CONTAINER);
            return container == null ? List.of() : container.objects;
        } catch (DecodeException e) {
            throw new S7CommPlusException("Type-info response is truncated or malformed: " + e.getMessage(), e);
        }
    }

    enum NodeType { UNDEFINED, ROOT, ARRAY, STRUCT_ARRAY }

    /** A node of the symbol tree. */
    static final class Node {
        NodeType type = NodeType.UNDEFINED;
        String name = "";
        long accessId;
        int softdatatype;
        long relationId;
        VartypeElement vte;
        long arrayOffsetOpt;
        long arrayOffsetNonopt;
        long arrayBitOffsetNonopt;
        final List<Node> children = new ArrayList<>();

        static Node root(String name, long accessId, long relationId) {
            Node node = new Node();
            node.type = NodeType.ROOT;
            node.name = name;
            node.accessId = accessId;
            node.relationId = relationId;
            return node;
        }
    }

    private static long tcomSize(PObject obj) {
        if (obj == null) {
            return 0;
        }
        byte[] raw = obj.attributes.get(TI_TCOM_SIZE);
        if (raw == null || raw.length == 0) {
            return 0;
        }
        long value = 0;
        for (int i = 0; i < Math.min(raw.length, 4); i++) {
            value = value << 8 | (raw[i] & 0xff);
        }
        return value;
    }

    private static PObject findType(List<PObject> objects, long relationId) {
        for (PObject obj : objects) {
            if (obj.relationId == relationId) {
                return obj;
            }
        }
        return null;
    }

    /** Expands each root node against its type object, in place. */
    static void buildTree(List<Node> roots, List<PObject> types) throws S7CommPlusException {
        for (Node node : roots) {
            if (node.type != NodeType.ROOT) {
                continue;
            }
            PObject obj = findType(types, node.relationId);
            if (obj != null) {
                addSubnodes(node, obj, types, 0);
            }
        }
    }

    private static long[] nonoptElementOffset(VartypeElement vte, long accessId, long elementOffset) {
        if (vte.softdatatype == Softdatatype.BOOL) {
            return new long[] {Math.floorDiv(accessId, 8), Math.floorMod(accessId, 8)};
        }
        return new long[] {elementOffset, 0};
    }

    private static void addSubnodes(Node node, PObject obj, List<PObject> types, int depth) throws S7CommPlusException {
        if (depth > MAX_DEPTH) {
            throw new S7CommPlusException("Type information nests types too deeply (a cycle?)");
        }
        for (int i = 0; i < obj.vartypes.size(); i++) {
            VartypeElement vte = obj.vartypes.get(i);
            Node sub = new Node();
            sub.name = i < obj.varnames.size() ? obj.varnames.get(i) : "";
            sub.accessId = vte.lid;
            sub.softdatatype = vte.softdatatype;
            sub.vte = vte;
            node.children.add(sub);
            OffsetInfo oi = vte.offsetInfo;
            if (oi.oneDim) {
                for (long elem = 0; elem < oi.arrayElementCount; elem++) {
                    String label = "[" + (elem + oi.arrayLowerBound) + "]";
                    Node arr = new Node();
                    arr.name = label;
                    arr.accessId = elem;
                    arr.softdatatype = vte.softdatatype;
                    arr.vte = vte;
                    if (oi.hasRelation) {
                        PObject structType = findType(types, oi.relationId);
                        arr.type = NodeType.STRUCT_ARRAY;
                        arr.relationId = oi.relationId;
                        arr.arrayOffsetOpt = elem * oi.optStructSize;
                        arr.arrayOffsetNonopt = elem * tcomSize(structType);
                        sub.children.add(arr);
                        if (structType != null) {
                            addSubnodes(arr, structType, types, depth + 1);
                        }
                    } else {
                        long stride = Softdatatype.size(vte.softdatatype, oi.unspecified1);
                        long[] nonopt = nonoptElementOffset(vte, elem, elem * stride);
                        arr.type = NodeType.ARRAY;
                        arr.arrayOffsetOpt = elem * stride;
                        arr.arrayOffsetNonopt = nonopt[0];
                        arr.arrayBitOffsetNonopt = nonopt[1];
                        sub.children.add(arr);
                    }
                }
            } else if (oi.multiDim) {
                addMdimSubnodes(sub, vte, oi, types, depth);
            } else if (oi.hasRelation) {
                PObject structType = findType(types, oi.relationId);
                if (structType != null) {
                    addSubnodes(sub, structType, types, depth + 1);
                }
            }
        }
    }

    private static void addMdimSubnodes(Node sub, VartypeElement vte, OffsetInfo oi, List<PObject> types, int depth)
            throws S7CommPlusException {
        long[] counts = oi.mdimElementCount;
        long[] lowers = oi.mdimLowerBounds;
        int dimensions = 0;
        for (long c : counts) {
            if (c > 0) {
                dimensions++;
            }
        }
        PObject structType = oi.hasRelation ? findType(types, oi.relationId) : null;
        long stride = oi.hasRelation ? tcomSize(structType) : Softdatatype.size(vte.softdatatype, oi.unspecified1);
        long[] xx = new long[6];
        long arrId = 0;
        for (long n = 1; n <= oi.arrayElementCount; n++) {
            StringBuilder label = new StringBuilder("[");
            for (int j = dimensions - 1; j >= 0; j--) {
                label.append(xx[j] + lowers[j]);
                if (j > 0) {
                    label.append(',');
                }
            }
            label.append(']');
            long elementOffset = (n - 1) * stride;
            Node arr = new Node();
            arr.name = label.toString();
            arr.accessId = arrId;
            arr.softdatatype = vte.softdatatype;
            arr.vte = vte;
            if (oi.hasRelation) {
                arr.type = NodeType.STRUCT_ARRAY;
                arr.relationId = oi.relationId;
                arr.arrayOffsetOpt = (n - 1) * oi.optStructSize;
                arr.arrayOffsetNonopt = elementOffset;
                sub.children.add(arr);
                if (structType != null) {
                    addSubnodes(arr, structType, types, depth + 1);
                }
            } else {
                long[] nonopt = nonoptElementOffset(vte, arrId, elementOffset);
                arr.type = NodeType.ARRAY;
                arr.arrayOffsetOpt = elementOffset;
                arr.arrayOffsetNonopt = nonopt[0];
                arr.arrayBitOffsetNonopt = nonopt[1];
                sub.children.add(arr);
            }
            xx[0]++;
            if ((vte.softdatatype == Softdatatype.BOOL || vte.softdatatype == Softdatatype.BBOOL) && xx[0] >= counts[0]
                    && counts[0] % 8 != 0) {
                arrId += 8 - (xx[0] % 8); // rows of bits pad up to a byte
            }
            for (int dim = 0; dim < 5; dim++) {
                if (xx[dim] >= counts[dim]) {
                    xx[dim] = 0;
                    xx[dim + 1]++;
                }
            }
            arrId++;
        }
    }

    private static List<Tag.Dimension> arrayDimensions(VartypeElement vte) {
        List<Tag.Dimension> dims = new ArrayList<>();
        if (vte == null) {
            return dims;
        }
        OffsetInfo oi = vte.offsetInfo;
        if (oi.multiDim) {
            for (int i = 0; i < 6; i++) {
                if (oi.mdimElementCount[i] > 0) {
                    dims.add(new Tag.Dimension(oi.mdimLowerBounds[i], oi.mdimElementCount[i]));
                }
            }
        } else if (oi.oneDim) {
            dims.add(new Tag.Dimension(oi.arrayLowerBound, oi.arrayElementCount));
        }
        return dims;
    }

    /** Walks each populated root and lists its readable tags. */
    static List<Tag> flatten(List<Node> roots) {
        List<Tag> result = new ArrayList<>();
        for (Node root : roots) {
            if (!root.children.isEmpty()) {
                walk(root, "", "", 0, 0, List.of(), result);
            }
        }
        return result;
    }

    private record Frame(Node node, String names, String accessIds, long opt, long nonopt, List<Tag.Dimension> dims,
            VartypeElement declared) {}

    private static void walk(Node start, String names0, String ids0, long opt0, long nonopt0, List<Tag.Dimension> dims0,
            List<Tag> result) {
        // Iterative depth-first walk in child order, so a deep tree cannot overflow the stack.
        Deque<Frame> stack = new ArrayDeque<>();
        stack.push(new Frame(start, names0, ids0, opt0, nonopt0, dims0, null));
        while (!stack.isEmpty()) {
            Frame f = stack.pop();
            Node node = f.node();
            String names;
            String ids;
            String hex = Long.toHexString(node.accessId).toUpperCase(java.util.Locale.ROOT);
            switch (node.type) {
                case ROOT:
                    names = f.names() + node.name;
                    ids = f.accessIds() + hex;
                    break;
                case ARRAY:
                    names = f.names() + node.name;
                    ids = f.accessIds() + "." + hex;
                    break;
                case STRUCT_ARRAY:
                    names = f.names() + node.name;
                    ids = f.accessIds() + "." + hex + ".1";
                    break;
                default:
                    names = f.names() + "." + node.name;
                    ids = f.accessIds() + "." + hex;
            }
            List<Tag.Dimension> dims = f.dims();
            if (node.type == NodeType.ARRAY || node.type == NodeType.STRUCT_ARRAY) {
                dims = new ArrayList<>(dims);
                dims.addAll(arrayDimensions(node.vte));
            }
            VartypeElement declared = f.declared() != null ? f.declared() : node.vte; // the block's own member
            long opt = f.opt();
            long nonopt = f.nonopt();
            if (!node.children.isEmpty()) {
                if (node.type == NodeType.ARRAY) {
                    opt = node.vte.offsetInfo.optAddr;
                    nonopt = node.vte.offsetInfo.nonoptAddr;
                } else if (node.type == NodeType.STRUCT_ARRAY) {
                    opt += node.arrayOffsetOpt;
                    nonopt += node.arrayOffsetNonopt;
                } else if (node.vte != null) {
                    opt += node.vte.offsetInfo.optAddr;
                    nonopt += node.vte.offsetInfo.nonoptAddr;
                }
                for (int i = node.children.size() - 1; i >= 0; i--) {
                    Node child = node.children.get(i);
                    long childOpt = opt;
                    long childNonopt = nonopt;
                    if (child.type == NodeType.ARRAY) {
                        childOpt += child.arrayOffsetOpt;
                        childNonopt += child.arrayOffsetNonopt;
                    }
                    stack.push(new Frame(child, names, ids, childOpt, childNonopt, dims, declared));
                }
                continue;
            }
            if (!Softdatatype.isLeaf(node.softdatatype)) {
                continue;
            }
            VartypeElement vte = node.vte;
            long optAddress;
            long nonoptAddress;
            if (node.type == NodeType.ARRAY) {
                optAddress = opt;
                nonoptAddress = nonopt;
            } else {
                optAddress = opt + vte.offsetInfo.optAddr;
                nonoptAddress = nonopt + vte.offsetInfo.nonoptAddr;
            }
            int optBit = 0;
            long nonoptBit = 0;
            if (node.softdatatype == Softdatatype.BOOL && vte != null) {
                // A top-level member (POffsetInfoType 8) keeps both bits in the BitoffsetinfoFlags (an
                // S7-1500, FW V2.9; s7commplus-python #310); a struct member keeps its bit in the AttributeFlags.
                boolean topLevel = vte.offsetInfoType() == 8;
                optBit = topLevel ? vte.optBitOffset() : vte.attributeBitOffset();
                nonoptBit = topLevel || vte.classic() ? vte.nonoptBitOffset() : vte.attributeBitOffset();
            } else if (node.softdatatype == Softdatatype.BBOOL && vte != null) {
                optBit = vte.optBitOffset();
            }
            if (node.type == NodeType.ARRAY && node.softdatatype == Softdatatype.BOOL) {
                nonoptBit = node.arrayBitOffsetNonopt;
            }
            result.add(new Tag(names, ids, node.softdatatype, optAddress, optBit, nonoptAddress, nonoptBit,
                    vte == null ? 0 : vte.symbolCrc, dims, vte == null ? 0 : vte.offsetInfo.unspecified1,
                    declared == null ? new Tag.DeclaredFlags(0, 0) : new Tag.DeclaredFlags(declared.attributeFlags, declared.bitOffsetFlags)));
        }
    }
}
