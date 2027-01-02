package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

import io.github.gijzelaerr.s7commplus.sessionkey.OracleHooks;

/**
 * The kinds of the s7commplus-lean conformance corpus whose CONSUMED is always 0, for
 * {@link DecodeOracle}. Each answers its RESULT, or null for {@code err}. Checks that only
 * s7commplus-lean makes (the strict EXPLORE form, for one) live here, not in the library.
 */
final class OracleKinds {
    private OracleKinds() {}

    static String hex(byte[] data) {
        return ByteWriter.hex(data);
    }

    static String strHex(String text) {
        return hex(text.getBytes(StandardCharsets.UTF_8));
    }

    static String hexOrDash(String text) {
        return text == null ? "-" : strHex(text);
    }

    static String opt(Object value) {
        return value == null ? "-" : value.toString();
    }

    static int u16(byte[] data, int at) {
        return (data[at] & 0xff) << 8 | (data[at + 1] & 0xff);
    }

    static long u32(byte[] data, int at) {
        return ((long) u16(data, at) << 16) | u16(data, at + 2);
    }

    static String answer(String kind, byte[] data) throws DecodeException, java.io.IOException {
        switch (kind) {
            case "sessioninfo":
                return sessionInfo(data);
            case "varreply": {
                PlcInfo.Variable v = PlcInfo.parseVariableReply(data, "Read");
                return v.datatype() + "/" + hex(v.value());
            }
            case "clock": {
                java.time.Instant t = PlcInfo.clockFromReply(data);
                return Long.toUnsignedString(t.getEpochSecond() * 1_000_000L + t.getNano() / 1000);
            }
            case "im0":
                return imRecord(0, data);
            case "im1":
                return imRecord(1, data);
            case "im2":
                return imRecord(2, data);
            case "im3":
                return imRecord(3, data);
            case "readreply":
                return readReply(data);
            case "writereply":
                return writeReply(data);
            case "createobj":
                return createObject(data);
            case "cpustate": {
                List<List<Item>> trees = strictExplore(data);
                if (trees == null || !hasObject(trees, Protocol.Ids.NATIVE_THE_CPU_EXEC_UNIT_RID)) {
                    return null;
                }
                return PlcInfo.parseCpuState(data);
            }
            case "inflate":
                return inflate(data);
            case "presets": {
                StringJoiner text = new StringJoiner(";");
                for (Blobs.Header h : Blobs.presetHeaders(data)) {
                    text.add(h.offset() + ":" + h.preset().kind().replace(' ', '_') + ":"
                            + String.format("%08x", h.preset().version()));
                }
                return text.length() == 0 ? "none" : text.toString();
            }
            case "gcm24": {
                if (data.length < 32) {
                    return null;
                }
                byte[][] sealed = OracleHooks.gcm24(slice(data, 0, 16), slice(data, 16, 32), slice(data, 32, data.length));
                return hex(sealed[0]) + "/" + hex(sealed[1]);
            }
            case "plcsimecho": {
                byte[] patched = Requests.patchPlcsimSessionVersion(data);
                return patched.length == 0 ? "-" : hex(patched);
            }
            case "plcsimblob": {
                if (data.length != 20 + 24 + 24 + 16 + 32 + 64) {
                    return null;
                }
                byte[][] blob = OracleHooks.plcsimBlob(slice(data, 0, 20), slice(data, 116, 180), slice(data, 20, 44),
                        slice(data, 44, 68), slice(data, 68, 84), slice(data, 84, 116));
                return blob == null ? null : hex(blob[0]) + "/" + hex(blob[1]);
            }
            case "plcsimlegit": {
                if (data.length < 156) {
                    return null;
                }
                String password = Legitimation.strictUtf8(slice(data, 156, data.length));
                if (password == null) {
                    return null;
                }
                byte[] blob = OracleHooks.plcsimLegitimation(slice(data, 0, 20), slice(data, 92, 156), slice(data, 20, 44),
                        password, slice(data, 44, 60), slice(data, 60, 92));
                return blob == null ? null : hex(blob);
            }
            case "programobjects":
                return programObjects(data);
            case "blockprops":
                return blockProperties(data);
            case "identes":
                return identEs(data);
            case "explorexml": {
                if (data.length < 2 || 2 + u16(data, 0) > data.length) {
                    return null;
                }
                int n = u16(data, 0);
                boolean[] refused = {false};
                String text = Blobs.findAndDecompressWith(slice(data, 2 + n, data.length),
                        n == 0 ? List.of() : List.of(slice(data, 2, 2 + n)), refused);
                if (refused[0]) {
                    return null;
                }
                return text == null ? "none" : "t" + strHex(text);
            }
            case "xml": {
                String text = Legitimation.strictUtf8(data);
                return text == null ? null : xml(text);
            }
            case "interface": {
                if (data.length < 3) {
                    return null;
                }
                String text = Legitimation.strictUtf8(slice(data, 3, data.length));
                return text == null ? null : interfaceText(BlockInterface.fromXml(text, u16(data, 0), data[2] & 0xff));
            }
            case "tagxml": {
                String text = Legitimation.strictUtf8(data);
                return text == null ? null : interfaceText(BlockInterface.fromTagXml(List.of(text)));
            }
            case "idpath":
                return idPath(data);
            case "commentobjects":
                return commentObjects(data);
            case "linecomments": {
                if (data.length < 1 || 1 + (data[0] & 0xff) > data.length) {
                    return null;
                }
                int n = data[0] & 0xff;
                String key = Legitimation.strictUtf8(slice(data, 1, 1 + n));
                String text = Legitimation.strictUtf8(slice(data, 1 + n, data.length));
                if (key == null || text == null) {
                    return null;
                }
                Map<String, Map<String, String>> comments = new LinkedHashMap<>();
                Comments.addLineComments(Blobs.parseXml(text).getDocumentElement(), key, comments);
                StringJoiner out = new StringJoiner(";");
                for (Map.Entry<String, Map<String, String>> comment : comments.entrySet()) {
                    StringJoiner texts = new StringJoiner(",");
                    for (Map.Entry<String, String> t : comment.getValue().entrySet()) {
                        texts.add(strHex(t.getKey()) + ":" + strHex(t.getValue()));
                    }
                    out.add(strHex(comment.getKey()) + "=" + texts);
                }
                return out.length() == 0 ? "none" : out.toString();
            }
            case "resolve":
                return resolve(data);
            case "incoming":
                return incoming(data);
            case "reassemble":
                return reassemble(data);
            default:
                return OracleProgram.answer(kind, data);
        }
    }

    /**
     * Whether a SystemEvent may be passed over as s7commplus-lean {@code systemEventSkippable}
     * models it: one of 16 to 19 bytes, or one with no Struct after its 16 fixed bytes. The client
     * also passes over a Struct with a non-negative return value, as s7commplus does.
     */
    static boolean systemEventSkippable(byte[] payload) {
        return payload.length >= 16 && (payload.length < 20 || u32(payload, 16) != DataType.STRUCT);
    }

    static String incoming(byte[] data) throws S7CommPlusException {
        if (data.length < 2) {
            return null;
        }
        int expected = u16(data, 0);
        byte[] frame = slice(data, 2, data.length);
        if (frame.length < 4 || (frame[0] & 0xff) != Protocol.PROTOCOL_ID) {
            return null;
        }
        int length = u16(frame, 2);
        byte[] body = slice(frame, 4, Math.min(frame.length, 4 + length));
        if ((frame[1] & 0xff) == Protocol.SYSTEM_EVENT) {
            return systemEventSkippable(body) ? "skip" : null;
        }
        byte[] message = Connection.applicationData(new FrameReader.Message(frame[1] & 0xff, body));
        switch (Connection.sortIncoming(message, expected)) {
            case STALE:
                return "stale";
            case NOTIFICATION:
                return "note:" + hex(message);
            default:
                return "reply";
        }
    }

    /** A whole received message through {@link FrameReader}: its version and its data. */
    static String reassemble(byte[] data) throws java.io.IOException {
        // s7commplus-lean refuses a SystemEvent with a Struct; the client checks its return value.
        int at = 0;
        while (at + 4 <= data.length) {
            int length = u16(data, at + 2);
            if ((data[at + 1] & 0xff) == Protocol.SYSTEM_EVENT && length > 0) {
                if (at + 4 + length > data.length || !systemEventSkippable(slice(data, at + 4, at + 4 + length))) {
                    return null;
                }
            }
            at += 4 + length;
        }
        boolean[] given = {false};
        Link link = new Link() {
            @Override
            public void send(byte[] bytes) {}

            @Override
            public byte[] receive() throws java.io.IOException {
                if (given[0]) {
                    throw new java.io.EOFException();
                }
                given[0] = true;
                return data;
            }

            @Override
            public void setTimeout(int millis) {}

            @Override
            public boolean waitReadable(int millis) {
                return true;
            }

            @Override
            public boolean fill() {
                return true;
            }

            @Override
            public boolean connected() {
                return true;
            }

            @Override
            public void close() {}
        };
        FrameReader reader = new FrameReader(link);
        FrameReader.Message message = reader.read(null);
        if (!reader.drained()) {
            return null;
        }
        return message.version() + ":" + hex(message.data());
    }

    /**
     * A subscription's reference list attribute value as s7commplus-lean
     * {@code Subscription.decodeReferenceList} reads it back, with what it took:
     * {@code ok COUNTER|REF/AREA/LIDS,... CONSUMED}, or {@code err}.
     */
    static String referenceList(byte[] data) {
        try {
            ByteReader in = new ByteReader(data);
            if (in.u8() != 0x20 || in.u8() != DataType.UDINT) {
                return "err";
            }
            long count = in.vlqU32();
            List<Long> values = new ArrayList<>();
            for (long i = 0; i < count; i++) {
                values.add(in.vlqU32());
            }
            if (!in.atEnd() || values.size() < 3 || values.get(1) != 0) {
                return "err";
            }
            long header = values.get(0);
            if ((header & 0xffff) != 0 || header >>> 24 != 0x80) {
                return "err";
            }
            int at = 3;
            StringJoiner items = new StringJoiner(",");
            for (long i = 0; i < values.get(2); i++) {
                if (at + 6 > values.size() || values.get(at + 2) != 0) {
                    return "err";
                }
                long itemHeader = values.get(at);
                int ids = (int) (itemHeader & 0xffff);
                int tail = values.size() - (at + 6);
                if (itemHeader >>> 16 != 0x8004 || ids < 2 || ids - 1 > tail) {
                    return "err";
                }
                StringJoiner lids = new StringJoiner(".");
                for (int j = 0; j < ids - 1; j++) {
                    lids.add(values.get(at + 6 + j).toString());
                }
                items.add(values.get(at + 1) + "/" + values.get(at + 3) + "/" + lids);
                at += 6 + ids - 1;
            }
            if (at != values.size()) {
                return "err";
            }
            return "ok " + ((header >>> 16) & 0xff) + "|" + items + " " + in.offset();
        } catch (DecodeException e) {
            return "err";
        }
    }

    static String programObjects(byte[] data) throws DecodeException, S7CommPlusException {
        ByteReader in = new ByteReader(data);
        in.vlqU64();
        List<List<Item>> trees = trees(in);
        if (!allZero(data, in.offset())) {
            return null;
        }
        // s7commplus steps over relations and tag lists byte by byte: those are refused.
        for (List<Item> tree : trees) {
            for (Item item : tree) {
                if (item instanceof Item.Relation || item instanceof Item.Vartypes || item instanceof Item.Varnames) {
                    return null;
                }
            }
        }
        StringJoiner text = new StringJoiner(";");
        for (Client.ProgramObject o : Replies.programObjects(data)) {
            text.add(o.rid() + ":" + o.classId() + ":" + strHex(o.name()) + ":" + opt(o.languageCode()) + ":"
                    + (o.knowhowProtected() ? 1 : 0) + ":" + (o.unlinked() ? 1 : 0) + ":" + opt(o.blockNumber()));
        }
        return text.length() == 0 ? "none" : text.toString();
    }

    static String texts(List<Map.Entry<Long, byte[]>> texts) {
        StringJoiner text = new StringJoiner(",");
        for (Map.Entry<Long, byte[]> entry : texts) {
            text.add(entry.getKey() + "=" + hex(entry.getValue()));
        }
        return text.toString();
    }

    static String blockProperties(byte[] data) throws S7CommPlusException {
        if (data.length < 4) {
            return null;
        }
        long rid = u32(data, 0);
        byte[] reply = slice(data, 4, data.length);
        if (strictExplore(reply) == null) {
            return null;
        }
        BlockProperties p = BlockProperties.parse(reply, rid);
        String type = p.blockType();
        return String.join("/", opt(type), p.name() == null ? "-" : strHex(p.name()), opt(p.number()), opt(p.language()),
                opt(p.loadMemory()), opt(p.workMemory()), opt(p.blockModifiedNs()), opt(p.interfaceModifiedNs()),
                opt(p.dataModifiedNs()), opt(p.lastLoadedNs()),
                texts(BlockProperties.rawTexts(reply, rid, BlockProperties.AS_OBJECT_ES_TITLE)),
                texts(BlockProperties.rawTexts(reply, rid, BlockProperties.AS_OBJECT_ES_COMMENT)), opt(p.typeInfoRid()),
                // a data block's kind comes from its IdentES document, which the reply lacks
                "DB".equals(type) ? "?" : "-");
    }

    static String identEs(byte[] data) {
        if (data.length < 9) {
            return null;
        }
        int flags = data[0] & 0xff;
        String text = Legitimation.strictUtf8(slice(data, 9, data.length));
        if (text == null) {
            return null;
        }
        org.w3c.dom.Document document = null;
        if (!text.isEmpty()) {
            try {
                document = Blobs.parseXml(text);
            } catch (S7CommPlusException e) {
                document = null;
            }
        }
        BlockProperties.IdentEs d = BlockProperties.identEs(document, (flags & 1) != 0 ? "DB" : "FB",
                (flags & 2) != 0 ? u32(data, 1) : null, (flags & 4) != 0 ? u32(data, 5) : null);
        return String.join("/", hexOrDash(d.author()), hexOrDash(d.family()), hexOrDash(d.userDefinedId()),
                hexOrDash(d.version()), hexOrDash(d.datablockType()), opt(d.dbKind()), hexOrDash(d.dbTypeName()),
                opt(d.dbTypeNumber()));
    }

    /** An element as ElementTree holds it. */
    static final class XmlElement {
        String tag;
        final List<String[]> attributes = new ArrayList<>();
        StringBuilder text;
        StringBuilder tail;
        final List<XmlElement> children = new ArrayList<>();
    }

    private static String qualified(String uri, String local) {
        return uri == null || uri.isEmpty() ? local : "{" + uri + "}" + local;
    }

    /**
     * A document as ElementTree parses it, in the form s7commplus-lean's {@code xml} kind prints:
     * {@code (TAG,ATTR=VALUE...,TEXT,CHILD...,TAIL)}. The library parser ({@link Blobs#parseXml})
     * must accept it too; StAX gives the attributes in document order, which DOM does not keep.
     */
    static String xml(String text) {
        try {
            Blobs.parseXml(text);
        } catch (S7CommPlusException e) {
            return null;
        }
        javax.xml.stream.XMLInputFactory factory = javax.xml.stream.XMLInputFactory.newFactory();
        factory.setProperty(javax.xml.stream.XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(javax.xml.stream.XMLInputFactory.IS_NAMESPACE_AWARE, true);
        factory.setProperty(javax.xml.stream.XMLInputFactory.IS_COALESCING, true);
        try {
            javax.xml.stream.XMLStreamReader reader = factory.createXMLStreamReader(new java.io.StringReader(text));
            java.util.ArrayDeque<XmlElement> open = new java.util.ArrayDeque<>();
            XmlElement root = null;
            XmlElement last = null; // the element whose tail text goes to, when one closed last
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == javax.xml.stream.XMLStreamConstants.START_ELEMENT) {
                    XmlElement element = new XmlElement();
                    element.tag = qualified(reader.getNamespaceURI(), reader.getLocalName());
                    for (int i = 0; i < reader.getAttributeCount(); i++) {
                        element.attributes.add(new String[] {
                            qualified(reader.getAttributeNamespace(i), reader.getAttributeLocalName(i)), reader.getAttributeValue(i)});
                    }
                    if (open.isEmpty()) {
                        root = element;
                    } else {
                        open.peek().children.add(element);
                    }
                    open.push(element);
                    last = null;
                } else if (event == javax.xml.stream.XMLStreamConstants.END_ELEMENT) {
                    last = open.pop();
                } else if (event == javax.xml.stream.XMLStreamConstants.CHARACTERS
                        || event == javax.xml.stream.XMLStreamConstants.CDATA
                        || event == javax.xml.stream.XMLStreamConstants.SPACE) {
                    if (open.isEmpty()) {
                        continue;
                    }
                    if (last != null) {
                        if (last.tail == null) {
                            last.tail = new StringBuilder();
                        }
                        last.tail.append(reader.getText());
                    } else {
                        XmlElement parent = open.peek();
                        if (parent.text == null) {
                            parent.text = new StringBuilder();
                        }
                        parent.text.append(reader.getText());
                    }
                }
            }
            if (root == null) {
                return null;
            }
            StringBuilder out = new StringBuilder();
            render(root, out, false);
            return out.toString();
        } catch (javax.xml.stream.XMLStreamException e) {
            return null;
        }
    }

    private static String optionalText(StringBuilder text) {
        return text == null ? "-" : "t" + strHex(text.toString());
    }

    private static void render(XmlElement element, StringBuilder out, boolean tail) {
        out.append('(').append(strHex(element.tag));
        for (String[] attribute : element.attributes) {
            out.append(',').append(strHex(attribute[0])).append('=').append(strHex(attribute[1]));
        }
        out.append(',').append(optionalText(element.text));
        for (XmlElement child : element.children) {
            out.append(',');
            render(child, out, true);
        }
        out.append(',').append(tail ? optionalText(element.tail) : "-").append(')');
    }

    static void memberText(BlockInterface.Member m, StringBuilder out) {
        out.append('(').append(String.join(":", strHex(m.name()), strHex(m.dataType()), Long.toString(m.lid()),
                Long.toString(m.offset()), Long.toString(m.rid()), strHex(m.section()), Long.toString(m.id()),
                hexOrDash(m.referencedType())));
        for (BlockInterface.Member field : m.fields()) {
            out.append(',');
            memberText(field, out);
        }
        out.append(')');
    }

    static String interfaceText(BlockInterface i) {
        StringBuilder out = new StringBuilder("[");
        for (BlockInterface.Member m : i.members()) {
            memberText(m, out);
        }
        StringJoiner references = new StringJoiner(",");
        for (String reference : i.references()) {
            references.add(strHex(reference));
        }
        return out.append("];").append(hexOrDash(i.source())).append(';').append(hexOrDash(i.kind())).append(';')
                .append(references).toString();
    }

    static String idPath(byte[] data) throws S7CommPlusException {
        if (data.length < 1) {
            return null;
        }
        int n = data[0] & 0xff;
        if (1 + n + 2 > data.length) {
            return null;
        }
        String path = Legitimation.strictUtf8(slice(data, 1, 1 + n));
        int m = u16(data, 1 + n);
        int start = 3 + n;
        if (path == null || start + m > data.length) {
            return null;
        }
        String main = Legitimation.strictUtf8(slice(data, start, start + m));
        String typesText = Legitimation.strictUtf8(slice(data, start + m, data.length));
        if (main == null || typesText == null) {
            return null;
        }
        BlockInterface i = BlockInterface.fromXml(main);
        Map<String, List<BlockInterface.Member>> types = new LinkedHashMap<>();
        if (!typesText.isEmpty()) {
            BlockInterface t = BlockInterface.fromXml(typesText);
            for (String reference : i.references()) {
                types.put(reference, t.members());
            }
        }
        String name = BlockInterface.resolveIdPath(i.members(), path, types);
        return name == null ? "none" : strHex(name);
    }

    static String commentObjects(byte[] data) throws DecodeException, S7CommPlusException {
        ByteReader in = new ByteReader(data);
        in.vlqU64();
        // s7commplus scans for the first object: only replies where it follows are taken
        int start = in.offset();
        if (start < data.length && (data[start] & 0xff) != 0xa1 && indexOf(slice(data, start, data.length), new byte[] {(byte) 0xa1}) >= 0) {
            return null;
        }
        trees(in);
        StringJoiner text = new StringJoiner(";");
        for (Comments.Candidate c : Comments.candidates(data)) {
            StringJoiner fields = new StringJoiner(":");
            fields.add(Long.toString(c.relationId())).add(Long.toString(c.classId())).add(strHex(c.name()))
                    .add(c.area() ? "1" : "0").add(c.root() ? "1" : "0");
            for (byte[] document : c.documents()) {
                fields.add(hex(document));
            }
            text.add(fields.toString());
        }
        return text.length() == 0 ? "none" : text.toString();
    }

    /** A UInt16 length and that many bytes of UTF-8, from {@code at[0]}, which moves past them. */
    private static String str16(byte[] data, int[] at) {
        if (at[0] + 2 > data.length) {
            return null;
        }
        int n = u16(data, at[0]);
        if (at[0] + 2 + n > data.length) {
            return null;
        }
        String text = Legitimation.strictUtf8(slice(data, at[0] + 2, at[0] + 2 + n));
        at[0] += 2 + n;
        return text;
    }

    private static Blobs.PresetStream stream(String kind, String text) {
        return new Blobs.PresetStream(new Blobs.Preset(0, kind, 0), 0, text);
    }

    private static String textsText(Map<String, String> texts) {
        StringJoiner out = new StringJoiner(",");
        for (Map.Entry<String, String> t : texts.entrySet()) {
            out.add(strHex(t.getKey()) + ":" + strHex(t.getValue()));
        }
        return out.toString();
    }

    /** Blocks and areas as {@link Comments.Collector#add} collects them, resolved, and queries on the result. */
    static String resolve(byte[] data) throws S7CommPlusException {
        if (data.length < 6) {
            return null;
        }
        long maxComments = u32(data, 0);
        int maxDepth = data[4] & 0xff;
        int count = data[5] & 0xff;
        int[] at = {6};
        Comments.Collector collector = new Comments.Collector();
        for (int r = 0; r < count; r++) {
            if (at[0] >= data.length) {
                return null;
            }
            int kind = data[at[0]++] & 0xff;
            List<Blobs.PresetStream> streams = new ArrayList<>();
            Comments.Candidate candidate;
            if (kind <= 1) {
                String name = str16(data, at);
                String iface = name == null ? null : str16(data, at);
                String lines = iface == null ? null : str16(data, at);
                if (lines == null) {
                    return null;
                }
                if (name.isEmpty()) {
                    continue;
                }
                candidate = new Comments.Candidate(0, 0, name, false, kind == 0, List.of());
                if (!iface.isEmpty()) {
                    streams.add(stream("IntfDesc", iface));
                }
                if (!lines.isEmpty()) {
                    streams.add(stream("LineComm", lines));
                }
            } else if (kind == 2) {
                if (at[0] >= data.length) {
                    return null;
                }
                int index = data[at[0]++] & 0xff;
                String tags = str16(data, at);
                String lines = tags == null ? null : str16(data, at);
                if (lines == null || index >= TypeInfoTree.PROCESS_AREAS.size()) {
                    return null;
                }
                TypeInfoTree.ProcessArea area = TypeInfoTree.PROCESS_AREAS.get(index);
                candidate = new Comments.Candidate(area.accessRid(), 0, area.name(), true, false, List.of());
                if (!tags.isEmpty()) {
                    streams.add(stream("IntfDescTag", tags));
                }
                if (!lines.isEmpty()) {
                    streams.add(stream("TagLineComm", lines));
                }
            } else {
                return null;
            }
            collector.addStreams(candidate, streams);
        }
        if (at[0] >= data.length) {
            return null;
        }
        int queryCount = data[at[0]++] & 0xff;
        List<String[]> queries = new ArrayList<>();
        for (int q = 0; q < queryCount; q++) {
            String name = str16(data, at);
            String language = name == null ? null : str16(data, at);
            if (language == null) {
                return null;
            }
            queries.add(new String[] {name, language.isEmpty() ? null : language});
        }
        Comments resolved = collector.resolve((int) Math.min(maxComments, Integer.MAX_VALUE), maxDepth);
        StringJoiner entries = new StringJoiner(";");
        for (String name : resolved.keySet()) {
            entries.add(strHex(name) + "=" + textsText(resolved.languages(name)));
        }
        StringJoiner languages = new StringJoiner(",");
        for (String language : resolved.languagesPresent()) {
            languages.add(strHex(language));
        }
        StringJoiner answers = new StringJoiner(",");
        for (String[] query : queries) {
            String found = query[1] == null ? resolved.find(query[0]) : resolved.find(query[0], query[1]);
            answers.add(hexOrDash(found) + "/" + textsText(resolved.languages(query[0])));
        }
        String text = entries + "|" + languages + "|" + answers;
        return text;
    }

    /** A struct attribute or member: its members in order, each a {@link Value} or a {@code Struct}. */
    record Struct(List<Map.Entry<Long, Object>> members) {}

    /** The members of the struct that starts after {@code at[0]}, which moves past its end. */
    private static Struct struct(List<Item> items, int[] at) {
        List<Map.Entry<Long, Object>> members = new ArrayList<>();
        while (at[0] < items.size()) {
            Item item = items.get(at[0]++);
            if (item instanceof Item.Member m) {
                members.add(new java.util.AbstractMap.SimpleEntry<>(m.key(), m.value()));
            } else if (item instanceof Item.MemberStruct m) {
                members.add(new java.util.AbstractMap.SimpleEntry<>(m.key(), struct(items, at)));
            } else if (item instanceof Item.StructEnd) {
                break;
            }
        }
        return new Struct(members);
    }

    /** The outermost object's attributes, in order, each a {@link Value} or a {@link Struct}. */
    private static List<Map.Entry<Long, Object>> attributes(List<Item> items) {
        List<Map.Entry<Long, Object>> out = new ArrayList<>();
        int depth = 0;
        int[] at = {0};
        while (at[0] < items.size()) {
            Item item = items.get(at[0]++);
            if (item instanceof Item.ObjectStart) {
                depth++;
            } else if (item instanceof Item.ObjectEnd) {
                depth--;
            } else if (item instanceof Item.Attribute a) {
                if (depth == 1) {
                    out.add(new java.util.AbstractMap.SimpleEntry<>(a.id(), a.value()));
                }
            } else if (item instanceof Item.AttributeStruct a) {
                Struct members = struct(items, at);
                if (depth == 1) {
                    out.add(new java.util.AbstractMap.SimpleEntry<>(a.id(), members));
                }
            }
        }
        return out;
    }

    /** The last entry with this key, or null. */
    private static Object last(List<Map.Entry<Long, Object>> entries, long key) {
        Object found = null;
        for (Map.Entry<Long, Object> e : entries) {
            if (e.getKey() == key) {
                found = e.getValue();
            }
        }
        return found;
    }

    private static boolean has(List<Map.Entry<Long, Object>> entries, long key) {
        for (Map.Entry<Long, Object> e : entries) {
            if (e.getKey() == key) {
                return true;
            }
        }
        return false;
    }

    private static byte[] blob(PValue value) {
        return value != null && value.datatype() == DataType.BLOB ? value.data() : null;
    }

    private static PValue scalarOf(Object value) {
        return value instanceof Value.Scalar s ? s.value() : null;
    }

    /**
     * One alarm object as s7commplus {@code _alarm_from_object} reads it, raw (s7commplus-lean
     * {@code alarmRecord} and {@code alarmRecordText}), or null when one of its five integer
     * fields is not an integer, which {@code int()} refuses.
     */
    static String alarmRecord(List<Item> tree) {
        List<Map.Entry<Long, Object>> attributes = attributes(tree);
        StringJoiner out = new StringJoiner("|");
        for (long id : new long[] {Alarms.ALARM_DAI_CPU_ALARM_ID, Alarms.ALARM_DAI_ALL_STATES_INFO, Alarms.ALARM_DAI_DOMAIN,
            Alarms.ALARM_DAI_MESSAGE_TYPE, Alarms.ALARM_DAI_SEQUENCE_COUNTER}) {
            Object value = last(attributes, id);
            if (value == null && !has(attributes, id)) {
                out.add("0");
                continue;
            }
            String integer = value instanceof Value v ? ObjectTree.pythonInt(v) : null;
            if (integer == null) {
                return null;
            }
            out.add(integer);
        }
        Object name = last(attributes, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME);
        PValue nameValue = scalarOf(name);
        out.add(name == null ? "" : nameValue != null && nameValue.datatype() == DataType.WSTRING ? hex(nameValue.data()) : "?");
        boolean coming = has(attributes, Alarms.ALARM_DAI_COMING);
        Object state = last(attributes, coming ? Alarms.ALARM_DAI_COMING : Alarms.ALARM_DAI_GOING);
        PValue stateScalar = scalarOf(state);
        boolean unknown = state == null || (stateScalar != null && stateScalar.datatype() == DataType.NULL);
        out.add(unknown ? "unknown" : coming ? "coming" : "going");
        List<Map.Entry<Long, Object>> members = !unknown && state instanceof Struct st ? st.members() : List.of();
        for (long key : new long[] {3475, 3646}) {
            Object member = last(members, key);
            String integer = member instanceof Value v ? ObjectTree.pythonInt(v) : null;
            out.add(integer == null ? "-" : integer);
        }
        byte[] hmi = blob(scalarOf(last(attributes, Alarms.ALARM_DAI_HMI_INFO)));
        out.add(hex(hmi == null ? new byte[0] : hmi));
        StringJoiner values = new StringJoiner(",");
        if (last(members, 3476) instanceof Value.BlobArray array) {
            for (PValue v : array.values()) {
                byte[] data = blob(v);
                if (data != null) {
                    values.add(hex(data));
                }
            }
        }
        out.add(values.toString());
        // texts keyed language << 16 | text id, a key sent twice keeping its first place and its last value
        Map<Long, PValue> entries = new LinkedHashMap<>();
        Object texts = last(attributes, Alarms.ALARM_DAI_TEXTS);
        if (texts instanceof Value.Sparse sparse) {
            for (Value.Entry e : sparse.entries()) {
                entries.put(e.key(), e.value());
            }
        } else if (texts instanceof Struct st) {
            for (Map.Entry<Long, Object> e : st.members()) {
                entries.put(e.getKey(), scalarOf(e.getValue()));
            }
        }
        Map<Long, Map<Long, byte[]>> languages = new LinkedHashMap<>();
        for (Map.Entry<Long, PValue> e : entries.entrySet()) {
            byte[] data = blob(e.getValue());
            if (data != null) {
                languages.computeIfAbsent(e.getKey() >>> 16, k -> new LinkedHashMap<>()).putIfAbsent(e.getKey() & 0xffff, data);
            }
        }
        StringJoiner textList = new StringJoiner(",");
        for (Map.Entry<Long, Map<Long, byte[]>> language : languages.entrySet()) {
            StringJoiner byId = new StringJoiner("/");
            for (long id = 1; id < 12; id++) {
                byte[] text = language.getValue().get(id);
                byId.add(text == null ? "" : hex(text));
            }
            textList.add(language.getKey() + "=" + byId);
        }
        out.add(textList.toString());
        return out.toString();
    }

    /** The alarm objects of the object trees at the start: {@code ok RECORDS CONSUMED}, or {@code err}. */
    static String alarmRecords(byte[] data) {
        try {
            ByteReader in = new ByteReader(data);
            StringJoiner records = new StringJoiner(";");
            for (List<Item> tree : trees(in)) {
                if (!(tree.get(0) instanceof Item.ObjectStart o) || o.classId() != Alarms.ALARM_DAI_CLASS_RID) {
                    continue;
                }
                String record = alarmRecord(tree);
                if (record == null) {
                    return "err";
                }
                records.add(record);
            }
            return "ok " + records + " " + in.offset();
        } catch (DecodeException e) {
            return "err";
        }
    }

    static byte[] slice(byte[] data, int from, int to) {
        return java.util.Arrays.copyOfRange(data, from, to);
    }

    /** A raw deflate stream with a preset dictionary, as zlib inflates it: the output, or "truncated". */
    static String inflate(byte[] data) {
        if (data.length < 2 || 2 + u16(data, 0) > data.length) {
            return null;
        }
        int n = u16(data, 0);
        java.util.zip.Inflater inflater = new java.util.zip.Inflater(true);
        try {
            if (n > 0) {
                inflater.setDictionary(slice(data, 2, 2 + n));
            }
            inflater.setInput(data, 2 + n, data.length - 2 - n);
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            while (!inflater.finished()) {
                int got = inflater.inflate(buffer);
                out.write(buffer, 0, got);
                if (got == 0 && !inflater.finished() && (inflater.needsInput() || inflater.needsDictionary())) {
                    return "truncated";
                }
            }
            return hex(out.toByteArray());
        } catch (java.util.zip.DataFormatException e) {
            return null;
        } finally {
            inflater.end();
        }
    }

    static String sessionInfo(byte[] data) {
        long[] oms = Legitimation.sessionOmsVersion(data);
        String omsText = oms == null ? "-" : oms[0] + "/" + (oms.length > 1 ? Long.toString(oms[1]) : "-");
        String text = Legitimation.sessionVersionString(data);
        DeviceInfo info = text == null || text.indexOf('\0') >= 0 ? null : DeviceInfo.parse(text);
        String device = info == null ? "-"
                : strHex(info.orderNumber()) + "/" + strHex(info.firmware()) + "/" + hexOrDash(info.name()) + "/"
                        + opt(info.family());
        return omsText + "|" + device;
    }

    private static final long[] IM_KEYS = {PlcInfo.IM0_DATA, PlcInfo.IM1_DATA, PlcInfo.IM2_DATA, PlcInfo.IM3_DATA};
    private static final int[][] IM_WIDTHS = {{}, {32, 22}, {16}, {54}};

    /** An I&amp;M record, read through {@link PlcInfo#identification} as the BLOB of a variable reply. */
    static String imRecord(int which, byte[] record) throws S7CommPlusException {
        ByteWriter reply = new ByteWriter();
        reply.u8(0).u8(0).u8(DataType.BLOB).vlqU32(0).vlqU32(record.length).bytes(record);
        Map<Long, byte[]> replies = new LinkedHashMap<>();
        replies.put(IM_KEYS[which], reply.toByteArray());
        PlcInfo.Identification id = PlcInfo.identification(replies);
        if (which == 0) {
            return hex(java.util.Arrays.copyOfRange(record, 8, 28)) + "/" + hex(java.util.Arrays.copyOfRange(record, 28, 44))
                    + "/" + id.hardwareRevision() + "/" + id.firmware();
        }
        StringJoiner fields = new StringJoiner("/");
        int offset = 6;
        for (int width : IM_WIDTHS[which]) {
            fields.add(hex(java.util.Arrays.copyOfRange(record, offset, offset + width)));
            offset += width;
        }
        return fields.toString();
    }

    static String readReply(byte[] data) throws DecodeException, S7CommPlusException {
        if (data.length == 0 || data[0] == 0) {
            return null;
        }
        int count = data[0] & 0xff;
        byte[] payload = java.util.Arrays.copyOfRange(data, 1, data.length);
        ByteReader in = new ByteReader(payload);
        long returnValue = in.vlqU64();
        Map<Long, Value> values = new LinkedHashMap<>();
        List<Long> valueItems = new ArrayList<>();
        for (long item = in.vlqU32(); item != 0; item = in.vlqU32()) {
            valueItems.add(item);
            values.put(item, Value.decode(in));
        }
        Map<Long, Long> errors = new LinkedHashMap<>();
        List<Long> errorItems = new ArrayList<>();
        for (long item = in.vlqU32(); item != 0; item = in.vlqU32()) {
            errorItems.add(item);
            errors.put(item, in.vlqU64());
        }
        if (returnValue != 0 && errorItems.isEmpty()) {
            return "refused";
        }
        // Each item at most once in each list, all within the request, each answered once.
        if (!wellNumbered(valueItems, count) || !wellNumbered(errorItems, count)) {
            return null;
        }
        StringJoiner text = new StringJoiner(",");
        for (long i = 1; i <= count; i++) {
            Value value = values.get(i);
            Long error = errors.get(i);
            boolean nullValue = value instanceof Value.Scalar s && s.value().datatype() == DataType.NULL;
            if (error != null && (value == null || nullValue)) {
                text.add("-");
            } else if (value != null && error == null) {
                text.add("v" + hex(value.rawBytes()));
            } else {
                return null;
            }
        }
        return text.toString();
    }

    private static boolean wellNumbered(List<Long> items, int count) {
        java.util.Set<Long> seen = new java.util.HashSet<>();
        for (long item : items) {
            if (item < 1 || item > count || !seen.add(item)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether a SetMultiVariables reply ends its error list with item 0, as s7commplus-lean
     * {@code decodeWriteReply} requires; the client also takes a list cut short.
     */
    static boolean writeListEnds(byte[] payload) {
        ByteReader in = new ByteReader(payload);
        try {
            in.vlqU64();
            while (true) {
                if (in.vlqU32() == 0) {
                    return true;
                }
                in.vlqU64();
            }
        } catch (DecodeException e) {
            return false;
        }
    }

    static String writeReply(byte[] data) throws S7CommPlusException {
        if (data.length == 0 || data[0] == 0) {
            return null;
        }
        int count = data[0] & 0xff;
        byte[] payload = java.util.Arrays.copyOfRange(data, 1, data.length);
        if (!writeListEnds(payload)) {
            return null;
        }
        Map<Long, Long> errors = Replies.writeErrors(payload, count);
        if (errors == null) {
            return "refused";
        }
        StringJoiner text = new StringJoiner(",");
        for (long i = 1; i <= count; i++) {
            Long error = errors.get(i);
            text.add(error == null ? "-" : Long.toUnsignedString(error));
        }
        return text.toString();
    }

    static String createObject(byte[] data) throws DecodeException {
        CreateObjectReply reply = CreateObjectReply.decode(data);
        if (reply.serverSessionVersion() == null || reply.objectIds().isEmpty()) {
            return null;
        }
        // s7commplus-lean also decodes the object tree, and wants the version in canonical form.
        ByteReader in = new ByteReader(data);
        in.vlqU64();
        int count = in.u8();
        for (int i = 0; i < count; i++) {
            in.vlqU32();
        }
        Item.decodeTree(in);
        byte[] needle = new ByteWriter().vlqU32(Protocol.Ids.SERVER_SESSION_VERSION).bytes(reply.serverSessionVersion())
                .toByteArray();
        if (indexOf(data, needle) < 0) {
            return null;
        }
        return hex(reply.serverSessionVersion()) + "/"
                + (reply.publicKeyFingerprint() == null ? "-" : strHex(reply.publicKeyFingerprint())) + "/"
                + (reply.sessionChallenge() == null ? "-" : hex(reply.sessionChallenge())) + "/"
                + opt(reply.serverSessionRole()) + "/" + opt(reply.serverSessionRoles());
    }

    static boolean hasObject(List<List<Item>> trees, long relationId) {
        for (List<Item> tree : trees) {
            for (Item item : tree) {
                if (item instanceof Item.ObjectStart o && o.relationId() == relationId) {
                    return true;
                }
            }
        }
        return false;
    }

    static int indexOf(byte[] data, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    static boolean allZero(byte[] data, int from) {
        for (int i = from; i < data.length; i++) {
            if (data[i] != 0) {
                return false;
            }
        }
        return true;
    }

    /** The object trees after {@code in}, while each starts with {@code A1}. */
    static List<List<Item>> trees(ByteReader in) throws DecodeException {
        List<List<Item>> trees = new ArrayList<>();
        while (in.peek() == 0xa1) {
            trees.add(Item.decodeTree(in));
        }
        return trees;
    }

    /**
     * The object trees of an EXPLORE reply in the strict form s7commplus-lean {@code exploreItems}
     * reads: a zero return value, the ExploreId, the IntegrityId, the objects, then zero bytes or a
     * VLQ and zero bytes. Null when the reply has another form.
     */
    static List<List<Item>> strictExplore(byte[] payload) {
        try {
            ByteReader in = new ByteReader(payload);
            if (in.vlqU64() != 0) {
                return null;
            }
            in.u32();
            in.vlqU32();
            List<List<Item>> trees = trees(in);
            if (allZero(payload, in.offset())) {
                return trees;
            }
            in.vlqU32();
            return allZero(payload, in.offset()) ? trees : null;
        } catch (DecodeException e) {
            return null;
        }
    }
}
