package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.w3c.dom.Element;

/**
 * The comments typed in TIA Portal, keyed by the variable names {@link Client#browse()} returns
 * (e.g. {@code "Motors.speed[1]"} or {@code "IArea.Start"}): a port of s7commplus
 * {@code comments}. {@code get(name)} is the text in the first language of
 * {@link #languagesPresent()} that the comment has; {@link #find} also falls back from an array
 * element to the array, and from a field of a struct-array element to that field in every element.
 *
 * <p>Two EXPLORE attributes carry the comments, compressed against preset dictionaries:
 * {@code LineComm} keys a block's comments by a colon-joined path of interface ids, which the block
 * interface turns into member names; a process area answers with {@code IntfDescTag} and
 * {@code TagLineComm}, keyed by the tag's LID. A member typed with a UDT or an FB takes that block's
 * comments, and an instance DB or a DB of a UDT those of its FB or UDT. Verified by s7commplus on
 * S7-1200 and S7-1500 TLS sessions only.
 */
public final class Comments extends AbstractMap<String, String> {
    private static final Logger LOG = Logger.getLogger(Comments.class.getName());
    private static final Pattern INDEX = Pattern.compile("\\[[^\\]]*\\]");

    private final List<String> languagesPresent;
    private final Map<String, Map<String, String>> entries = new LinkedHashMap<>();
    private final Map<String, Set<Set<Integer>>> layouts = new HashMap<>();

    Comments(Map<String, Map<String, String>> resolved) {
        LinkedHashSet<String> present = new LinkedHashSet<>();
        for (Map<String, String> texts : resolved.values()) {
            present.addAll(texts.keySet());
        }
        languagesPresent = List.copyOf(present);
        Map<String, Integer> rank = new HashMap<>();
        for (int i = 0; i < languagesPresent.size(); i++) {
            rank.put(languagesPresent.get(i), i);
        }
        for (Map.Entry<String, Map<String, String>> entry : resolved.entrySet()) {
            if (entry.getValue().isEmpty()) {
                continue;
            }
            List<Map.Entry<String, String>> texts = new ArrayList<>(entry.getValue().entrySet());
            texts.sort(Comparator.comparingInt(text -> rank.get(text.getKey())));
            Map<String, String> ordered = new LinkedHashMap<>();
            texts.forEach(text -> ordered.put(text.getKey(), text.getValue()));
            entries.put(entry.getKey(), Collections.unmodifiableMap(ordered));
        }
        for (String name : entries.keySet()) {
            Split split = split(name);
            Set<Integer> offsets = new HashSet<>();
            split.indexes().forEach(index -> offsets.add(index.offset()));
            layouts.computeIfAbsent(split.shape(), key -> new HashSet<>()).add(Set.copyOf(offsets));
        }
    }

    /** Every language a comment has, in the order first seen; the first is the default. */
    public List<String> languagesPresent() {
        return languagesPresent;
    }

    @Override
    public Set<Map.Entry<String, String>> entrySet() {
        Map<String, String> view = new LinkedHashMap<>();
        entries.forEach((name, texts) -> view.put(name, texts.values().iterator().next()));
        return Collections.unmodifiableMap(view).entrySet();
    }

    @Override
    public String get(Object name) {
        Map<String, String> texts = entries.get(name);
        return texts == null ? null : texts.values().iterator().next();
    }

    @Override
    public boolean containsKey(Object name) {
        return entries.containsKey(name);
    }

    @Override
    public int size() {
        return entries.size();
    }

    /** The text {@link #find} returns for each language; empty when there is none. */
    public Map<String, String> languages(String name) {
        Map<String, String> merged = new LinkedHashMap<>();
        for (String candidate : candidates(name)) {
            Map<String, String> texts = entries.get(candidate);
            if (texts != null) {
                texts.forEach(merged::putIfAbsent); // the nearest name wins
            }
        }
        return merged;
    }

    /** {@link #find(String, String)} in the default language. */
    public String find(String name) {
        return find(name, null);
    }

    /**
     * The comment of a variable, of the array it is an element of, or of its field in every
     * element: {@code "DB.values[3]"} falls back to {@code "DB.values"} and
     * {@code "DB.motors[1].speed"} to {@code "DB.motors.speed"}, the innermost indexes dropped
     * first and the fewest at a time. A structure's members do not inherit its comment.
     *
     * @param language e.g. {@code "en-US"}; null takes the first of {@link #languagesPresent()}
     *     that any of these names has a text in
     * @return the text, or null
     */
    public String find(String name, String language) {
        Map<String, String> texts = languages(name);
        if (language != null) {
            return texts.get(language);
        }
        for (String present : languagesPresent) {
            if (texts.containsKey(present)) {
                return texts.get(present);
            }
        }
        return null;
    }

    private record Index(int offset, String text) {}

    private record Split(String shape, List<Index> indexes) {}

    /** {@code "DB.m[1].s[2,3]"} as {@code "DB.m.s"} and each index with its offset there. */
    private static Split split(String name) {
        StringBuilder shape = new StringBuilder();
        List<Index> indexes = new ArrayList<>();
        int last = 0;
        Matcher matcher = INDEX.matcher(name);
        while (matcher.find()) {
            shape.append(name, last, matcher.start());
            indexes.add(new Index(shape.length(), matcher.group()));
            last = matcher.end();
        }
        shape.append(name.substring(last));
        return new Split(shape.toString(), indexes);
    }

    /** {@code name} and the names {@link #find} falls back to, in the order it tries them. */
    private List<String> candidates(String name) {
        Split split = split(name);
        List<Integer> offsets = new ArrayList<>();
        split.indexes().forEach(index -> offsets.add(index.offset()));
        List<Set<Integer>> fitting = new ArrayList<>();
        for (Set<Integer> layout : layouts.getOrDefault(split.shape(), Set.of())) {
            if (offsets.containsAll(layout)) {
                fitting.add(layout);
            }
        }
        // the fewest dropped first, then the innermost: dropped positions counted from the last index
        Map<Set<Integer>, List<Integer>> dropped = new HashMap<>();
        for (Set<Integer> layout : fitting) {
            List<Integer> positions = new ArrayList<>();
            for (int i = 0; i < offsets.size(); i++) {
                if (!layout.contains(offsets.get(i))) {
                    positions.add(offsets.size() - 1 - i);
                }
            }
            Collections.sort(positions);
            dropped.put(layout, positions);
        }
        fitting.sort((a, b) -> {
            if (a.size() != b.size()) {
                return Integer.compare(b.size(), a.size());
            }
            List<Integer> x = dropped.get(a);
            List<Integer> y = dropped.get(b);
            for (int i = 0; i < Math.min(x.size(), y.size()); i++) {
                int c = Integer.compare(x.get(i), y.get(i));
                if (c != 0) {
                    return c;
                }
            }
            return Integer.compare(x.size(), y.size());
        });
        List<String> out = new ArrayList<>();
        String shape = split.shape();
        for (Set<Integer> layout : fitting) {
            StringBuilder candidate = new StringBuilder();
            int last = 0;
            for (Index index : split.indexes()) {
                if (layout.contains(index.offset())) {
                    candidate.append(shape, last, index.offset()).append(index.text());
                    last = index.offset();
                }
            }
            out.add(candidate.append(shape.substring(last)).toString());
        }
        return out;
    }

    // --- Collecting ----------------------------------------------------------------------------

    static final long DATA_INTERFACE_INTERFACE_DESCRIPTION = 2544;
    static final long DATA_INTERFACE_LINE_COMMENTS = 2546;
    static final long FB_CLASS_RID = 2578;
    static final long UDT_CLASS_RID = 3932;

    /** The attributes to explore with: each object's name, interface and comments. */
    public static final List<Long> ATTRIBUTES = List.of(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME,
            DATA_INTERFACE_INTERFACE_DESCRIPTION, DATA_INTERFACE_LINE_COMMENTS);

    private static final Set<Long> BLOCK_CLASS_IDS = Set.of(Protocol.Ids.DB_CLASS_RID, FB_CLASS_RID, UDT_CLASS_RID);

    /** What one block or process area contributes: its interface and its comments by id path. */
    private record BlockComments(BlockInterface iface, Map<String, Map<String, String>> lineComments) {
        static BlockComments forBlock(List<Blobs.PresetStream> streams) throws S7CommPlusException {
            return new BlockComments(BlockInterface.fromStreams(streams), parseComments(streams, "LineComm", "Path"));
        }

        static BlockComments forArea(List<Blobs.PresetStream> streams) throws S7CommPlusException {
            List<String> texts = new ArrayList<>();
            for (Blobs.PresetStream stream : streams) {
                if (stream.preset().kind().equals("IntfDescTag")) {
                    texts.add(stream.text());
                }
            }
            return new BlockComments(BlockInterface.fromTagXml(texts), parseComments(streams, "TagLineComm", "RefID"));
        }
    }

    private static Map<String, Map<String, String>> parseComments(List<Blobs.PresetStream> streams, String kind, String key)
            throws S7CommPlusException {
        Map<String, Map<String, String>> comments = new LinkedHashMap<>();
        int skipped = 0;
        for (Blobs.PresetStream stream : streams) {
            if (!stream.preset().kind().equals(kind)) {
                continue;
            }
            Element root;
            try {
                root = stream.xml().getDocumentElement();
            } catch (S7CommPlusException e) {
                throw new S7CommPlusException(kind + " document is not well-formed XML: " + e.getMessage(), e);
            }
            skipped += addLineComments(root, key, comments);
        }
        if (skipped > 0) {
            int count = skipped;
            LOG.fine(() -> "Skipping " + count + " comments without a " + key + " attribute");
        }
        return comments;
    }

    /**
     * Adds the comments of one LineComm or TagLineComm document: per {@code key} value, its texts
     * by language, a later text for the same language winning. Returns how many comments had no
     * {@code key}.
     */
    static int addLineComments(Element root, String key, Map<String, Map<String, String>> comments) {
        int skipped = 0;
        for (Element comment : BlockInterface.iter(root, "Comment")) {
            String value = BlockInterface.get(comment, key);
            if (value == null) {
                skipped++;
                continue;
            }
            Map<String, String> texts = new LinkedHashMap<>();
            for (Element entry : BlockInterface.iter(comment, "DictEntry")) {
                String text = BlockInterface.text(entry);
                if (text != null) {
                    texts.put(BlockInterface.get(entry, "Language", ""), text);
                }
            }
            if (!texts.isEmpty()) {
                comments.computeIfAbsent(value, k -> new LinkedHashMap<>()).putAll(texts);
            }
        }
        return skipped;
    }

    /**
     * Collects the names, interfaces and comments of blocks and process areas from EXPLORE replies
     * and resolves the comments onto variable names (s7commplus {@code CommentCollector}). One
     * EXPLORE of the program with {@link Comments#ATTRIBUTES} holds every block and area.
     */
    public static final class Collector {
        private final Set<String> roots = new LinkedHashSet<>();
        private final Map<String, BlockComments> blocks = new LinkedHashMap<>();
        private final Map<Long, BlockComments> areas = new LinkedHashMap<>();

        /**
         * Adds the blocks and process areas of an EXPLORE reply, at any depth. An object whose
         * interface or comment document is corrupt is skipped and logged.
         *
         * @throws S7CommPlusException if the reply is truncated or its object tree malformed;
         *     nothing is added then
         */
        public void add(byte[] reply) throws S7CommPlusException {
            for (Candidate candidate : candidates(reply)) {
                // a version precedes each stream and a checksum follows it, so the streams are searched for
                List<Blobs.PresetStream> streams = new ArrayList<>();
                for (byte[] document : candidate.documents()) {
                    streams.addAll(Blobs.presetStreams(document));
                }
                addStreams(candidate, streams);
            }
        }

        /** Adds one block or process area with the documents of its streams. */
        void addStreams(Candidate candidate, List<Blobs.PresetStream> streams) {
            if (candidate.root()) {
                roots.add(candidate.name());
            }
            if (streams.isEmpty()) {
                return;
            }
            try {
                if (candidate.area()) {
                    areas.put(candidate.relationId(), BlockComments.forArea(streams));
                } else {
                    blocks.put(candidate.name(), BlockComments.forBlock(streams));
                }
            } catch (S7CommPlusException e) {
                LOG.warning(String.format("Skipping the comments of object 0x%08X: %s", candidate.relationId(), e.getMessage()));
            }
        }

        /** {@link #resolve(int, int)} with at most 1000000 comments and 64 levels. */
        public Comments resolve() throws S7CommPlusException {
            return resolve(1_000_000, 64);
        }

        /**
         * Resolves the comments of the data blocks and process areas added so far. Comments a
         * block writes itself win over those of the UDT or FB it is typed with, language by
         * language.
         *
         * @throws S7CommPlusException if the comments exceed {@code maxComments} names or the
         *     blocks nest deeper than {@code maxDepth}
         */
        public Comments resolve(int maxComments, int maxDepth) throws S7CommPlusException {
            Resolver resolver = new Resolver(blocks, maxComments, maxDepth);
            try {
                return new Comments(resolver.program(roots, areas));
            } catch (StackOverflowError e) {
                throw new S7CommPlusException("Blocks typed with blocks nest too deep to resolve", e);
            }
        }
    }

    /**
     * A block or process area of an EXPLORE reply that may hold comments: its RelationId, class,
     * name, whether it is a process area or a data block (a root of the names), and the values of
     * {@link #ATTRIBUTES} in that order, empty when absent.
     */
    record Candidate(long relationId, long classId, String name, boolean area, boolean root, List<byte[]> documents) {}

    /**
     * The blocks and process areas of an EXPLORE reply, at any depth, level by level as
     * s7commplus walks the tree. An attribute sent twice keeps its last value.
     *
     * @throws S7CommPlusException if the reply is truncated or its object tree malformed
     */
    static List<Candidate> candidates(byte[] reply) throws S7CommPlusException {
        Deque<TypeInfoTree.PObject> pending = new ArrayDeque<>();
        try {
            int offset = Vlq.decodeUInt64(reply, 0).consumed();
            while (offset < reply.length && (reply[offset] & 0xff) != Protocol.Element.START_OF_OBJECT) {
                offset++;
            }
            if (offset < reply.length) {
                pending.addAll(TypeInfoTree.parseObjects(reply, offset));
            }
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("EXPLORE payload is truncated or malformed: " + e.getMessage(), e);
        } catch (StackOverflowError e) {
            throw new S7CommPlusException("EXPLORE payload nests too deep", e);
        }
        Map<Long, String> areaNames = new HashMap<>();
        for (TypeInfoTree.ProcessArea area : TypeInfoTree.PROCESS_AREAS) {
            areaNames.put(area.accessRid(), area.name());
        }
        List<Candidate> out = new ArrayList<>();
        while (!pending.isEmpty()) {
            TypeInfoTree.PObject obj = pending.removeFirst();
            pending.addAll(obj.objects);
            long rid = obj.relationId;
            // as Replies.programObjects decodes it (s7commplus decode_object_name)
            String name = Replies.blockName(obj.attributes.getOrDefault(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, new byte[0]));
            boolean area = areaNames.containsKey(rid);
            if (!area && !(!name.isEmpty() && BLOCK_CLASS_IDS.contains(obj.classId))) {
                continue;
            }
            boolean root = obj.classId == Protocol.Ids.DB_CLASS_RID && (rid & 0xffff0000L) == Protocol.Ids.DB_ACCESS_AREA_BASE;
            List<byte[]> documents = new ArrayList<>();
            for (long attribute : ATTRIBUTES) {
                documents.add(obj.attributes.getOrDefault(attribute, new byte[0]));
            }
            out.add(new Candidate(rid, obj.classId, name, area, root, documents));
        }
        return out;
    }

    /** Resolves each block's comments onto its member names, within the limits. */
    private static final class Resolver {
        private final Map<String, BlockComments> blocks;
        private final Map<String, List<BlockInterface.Member>> types = new HashMap<>();
        private final BlockInterface.IdIndex index = new BlockInterface.IdIndex();
        private final int maxComments;
        private final int maxDepth;
        private int count;
        private final List<String> resolving = new ArrayList<>();
        private final Map<String, Map<String, Map<String, String>>> resolved = new HashMap<>();

        Resolver(Map<String, BlockComments> blocks, int maxComments, int maxDepth) {
            this.blocks = blocks;
            blocks.forEach((name, block) -> types.put(name, block.iface().members()));
            this.maxComments = maxComments;
            this.maxDepth = maxDepth;
        }

        Map<String, Map<String, String>> program(Set<String> roots, Map<Long, BlockComments> areas) throws S7CommPlusException {
            Map<String, Map<String, String>> result = new LinkedHashMap<>();
            for (String name : roots) {
                if (blocks.containsKey(name)) {
                    for (Map.Entry<String, Map<String, String>> entry : block(name).entrySet()) {
                        result.put(name + "." + entry.getKey(), entry.getValue());
                    }
                }
            }
            Map<Long, String> areaNames = new HashMap<>();
            for (TypeInfoTree.ProcessArea area : TypeInfoTree.PROCESS_AREAS) {
                areaNames.put(area.accessRid(), area.name());
            }
            for (Map.Entry<Long, BlockComments> area : areas.entrySet()) {
                for (Map.Entry<String, Map<String, String>> entry : comments(area.getValue()).entrySet()) {
                    merge(result, areaNames.get(area.getKey()) + "." + entry.getKey(), entry.getValue());
                }
            }
            return result;
        }

        void merge(Map<String, Map<String, String>> comments, String namePath, Map<String, String> texts)
                throws S7CommPlusException {
            if (!comments.containsKey(namePath)) {
                count++;
                if (count > maxComments) {
                    throw new S7CommPlusException("Comments resolve to more than " + maxComments + " names");
                }
            }
            Map<String, String> merged = new LinkedHashMap<>(comments.getOrDefault(namePath, Map.of()));
            merged.putAll(texts);
            comments.put(namePath, merged);
        }

        Map<String, Map<String, String>> block(String name) throws S7CommPlusException {
            if (!resolved.containsKey(name)) {
                if (resolving.size() > maxDepth) {
                    throw new S7CommPlusException("Blocks typed with blocks nest deeper than " + maxDepth + " levels");
                }
                resolving.add(name);
                resolved.put(name, comments(blocks.get(name)));
                resolving.remove(resolving.size() - 1);
            }
            return resolved.get(name);
        }

        Map<String, Map<String, String>> comments(BlockComments block) throws S7CommPlusException {
            Map<String, Map<String, String>> comments = new LinkedHashMap<>();
            List<Object[]> own = new ArrayList<>();
            ownMembers(block.iface().members(), "", own);
            for (Object[] pair : own) {
                BlockInterface.Member member = (BlockInterface.Member) pair[1];
                String typedWith = member.typedBlock();
                // a block on the way down is typed with itself: its copy would never end
                if (typedWith != null && blocks.containsKey(typedWith) && !resolving.contains(typedWith)) {
                    for (Map.Entry<String, Map<String, String>> entry : block(typedWith).entrySet()) {
                        merge(comments, pair[0] + "." + entry.getKey(), entry.getValue());
                    }
                }
            }
            String source = block.iface().source();
            Map<String, Map<String, String>> inherited = source != null && !source.isEmpty() && blocks.containsKey(source)
                    ? blocks.get(source).lineComments() : Map.of();
            for (Map<String, Map<String, String>> lineComments : List.of(inherited, block.lineComments())) {
                for (Map.Entry<String, Map<String, String>> entry : lineComments.entrySet()) {
                    String namePath = BlockInterface.resolveIdPath(block.iface().members(), entry.getKey(), types, index);
                    if (namePath != null && !namePath.isEmpty()) {
                        merge(comments, namePath, entry.getValue());
                    }
                }
            }
            return comments;
        }

        /** Every member a block declares itself with its name path, inline Struct fields included. */
        private static void ownMembers(List<BlockInterface.Member> members, String prefix, List<Object[]> out) {
            for (BlockInterface.Member member : members) {
                String namePath = prefix + member.name();
                out.add(new Object[] {namePath, member});
                if (member.typedBlock() == null && member.elementType().equals("Struct")) {
                    ownMembers(member.fields(), namePath + ".", out);
                }
            }
        }
    }
}
