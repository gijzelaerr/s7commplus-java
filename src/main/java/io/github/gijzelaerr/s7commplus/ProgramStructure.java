package io.github.gijzelaerr.s7commplus;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import org.w3c.dom.Element;

/**
 * The blocks, data types and tag tables of a PLC program with the folders they are in in the TIA
 * project, from an EXPLORE reply. The object 0x8A11FFFF holds a zlib stream with an XML document,
 * without zlib's last block and checksum; s7commplus {@code program_structure.py} describes it and
 * says on which CPUs it was seen.
 *
 * @param blocks the blocks and data types in the order the PLC lists them
 * @param tagTables the tag tables; an S7-1200 lists none
 * @param xml the document they were read from, which also has fingerprints of each block
 */
public record ProgramStructure(List<Block> blocks, List<TagTable> tagTables, String xml) {
    static final long ES_INFO_RID = 0x8a11ffffL;
    static final long CONSTANTS_GLOBAL_SYMBOLICS = 4275;
    private static final int MAX_DOCUMENT = 64 << 20;
    private static final Pattern ESCAPED = Pattern.compile("_x([0-9A-Fa-f]{4})_");

    /**
     * A block or PLC data type of the program.
     *
     * @param relationId its RelationId
     * @param name its name
     * @param number its number
     * @param blockType {@code OB}, {@code FB}, {@code FC}, {@code DB} or {@code UDT}, as the PLC sends it
     * @param subtype a finer type, e.g. {@code OB.ProgramCycle} or {@code DB.Safety}
     * @param language its programming language, e.g. {@code SCL} or {@code DB}; empty for a data type
     * @param modified when it was last changed, in UTC, as the PLC writes it (ISO 8601 with seven decimals)
     * @param folder the names of the folders it is in, the outermost first; empty outside any
     */
    public record Block(long relationId, String name, long number, String blockType, String subtype, String language,
            String modified, List<String> folder) {
        public Block {
            folder = List.copyOf(folder);
        }
    }

    /** A tag table of the program; {@code modified} and {@code folder} as in {@link Block}. */
    public record TagTable(String name, String modified, List<String> folder) {
        public TagTable {
            folder = List.copyOf(folder);
        }
    }

    public ProgramStructure {
        blocks = List.copyOf(blocks);
        tagTables = List.copyOf(tagTables);
    }

    /** The folders that hold something, each as the names of its path, sorted. */
    public List<List<String>> folders() {
        Set<List<String>> found = new LinkedHashSet<>();
        blocks.forEach(block -> found.add(block.folder()));
        tagTables.forEach(table -> found.add(table.folder()));
        found.remove(List.of());
        List<List<String>> out = new ArrayList<>(found);
        out.sort((a, b) -> {
            for (int i = 0; i < Math.min(a.size(), b.size()); i++) {
                int order = a.get(i).compareTo(b.get(i));
                if (order != 0) {
                    return order;
                }
            }
            return Integer.compare(a.size(), b.size());
        });
        return out;
    }

    /** The blocks directly in a folder, given by the names of its path; without names those in no folder. */
    public List<Block> inFolder(String... folder) {
        List<String> path = List.of(folder);
        return blocks.stream().filter(block -> block.folder().equals(path)).toList();
    }

    /** Decompresses a zlib stream without a preset dictionary that may end before its last block. */
    private static byte[] inflateOpenEnded(byte[] data) throws S7CommPlusException {
        Inflater inflater = new Inflater();
        try {
            inflater.setInput(data);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[1 << 16];
            while (!inflater.finished()) {
                int n = inflater.inflate(buffer);
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                    if (inflater.needsDictionary()) {
                        throw new S7CommPlusException("The program structure needs a zlib dictionary");
                    }
                    break;
                }
                out.write(buffer, 0, n);
                if (out.size() > MAX_DOCUMENT) {
                    throw new S7CommPlusException("The program structure is too large");
                }
            }
            return out.toByteArray();
        } catch (DataFormatException e) {
            throw new S7CommPlusException("The program structure cannot be unpacked: " + e.getMessage(), e);
        } finally {
            inflater.end();
        }
    }

    private static Long number(String text) {
        BigInteger value = BlockInterface.pyBigInt(text, 10);
        return value == null || value.bitLength() > 63 ? null : value.longValue();
    }

    static ProgramStructure parse(List<Explored> roots) throws S7CommPlusException {
        byte[] blob = Explored.find(roots, ES_INFO_RID).blob(CONSTANTS_GLOBAL_SYMBOLICS);
        if (blob == null) {
            throw new S7CommPlusException("The reply does not carry the program structure");
        }
        String xml = new String(inflateOpenEnded(blob), StandardCharsets.UTF_8);
        List<Element> entities = BlockInterface.children(Blobs.parseXml(xml).getDocumentElement(), "Entity");
        Map<String, List<String>> folders = new HashMap<>();
        Element target = null;
        for (Element entity : entities) {
            if ("Target".equals(BlockInterface.get(entity, "Id"))) {
                target = entity;
                addFolders(target, folders);
                break;
            }
        }
        List<Block> blocks = new ArrayList<>();
        for (Element entity : entities) {
            Element header = BlockInterface.find(entity, "Header");
            if (!"Block".equals(BlockInterface.get(entity, "Id")) || header == null) {
                continue;
            }
            String text = BlockInterface.get(entity, "Rid", "");
            Long rid = number(text);
            if (rid == null || rid < 0 || rid > 0xffffffffL) {
                throw new S7CommPlusException("The program structure has a block with the RID \"" + text + "\"");
            }
            Long number = number(BlockInterface.get(header, "Number", ""));
            if (number == null) {
                throw new S7CommPlusException(String.format("Block 0x%08X of the program structure has no number", rid));
            }
            blocks.add(new Block(rid, BlockInterface.get(header, "Name", ""), number, BlockInterface.get(header, "Type", ""),
                    BlockInterface.get(header, "SubType", ""), BlockInterface.get(header, "ProgrammingLanguage", ""),
                    BlockInterface.get(header, "LastModified", ""), folders.getOrDefault(text, List.of())));
        }
        List<TagTable> tables = new ArrayList<>();
        if (target != null) {
            for (Element table : BlockInterface.iter(target, "TagTable")) {
                String name = BlockInterface.get(table, "Name", "");
                tables.add(new TagTable(name, BlockInterface.get(table, "LoadRelevantModifiedTime", ""),
                        folders.getOrDefault(name, List.of())));
            }
        }
        return new ProgramStructure(blocks, tables, xml);
    }

    private record Pending(Element group, List<String> parent) {}

    /**
     * Finds the folder of each online id. One listed twice is in the last, in the order
     * s7commplus reads them: of the folders side by side the last one first.
     */
    private static void addFolders(Element target, Map<String, List<String>> folders) {
        for (Element unit : BlockInterface.findall(target, "GroupStructureV2/Unit")) {
            String top = BlockInterface.get(unit, "Name", "");
            Deque<Pending> pending = new ArrayDeque<>();
            for (Element section : BlockInterface.children(unit, null)) {
                for (Element group : BlockInterface.children(section, "Group")) {
                    pending.push(new Pending(group, top.isEmpty() ? List.of() : List.of(top)));
                }
            }
            while (!pending.isEmpty()) {
                Pending next = pending.pop();
                List<String> path = new ArrayList<>(next.parent());
                path.add(BlockInterface.get(next.group(), "Name", ""));
                for (Element id : BlockInterface.children(next.group(), "OnlineId")) {
                    String text = BlockInterface.text(id);
                    folders.put(unescape(text == null ? "" : text), Collections.unmodifiableList(path));
                }
                for (Element group : BlockInterface.children(next.group(), "Group")) {
                    pending.push(new Pending(group, path));
                }
            }
        }
    }

    /** Undoes the {@code _xHHHH_} escapes of an XML name. */
    static String unescape(String text) {
        return ESCAPED.matcher(text).replaceAll((MatchResult m) -> Matcher.quoteReplacement(
                String.valueOf((char) Integer.parseInt(m.group(1), 16))));
    }
}
