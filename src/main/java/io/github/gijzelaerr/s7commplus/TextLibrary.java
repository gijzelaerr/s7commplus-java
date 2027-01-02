package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.w3c.dom.Element;

/**
 * The text lists, project languages, configured alarm texts and alarm classes a PLC holds, from
 * EXPLORE replies. s7commplus {@code text_library.py} and {@code alarm.py} describe the layouts
 * and say on which CPUs they were seen.
 */
final class TextLibrary {
    static final long TEXT_CONTAINER_RID = 114;
    static final long LANGUAGES = 2717;
    private static final long OFFSETS = 608;
    private static final long STRINGS = 609;
    /** Plus the LCID. */
    static final long ALARM_TEXTS_BASE = 0x8a360000L;
    /** Plus the LCID, or 0 for the texts of no language. */
    static final long TEXT_LISTS_BASE = 0x8a370000L;
    private static final long LANGUAGE_TEXTS_BASE = 0x8a380000L;
    static final long SYSTEM_DIAGNOSTICS_RID = 0x8a7e0000L;
    static final long TEXT_LIST_NAMES = 3613;
    static final long BLOCK_ALARM_DESCRIPTION = 7853;

    private static final int VERSION = 2;
    private static final int HEADER_SIZE = 16;
    private static final int LAST_ADDITIONAL_TEXT = 10;

    private final List<byte[]> tables = new ArrayList<>();
    private final byte[] texts;
    /**
     * How many bytes of each table indexes may still use. Indexes that do not overlap fit in
     * their table, so a reply cannot ask for more work.
     */
    private final int[] left;

    private record Entry(long key, long offset) {}

    private TextLibrary(Explored object, int tableCount) throws S7CommPlusException {
        if (object.attributes.get(OFFSETS) instanceof Value.BlobArray array) {
            array.values().forEach(table -> tables.add(table.data()));
        }
        texts = object.blob(STRINGS);
        if (tables.size() != tableCount || texts == null) {
            throw new S7CommPlusException(String.format("Text library 0x%08X has no %d index tables and texts",
                    object.relationId, tableCount));
        }
        for (byte[] table : tables) {
            if (!sized(table, 12)) {
                throw new S7CommPlusException(String.format("Text library 0x%08X has an unknown index table", object.relationId));
            }
        }
        if (!sized(texts, 4)) {
            throw new S7CommPlusException(String.format("Text library 0x%08X has unknown texts", object.relationId));
        }
        left = tables.stream().mapToInt(table -> table.length).toArray();
    }

    private static long littleEndian(byte[] data, long offset, int size) {
        long value = 0;
        for (int i = size - 1; i >= 0; i--) {
            value = value << 8 | (data[(int) offset + i] & 0xff);
        }
        return value;
    }

    private static boolean sized(byte[] data, int size) {
        return data.length >= size + 4 && littleEndian(data, 0, 4) == VERSION && littleEndian(data, size, 4) == data.length;
    }

    /** The records of the index at {@code offset} of a table, each a key of {@code keySize} bytes and an offset. */
    private List<Entry> records(int table, long offset, int keySize) throws S7CommPlusException {
        byte[] data = tables.get(table);
        if (offset + 4 > data.length) {
            throw new S7CommPlusException("Text library table of " + data.length + " bytes has no index at " + offset);
        }
        long count = littleEndian(data, offset, 4);
        long size = count * (keySize + 4);
        if (size > data.length - offset - 4 || 4 + size > left[table]) {
            throw new S7CommPlusException("Text library index of " + count + " records does not fit in its table of "
                    + data.length + " bytes");
        }
        left[table] -= (int) (4 + size);
        List<Entry> out = new ArrayList<>();
        for (long at = offset + 4; at < offset + 4 + size; at += keySize + 4) {
            out.add(new Entry(littleEndian(data, at, keySize), littleEndian(data, at + keySize, 4)));
        }
        return out;
    }

    private String text(long offset) throws S7CommPlusException {
        long start = offset + 2;
        if (start <= texts.length) {
            long end = start + littleEndian(texts, offset, 2);
            if (end <= texts.length) {
                return new String(texts, (int) start, (int) (end - start), StandardCharsets.UTF_8);
            }
        }
        throw new S7CommPlusException("The text at " + offset + " does not fit in the text library of " + texts.length + " bytes");
    }

    static List<TextLists.TextList> textLists(List<Explored> roots, long languageId) throws S7CommPlusException {
        TextLibrary library = new TextLibrary(Explored.find(roots, TEXT_LISTS_BASE + languageId), 2);
        List<TextLists.TextList> out = new ArrayList<>();
        for (Entry list : library.records(0, HEADER_SIZE, 2)) {
            Map<Integer, String> texts = new LinkedHashMap<>();
            for (Entry value : library.records(1, list.offset(), 2)) {
                texts.put((int) value.key(), library.text(value.offset()));
            }
            out.add(new TextLists.TextList((int) list.key(), languageId, texts));
        }
        return out;
    }

    static List<Alarms.ConfiguredAlarm> alarmTexts(List<Explored> roots, long languageId) throws S7CommPlusException {
        TextLibrary library = new TextLibrary(Explored.find(roots, ALARM_TEXTS_BASE + languageId), 3);
        Map<Long, Alarms.ConfiguredAlarm> out = new LinkedHashMap<>();
        for (Entry block : library.records(0, HEADER_SIZE, 4)) {
            for (Entry alarm : library.records(1, block.offset(), 2)) {
                String[] texts = new String[LAST_ADDITIONAL_TEXT + 1];
                Arrays.fill(texts, "");
                for (Entry kind : library.records(2, alarm.offset(), 1)) {
                    if (kind.key() <= LAST_ADDITIONAL_TEXT) { // 255 is no text but a number of unknown meaning
                        texts[(int) kind.key()] = library.text(kind.offset());
                    }
                }
                long id = block.key() << 32 | alarm.key() << 16;
                out.put(id, new Alarms.ConfiguredAlarm(id, new Alarms.AlarmText(languageId, texts[0], texts[1],
                        Arrays.asList(texts).subList(2, texts.length))));
            }
        }
        return new ArrayList<>(out.values());
    }

    static List<Long> languages(List<Explored> roots) throws S7CommPlusException {
        Explored container = Explored.find(roots, TEXT_CONTAINER_RID);
        Set<Long> out = new LinkedHashSet<>();
        Value value = container.attributes.get(LANGUAGES);
        if (value instanceof Value.Array array) {
            int size = DataType.arrayElementSize(array.datatype());
            byte[] raw = array.elements();
            for (int at = 0; at < raw.length; at += size) {
                try { // an array holds its elements in a fixed width
                    String number = size > 2 ? null : ObjectTree.pythonInt(
                            new Value.Scalar(PValue.decodeBody(array.datatype(), new ByteReader(raw, at, at + size))));
                    if (number != null) {
                        out.add(Long.parseLong(number));
                    }
                } catch (DecodeException e) {
                    throw new S7CommPlusException("Malformed project languages", e);
                }
            }
        } else if (value != null && container.unsigned(LANGUAGES) != null) {
            out.add(container.unsigned(LANGUAGES));
        }
        for (Explored child : container.children) {
            if ((child.relationId & 0xffff0000L) == LANGUAGE_TEXTS_BASE) {
                out.add(child.relationId & 0xffff);
            }
        }
        out.removeIf(language -> language <= 0 || language > 0xffffffffL);
        return new ArrayList<>(out);
    }

    /** The numbers of the system diagnostics' text lists by name. */
    static Map<String, Integer> textListNames(List<Explored> roots) throws S7CommPlusException {
        byte[] data = Explored.find(roots, SYSTEM_DIAGNOSTICS_RID).blob(TEXT_LIST_NAMES);
        Map<String, Integer> out = new LinkedHashMap<>();
        if (data == null || data.length == 0) {
            return out;
        }
        if (data.length < 4 || OracleKinds.u32(data, 0) * 4 > data.length - 4) {
            throw new S7CommPlusException("The text list names do not fit in " + data.length + " bytes");
        }
        int names = 4 + 4 * (int) OracleKinds.u32(data, 0);
        for (int entry = 4; entry < names; entry += 4) {
            int number = OracleKinds.u16(data, entry);
            int start = names + OracleKinds.u16(data, entry + 2);
            int end = start;
            while (end < data.length && data[end] != 0) {
                end++;
            }
            if (end >= data.length) {
                throw new S7CommPlusException("The name of text list " + number + " has no end");
            }
            out.put(new String(data, start, end - start, StandardCharsets.UTF_8), number);
        }
        return out;
    }

    private static long number(String text) throws S7CommPlusException {
        java.math.BigInteger value = BlockInterface.pyBigInt(text, 10);
        if (value == null || value.bitLength() > 63) {
            throw new S7CommPlusException("not a number: " + text);
        }
        return value.longValue();
    }

    private static Map<Long, String> localized(Element element, String tag) throws S7CommPlusException {
        Map<Long, String> out = new LinkedHashMap<>();
        for (Element text : BlockInterface.children(element, tag)) {
            long language = number(BlockInterface.get(text, "LCID", "0"));
            if (language < 0 || language > 0xffffffffL) {
                throw new S7CommPlusException(language + " is not an LCID");
            }
            String shown = BlockInterface.text(text);
            out.put(language, shown == null ? "" : shown);
        }
        return out;
    }

    private static Alarms.AlarmClass alarmClass(Element element) throws S7CommPlusException {
        String priority = BlockInterface.get(element, "Prio");
        String acknowledge = BlockInterface.get(element, "Ack");
        return new Alarms.AlarmClass(number(BlockInterface.get(element, "Id", "")), BlockInterface.get(element, "Name", ""),
                priority == null ? null : number(priority),
                acknowledge == null ? null : acknowledge.equalsIgnoreCase("true") || acknowledge.equals("1"),
                localized(element, "DisplayName"), localized(element, "ShortName"));
    }

    /**
     * The alarm classes by id: the two every TIA project has, and those of the blocks' attribute
     * 7853, a sparse array of XML documents of which one is an AlarmClassList. Of a class listed
     * twice the last one counts, with the names of both.
     */
    static List<Alarms.AlarmClass> alarmClasses(List<Explored> roots) throws S7CommPlusException {
        Map<Long, Alarms.AlarmClass> out = new TreeMap<>();
        out.put(33L, new Alarms.AlarmClass(33, "Acknowledgement", 0L, true, Map.of(), Map.of()));
        out.put(34L, new Alarms.AlarmClass(34, "No Acknowledgement", 0L, false, Map.of(), Map.of()));
        for (Explored object : Explored.find(roots, Protocol.Ids.NATIVE_THE_PLC_PROGRAM_RID).walk()) {
            for (byte[] document : object.sparseBlobs(BLOCK_ALARM_DESCRIPTION).values()) {
                if (!new String(document, StandardCharsets.ISO_8859_1).contains("<AlarmClassList")) {
                    continue;
                }
                try {
                    String text = Legitimation.strictUtf8(document);
                    if (text == null) {
                        throw new S7CommPlusException("not UTF-8");
                    }
                    for (Element element : BlockInterface.children(Blobs.parseXml(text).getDocumentElement(), "AlarmClass")) {
                        Alarms.AlarmClass read = alarmClass(element);
                        Alarms.AlarmClass known = out.get(read.id());
                        out.put(read.id(), known == null ? read : known.mergedWith(read));
                    }
                } catch (S7CommPlusException e) {
                    throw new S7CommPlusException(String.format("The alarm classes of block 0x%08X are malformed: %s",
                            object.relationId, e.getMessage()), e);
                }
            }
        }
        return new ArrayList<>(out.values());
    }
}
