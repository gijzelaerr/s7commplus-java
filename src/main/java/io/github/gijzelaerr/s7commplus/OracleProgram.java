package io.github.gijzelaerr.s7commplus;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * The conformance corpus's kinds of a program's texts, alarm classes, folders, tag flags, limits,
 * snapshots, traces and block watches; s7commplus-lean's DecodeMain.lean describes what each
 * answer holds. Checks that only s7commplus-lean makes live here, not in the library.
 */
final class OracleProgram {
    private OracleProgram() {}

    /** Reads the numbers and texts of a case, one after another. */
    private static final class Case {
        final ByteReader in;

        Case(byte[] data) {
            in = new ByteReader(data);
        }

        byte[] raw() throws DecodeException {
            return in.bytes(in.u16());
        }

        String text() throws DecodeException {
            String text = Legitimation.strictUtf8(raw());
            if (text == null) {
                throw DecodeException.invalid("not UTF-8");
            }
            return text;
        }

        List<Long> ids() throws DecodeException {
            List<Long> out = new ArrayList<>();
            for (int n = in.u8(); n > 0; n--) {
                out.add(in.u32());
            }
            return out;
        }

        int version() throws DecodeException {
            return switch (in.u8()) {
                case 0 -> Protocol.V1;
                case 1 -> Protocol.V2;
                default -> throw DecodeException.invalid("unknown version");
            };
        }
    }

    static String answer(String kind, byte[] data) throws DecodeException, java.io.IOException {
        return switch (kind) {
            case "textlists" -> textLists(data);
            case "alarmtexts" -> alarmTexts(data);
            case "languages" -> languages(data);
            case "listnames" -> joined(",", TextLibrary.textListNames(objects(data)).entrySet(),
                    name -> hex(name.getKey()) + "=" + name.getValue());
            case "alarmclasses" -> joined(";", TextLibrary.alarmClasses(objects(data)),
                    c -> slashed(c.id(), hex(c.name()), opt(c.priority()), flag(c.acknowledge()), localized(c.displayNames()),
                            localized(c.shortNames())));
            case "hmiinfo" -> {
                Alarms.HmiInfo i = Alarms.HmiInfo.decode(data);
                yield i == null ? null : slashed(i.syntaxId(), i.version(), i.clientAlarmId(), i.priority(), opt(i.alarmClass()),
                        opt(i.producer()), opt(i.groupId()), opt(i.flags()));
            }
            case "listtext" -> listText(data);
            case "program" -> program(data);
            case "cpuvars" -> cpuVariables(data);
            case "snapvalue" -> snapshotValue(data);
            case "traces" -> joined(";", Traces.traces(objects(data)),
                    t -> slashed(t.objectId(), hex(t.name()), flag(t.enabled()), flag(t.permanent()), microseconds(t.created()),
                            unsigned(t.bufferSize()), hexes(t.request(), t.trigger(), t.interpretation(), t.clientData(),
                                    t.result(), t.samples()), flag(t.completed())));
            case "measurements" -> joined(";", Traces.storedTraces(objects(data)),
                    t -> slashed(t.objectId(), hex(t.name()), microseconds(t.activated()), microseconds(t.saved()),
                            unsigned(t.sequenceNumber()), unsigned(t.bufferSize()),
                            hexes(t.request(), t.trigger(), t.interpretation(), t.result(), t.samples())));
            case "watch" -> watch(data);
            case "jobrequest" -> jobRequest(data);
            case "blocktype" -> {
                Case c = new Case(data);
                long classId = c.in.u32();
                Client.ProgramObject o = new Client.ProgramObject(c.in.u32(), classId, "", null, null, false, false, c.in.u32());
                c.in.finish();
                yield opt(o.blockType()) + "/" + flag(o.isFailsafe());
            }
            case "tagflags" -> tagFlags(data);
            case "findblock" -> findBlock(data);
            default -> null;
        };
    }

    private static List<Explored> objects(byte[] reply) throws S7CommPlusException {
        List<List<Item>> trees = OracleKinds.strictExplore(reply);
        if (trees == null) {
            throw new S7CommPlusException("not an EXPLORE reply");
        }
        return Explored.of(trees);
    }

    private static String hex(String text) {
        return OracleKinds.strHex(text);
    }

    private static String hexes(byte[]... blobs) {
        return joined("/", Arrays.asList(blobs), ByteWriter::hex);
    }

    private static String opt(Object value) {
        return OracleKinds.opt(value);
    }

    private static String unsigned(Long value) {
        return value == null ? "-" : Long.toUnsignedString(value);
    }

    private static String flag(Boolean value) {
        return value == null ? "-" : value ? "1" : "0";
    }

    private static String microseconds(Instant time) {
        return time == null ? "-" : Long.toString(time.getEpochSecond() * 1_000_000 + time.getNano() / 1000);
    }

    private static String localized(Map<Long, String> texts) {
        return joined(",", texts.entrySet(), text -> text.getKey() + "=" + hex(text.getValue()));
    }

    private static String slashed(Object... fields) {
        return joined("/", Arrays.asList(fields), Object::toString);
    }

    private static <T> String joined(String separator, Iterable<T> items, Function<T, String> show) {
        StringJoiner out = new StringJoiner(separator);
        for (T item : items) {
            out.add(show.apply(item));
        }
        return out.toString();
    }

    private static String textLists(byte[] data) throws DecodeException, S7CommPlusException {
        Case c = new Case(data);
        int language = c.in.u16();
        return joined(";", TextLibrary.textLists(objects(c.in.rest()), language), list -> slashed(list.number(), list.languageId(),
                joined(",", new TreeMap<>(list.texts()).entrySet(), text -> text.getKey() + "=" + hex(text.getValue()))));
    }

    private static String alarmTexts(byte[] data) throws DecodeException, S7CommPlusException {
        Case c = new Case(data);
        int language = c.in.u16();
        List<Alarms.ConfiguredAlarm> alarms = TextLibrary.alarmTexts(objects(c.in.rest()), language);
        alarms.sort(Comparator.comparing(Alarms.ConfiguredAlarm::cpuAlarmId, Long::compareUnsigned));
        return joined(";", alarms, a -> slashed(Long.toUnsignedString(a.cpuAlarmId()), hex(a.texts().infoText()),
                hex(a.texts().alarmText()), joined("/", a.texts().additionalTexts(), OracleProgram::hex)));
    }

    private static String languages(byte[] data) throws S7CommPlusException {
        List<Explored> objects = objects(data);
        // s7commplus-lean reads only an array of UInt, as PLCs send it.
        Explored container = Explored.find(objects, TextLibrary.TEXT_CONTAINER_RID);
        if (container.attributes.containsKey(TextLibrary.LANGUAGES)
                && !(container.attributes.get(TextLibrary.LANGUAGES) instanceof Value.Array array
                        && array.datatype() == DataType.UINT)) {
            return null;
        }
        return joined(",", TextLibrary.languages(objects), Object::toString);
    }

    private static String listText(byte[] data) throws DecodeException {
        Case c = new Case(data);
        int language = c.in.u16();
        Map<String, Integer> names = new LinkedHashMap<>(TextLists.PRODIAG_NAMES);
        for (int n = c.in.u8(); n > 0; n--) {
            names.put(c.text(), c.in.u16());
        }
        List<TextLists.TextList> lists = new ArrayList<>();
        for (int n = c.in.u8(); n > 0; n--) {
            int number = c.in.u16();
            int listLanguage = c.in.u16();
            int value = c.in.u16();
            lists.add(new TextLists.TextList(number, listLanguage,
                    Map.of(value, new String(c.raw(), java.nio.charset.StandardCharsets.UTF_8))));
        }
        List<Alarms.Blob> values = new ArrayList<>();
        for (int n = c.in.u8(); n > 0; n--) {
            values.add(new Alarms.Blob(c.in.u32(), c.raw()));
        }
        String text = new String(c.in.rest(), java.nio.charset.StandardCharsets.UTF_8);
        return hex(AlarmTextFiller.fill(text, values, new TextLists(List.of(), lists, names), language));
    }

    private static String program(byte[] data) throws S7CommPlusException {
        ProgramStructure p = ProgramStructure.parse(objects(data));
        if (p.xml().indexOf('\ufffd') >= 0) {
            return null; // s7commplus-lean refuses a document that is not UTF-8
        }
        Function<List<String>, String> folder = names -> joined(">", names, OracleProgram::hex);
        return joined(";", p.blocks(), b -> slashed(b.relationId(), b.number(), hex(b.name()), hex(b.blockType()), hex(b.subtype()),
                hex(b.language()), hex(b.modified()), folder.apply(b.folder())))
                + "|" + joined(";", p.tagTables(), t -> slashed(hex(t.name()), hex(t.modified()), folder.apply(t.folder())));
    }

    static String cpuVariables(byte[] data) throws DecodeException, S7CommPlusException {
        Case c = new Case(data);
        int what = c.in.u8();
        if (what == 2) {
            return memory(c.raw(), c.in.rest());
        }
        if (what > 1) {
            return null;
        }
        int count = what == 0 ? CpuUsage.CYCLE_TIME_VARIABLES.size() : CpuUsage.LIMIT_COUNT;
        Map<Integer, BigInteger> values = CpuUsage.variables(c.in.rest(), count, "read");
        List<Integer> order = what == 0 ? List.of(4, 3, 2, 1, 0) : List.of(0, 1, 2, 3, 4, 5, 6, 7);
        return joined("/", order, i -> opt(values.get(i)));
    }

    static String memory(byte[] reply, byte[] card) throws S7CommPlusException {
        CpuUsage.MemoryUsage m = CpuUsage.memoryUsage(CpuUsage.variables(reply, CpuUsage.MEMORY_VARIABLES.size(), "read"),
                CpuUsage.variables(card, CpuUsage.MEMORY_CARD_VARIABLES.size(), null));
        return joined("/", Arrays.asList(m.load(), m.work(), m.code(), m.data(), m.retain()),
                area -> area == null ? "-" : area.total() + ":" + area.used());
    }

    private static String snapshotValue(byte[] data) throws DecodeException, S7CommPlusException {
        Case c = new Case(data);
        int[] datatypes = {DataType.RID, DataType.ULINT, DataType.BLOB, DataType.UDINT};
        int what = c.in.u8();
        if (what >= datatypes.length) {
            return null;
        }
        PValue value = DataBlockSnapshot.value(c.in.rest(), datatypes[what], "read");
        return what == 2 ? ByteWriter.hex(value.data()) : Long.toUnsignedString(value.bits());
    }

    private static String watch(byte[] data) throws DecodeException {
        Case c = new Case(data);
        int offset = c.in.u16();
        Traces.BlockWatchResult result = Traces.watchResult(Notification.decode(c.in));
        String point = "end/end";
        if (offset <= result.data().length - 4) {
            Traces.WatchPoint reached = result.watchPoint(offset);
            point = flag(reached.rlo()) + "/" + reached.executions();
        }
        return slashed(result.sequenceNumber(), flag(result.enabled()), ByteWriter.hex(result.data()), point);
    }

    private static String jobRequest(byte[] data) throws DecodeException {
        Case c = new Case(data);
        byte[] payload;
        switch (c.in.u8()) {
            case 0 -> {
                int version = c.version();
                payload = CpuUsage.variablesPayload(c.in.u32(), c.ids(), version);
            }
            case 1 -> payload = Requests.getVarSubstreamedPayload(c.in.u32(), c.ids());
            case 2 -> payload = Requests.setVarSubstreamedPayload(c.in.u32(), c.ids(), c.in.rest());
            case 3 -> payload = CpuUsage.limitsPayload(c.version());
            case 4 -> {
                String name = c.text();
                byte[] request = c.raw();
                byte[] trigger = c.raw();
                byte[] interpretation = c.raw();
                long bufferSize = c.in.u32();
                int flags = c.in.u8();
                if (flags > 3) {
                    return null;
                }
                payload = new Traces.Job(name, request, trigger, interpretation, bufferSize, (flags & 1) != 0 ? c.raw() : null,
                        (flags & 2) != 0, true).payload();
            }
            case 5 -> payload = Traces.watchPayload(c.in.u32(), c.text(), c.raw(), c.raw());
            case 6 -> payload = Traces.watchSubscriptionPayload(c.in.u32(), c.in.u32(), c.in.u32(), c.text());
            default -> {
                return null;
            }
        }
        c.in.finish();
        return ByteWriter.hex(payload);
    }

    private static String findBlock(byte[] data) throws DecodeException, S7CommPlusException {
        Case c = new Case(data);
        List<Client.ProgramObject> objects = new ArrayList<>();
        for (int n = c.in.u8(); n > 0; n--) {
            long rid = c.in.u32();
            long classId = c.in.u32();
            String name = c.text();
            long number = c.in.u32();
            objects.add(new Client.ProgramObject(rid, classId, name, number == 0 ? null : number));
        }
        List<String> types = List.of("DB", "FB", "FC", "OB", "SFB", "SFC");
        int index = c.in.u8();
        String type = index < types.size() ? types.get(index) : "OB";
        boolean byName = c.in.u8() == 0;
        String name = byName ? c.text() : null;
        long number = byName ? 0 : c.in.u32();
        c.in.finish();
        if (!byName && (number < 1 || number > 0xffff)) {
            return null;
        }
        return Long.toString(!byName && type.equals("DB") ? Protocol.Ids.DB_ACCESS_AREA_BASE | number
                : Client.findBlock(objects, type, name, (int) number));
    }

    /** Retain, accessible, writable and visible of every tag of a small program. */
    private static String tagFlags(byte[] data) throws DecodeException, S7CommPlusException {
        Case c = new Case(data);
        List<TypeInfoTree.PObject> types = new ArrayList<>();
        for (int n = c.in.u8(); n > 0; n--) {
            long rid = c.in.u32();
            c.in.u32(); // its size
            int start = c.in.offset();
            TypeInfo.VartypeList.decode(c.in);
            int middle = c.in.offset();
            TypeInfo.VarnameList.decode(c.in);
            TypeInfoTree.PObject type = TypeInfoTree.type(rid, Arrays.copyOfRange(data, start, middle),
                    Arrays.copyOfRange(data, middle, c.in.offset()));
            for (TypeInfoTree.VartypeElement element : type.vartypes) {
                if ((element.offsetInfo.oneDim || element.offsetInfo.multiDim) && element.offsetInfo.arrayElementCount > 1000) {
                    return null;
                }
            }
            if (!type.vartypes.isEmpty()) {
                types.add(type);
            }
        }
        List<TypeInfoTree.Node> roots = new ArrayList<>();
        for (int n = c.in.u8(); n > 0; n--) {
            String name = c.text();
            long area = c.in.u32();
            roots.add(TypeInfoTree.Node.root(name, area, c.in.u32()));
        }
        for (int n = c.in.u8(); n > 0; n--) {
            c.text(); // a name to find
        }
        TypeInfoTree.buildTree(roots, types);
        List<Tag> tags = TypeInfoTree.flatten(roots);
        return tags.size() > 1000 ? null : joined(";", tags, tag -> hex(tag.name()) + "/" + flag(tag.declared().retain())
                + flag(tag.declared().accessible()) + flag(tag.declared().writable()) + flag(tag.declared().visible()));
    }
}
