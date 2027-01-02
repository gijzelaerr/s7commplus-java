package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The client against the Python s7commplus emulator ({@code integration/emulator.py}). Runs with
 * the interpreter in {@code S7COMMPLUS_PYTHON} (default {@code python3}); skipped when that has no
 * s7commplus package, unless {@code S7COMMPLUS_REQUIRE_EMULATOR} is set, as CI does.
 */
class EmulatorTest {
    private static final String LEGACY_DEVICE = "1;6ES7 512-1DK01-0AB0 ;V2.9";
    private static final String NEW_DEVICE = "1;6ES7 512-1DK01-0AB0 ;V3.1";
    /** The emulator's key2 for SessionKey sessions (integration/emulator.py). */
    private static final byte[] KEY2 = new byte[24];

    static {
        for (int i = 0; i < KEY2.length; i++) {
            KEY2[i] = (byte) (100 + i);
        }
    }

    /** A running emulator; closing it closes its stdin and waits for it to exit. */
    static final class Emulator implements AutoCloseable {
        final Process process;
        final int port;
        final Path certificate;
        private BufferedReader output;

        Emulator(String... arguments) throws IOException {
            List<String> command = new ArrayList<>();
            String python = System.getenv().getOrDefault("S7COMMPLUS_PYTHON", "python3");
            command.add(python);
            command.add(Path.of("integration", "emulator.py").toString());
            command.addAll(List.of(arguments));
            Process started;
            try {
                started = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
            } catch (IOException e) {
                skipOrFail("cannot run " + python + ": " + e.getMessage());
                throw e;
            }
            process = started;
            BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            output = out;
            String portLine = out.readLine();
            String certLine = out.readLine();
            if (portLine == null || certLine == null) {
                process.destroy();
                skipOrFail("the emulator did not start (is s7commplus installed for " + python + "?)");
            }
            port = Integer.parseInt(portLine.trim());
            certificate = certLine.trim().equals("-") ? null : Path.of(certLine.trim());
        }

        private static void skipOrFail(String reason) {
            if (System.getenv("S7COMMPLUS_REQUIRE_EMULATOR") != null) {
                throw new AssertionError(reason);
            }
            Assumptions.abort(reason);
        }

        Client connect() throws IOException {
            return connect(null, "");
        }

        Client connect(String password, String username) throws IOException {
            return connect(password, username, null);
        }

        Client connect(String password, String username, Boolean bouncyCastle) throws IOException {
            Client client = new Client();
            client.connect("127.0.0.1", port, options(bouncyCastle), password, username);
            return client;
        }

        /** The connect options for this emulator, which verify its certificate on TLS. */
        Connection.Options options(Boolean bouncyCastle) {
            Connection.Options options = new Connection.Options().timeout(5000).sessionKeyKey2ForTesting(KEY2);
            if (certificate != null) {
                TlsOptions tls = new TlsOptions().caCertificates(certificate);
                if (bouncyCastle != null) {
                    tls.bouncyCastle(bouncyCastle);
                }
                options.tls(tls);
            }
            return options;
        }

        /** Runs one of emulator.py's stdin commands (it changes the program as a download would). */
        void command(String line) throws IOException {
            process.getOutputStream().write((line + "\n").getBytes(StandardCharsets.UTF_8));
            process.getOutputStream().flush();
            assertEquals("ok", output.readLine(), line);
        }

        @Override
        public void close() throws IOException {
            process.getOutputStream().close();
            try {
                if (!process.waitFor(10, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
            }
        }
    }

    private static byte[] range(int from, int to) {
        byte[] bytes = new byte[to - from];
        for (int i = from; i < to; i++) {
            bytes[i - from] = (byte) i;
        }
        return bytes;
    }

    private static void readAndWrite(Client client) throws IOException {
        assertArrayEquals(range(0, 16), client.dbRead(1, 0, 16));
        assertArrayEquals(range(2, 6), client.dbRead(1, 2, 4));
        client.dbWrite(7, 0, new byte[] {1, 2, 3, 4});
        assertArrayEquals(new byte[] {1, 2, 3, 4}, client.dbRead(7, 0, 4));
        client.dbWrite(7, 1, new byte[] {9});
        assertArrayEquals(new byte[] {1, 9, 3, 4}, client.dbRead(7, 0, 4));
        List<byte[]> values = client.dbReadMulti(List.of(new Client.DbRange(1, 4, 2), new Client.DbRange(7, 0, 2)));
        assertEquals(2, values.size());
        assertArrayEquals(new byte[] {4, 5}, values.get(0));
        assertArrayEquals(new byte[] {1, 9}, values.get(1));
        client.dbWriteMulti(List.of(new Client.DbWrite(7, 0, new byte[] {0, 0}), new Client.DbWrite(7, 2, new byte[] {7})));
        assertArrayEquals(new byte[] {0, 0, 7, 4}, client.dbRead(7, 0, 4));
    }

    @Test
    void plainV1Session() throws Exception {
        try (Emulator emulator = new Emulator(); Client client = emulator.connect()) {
            assertEquals(Protocol.V1, client.connection().protocolVersion());
            assertFalse(client.connection().tlsActive());
            assertTrue(client.connection().sessionId() != 0);
            readAndWrite(client);
        }
    }

    @Test
    void largeReadAcrossFragments() throws Exception {
        byte[] expected = new byte[256];
        for (int i = 0; i < expected.length; i++) {
            expected[i] = (byte) i;
        }
        try (Emulator emulator = new Emulator("--max-pdu", "64"); Client client = emulator.connect()) {
            assertArrayEquals(expected, client.dbRead(3, 0, 256));
            readAndWrite(client);
        }
    }

    @Test
    void listsDatablocks() throws Exception {
        try (Emulator emulator = new Emulator(); Client client = emulator.connect()) {
            List<Long> numbers = new ArrayList<>();
            for (Client.ProgramObject block : client.listDatablocks()) {
                assertTrue(block.isDatablock());
                numbers.add(block.number());
            }
            assertTrue(numbers.containsAll(List.of(1L, 3L, 7L)), numbers.toString());
        }
    }

    @Test
    void missingDatablockFails() throws Exception {
        try (Emulator emulator = new Emulator(); Client client = emulator.connect()) {
            assertThrows(S7CommPlusException.class, () -> client.dbRead(99, 0, 4));
            // The session survives the failed read.
            assertArrayEquals(range(0, 4), client.dbRead(1, 0, 4));
        }
    }

    @Test
    void tlsV2Session() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls"); Client client = emulator.connect()) {
            assertTrue(client.connection().tlsActive());
            assertEquals(Protocol.V2, client.connection().protocolVersion());
            readAndWrite(client);
        }
    }

    @Test
    void tlsSessionWithFragmentedReplies() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls", "--max-pdu", "64"); Client client = emulator.connect()) {
            assertTrue(client.connection().tlsActive());
            assertEquals(256, client.dbRead(3, 0, 256).length);
            readAndWrite(client);
        }
    }

    @Test
    void legacyLegitimation() throws Exception {
        String[] arguments = {"--version", "2", "--tls", "--device", LEGACY_DEVICE, "--protection-level", "3", "--password", "secret"};
        try (Emulator emulator = new Emulator(arguments)) {
            try (Client client = emulator.connect()) {
                assertEquals(3L, client.protectionLevel());
                assertThrows(S7CommPlusException.AuthenticationException.class, () -> client.authenticate("wrong", ""));
                assertEquals(3L, client.protectionLevel());
                client.authenticate("secret", "");
                assertEquals(0L, client.protectionLevel());
                assertArrayEquals(range(2, 6), client.dbRead(1, 2, 4));
            }
            try (Client client = emulator.connect("secret", "")) {
                assertEquals(0L, client.protectionLevel());
            }
        }
    }

    private static String browseLine(Tag tag) {
        StringBuilder dims = new StringBuilder();
        for (Tag.Dimension d : tag.arrayDimensions()) {
            if (dims.length() > 0) {
                dims.append(',');
            }
            dims.append(d.lowerBound()).append(':').append(d.elementCount());
        }
        return String.join("\t", tag.name(), tag.accessSequence(), tag.dataType(), Long.toString(tag.optAddress()),
                Integer.toString(tag.optBitOffset()), Long.toString(tag.nonoptAddress()), Long.toString(tag.nonoptBitOffset()),
                Long.toString(tag.symbolCrc()), Integer.toString(tag.stringLength()), dims.toString());
    }

    /** integration/browse.py's output: Python's browse() lines, then "--" and the read values. */
    private static List<String> pythonBrowse(int port, List<String> read) throws Exception {
        return pythonBrowse(port, "--read", read);
    }

    /** integration/browse.py's output in a mode: --read (raw values) or --values (read_values). */
    private static List<String> pythonBrowse(int port, String mode, List<String> names) throws Exception {
        List<String> command = new ArrayList<>(List.of(System.getenv().getOrDefault("S7COMMPLUS_PYTHON", "python3"),
                Path.of("integration", "browse.py").toString(), Integer.toString(port)));
        if (!names.isEmpty()) {
            command.add(mode);
            command.addAll(names);
        }
        Process process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        List<String> lines = new ArrayList<>();
        try (BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line = out.readLine(); line != null; line = out.readLine()) {
                lines.add(line);
            }
        }
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), "browse.py failed");
        return lines;
    }

    @Test
    void browseMatchesPython() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            List<Tag> tags = client.browse();
            List<String> names = new ArrayList<>();
            List<String> ours = new ArrayList<>();
            for (Tag tag : tags) {
                names.add(tag.name());
                ours.add(browseLine(tag));
            }
            List<String> theirs = pythonBrowse(emulator.port, names);
            int separator = theirs.indexOf("--");
            assertEquals(theirs.subList(0, separator), ours);
            assertTrue(tags.size() > 70, "browse listed " + tags.size() + " tags");
            assertTrue(names.contains("DB41.aBool2d[2,4]") && names.contains("DB6.wide"), names.toString());

            List<byte[]> values = client.readTags(names);
            List<String> ourValues = new ArrayList<>();
            for (byte[] value : values) {
                ourValues.add(value == null ? "-" : HexFormat.of().formatHex(value));
            }
            assertEquals(theirs.subList(separator + 1, theirs.size()), ourValues);
        }
    }

    /** The values Python's read_values gives for names, in value_text.py's form. */
    private static List<String> pythonValues(int port, List<String> names) throws Exception {
        List<String> lines = pythonBrowse(port, "--values", names);
        return lines.subList(lines.indexOf("--") + 1, lines.size());
    }

    private static List<String> texts(List<Object> values) {
        List<String> out = new ArrayList<>();
        for (Object value : values) {
            out.add(ValueText.text(value));
        }
        return out;
    }

    @Test
    void typedValuesMatchPython() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            // The emulator serves only some of DB41's members: take the top-level names whose
            // leaves all read, and DB6 as a whole.
            List<Tag> tags = client.browse();
            List<String> leafNames = new ArrayList<>();
            for (Tag tag : tags) {
                leafNames.add(tag.name());
            }
            List<byte[]> raws = client.readTags(leafNames);
            Map<String, Boolean> readable = new LinkedHashMap<>();
            for (int i = 0; i < tags.size(); i++) {
                String top = tags.get(i).name().replaceFirst("^([^.]+\\.[^.\\[]+).*$", "$1");
                readable.merge(top, raws.get(i) != null, Boolean::logicalAnd);
            }
            List<String> names = new ArrayList<>(List.of("DB6"));
            readable.forEach((name, ok) -> {
                if (ok) {
                    names.add(name);
                }
            });
            assertTrue(names.contains("DB41.aBool2d") && names.contains("DB6.speed"), names.toString());
            assertEquals(pythonValues(emulator.port, names), texts(client.readValues(names)));

            Map<String, Object> writes = new LinkedHashMap<>();
            writes.put("DB6.speed", -2.5);
            writes.put("DB6.flag", true);
            writes.put("DB6.name", "gr\u00fc\u00dfe");
            writes.put("DB6.wide", "\u4e2d\u6587 text");
            writes.put("DB6.big", new java.math.BigInteger("18446744073709551615"));
            writes.put("DB6.count", -123);
            writes.put("DB41.aBool2d", List.of(List.of(true, false, true, false, true), List.of(false, false, false, false, false),
                    List.of(true, true, true, true, true)));
            writes.put("DB41.aBool", Map.of(3, true, 9, true));
            client.writeValues(writes);
            List<String> written = new ArrayList<>(writes.keySet());
            List<String> ours = texts(client.readValues(written));
            assertEquals(pythonValues(emulator.port, written), ours);
            assertEquals(List.of("f:c004000000000000", "true", "\"gr\\u00fc\\u00dfe\"", "\"\\u4e2d\\u6587 text\"",
                    "18446744073709551615", "-123", "[[true,false,true,false,true],[false,false,false,false,false],"
                            + "[true,true,true,true,true]]"), ours.subList(0, 7));
            assertTrue(ours.get(7).matches("\\[(true|false),(true|false),(true|false),true,(true|false),(true|false),"
                    + "(true|false),(true|false),(true|false),true\\]"), ours.get(7));

            assertThrows(IllegalArgumentException.class, () -> client.writeValue("DB6.count", 40000));
            assertThrows(IllegalArgumentException.class, () -> client.writeValue("DB41.aBool", List.of(true)));
            assertThrows(S7CommPlusException.class, () -> client.readValue("DB6.missing"));
            assertEquals(-123L, client.readValue("DB6.count"));
        }
    }

    @Test
    void commentsMatchPython() throws Exception {
        try (Emulator emulator = new Emulator("--comments"); Client client = emulator.connect()) {
            Comments comments = client.getComments();
            List<String> ours = new ArrayList<>();
            ours.add("present\t" + String.join(",", comments.languagesPresent()));
            for (String name : new java.util.TreeSet<>(comments.keySet())) {
                ours.add(name + "\t" + String.join(",", comments.languages(name).keySet()) + "\t" + comments.get(name)
                        + "\t" + Objects.toString(comments.find(name, "de-DE"), "None"));
            }
            for (String query : List.of("DB1.level", "DB1.limits[1]", "DB1.motor.speed", "DB3.speed", "IArea.Drive.current",
                    "DB9.x", "IArea.Stop")) {
                ours.add("find\t" + query + "\t" + Objects.toString(comments.find(query), "None"));
            }
            Process process = new ProcessBuilder(System.getenv().getOrDefault("S7COMMPLUS_PYTHON", "python3"),
                    Path.of("integration", "comments.py").toString(), Integer.toString(emulator.port))
                    .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            List<String> theirs = new ArrayList<>();
            try (BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                for (String line = out.readLine(); line != null; line = out.readLine()) {
                    theirs.add(line);
                }
            }
            assertTrue(process.waitFor(60, TimeUnit.SECONDS));
            assertEquals(0, process.exitValue(), "comments.py failed");
            assertEquals(theirs, ours);
            assertEquals("Plant motor speed", comments.get("DB1.motor.speed"));
            assertEquals(11, comments.size());
        }
    }

    /** The lines that a script of integration/ prints about an emulator. */
    private static List<String> output(String script, Emulator emulator, String... arguments) throws Exception {
        List<String> command = new ArrayList<>(List.of(System.getenv().getOrDefault("S7COMMPLUS_PYTHON", "python3"),
                Path.of("integration", script).toString(), Integer.toString(emulator.port)));
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        List<String> lines = new ArrayList<>();
        try (BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line = out.readLine(); line != null; line = out.readLine()) {
                lines.add(line);
            }
        }
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), script + " failed");
        return lines;
    }

    @Test
    void blockPropertiesMatchPython() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            List<String> ours = new ArrayList<>();
            for (int number : List.of(1, 6, 41)) {
                ours.addAll(BlockPropertiesTest.lines(client.blockProperties(number)));
                ours.add("");
            }
            assertEquals(output("block_props.py", emulator, "1", "6", "41"), ours);
            assertTrue(ours.contains("number\t6"), ours.toString());

            String name = client.listDatablocks().get(0).name();
            assertEquals(client.blockProperties(name).number(), client.listDatablocks().get(0).number());
            assertThrows(S7CommPlusException.class, () -> client.blockProperties("NoSuchBlock"));
            assertThrows(S7CommPlusException.class, () -> client.blockProperties(60, "FB"));
            assertThrows(IllegalArgumentException.class, () -> client.blockProperties(0));
            assertThrows(IllegalArgumentException.class, () -> client.blockProperties(1, "UDT"));
            assertThrows(S7CommPlusException.ReturnValueException.class, () -> client.blockProperties(999));
        }
    }

    private static String row(Object... fields) {
        List<String> out = new ArrayList<>();
        for (Object field : fields) {
            if (field instanceof byte[] bytes) {
                out.add(bytes.length == 0 ? "-" : HexFormat.of().formatHex(bytes));
            } else if (field instanceof Boolean b) {
                out.add(b ? "yes" : "no");
            } else {
                out.add(field == null ? "-" : field.toString().replace("\\", "\\\\").replace("\t", "\\t")
                        .replace("\n", "\\n").replace("\r", "\\r"));
            }
        }
        return String.join("\t", out);
    }

    private static String hexNumber(long value) {
        return "0x" + Long.toHexString(value).toUpperCase(java.util.Locale.ROOT);
    }

    private static void field(List<String> out, String name, Object value) {
        if (value != null) {
            out.add(name + " " + (value instanceof java.time.Duration d ? d.toNanos() : value));
        }
    }

    private static void area(List<String> out, String name, CpuUsage.MemoryArea area) {
        if (area != null) {
            out.add(name + " " + area.total() + " " + area.used());
        }
    }

    private static void textLists(List<String> out, TextLists lists) {
        lists.names().forEach((name, number) -> out.add(row("name", name, number)));
        for (TextLists.TextList list : lists.lists()) {
            list.texts().forEach((value, text) -> out.add(row(list.number(), list.languageId(), value, text)));
        }
    }

    /** The lines of integration/program_info.py. */
    private static List<String> programInfo(Client client) throws IOException {
        List<String> out = new ArrayList<>();
        out.add("[languages]");
        client.getLanguages().forEach(language -> out.add(language.toString()));
        out.add("[text-lists]");
        textLists(out, client.getTextLists());
        out.add("[text-lists 1033]");
        textLists(out, client.getTextLists(List.of(1033L)));
        out.add("[alarm-texts]");
        for (Alarms.ConfiguredAlarm alarm : client.getAlarmTexts()) {
            List<String> texts = new ArrayList<>(List.of(alarm.texts().infoText(), alarm.texts().alarmText()));
            texts.addAll(alarm.texts().additionalTexts());
            for (int i = 0; i < texts.size(); i++) {
                if (!texts.get(i).isEmpty()) {
                    out.add(row(Long.toUnsignedString(alarm.cpuAlarmId()), alarm.texts().languageId(),
                            i == 0 ? "info" : i == 1 ? "alarm" : "additional" + (i - 1), texts.get(i)));
                }
            }
        }
        out.add("[alarm-classes]");
        for (Alarms.AlarmClass c : client.getAlarmClasses()) {
            out.add(row("class", c.id(), c.name(), c.priority(), c.acknowledge()));
            c.displayNames().forEach((language, text) -> out.add(row("display-name", c.id(), language, text)));
            c.shortNames().forEach((language, text) -> out.add(row("short-name", c.id(), language, text)));
        }
        out.add("[limits]");
        CpuUsage.CommunicationLimits limits = client.getCommunicationLimits();
        field(out, "tags-per-read", limits.tagsPerRead());
        field(out, "tags-per-write", limits.tagsPerWrite());
        field(out, "subscriptions", limits.subscriptions());
        field(out, "subscriptions-free", limits.subscriptionsFree());
        field(out, "subscribed-tags", limits.subscribedTags());
        field(out, "subscribed-tags-free", limits.subscribedTagsFree());
        field(out, "subscription-memory", limits.subscriptionMemory());
        field(out, "subscription-memory-free", limits.subscriptionMemoryFree());
        out.add("[cycle-time]");
        CpuUsage.CycleTime cycle = client.getCycleTime();
        field(out, "current", cycle.current());
        field(out, "shortest", cycle.shortest());
        field(out, "longest", cycle.longest());
        field(out, "minimum", cycle.minimum());
        field(out, "monitoring", cycle.monitoring());
        out.add("[memory-usage]");
        CpuUsage.MemoryUsage memory = client.getMemoryUsage();
        area(out, "load", memory.load());
        area(out, "work", memory.work());
        area(out, "code", memory.code());
        area(out, "data", memory.data());
        area(out, "retain", memory.retain());
        out.add("[program-structure]");
        ProgramStructure structure = client.getProgramStructure();
        for (ProgramStructure.Block b : structure.blocks()) {
            out.add(row("block", b.relationId(), b.blockType(), b.number(), b.name(), b.subtype(), b.language(), b.modified(),
                    String.join("/", b.folder())));
        }
        for (ProgramStructure.TagTable table : structure.tagTables()) {
            out.add(row("tag-table", table.name(), table.modified(), String.join("/", table.folder())));
        }
        out.add("[tag-details]");
        for (Tag tag : client.browse()) {
            Tag.DeclaredFlags flags = tag.declared();
            out.add(row(tag.name(), flags.retain(), flags.accessible(), flags.writable(), flags.visible()));
        }
        out.add("[snapshot 1]");
        DataBlockSnapshot snapshot = client.takeSnapshot(1);
        out.add("type-info " + hexNumber(snapshot.typeInfoRid()));
        out.add("layout-stamp " + hexNumber(snapshot.layoutStamp()));
        out.add("classic " + row((Object) snapshot.classic()));
        out.add("retain " + row((Object) snapshot.retain()));
        out.add("volatile " + row((Object) snapshot.volatileValues()));
        out.add("[stored-traces]");
        for (Traces.StoredTrace t : client.getStoredTraces(true)) {
            out.add(row(hexNumber(t.objectId()), t.name(), t.activated(), t.saved(), t.sequenceNumber(), t.bufferSize(),
                    t.request(), t.trigger(), t.interpretation(), t.samples()));
        }
        out.add("[traces]");
        assertEquals(List.of(), client.getTraces(true));
        out.add("[alarm-messages]");
        return out;
    }

    @Test
    void programAndCpuMatchPython() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            List<String> theirs = output("program_info.py", emulator);
            for (String part : List.of("languages", "text-lists", "alarm-texts", "limits", "program-structure", "stored-traces")) {
                assertFalse(theirs.get(theirs.indexOf("[" + part + "]") + 1).startsWith("["), "the emulator has no " + part);
            }
            assertEquals(theirs, programInfo(client));
            TextLists lists = client.getTextLists();
            assertEquals(List.of(), client.readAlarms(null, lists));
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void programAndCpuOnEverySession(Kind kind) throws Exception {
        List<String> plain;
        try (Emulator emulator = Kind.PLAIN.emulator(); Client client = emulator.connect()) {
            plain = programInfo(client);
        }
        try (Emulator emulator = kind.emulator(); Client client = emulator.connect()) {
            assertEquals(plain, programInfo(client));
            traceJob(client);
        }
    }

    private static void traceJob(Client client) throws IOException {
        byte[] request = {1};
        byte[] trigger = {2};
        byte[] interpretation = {3};
        long id = client.createTrace(new Traces.Job("Motor", request, trigger, interpretation, 300));
        client.setTraceEnabled(id, false);
        assertEquals(false, client.getTraces(false).get(0).enabled());
        client.setTraceEnabled(id, true);
        Traces.Trace trace = client.getTraces(true).get(0);
        assertEquals(id, trace.objectId());
        assertEquals("Motor", trace.name());
        assertTrue(trace.enabled() && trace.permanent() && trace.completed());
        assertEquals(300, trace.bufferSize());
        assertArrayEquals(request, trace.request());
        assertArrayEquals(trigger, trace.trigger());
        assertArrayEquals(interpretation, trace.interpretation());
        assertArrayEquals(new byte[] {0, 1, 2, 3}, trace.samples());
        assertTrue(assertThrows(S7CommPlusException.class, () -> client.deleteTrace(1)).getMessage().contains("has no trace"));
        assertThrows(S7CommPlusException.class, () -> client.deleteStoredTrace(id));
        client.deleteTrace(id);
        assertEquals(List.of(), client.getTraces(false));
        client.deleteStoredTrace(0x71000002L);
        assertEquals(List.of(), client.getStoredTraces(false));
        assertThrows(IllegalArgumentException.class,
                () -> client.createTrace(new Traces.Job("Motor", request, new byte[0], interpretation, 300)));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void blockWatchReports(Kind kind) throws Exception {
        try (Emulator emulator = kind.emulator(); Client client = emulator.connect()) {
            long id = client.createBlockWatch("Watch", new byte[] {1}, new byte[] {2});
            long tags = subscribeToCount(client);
            for (int number = 1; number <= 2; number++) {
                Traces.BlockWatchResult result = client.receiveBlockWatchResult(id, 5000);
                assertEquals(number, result.sequenceNumber());
                assertEquals(true, result.enabled());
                assertEquals("800000010000000200000000", HexFormat.of().formatHex(result.data()));
                assertEquals(new Traces.WatchPoint(1, true), result.watchPoint(0));
                assertEquals(new Traces.WatchPoint(2, false), result.watchPoint(4));
                assertEquals(new Traces.WatchPoint(0, null), result.watchPoint(8));
                assertThrows(IndexOutOfBoundsException.class, () -> result.watchPoint(9));
            }
            // A report that arrives while another subscription is waited for is kept.
            client.writeValue("DB6.count", 7);
            client.receiveSubscriptionNotification(tags, 5000);
            assertEquals(3, client.receiveBlockWatchResult(id, 5000).sequenceNumber());
            client.deleteBlockWatch(id);
            assertThrows(IllegalArgumentException.class, () -> client.receiveBlockWatchResult(id, 10));
            client.deleteSubscription(tags);
            assertEquals(4, client.dbRead(1, 0, 4).length);
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void snapshotsLoadWithSessionRole1(Kind kind) throws Exception {
        try (Emulator emulator = kind.emulator(); Client client = emulator.connect(); Client engineering = new Client()) {
            DataBlockSnapshot snapshot = client.takeSnapshot(1);
            byte[] before = client.dbRead(1, 0, 16);
            client.dbWrite(1, 0, new byte[] {(byte) 0xa1, (byte) 0xa2});
            byte[] changed = client.dbRead(1, 0, 16);
            String refused = assertThrows(S7CommPlusException.class, () -> client.loadSnapshot(snapshot)).getMessage();
            assertTrue(refused.contains("session role 1"), refused);

            engineering.connect("127.0.0.1", emulator.port, emulator.options(null).sessionRole(1L), null, "");
            DataBlockSnapshot other = new DataBlockSnapshot(1, snapshot.typeInfoRid(), 1, snapshot.classic(), snapshot.retain(),
                    snapshot.volatileValues());
            assertThrows(S7CommPlusException.class, () -> engineering.loadSnapshot(other));
            DataBlockSnapshot large = new DataBlockSnapshot(1, snapshot.typeInfoRid(), snapshot.layoutStamp(), new byte[2000],
                    snapshot.retain(), snapshot.volatileValues());
            assertThrows(IllegalArgumentException.class, () -> engineering.loadSnapshot(large));
            assertArrayEquals(changed, client.dbRead(1, 0, 16));
            engineering.loadSnapshot(snapshot);
            assertArrayEquals(before, client.dbRead(1, 0, 16));
            engineering.resetToStartValues(1);
            engineering.loadSnapshot(snapshot);
            assertArrayEquals(before, client.dbRead(1, 0, 16));
        }
    }

    @Test
    void findsBlocks() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            Client.ProgramObject block = client.listDatablocks().get(0);
            assertEquals("DB", block.blockType());
            assertFalse(block.isFailsafe());
            assertEquals(block.rid(), client.findBlock(block.name(), "DB"));
            assertEquals(0x8a0e0006L, client.findBlock(6, "DB"));
            assertThrows(S7CommPlusException.class, () -> client.findBlock("NoSuchBlock", "FB"));
            assertThrows(IllegalArgumentException.class, () -> client.findBlock("Main", "UDT"));
            assertThrows(IllegalArgumentException.class, () -> client.findBlock(0, "DB"));
        }
    }

    @Test
    void writeTagsRoundTrip() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            Tag count = client.resolveTag("DB6.count");
            assertEquals("INT", count.dataType());
            assertEquals(0x8a0e0006L, count.accessArea());
            Map<String, byte[]> values = new LinkedHashMap<>();
            values.put("DB6.count", new byte[] {(byte) 0xff, (byte) 0x9c});
            values.put("DB6.total", new byte[] {0x00, 0x01, (byte) 0xe2, 0x40});
            values.put("DB6.ratio", new byte[] {0x3f, (byte) 0xc0, 0, 0});
            values.put("DB6.big", new byte[] {(byte) 0x80, 0, 0, 0, 0, 0, 0, 1});
            byte[] text = new byte[256];
            text[0] = (byte) 254;
            text[1] = 2;
            text[2] = 'h';
            text[3] = 'i';
            values.put("DB6.name", text);
            assertTrue(client.writeTags(values).isEmpty());
            for (Map.Entry<String, byte[]> entry : values.entrySet()) {
                assertArrayEquals(entry.getValue(), client.readTag(entry.getKey()), entry.getKey());
            }
            assertArrayEquals(new byte[] {(byte) 0xff, (byte) 0x9c}, client.dbRead(6, 790, 2));
            assertThrows(IllegalArgumentException.class, () -> client.writeTag("DB6.count", new byte[] {1}));
            assertThrows(S7CommPlusException.class, () -> client.readTag("DB6.missing"));
        }
    }

    /** Subscribes to DB6.count with 3 credits (step 2), so later changes need credit frames to arrive. */
    private static void subscriptionDeliversChanges(Client client) throws Exception {
        long id = client.createSubscription(List.of(Subscriptions.Item.of(client.resolveTag("DB6.count"))), 50, 3, 2, 20);
        List<Long> seen = new ArrayList<>();
        client.addSubscriptionCallback(id, n -> seen.add(n.sequenceNumber()));
        Subscriptions.Notification first = client.receiveSubscriptionNotification(id, 5000);
        assertEquals(id, first.subscriptionId());
        assertArrayEquals(new byte[] {0, 0}, first.values().get(1L));
        for (int i = 1; i <= 8; i++) {
            byte[] value = {0, (byte) i};
            client.writeTag("DB6.count", value);
            Subscriptions.Notification n = client.receiveSubscriptionNotification(id, 5000);
            assertArrayEquals(value, n.values().get(1L), "change " + i);
        }
        assertEquals(9, seen.size());
        assertEquals(0, client.subscriptionDiagnostics(id).missedSequenceUpdates());
        client.deleteSubscription(id);
        assertThrows(IllegalArgumentException.class, () -> client.deleteSubscription(id));
        long again = client.subscribeTags(List.of("DB6.total"));
        assertArrayEquals(new byte[4], client.receiveSubscriptionNotification(again, 5000).values().get(1L));
    }

    @Test
    void subscription() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            subscriptionDeliversChanges(client);
        }
    }

    /** The lines integration/session_info.py prints for the Java client's session. */
    private static List<String> sessionInfo(Client client) {
        long[] oms = client.sessionOmsVersion();
        DeviceInfo info = client.deviceInfo();
        return List.of("protocol_version\t" + client.protocolVersion(), "tls_active\t" + client.tlsActive(),
                "secured_session\t" + client.securedSession(),
                "server_session_roles\t" + Objects.toString(client.serverSessionRoles(), "-"),
                "session_oms_version\t" + (oms == null ? "-"
                        : String.join(",", java.util.Arrays.stream(oms).mapToObj(Long::toString).toList())),
                "device_info\t" + (info == null ? "-" : String.join(",", info.deviceString(), info.orderNumber(),
                        info.firmware(), Objects.toString(info.name(), "-"), Objects.toString(info.family(), "-"))),
                "session_key_fingerprint\t" + Objects.toString(client.sessionKeyFingerprint(), "-"));
    }

    @Test
    void sessionInfoMatchesPython() throws Exception {
        for (String[] arguments : List.of(new String[] {}, new String[] {"--device", "1;6ES7 512-1SK01-0AB0;V1.8"},
                new String[] {"--version", "2", "--tls"})) {
            try (Emulator emulator = new Emulator(arguments); Client client = emulator.connect()) {
                List<String> command = new ArrayList<>(List.of(System.getenv().getOrDefault("S7COMMPLUS_PYTHON", "python3"),
                        Path.of("integration", "session_info.py").toString(), Integer.toString(emulator.port)));
                if (emulator.certificate != null) {
                    command.add(emulator.certificate.toString());
                }
                Process process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
                List<String> theirs = new ArrayList<>();
                try (BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                    for (String line = out.readLine(); line != null; line = out.readLine()) {
                        theirs.add(line);
                    }
                }
                assertTrue(process.waitFor(60, TimeUnit.SECONDS));
                assertEquals(0, process.exitValue(), "session_info.py failed");
                // the emulator sends its per-connection session number as ServerSession.Roles (305),
                // so only that both clients keep one can be compared
                List<String> ours = new ArrayList<>(sessionInfo(client));
                assertTrue(ours.removeIf(line -> line.matches("server_session_roles\t\\d+")), ours.toString());
                assertTrue(theirs.removeIf(line -> line.matches("server_session_roles\t\\d+")), theirs.toString());
                assertEquals(theirs, ours, String.join(" ", arguments));
            }
        }
        try (Client unconnected = new Client()) {
            assertEquals(0, unconnected.sessionId());
            assertEquals(0, unconnected.protocolVersion());
            assertNull(unconnected.deviceInfo());
            assertNull(unconnected.sessionOmsVersion());
        }
    }

    @Test
    void peerCertificateFingerprintPinsTheCertificate() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls")) {
            byte[] fingerprint;
            try (Client client = emulator.connect()) {
                fingerprint = client.peerCertificateFingerprint();
                assertEquals(32, fingerprint.length);
                byte[] pem = java.nio.file.Files.readAllBytes(emulator.certificate);
                java.security.cert.Certificate cert = java.security.cert.CertificateFactory.getInstance("X.509")
                        .generateCertificate(new java.io.ByteArrayInputStream(pem));
                assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()), fingerprint);
            }
            try (Client pinned = new Client()) {
                pinned.connect("127.0.0.1", emulator.port, new Connection.Options().timeout(5000)
                        .tls(new TlsOptions().pinnedFingerprint(HexFormat.of().formatHex(fingerprint))));
                assertArrayEquals(fingerprint, pinned.peerCertificateFingerprint());
            }
        }
        try (Emulator emulator = new Emulator(); Client client = emulator.connect()) {
            assertNull(client.peerCertificateFingerprint());
        }
    }

    @Test
    void sessionKeySessionReportsItsFingerprint() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "00:0448ACCBD5A0BFD2"); Client client = emulator.connect()) {
            assertEquals("00:0448ACCBD5A0BFD2", client.sessionKeyFingerprint());
            assertTrue(client.sessionId() != 0);
        }
    }

    @Test
    void refreshCachesWhenTheProgramChanges() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            assertTrue(client.refreshCachesIfProgramChanged()); // without a catalog it browses one
            assertFalse(client.refreshCachesIfProgramChanged());
            emulator.command("add-db 9 16");
            assertTrue(client.refreshCachesIfProgramChanged());
            assertFalse(client.refreshCachesIfProgramChanged());
        }
    }

    @Test
    void refreshCachesWithoutTypeInfoTimes() throws Exception {
        try (Emulator emulator = new Emulator("--browse", "--no-type-times"); Client client = emulator.connect()) {
            // without a catalog it browses one
            assertTrue(client.refreshCachesIfProgramChanged());
            // an unanswered EXPLORE of a type-info object's time counts as
            // a change once for each of DB6 and DB41; then they are checked by the block list only
            assertTrue(client.refreshCachesIfProgramChanged());
            assertTrue(client.refreshCachesIfProgramChanged());
            assertFalse(client.refreshCachesIfProgramChanged());
            assertFalse(client.refreshCachesIfProgramChanged());
            emulator.command("add-db 9 16"); // the data-block list changes, as after a download
            assertTrue(client.refreshCachesIfProgramChanged());
            assertFalse(client.refreshCachesIfProgramChanged());
            assertArrayEquals(new byte[2], client.readTag("DB6.count"));
        }
    }

    @Test
    void autoRefreshTagsChecksOnAnUnknownName() throws Exception {
        try (Emulator emulator = new Emulator("--browse", "--no-type-times"); Client client = emulator.connect()) {
            while (client.refreshCachesIfProgramChanged()) {
                // settle the type-info objects the emulator does not answer
            }
            emulator.command("add-db 9 16");
            // off: an unknown name raises without a check
            assertThrows(S7CommPlusException.UnknownTagException.class, () -> client.readTags(List.of("DB6.nope")));
            client.autoRefreshTags(true);
            assertTrue(client.autoRefreshTags());
            // on: the check runs and refreshes the catalog; the name is still unknown
            assertThrows(S7CommPlusException.UnknownTagException.class, () -> client.readTags(List.of("DB6.nope")));
            assertFalse(client.refreshCachesIfProgramChanged()); // already refreshed
            assertEquals(List.of(), client.readTags(List.of()));
            assertArrayEquals(new byte[2], client.readTags(List.of("DB6.count")).get(0));
        }
    }

    @Test
    void batchesAreSplitByRequestSize() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            assertEquals(Client.MAX_REQUEST_BYTES, client.maxRequestBytes());
            client.maxRequestBytes(150).maxItemsPerRequest(0);
            List<Client.DbRange> ranges = new ArrayList<>();
            for (int i = 0; i < 40; i++) {
                ranges.add(new Client.DbRange(3, i * 6L, 6));
            }
            List<byte[]> values = client.dbReadMulti(ranges);
            for (int i = 0; i < 40; i++) {
                byte[] expected = new byte[6];
                for (int j = 0; j < 6; j++) {
                    expected[j] = (byte) (i * 6 + j);
                }
                assertArrayEquals(expected, values.get(i), "range " + i);
            }
            List<Client.DbWrite> writes = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                writes.add(new Client.DbWrite(3, i * 10L, new byte[] {(byte) i, (byte) (i + 1)}));
            }
            client.dbWriteMulti(writes);
            assertArrayEquals(new byte[] {19, 20}, client.dbRead(3, 190, 2));
            assertThrows(IllegalArgumentException.class, () -> client.dbWrite(3, 0, new byte[200]));

            List<Subscriptions.Item> items = new ArrayList<>();
            for (String name : List.of("DB6.count", "DB6.total", "DB6.count", "DB6.total")) {
                items.add(Subscriptions.Item.of(client.resolveTag(name)));
            }
            client.maxRequestBytes(200);
            assertThrows(IllegalArgumentException.class, () -> client.createSubscription(items));
            List<Long> ids = client.createSubscriptions(items);
            assertTrue(ids.size() > 1, ids.toString());
            for (long id : ids) {
                assertEquals(id, client.receiveSubscriptionNotification(id, 5000).subscriptionId());
            }
        }
    }

    @Test
    void autoReconnectRunsAReadOnceMoreOnAFreshSession() throws Exception {
        try (Emulator emulator = new Emulator("--rst-after-read"); Client client = emulator.connect()) {
            assertFalse(client.autoReconnect());
            client.autoReconnect(true).autoReconnectMinInterval(java.time.Duration.ZERO);
            byte[] expected = {0, 1, 2, 3};
            // the emulator closes the connection after answering each read
            for (int i = 0; i < 3; i++) {
                assertArrayEquals(expected, client.dbRead(1, 0, 4));
                assertEquals(i, client.connectionGeneration());
            }
            // a write is never replayed
            assertThrows(S7CommPlusException.ConnectionLostException.class, () -> client.dbWrite(7, 0, new byte[] {1}));
            assertEquals(2, client.connectionGeneration());
            assertArrayEquals(expected, client.dbRead(1, 0, 4));
            assertEquals(3, client.connectionGeneration());
        }
    }

    @Test
    void aLostConnectionIsRaisedWithoutAutoReconnect() throws Exception {
        try (Emulator emulator = new Emulator("--rst-after-read"); Client client = emulator.connect()) {
            assertArrayEquals(new byte[] {0, 1, 2, 3}, client.dbRead(1, 0, 4));
            assertThrows(S7CommPlusException.ConnectionLostException.class, () -> client.dbRead(1, 0, 4));
            assertThrows(S7CommPlusException.ConnectionLostException.class, () -> client.dbRead(1, 0, 4));
            client.reconnect();
            assertEquals(1, client.connectionGeneration());
            assertArrayEquals(new byte[] {0, 1, 2, 3}, client.dbRead(1, 0, 4));
        }
        try (Client unconnected = new Client()) {
            assertThrows(S7CommPlusException.class, unconnected::reconnect);
        }
    }

    @Test
    void autoReconnectMinIntervalHoldsBackASecondReconnect() throws Exception {
        try (Emulator emulator = new Emulator("--rst-after-read"); Client client = emulator.connect()) {
            client.autoReconnect(true).autoReconnectMinInterval(java.time.Duration.ofHours(1));
            client.dbRead(1, 0, 4);
            client.dbRead(1, 0, 4); // reconnects
            assertEquals(1, client.connectionGeneration());
            assertThrows(S7CommPlusException.ConnectionLostException.class, () -> client.dbRead(1, 0, 4));
            assertEquals(1, client.connectionGeneration());
        }
    }

    @Test
    void reconnectAndResubscribe() throws Exception {
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            long id = client.createSubscription(List.of(Subscriptions.Item.of(client.resolveTag("DB6.count"))), 50, 3, 2, 20);
            List<byte[]> seen = new ArrayList<>();
            client.addSubscriptionCallback(id, n -> seen.add(n.values().get(1L)));
            client.receiveSubscriptionNotification(id, 5000);
            client.writeTag("DB6.count", new byte[] {0, 5});
            client.receiveSubscriptionNotification(id, 5000);

            client.reconnect();
            assertEquals(1, client.connectionGeneration());
            assertEquals(List.of(id), client.lostSubscriptions().stream().map(Subscriptions.Spec::subscriptionId).toList());
            assertEquals(50, client.lostSubscriptions().get(0).cycleMs());
            // auto-reconnect stands down while lost subscriptions wait to be recreated
            client.autoReconnect(true);

            Subscriptions.RestoreResult result = client.resubscribe();
            assertEquals(Map.of(), result.failed());
            long restored = result.restored().get(id);
            assertTrue(client.lostSubscriptions().isEmpty());
            assertArrayEquals(new byte[] {0, 5}, client.receiveSubscriptionNotification(restored, 5000).values().get(1L));
            client.writeTag("DB6.count", new byte[] {0, 6});
            assertArrayEquals(new byte[] {0, 6}, client.receiveSubscriptionNotification(restored, 5000).values().get(1L));
            // the callback followed the subscription to its new id
            assertEquals(4, seen.size());
            assertEquals(Map.of(), client.resubscribe().restored());

            client.reconnect();
            client.forgetLostSubscriptions();
            assertTrue(client.lostSubscriptions().isEmpty());
        }
    }

    @Test
    void subscriptionOnSessionKeySession() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "00:0448ACCBD5A0BFD2", "--browse");
                Client client = emulator.connect()) {
            assertTrue(client.connection().sessionKeyActive());
            subscriptionDeliversChanges(client);
        }
    }

    @Test
    void subscriptionOnTls() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls", "--browse"); Client client = emulator.connect()) {
            subscriptionDeliversChanges(client);
        }
    }

    @Test
    void alarmsAgainstAnEmulatorWithoutAlarms() throws Exception {
        // The emulator has no alarms and refuses alarm subscriptions (s7commplus server.py).
        try (Emulator emulator = new Emulator("--browse"); Client client = emulator.connect()) {
            assertEquals(List.of(), client.readAlarms(null));
            S7CommPlusException e = assertThrows(S7CommPlusException.class, client::createAlarmSubscription);
            assertTrue(e.getMessage().contains("Alarm subscription failed"), e.getMessage());
            assertThrows(IllegalArgumentException.class, () -> client.deleteAlarmSubscription(1));
            // The session goes on, data subscriptions included.
            long id = client.subscribeTags(List.of("DB6.count"));
            assertArrayEquals(new byte[2], client.receiveSubscriptionNotification(id, 5000).values().get(1L));
        }
    }

    private static void cpuControl(Client client) throws Exception {
        assertEquals("RUN", client.getCpuState());
        PlcInfo.Identification id = client.readIdentification();
        // The identification integration/emulator.py's s7commplus emulator reports.
        assertEquals(new PlcInfo.Identification("6ES7 215-1AG40-0XB0", "S C-EMULATOR0001", 5, "V4.2.0", "Plant", "Location",
                "2026-01-01 00:00", "Emulator", "PLC_1"), id);
        java.time.Instant time = java.time.Instant.parse("2026-01-02T03:04:05.123456789Z");
        client.setPlcTime(time);
        assertEquals(time, client.getPlcTime());
        client.setPlcOperatingState(PlcInfo.STOP, 5000);
        assertEquals("STOP", client.getCpuState());
        client.setPlcOperatingState(PlcInfo.RUN, 5000);
        assertEquals("RUN", client.getCpuState());
        assertThrows(UnsupportedOperationException.class, () -> client.setPlcOperatingState(PlcInfo.RESET_RETENTIVE, 0));
        assertThrows(IllegalArgumentException.class, () -> client.setPlcOperatingState(9, 0));
    }

    @Test
    void cpuStateIdentificationAndClock() throws Exception {
        try (Emulator emulator = new Emulator(); Client client = emulator.connect()) {
            cpuControl(client);
        }
    }

    @Test
    void cpuStateIdentificationAndClockOnSessionKeyAndTls() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "00:0448ACCBD5A0BFD2"); Client client = emulator.connect()) {
            cpuControl(client);
        }
        try (Emulator emulator = new Emulator("--version", "2", "--tls"); Client client = emulator.connect()) {
            cpuControl(client);
        }
    }

    @Test
    void newLegitimation() throws Exception {
        Assumptions.assumeTrue(TlsLink.keyingMaterialExportSupported(), "this JDK cannot export TLS keying material");
        newLegitimation(null);
    }

    @Test
    void newLegitimationOnBouncyCastle() throws Exception {
        newLegitimation(true);
    }

    @Test
    void tlsOnBouncyCastleChecksTheCertificate() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls")) {
            Connection.Options options = new Connection.Options().timeout(5000)
                .tls(new TlsOptions().bouncyCastle(true).pinnedFingerprint("00".repeat(32)));
            Client client = new Client();
            S7CommPlusException e = assertThrows(S7CommPlusException.class, () -> client.connect("127.0.0.1", emulator.port, options, null, ""));
            assertTrue(e.getMessage().contains("fingerprint"), e.getMessage());
            try (Client ok = emulator.connect(null, "", true)) {
                assertArrayEquals(range(0, 4), ok.dbRead(1, 0, 4));
            }
        }
    }

    private void newLegitimation(Boolean bouncyCastle) throws Exception {
        for (String username : List.of("", "admin")) {
            String[] arguments = {
                "--version", "2", "--tls", "--device", NEW_DEVICE, "--protection-level", "4", "--password-hex",
                java.util.HexFormat.of().formatHex("sécret".getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                "--username", username
            };
            try (Emulator emulator = new Emulator(arguments)) {
                try (Client client = emulator.connect(null, "", bouncyCastle)) {
                    assertEquals(4L, client.protectionLevel());
                    client.authenticate("sécret", username);
                    assertEquals(0L, client.protectionLevel());
                }
                try (Client client = emulator.connect(null, "", bouncyCastle)) {
                    assertThrows(S7CommPlusException.AuthenticationException.class, () -> client.authenticate("wrong", username));
                    assertEquals(4L, client.protectionLevel());
                }
            }
        }
    }

    @Test
    void sessionKeyS71200() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "01:BD426B091F08731A"); Client client = emulator.connect()) {
            assertTrue(client.connection().sessionKeyActive());
            assertEquals("01:BD426B091F08731A", client.connection().sessionKeyFingerprint());
            readAndWrite(client);
            assertTrue(client.listDatablocks().size() >= 3);
        }
    }

    @Test
    void sessionKeyS71500WithFragments() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "00:0448ACCBD5A0BFD2", "--max-pdu", "64");
                Client client = emulator.connect()) {
            assertTrue(client.connection().sessionKeyActive());
            assertEquals(256, client.dbRead(3, 0, 256).length);
            readAndWrite(client);
            assertTrue(client.listDatablocks().size() >= 3);
        }
    }

    @Test
    void sessionKeyRenewal() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "01:BD426B091F08731A"); Client client = emulator.connect()) {
            client.connection().renewSessionKey();
            readAndWrite(client);
            client.connection().renewSessionKey();
            readAndWrite(client);
        }
    }

    @Test
    void sessionKeyLegitimation() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "01:BD426B091F08731A"); Client client = emulator.connect("secret", "")) {
            assertTrue(client.connection().sessionKeyActive());
            readAndWrite(client);
        }
    }

    @Test
    void unadvertisedS71500KeyIsProbed() throws Exception {
        String[] arguments = {"--sessionkey", "00:181B7B0847D11694", "--advertise", "none", "--device", "1;6ES7 512-1SK01-0AB0 ;V1.8"};
        try (Emulator emulator = new Emulator(arguments); Client client = emulator.connect()) {
            assertTrue(client.connection().sessionKeyActive());
            assertEquals("00:181B7B0847D11694", client.connection().sessionKeyFingerprint());
            readAndWrite(client);
        }
    }

    /** A CPU 1215C on FW V4.0 advertises no key and verifies frames with the key inside the blob. */
    @Test
    void unadvertisedS71200KeyIsProbedAndTheBlobKeySigns() throws Exception {
        String[] arguments = {"--sessionkey", "01:BD426B091F08731A", "--advertise", "none", "--blob-key-signs", "--device",
            "1;6ES7 215-1HG40-0XB0 ;V4.0"};
        try (Emulator emulator = new Emulator(arguments); Client client = emulator.connect()) {
            assertEquals("01:BD426B091F08731A", client.connection().sessionKeyFingerprint());
            readAndWrite(client);
        }
    }

    /** A CPU 1512SP F-1 PN FW V1.8.4 closes the connection on the first family-00 key and accepts the second. */
    @Test
    void probeReconnectsAfterAResetAndTriesTheNextKey() throws Exception {
        String[] arguments = {"--sessionkey", "00:181B7B0847D11694", "--advertise", "none", "--reset-wrong-key", "--device",
            "1;6ES7 512-1SK01-0AB0 ;V1.8"};
        try (Emulator emulator = new Emulator(arguments); Client client = emulator.connect()) {
            assertEquals("00:181B7B0847D11694", client.connection().sessionKeyFingerprint());
            assertEquals(Protocol.V2, client.connection().qualifierVersion());
            readAndWrite(client);
        }
    }

    /** A plain, a SessionKey and a TLS session, the last on the JDK's TLS and on BouncyCastle's. */
    enum Kind {
        // The key of an S7-1200: with one of an S7-1500 the emulator puts the IntegrityId of a DeleteObject
        // reply before the ReturnValue, which a CPU 1512SP F-1 PN does not (s7commplus _integrity_id_follows_body).
        PLAIN(null), SESSION_KEY(null, "--sessionkey", "01:BD426B091F08731A"), TLS(false, "--version", "2", "--tls"),
        TLS_BOUNCY_CASTLE(true, "--version", "2", "--tls");

        final Boolean bouncyCastle;
        private final List<String> arguments;

        Kind(Boolean bouncyCastle, String... arguments) {
            this.bouncyCastle = bouncyCastle;
            this.arguments = List.of(arguments);
        }

        Emulator emulator() throws IOException {
            List<String> all = new ArrayList<>(arguments);
            all.add("--browse");
            return new Emulator(all.toArray(new String[0]));
        }
    }

    private static long subscribeToCount(Client client) throws IOException {
        long id = client.createSubscription(List.of(Subscriptions.Item.of(client.resolveTag("DB6.count"))), 50, 3, 2, 20);
        client.receiveSubscriptionNotification(id, 5000);
        return id;
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void anIdleNotificationWaitKeepsTheSession(Kind kind) throws Exception {
        try (Emulator emulator = kind.emulator(); Client client = emulator.connect(null, "", kind.bouncyCastle)) {
            long id = subscribeToCount(client);
            for (byte i = 1; i <= 2; i++) {
                assertThrows(S7CommPlusException.TimeoutException.class, () -> client.receiveSubscriptionNotification(id, 200));
                assertTrue(client.connected());
                client.writeTag("DB6.count", new byte[] {0, i});
                assertArrayEquals(new byte[] {0, i}, client.receiveSubscriptionNotification(id, 5000).values().get(1L));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    void requestsRunDuringANotificationWait(Kind kind) throws Exception {
        try (Emulator emulator = kind.emulator(); Client client = emulator.connect(null, "", kind.bouncyCastle)) {
            Connection connection = client.connection();
            long id = subscribeToCount(client);
            CompletableFuture<byte[]> waiting = waitForNotification(connection);
            for (int i = 0; i < 20; i++) {
                assertArrayEquals(range(2, 6), client.dbRead(1, 2, 4));
            }
            assertFalse(waiting.isDone());
            client.writeTag("DB6.count", new byte[] {0, 9});
            assertEquals(id, Subscriptions.subscriptionId(waiting.get(10, TimeUnit.SECONDS)));

            CompletableFuture<byte[]> closed = waitForNotification(connection);
            Thread.sleep(100);
            connection.close();
            ExecutionException e = assertThrows(ExecutionException.class, () -> closed.get(10, TimeUnit.SECONDS));
            assertInstanceOf(S7CommPlusException.ConnectionLostException.class, e.getCause());
        }
    }

    private static CompletableFuture<byte[]> waitForNotification(Connection connection) {
        CompletableFuture<byte[]> result = new CompletableFuture<>();
        Thread thread = new Thread(() -> {
            try {
                result.complete(connection.receiveNotification(30_000));
            } catch (IOException | RuntimeException e) {
                result.completeExceptionally(e);
            }
        });
        thread.setDaemon(true);
        thread.start();
        return result;
    }

    @Test
    void anyQueuedNotificationIsReturnedWithoutAnId() throws Exception {
        try (Emulator emulator = Kind.PLAIN.emulator(); Client client = emulator.connect()) {
            long first = client.subscribeTags(List.of("DB6.count"));
            long second = client.subscribeTags(List.of("DB6.total"));
            // waiting for the second queues what comes for the first
            client.receiveSubscriptionNotification(second, 5000);
            assertEquals(first, client.receiveSubscriptionNotification(null, 5000).subscriptionId());
        }
    }

    @Test
    void aSystemEventDuringANotificationWaitIsSkipped() throws Exception {
        try (Emulator emulator = new Emulator(); Relay relay = new Relay(emulator.port); Client client = new Client()) {
            client.connect("127.0.0.1", relay.port(), emulator.options(null));
            relay.inject(ByteWriter.concat(new byte[] {0x72, (byte) 0xfe, 0, 16}, new byte[16]));
            assertThrows(S7CommPlusException.TimeoutException.class, () -> client.connection().receiveNotification(300));
            assertArrayEquals(range(2, 6), client.dbRead(1, 2, 4));
        }
    }

    @ParameterizedTest
    @EnumSource(value = Kind.class, names = {"PLAIN", "TLS", "TLS_BOUNCY_CASTLE"})
    void aStreamOutOfStepClosesTheSession(Kind kind) throws Exception {
        try (Emulator emulator = kind.emulator(); Relay relay = new Relay(emulator.port); Client client = new Client()) {
            client.connect("127.0.0.1", relay.port(), emulator.options(kind.bouncyCastle));
            // no S7CommPlus frame header; no TLS record either
            relay.injectBeforeReply(new byte[] {0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55});
            S7CommPlusException e = assertThrows(S7CommPlusException.class, () -> client.dbRead(1, 2, 4));
            assertEquals(kind != Kind.PLAIN, e instanceof S7CommPlusException.ConnectionLostException, e.toString());
            assertFalse(client.connected());
            client.autoReconnect(true);
            assertArrayEquals(range(2, 6), client.dbRead(1, 2, 4));
        }
    }

    @Test
    void datablockNumbersOutOfRangeAreRefused() throws Exception {
        try (Emulator emulator = new Emulator(); Client client = emulator.connect()) {
            for (int db : new int[] {-1, 0, 65536, 65536 + 7}) {
                assertThrows(IllegalArgumentException.class, () -> client.dbWrite(db, 0, new byte[] {1}));
                assertThrows(IllegalArgumentException.class, () -> client.dbRead(db, 0, 1));
            }
            assertArrayEquals(new byte[4], client.dbRead(7, 0, 4));
        }
    }

    @Test
    void reconnectSendsThePasswordOfTheOptions() throws Exception {
        try (Emulator emulator = new Emulator("--sessionkey", "01:BD426B091F08731A"); Relay relay = new Relay(emulator.port);
                Client client = new Client()) {
            Connection.Options options = emulator.options(null).password("secret");
            client.connect("127.0.0.1", relay.port(), options);
            client.reconnect();
            long reconnect = relay.sent().get(1);
            client.connect("127.0.0.1", relay.port(), options.password(""));
            long without = relay.sent().get(2);
            assertTrue(reconnect > without + 100, "reconnect sent " + reconnect + " bytes, a connect without password " + without);
        }
    }

    @Test
    void reconnectUsesTheCredentialsThePlcAccepted() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls", "--device", LEGACY_DEVICE, "--protection-level", "3",
                "--password", "secret"); Client client = emulator.connect()) {
            assertThrows(S7CommPlusException.AuthenticationException.class, () -> client.authenticate("wrong", ""));
            client.reconnect();
            assertEquals(3L, client.protectionLevel());
            client.authenticate("secret", "");
            client.reconnect();
            assertEquals(0L, client.protectionLevel());
        }
    }

    @Test
    void aRefusedPasswordLeavesNoSessionOpen() throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls", "--device", LEGACY_DEVICE, "--protection-level", "3",
                "--password", "secret"); Client client = new Client()) {
            assertThrows(S7CommPlusException.AuthenticationException.class,
                    () -> client.connect("127.0.0.1", emulator.port, emulator.options(null), "wrong", ""));
            assertFalse(client.connected());
            assertThrows(S7CommPlusException.AuthenticationException.class, client::reconnect);
            assertFalse(client.connected());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void tlsWithACaChecksTheHostName(boolean bouncyCastle) throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls"); Client client = new Client()) {
            // the emulator's certificate names 127.0.0.1 only
            S7CommPlusException e = assertThrows(S7CommPlusException.class,
                    () -> client.connect("localhost", emulator.port, emulator.options(bouncyCastle)));
            assertTrue(e.getMessage().contains("not for localhost"), e.getMessage());
            client.connect("127.0.0.1", emulator.port, emulator.options(bouncyCastle));
            String pin = ByteWriter.hex(client.peerCertificateFingerprint());
            client.connect("localhost", emulator.port, new Connection.Options()
                    .tls(new TlsOptions().bouncyCastle(bouncyCastle).pinnedFingerprint(pin)));
            assertTrue(client.connected());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void tlsNeedsAWayToCheckTheCertificate(boolean bouncyCastle) throws Exception {
        try (Emulator emulator = new Emulator("--version", "2", "--tls"); Client client = new Client()) {
            client.connect("127.0.0.1", emulator.port, emulator.options(bouncyCastle));
            byte[] fingerprint = client.peerCertificateFingerprint();
            Connection.Options unchecked = new Connection.Options().timeout(5000).tls(new TlsOptions().bouncyCastle(bouncyCastle));
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> client.connect("127.0.0.1", emulator.port, unchecked));
            assertTrue(e.getMessage().contains("allowUntrustedCertificate"), e.getMessage());
            assertTrue(client.connected(), "the refused options leave the session open");
            try (Connection direct = new Connection("127.0.0.1", emulator.port, IsoTcpTransport.ConnectionType.HMI)) {
                assertThrows(IllegalArgumentException.class, () -> direct.connect(unchecked));
            }
            client.connect("127.0.0.1", emulator.port, new Connection.Options().timeout(5000)
                    .tls(new TlsOptions().bouncyCastle(bouncyCastle).allowUntrustedCertificate(true)));
            assertArrayEquals(fingerprint, client.peerCertificateFingerprint());
            // a pin is checked whatever else is allowed
            S7CommPlusException wrong = assertThrows(S7CommPlusException.class, () -> client.connect("127.0.0.1", emulator.port,
                    new Connection.Options().timeout(5000).tls(new TlsOptions().bouncyCastle(bouncyCastle)
                            .allowUntrustedCertificate(true).pinnedFingerprint("00".repeat(32)))));
            assertTrue(wrong.getMessage().contains("fingerprint"), wrong.getMessage());
        }
    }

    @Test
    void certificateNamesMatchAsPythonsSslDoes() {
        assertTrue(TlsLink.dnsMatches("plc1.example.com", "PLC1.example.com."));
        assertTrue(TlsLink.dnsMatches("*.example.com", "plc1.example.com"));
        assertFalse(TlsLink.dnsMatches("*.example.com", "a.plc1.example.com"));
        assertFalse(TlsLink.dnsMatches("*.example.com", "example.com"));
        assertFalse(TlsLink.dnsMatches("*.com", "example.com"));
        assertFalse(TlsLink.dnsMatches("plc2.example.com", "plc1.example.com"));
    }

    @Test
    void deeplyNestedStructsAreRefused() throws Exception {
        assertArrayEquals(new byte[] {7}, RawValues.decode(nestedStructs(64), 0).bytes());
        assertThrows(DecodeException.class, () -> RawValues.decode(nestedStructs(65), 0));
        assertThrows(DecodeException.class, () -> RawValues.decode(nestedStructs(100_000), 0));
    }

    private static byte[] nestedStructs(int depth) {
        ByteWriter out = new ByteWriter();
        for (int i = 0; i < depth; i++) {
            out.u8(0).u8(DataType.STRUCT).u32(1).u8(1); // struct id 1, member key 1
        }
        return out.u8(0).u8(DataType.USINT).u8(7).bytes(new byte[depth]).toByteArray();
    }
}
