package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.junit.jupiter.api.Test;

/** Replies of real CPUs (src/test/resources/lab_program.txt), and the text lists in alarm texts. */
class LabProgramTest {
    private static Map<String, byte[]> replies() throws IOException {
        Map<String, byte[]> out = new HashMap<>();
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(LabProgramTest.class.getResourceAsStream("/lab_program.txt")), StandardCharsets.UTF_8))) {
            for (String line = in.readLine(); line != null; line = in.readLine()) {
                if (!line.startsWith("#")) {
                    String[] fields = line.split("\t");
                    out.put(fields[0], HexFormat.of().parseHex(fields[2]));
                }
            }
        }
        return out;
    }

    private static String variables(int what, byte[] reply) throws Exception {
        return OracleProgram.cpuVariables(new ByteWriter().u8(what).bytes(reply).toByteArray());
    }

    @Test
    void cpuVariables() throws Exception {
        Map<String, byte[]> replies = replies();
        assertEquals("250/2000/524288/-/-/-/-/-", variables(1, replies.get("CPU 1511-1 PN limits and what is free")));
        assertEquals("40/400/102400/-/50/50/-/-", variables(1, replies.get("CPU 1211C limits")));
        assertEquals("1000000/1000000/2000000/0/150000000", variables(0, replies.get("CPU 1211C cycle time")));
        assertEquals("1048576:250183/76800:28801/-/-/14336:1656",
                OracleProgram.memory(replies.get("CPU 1211C memory"), replies.get("CPU 1211C memory card")));
        String s71500 = OracleProgram.memory(replies.get("CPU 1511-1 PN memory"), replies.get("CPU 1511-1 PN memory card"));
        assertTrue(s71500.startsWith("4204544:"), s71500);
    }

    /** An S7-1500 sends its languages as an array with the flags 0x20, an S7-1200 only as the objects of their texts. */
    @Test
    void languagesAndTraces() throws Exception {
        Map<String, byte[]> replies = replies();
        assertEquals(List.of(1031L), TextLibrary.languages(Explored.parse(replies.get("CPU 1211C languages"), true)));
        assertEquals(List.of(1031L, 1033L), TextLibrary.languages(Explored.parse(replies.get("CPU 1511-1 PN languages"), true)));
        assertEquals(List.of(), Traces.traces(Explored.parse(replies.get("CPU 1511-1 PN trace jobs"), true)));
    }

    private static TextLists lists(String endless) {
        return new TextLists(List.of(1031L),
                List.of(new TextLists.TextList(2, 1031, Map.of(4, "STOP", 8, "RUN @1%d@")), new TextLists.TextList(3, 0, Map.of(8, endless))),
                Map.of("Modes", 2));
    }

    @Test
    void textListsInAlarmTexts() {
        List<Alarms.Blob> values = List.of(new Alarms.Blob(0x02000004L, new byte[] {0, 8}));
        TextLists lists = lists("@0%t#3@");
        assertEquals("@1%t#2K@ @1%t#Modes@", AlarmTextFiller.fill("@1%t#2K@ @1%t#Modes@", values, lists, 1031));
        assertEquals("RUN @1%d@, RUN @1%d@", AlarmTextFiller.fill("@0%t#2K@, @0%t#Modes@", values, lists, 1031));
        assertEquals("@0%t#9@", AlarmTextFiller.fill("@0%t#9@", values, lists, 1031));
        assertEquals("0008 @0%99999d@", AlarmTextFiller.fill("@0%04x@ @0%99999d@", values, lists, 1031));
        assertEquals("@0%t#3@", AlarmTextFiller.fill("@0%t#3@", values, lists, 1031), "a list in itself ends");
        assertEquals("@0%t#2K@", AlarmTextFiller.fill("@0%t#2K@", values, null, 1031));
    }

    /** As Python's % operator. */
    @Test
    void formatsAsPython() {
        assertEquals("2.5", AlarmTextFiller.percent("%s", 2.5));
        assertEquals("1e+16", AlarmTextFiller.percent("%s", 1e16));
        assertEquals("0.1", AlarmTextFiller.percent("%r", 0.1));
        assertEquals("2", AlarmTextFiller.percent("%.0f", 2.5));
        assertEquals("1.50e+02", AlarmTextFiller.percent("%.2e", 150.0));
        assertEquals("0.0001", AlarmTextFiller.percent("%g", 1e-4));
        assertEquals("1e-05", AlarmTextFiller.percent("%g", 1e-5));
        assertEquals("1e+06", AlarmTextFiller.percent("%g", 1e6));
        assertEquals("0.000000e+00", AlarmTextFiller.percent("%e", 0.0));
        assertEquals("-0005", AlarmTextFiller.percent("%05d", -5L));
        assertEquals("  +5", AlarmTextFiller.percent("%+4d", 5L));
        assertEquals("5   |", AlarmTextFiller.percent("%-4d|", 5L));
        assertEquals("0x1f", AlarmTextFiller.percent("%#x", 31L));
        assertEquals("-inf", AlarmTextFiller.percent("%.1f", Double.NEGATIVE_INFINITY));
        assertEquals("ab", AlarmTextFiller.percent("%.2s", "abc"));
        assertEquals(null, AlarmTextFiller.percent("%d", "abc"));
    }
}
