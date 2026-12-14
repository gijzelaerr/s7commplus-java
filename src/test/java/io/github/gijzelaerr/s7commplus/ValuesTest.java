package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Typed values against s7commplus.values (src/test/resources/values.tsv, integration/value_vectors.py). */
class ValuesTest {
    private static final int BOOL = 1, INT = 5, DINT = 7, REAL = 8, DATE = 9, TOD = 10, TIME = 11, S5TIME = 12;
    private static final int DT = 14, STRING = 19, ULINT = 49, LREAL = 48, USINT = 52, CHAR = 3, WCHAR = 61;
    private static final int WSTRING = 62, LTIME = 64, LTOD = 65, LDT = 66;

    @Test
    void decodeAndEncodeMatchPython() throws IOException {
        String vectors;
        try (InputStream in = ValuesTest.class.getResourceAsStream("/values.tsv")) {
            vectors = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        int count = 0;
        for (String line : vectors.split("\r?\n")) { // a Windows checkout may have CRLF line ends
            String[] f = line.split("\t", -1);
            int sdt = Integer.parseInt(f[0]);
            int length = Integer.parseInt(f[1]);
            byte[] raw = ByteWriter.unhex(f[2]);
            Object value = Values.decode(sdt, raw);
            assertEquals(f[4], ValueText.text(value), line);
            if (f[3].equals("1")) {
                assertEquals(f[2], ByteWriter.hex(Values.encode(sdt, value, length)), line);
            }
            count++;
        }
        assertEquals(82, count);
    }

    @Test
    void javaTypes() {
        assertEquals(-12345L, Values.decode(INT, ByteWriter.unhex("cfc7")));
        assertEquals(new BigInteger("18446744073709551615"), Values.decode(ULINT, ByteWriter.unhex("ffffffffffffffff")));
        assertEquals(1.5f, Values.decode(REAL, ByteWriter.unhex("3fc00000")));
        assertEquals(Duration.ofNanos(-1001), Values.decode(LTIME, ByteWriter.unhex("fffffffffffffc17")));
        assertEquals(LocalTime.ofNanoOfDay(11_520_076_076_007L), Values.decode(LTOD, ByteWriter.unhex("00000a7a3a0ad3e7")));
        assertEquals(LocalDateTime.of(2262, 4, 11, 23, 47, 16, 854_775_807),
                Values.decode(LDT, ByteWriter.unhex("7fffffffffffffff")));
        // Other integral and numeric types are accepted where they fit.
        assertEquals("cfc7", ByteWriter.hex(Values.encode(INT, (short) -12345, 0)));
        assertEquals("cfc7", ByteWriter.hex(Values.encode(INT, BigInteger.valueOf(-12345), 0)));
        assertEquals("01", ByteWriter.hex(Values.encode(BOOL, 1, 0)));
        assertEquals("41", ByteWriter.hex(Values.encode(CHAR, 'A', 0)));
        assertEquals("3fc00000", ByteWriter.hex(Values.encode(REAL, 1.5, 0)));
        assertEquals("4000000000000000", ByteWriter.hex(Values.encode(LREAL, 2, 0)));
        assertEquals("fffffa24", ByteWriter.hex(Values.encode(TIME, -1500, 0)));
        assertEquals("fffffffffffffc17", ByteWriter.hex(Values.encode(LTIME, Duration.ofNanos(-1001), 0)));
        assertEquals("05265bff", ByteWriter.hex(Values.encode(TOD, 86_399_999, 0)));
        assertEquals("1123", ByteWriter.hex(Values.encode(S5TIME, 12_300, 0)));
        assertEquals("7fffffffffffffff", ByteWriter.hex(Values.encode(LDT, LocalDateTime.of(2262, 4, 11, 23, 47, 16, 854_775_807), 0)));
        // The raw bytes come back as a copy.
        byte[] raw = {1, 2};
        byte[] decoded = (byte[]) Values.decode(20, raw);
        assertArrayEquals(raw, decoded);
        assertTrue(raw != decoded);
    }

    @Test
    void encodeRejectsWhatPythonRejects() {
        Object[][] cases = {
            {BOOL, 2, 0}, {BOOL, "x", 0}, {BOOL, 1.0, 0}, {INT, 32768, 0}, {INT, 1.0, 0}, {INT, true, 0},
            {USINT, -1, 0}, {ULINT, BigInteger.ONE.shiftLeft(64), 0}, {REAL, 1e39, 0}, {REAL, "1", 0},
            {LREAL, BigInteger.TEN.pow(400), 0}, {CHAR, "ab", 0}, {CHAR, "€", 0}, {WCHAR, "😀", 0},
            {STRING, "x", 0}, {STRING, "x", 255}, {STRING, "abc", 2}, {STRING, "€", 5}, {STRING, 1, 5},
            {WSTRING, "x", 16383}, {WSTRING, "\ud800", 5}, {DATE, LocalDate.of(1989, 12, 31), 0},
            {DATE, LocalDate.of(2169, 1, 1), 0}, {DATE, LocalDateTime.of(2000, 1, 1, 0, 0), 0},
            {TIME, Duration.ofNanos(1), 0}, {TIME, Duration.ofMillis(1L << 31), 0}, {TIME, "1", 0},
            {S5TIME, 9991, 0}, {S5TIME, 10_000_000, 0}, {S5TIME, -10, 0}, {TOD, LocalTime.of(0, 0, 0, 1000), 0},
            {TOD, 86_400_000, 0}, {LTOD, -1, 0}, {LDT, LocalDateTime.of(1969, 12, 31, 23, 59), 0},
            {LDT, OffsetDateTime.of(2026, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC), 0}, {LDT, -1, 0},
            {DT, LocalDateTime.of(1989, 12, 31, 0, 0), 0}, {DT, LocalDateTime.of(2090, 1, 1, 0, 0), 0},
            {DT, LocalDateTime.of(2026, 1, 1, 0, 0, 0, 1000), 0}, {DT, OffsetDateTime.now(), 0}, {20, 1, 0},
        };
        for (Object[] c : cases) {
            assertThrows(IllegalArgumentException.class, () -> Values.encode((Integer) c[0], c[1], (Integer) c[2]),
                    () -> c[0] + " " + c[1]);
        }
        IllegalArgumentException zoned = assertThrows(IllegalArgumentException.class,
                () -> Values.encode(LDT, OffsetDateTime.of(2026, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC), 0));
        assertTrue(zoned.getMessage().contains("stores no time zone"), zoned.getMessage());
    }

    @Test
    void memberPath() {
        assertEquals(List.of("arr", List.of(1), "x"), Values.memberPath("DB.s", "DB.s.arr[1].x"));
        assertEquals(List.of(List.of(-2)), Values.memberPath("DB.a", "DB.a[-2]"));
        assertEquals(List.of(List.of(0, 2)), Values.memberPath("DB.m", "DB.m[0,2]"));
        assertThrows(IllegalArgumentException.class, () -> Values.memberPath("DB.s", "DB.s]x"));
        assertTrue(Values.isMember("DB.s", "DB.s.a") && Values.isMember("DB.s", "DB.s[1]"));
        assertTrue(!Values.isMember("DB.s", "DB.sx") && !Values.isMember("DB.s", "DB.s"));
    }

    private static List<Map.Entry<String, Object>> leaves(Object... pairs) {
        List<Map.Entry<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.add(Map.entry((String) pairs[i], pairs[i + 1]));
        }
        return out;
    }

    private static List<Map.Entry<String, Object>> dtl(String prefix, long... fields) {
        List<Map.Entry<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < fields.length; i++) {
            out.add(Map.entry(prefix + "." + Values.DTL_MEMBERS.get(i), fields[i]));
        }
        return out;
    }

    @Test
    void assembleArraysStructsAndDtl() {
        assertEquals(List.of(List.of(1L, 2L), List.of(3L, 4L)), Values.assemble("T.arr2d",
                leaves("T.arr2d[0,0]", 1L, "T.arr2d[0,1]", 2L, "T.arr2d[1,0]", 3L, "T.arr2d[1,1]", 4L)));
        assertEquals(List.of("a", "b"), Values.assemble("T.neg", leaves("T.neg[0]", "b", "T.neg[-1]", "a")));
        assertEquals("[{a:0,b:{c:f:3fe0000000000000}},{a:11,b:{c:f:3ff8000000000000}}]", ValueText.text(Values.assemble(
                "T.u", leaves("T.u[1].a", 11L, "T.u[0].a", 0L, "T.u[0].b.c", 0.5, "T.u[1].b.c", 1.5))));
        assertEquals(LocalDateTime.of(2026, 10, 8, 7, 48, 1, 250_000_999),
                Values.assemble("T.d", dtl("T.d", 2026, 10, 8, 5, 7, 48, 1, 250_000_999)));
        Object invalid = Values.assemble("T.d", dtl("T.d", 2026, 13, 8, 5, 7, 48, 1, 0));
        assertEquals(13L, ((Map<?, ?>) invalid).get("MONTH")); // not a date: stays a map
        assertThrows(IllegalArgumentException.class, () -> Values.assemble("T.s", leaves("T.s.a", 1L, "T.s.a.b", 2L)));
        assertThrows(IllegalArgumentException.class, () -> Values.assemble("T.s", leaves("T.s", 1L)));
    }

    private static final List<String> ARRAY_NAMES = List.of("T.m[0,0]", "T.m[0,1]", "T.m[0,2]", "T.m[1,0]", "T.m[1,1]", "T.m[1,2]");

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put(String.valueOf(pairs[i]), pairs[i + 1]);
        }
        return out;
    }

    @Test
    void splitInvertsAssemble() {
        List<String> names = List.of("T.u[0].a", "T.u[0].b.c", "T.u[1].a", "T.u[1].b.c");
        assertEquals(map("T.u[0].a", 1, "T.u[0].b.c", 0.5, "T.u[1].a", 2, "T.u[1].b.c", 1.5), Values.split("T.u",
                List.of(map("a", 1, "b", map("c", 0.5)), map("a", 2, "b", map("c", 1.5))), names));
        assertEquals(map("T.m[0,0]", 1, "T.m[0,1]", 2, "T.m[0,2]", 3, "T.m[1,0]", 4, "T.m[1,1]", 5, "T.m[1,2]", 6),
                Values.split("T.m", List.of(List.of(1, 2, 3), List.of(4, 5, 6)), ARRAY_NAMES));
        assertEquals(map("T.n[-1]", 7, "T.n[0]", 8), Values.split("T.n", List.of(7, 8), List.of("T.n[-1]", "T.n[0]")));
    }

    @Test
    void splitAcceptsPartialMapsAndIndexKeys() {
        List<String> names = List.of("T.s.a", "T.s.b.c", "T.s.f[0]", "T.s.f[1]");
        assertEquals(map("T.s.b.c", 1.0), Values.split("T.s", map("b", map("c", 1.0)), names));
        assertEquals(map("T.s.f[1]", true), Values.split("T.s", map("f", Map.of(1, true)), names));
        assertEquals(map("T.m[1,2]", 9), Values.split("T.m", Map.of(List.of(1, 2), 9), ARRAY_NAMES));
    }

    private static final List<String> DTL_NAMES = new ArrayList<>();

    static {
        for (String member : Values.DTL_MEMBERS) {
            DTL_NAMES.add("T.s.stamp." + member);
        }
        DTL_NAMES.add("T.s.t.a");
        DTL_NAMES.add("T.s.t.b");
    }

    @Test
    void splitTakesALocalDateTimeForADtlOnly() {
        List<String> names = DTL_NAMES.subList(0, 8);
        Map<String, Object> split = Values.split("T.s", map("stamp", LocalDateTime.of(2026, 10, 4, 7, 48, 1, 250_000_001)), names);
        assertEquals(1L, split.get("T.s.stamp.WEEKDAY")); // a Sunday
        assertEquals(250_000_001L, split.get("T.s.stamp.NANOSECOND"));
        assertEquals(2026L, split.get("T.s.stamp.YEAR"));
        LocalDateTime when = LocalDateTime.of(2026, 10, 8, 7, 48);
        for (Map<String, Object> value : List.of(map("t", when), map("stamp", when, "t", when), map("t", when, "stamp", when))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Values.split("T.s", value, DTL_NAMES));
            assertTrue(e.getMessage().contains("T.s.t is a struct; give a Map, got LocalDateTime"), e.getMessage());
        }
        for (LocalDateTime bad : List.of(LocalDateTime.of(1969, 12, 31, 23, 59), LocalDateTime.of(2262, 4, 11, 23, 47, 16, 854_775_808))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> Values.split("T.s", map("stamp", bad), DTL_NAMES));
            assertTrue(e.getMessage().contains("DTL holds 1970-01-01 to 2262-04-11"), e.getMessage());
        }
    }

    @Test
    void splitRejectsMismatchedValues() {
        List<String> names = List.of("T.s.a", "T.s.f[0]", "T.s.f[1]");
        Object[][] cases = {
            {map("a", 1, "typo", 2), "no member or element typo"},
            {map("f", List.of(true)), "has 2 elements, got 1"},
            {map("f", true), "is an array"},
            {List.of(1, 2), "is a struct"},
        };
        for (Object[] c : cases) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Values.split("T.s", c[0], names));
            assertTrue(e.getMessage().contains((String) c[1]), e.getMessage());
        }
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Values.split("T.m", List.of(List.of(1, 2), List.of(3, 4)), ARRAY_NAMES));
        assertTrue(e.getMessage().contains("dimension 2 has 3 elements"), e.getMessage());
    }
}
