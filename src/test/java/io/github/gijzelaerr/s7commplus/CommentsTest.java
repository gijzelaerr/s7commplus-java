package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * TIA comments against s7commplus: src/test/resources/comments.txt (integration/comment_vectors.py)
 * holds program EXPLORE replies with what s7commplus's CommentCollector resolves from them; the
 * find() tests are ported from s7commplus tests/test_comments.py.
 */
class CommentsTest {
    @Test
    void collectorMatchesPython() throws IOException {
        String text;
        try (InputStream in = CommentsTest.class.getResourceAsStream("/comments.txt")) {
            text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        List<String> lines = List.of(text.split("\\r?\\n", -1));
        int cases = 0;
        for (int i = 0; i < lines.size(); i++) {
            if (!lines.get(i).startsWith("case\t")) {
                continue;
            }
            String[] head = lines.get(i).split("\t");
            List<String> expected = new ArrayList<>();
            for (i++; !lines.get(i).isEmpty(); i++) {
                expected.add(lines.get(i));
            }
            assertEquals(expected, resolve(head[4], Integer.parseInt(head[2]), Integer.parseInt(head[3])), head[1]);
            cases++;
        }
        assertEquals(11, cases);
    }

    /** What comment_vectors.py prints for a reply: "error", or the languages and every comment. */
    private static List<String> resolve(String replyHex, int maxComments, int maxDepth) {
        Comments comments;
        try {
            Comments.Collector collector = new Comments.Collector();
            collector.add(HexFormat.of().parseHex(replyHex));
            comments = collector.resolve(maxComments, maxDepth);
        } catch (S7CommPlusException e) {
            return List.of("error");
        }
        List<String> out = new ArrayList<>();
        out.add("present\t" + String.join(",", comments.languagesPresent()));
        for (String name : new TreeSet<>(comments.keySet())) {
            List<String> texts = new ArrayList<>();
            comments.languages(name).forEach((language, comment) -> texts.add(language + "=" + comment));
            out.add(name + "\t" + String.join("|", texts));
        }
        return out;
    }

    private static Comments comments(String... entries) {
        // name, language, text triples
        Map<String, Map<String, String>> map = new LinkedHashMap<>();
        for (int i = 0; i < entries.length; i += 3) {
            map.computeIfAbsent(entries[i], key -> new LinkedHashMap<>()).put(entries[i + 1], entries[i + 2]);
        }
        return new Comments(map);
    }

    @Test
    void findFallsBackToTheFieldOfEveryElement() {
        Comments comments = comments("DB1.motors", "en-US", "Motors", "DB1.motors.speed", "en-US", "Motor speed",
                "DB1.motors[2].speed", "en-US", "Second motor speed");
        assertEquals("Motor speed", comments.find("DB1.motors[1].speed"));
        assertEquals("Motor speed", comments.find("DB1.motors[1,2].speed[3]"));
        assertEquals("Second motor speed", comments.find("DB1.motors[2].speed"));
        assertNull(comments.find("DB1.motors[1].current"));
    }

    @Test
    void findFallsBackToTheElementInEveryOuterElement() {
        Comments comments = comments("DB1.motors.speeds", "en-US", "All speeds", "DB1.motors.speeds[2]", "en-US",
                "Second speed", "DB1.motors[3].speeds", "en-US", "Speeds of the third motor");
        assertEquals("Second speed", comments.find("DB1.motors[1].speeds[2]"));
        assertEquals("All speeds", comments.find("DB1.motors[1].speeds[1]"));
        assertEquals("Speeds of the third motor", comments.find("DB1.motors[3].speeds[2]"));
    }

    @Test
    void findKeepsTheDimensionsOfAnIndexTogether() {
        Comments comments = comments("DB.Grid", "en-US", "Grid", "DB.Grid[10,1].x", "en-US", "First x");
        assertEquals("Grid", comments.find("DB.Grid[11,3]"));
        assertEquals("First x", comments.find("DB.Grid[10,1].x"));
        assertNull(comments.find("DB.Grid[10,2].x"));
    }

    @Test
    void findReturnsQuicklyForANameWithManyIndexes() {
        Comments comments = comments("DB" + ".y".repeat(60), "en-US", "y");
        assertEquals("y", comments.find("DB" + ".y[0]".repeat(60)));
        assertNull(comments.find("DB" + ".z[0]".repeat(60)));
    }

    @Test
    void findTriesTheNamesInTheOrderOfEverySubsetOfIndexes() {
        Comments comments = comments("DB.m.s", "en-US", "m.s", "DB.m.s[2]", "en-US", "m.s[2]", "DB.m[1].s", "de-DE",
                "m[1].s", "DB.m.s.t[3]", "en-US", "m.s.t[3]", "DB.m[1].s.t", "en-US", "m[1].s.t", "DB.a[2]", "en-US", "a[2]",
                "DB.a[1].b", "en-US", "a[1].b");
        // what every subset of the indexes, the fewest and the innermost dropped first, gives
        assertEquals("m.s[2]", comments.find("DB.m[1].s[2]", "en-US"));
        assertEquals("m[1].s", comments.find("DB.m[1].s[2]", "de-DE"));
        assertEquals("m.s", comments.find("DB.m[2].s[1]", "en-US"));
        assertNull(comments.find("DB.m[2].s[1]", "de-DE"));
        assertEquals("m[1].s.t", comments.find("DB.m[1].s[2].t[3]", "en-US"));
        assertEquals("m.s", comments.find("DB.m[1,2].s[3]", "en-US"));
        assertEquals("m.s", comments.find("DB.m.s", "en-US"));
        assertNull(comments.find("DB.q[1]", "en-US"));
    }

    @Test
    void findFallsBackWhenTheLanguageIsMissing() {
        Comments comments = comments("DB1.values", "de-DE", "Werte", "DB1.values[1]", "en-US", "First value");
        assertEquals("Werte", comments.find("DB1.values[1]", "de-DE"));
        assertEquals("Werte", comments.find("DB1.values[1]"));
        assertEquals("Werte", comments.find("DB1.values[2]"));
        assertEquals(Map.of("en-US", "First value", "de-DE", "Werte"), comments.languages("DB1.values[1]"));
        assertEquals(Map.of("de-DE", "Werte"), comments.languages("DB1.values[2]"));
        assertTrue(comments.languages("DB1.other[2]").isEmpty());
    }

    @Test
    void defaultIsTheFirstLanguageSeenForEveryName() {
        Comments comments = comments("DB.a", "en-US", "A", "DB.a", "de-DE", "A-de", "DB.b", "de-DE", "B-de", "DB.b",
                "en-US", "B", "DB.c", "de-DE", "C-de");
        assertEquals(List.of("en-US", "de-DE"), comments.languagesPresent());
        assertEquals("A", comments.get("DB.a"));
        assertEquals("B", comments.get("DB.b"));
        assertEquals("B", comments.find("DB.b"));
        assertEquals("C-de", comments.get("DB.c"));
        assertNull(comments.get("DB.d"));
    }
}
