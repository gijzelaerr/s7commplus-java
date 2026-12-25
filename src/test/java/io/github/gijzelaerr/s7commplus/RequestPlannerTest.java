package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Splitting batches over requests against s7commplus: src/test/resources/request_plans.txt
 * (integration/request_plan_vectors.py) holds the payloads s7commplus's {@code _request_chunks}
 * and payload builders make for DB reads and writes, symbolic reads and subscription groups.
 */
class RequestPlannerTest {
    @Test
    void refusesAValueOfAnotherSizeThanAskedFor() throws IOException {
        Client.checkSize(new byte[4], 4);
        Client.checkSize(null, 4); // the PLC could not read it
        for (int size : new int[] {0, 3, 5}) {
            assertThrows(S7CommPlusException.class, () -> Client.checkSize(new byte[4], size));
        }
    }

    private record Range(int db, long start, int size) {}

    private static List<Range> ranges(String spec) {
        List<Range> out = new ArrayList<>();
        for (String item : spec.split(",")) {
            String[] parts = item.split(":");
            out.add(new Range(Integer.parseInt(parts[0]), Long.parseLong(parts[1]), Integer.parseInt(parts[2])));
        }
        return out;
    }

    private static List<String> hex(List<? extends RequestPlanner.Chunk<?>> chunks) {
        List<String> out = new ArrayList<>();
        for (RequestPlanner.Chunk<?> chunk : chunks) {
            out.add(HexFormat.of().formatHex(chunk.payload()));
        }
        return out;
    }

    private static <T> List<String> plan(List<T> items, int maxItems, int maxBytes, int overhead, Function<List<T>, byte[]> build) {
        try {
            return hex(RequestPlanner.plan(items, maxItems, maxBytes, overhead, build));
        } catch (IllegalArgumentException e) {
            return List.of("error");
        }
    }

    private static List<String> java(String kind, int maxItems, int maxBytes, int overhead, String spec) {
        switch (kind) {
            case "db-read":
                return plan(ranges(spec), maxItems, maxBytes, overhead, part -> {
                    List<Requests.Address> addresses = new ArrayList<>();
                    part.forEach(r -> addresses.add(Requests.rangeAddress(Requests.dbArea(r.db()), Protocol.Ids.DB_VALUE_ACTUAL,
                            r.start(), r.size())));
                    return Requests.readPayload(addresses, Protocol.V2);
                });
            case "db-write":
                return plan(ranges(spec), maxItems, maxBytes, overhead, part -> {
                    List<Requests.Address> addresses = new ArrayList<>();
                    List<byte[]> values = new ArrayList<>();
                    for (Range r : part) {
                        addresses.add(Requests.rangeAddress(Requests.dbArea(r.db()), Protocol.Ids.DB_VALUE_ACTUAL, r.start(), r.size()));
                        values.add(Requests.blobValue(new byte[r.size()]));
                    }
                    return Requests.writePayload(addresses, values, Protocol.V2);
                });
            case "symbolic-read": {
                List<Subscriptions.Item> items = new ArrayList<>();
                for (String item : spec.split(",")) {
                    items.add(Subscriptions.Item.of(item));
                }
                return plan(items, maxItems, maxBytes, overhead, part -> {
                    List<Requests.Address> addresses = new ArrayList<>();
                    part.forEach(i -> addresses.add(Requests.symbolicAddress(i.accessArea(), i.lids(), 0)));
                    return Requests.readPayload(addresses, Protocol.V2);
                });
            }
            case "subscriptions": {
                List<Subscriptions.Item> items = new ArrayList<>();
                for (String item : spec.split(",")) {
                    items.add(Subscriptions.Item.of(item));
                }
                List<String> out = new ArrayList<>();
                for (RequestPlanner.Chunk<Subscriptions.Item> group : Client.subscriptionGroups(items, 0x3C2, 100, 10, maxBytes,
                        overhead)) {
                    out.add(HexFormat.of().formatHex(Subscriptions.buildRequest(0x3C2, group.items(), 100, 10, 1, 0x7fffc001L)
                            .payload()));
                }
                return out;
            }
            default:
                throw new AssertionError(kind);
        }
    }

    @Test
    void plansMatchPython() throws IOException {
        String text;
        try (InputStream in = RequestPlannerTest.class.getResourceAsStream("/request_plans.txt")) {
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
            assertEquals(expected, java(head[2], Integer.parseInt(head[3]), Integer.parseInt(head[4]), Integer.parseInt(head[5]),
                    head[6]), head[1]);
            cases++;
        }
        assertEquals(10, cases);
    }

    @Test
    void subscriptionGroupsRejectDuplicateReferenceIds() {
        Subscriptions.Item a = Subscriptions.Item.of("8A0E0007.A");
        assertThrows(IllegalArgumentException.class, () -> Client.subscriptionGroups(List.of(a.withReferenceId(2), a), 1, 100, 10,
                900, 27));
        assertThrows(IllegalArgumentException.class, () -> Client.subscriptionGroups(List.of(), 1, 100, 10, 900, 27));
        assertEquals(List.of(), RequestPlanner.plan(List.<Integer>of(), 50, 900, 27, part -> new byte[0]));
    }
}
