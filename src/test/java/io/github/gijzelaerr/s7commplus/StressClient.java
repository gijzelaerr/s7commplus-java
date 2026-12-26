package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

/**
 * The stress client {@code integration/stress.py} runs: {@code StressClient HOST PORT SECONDS SEED}. It writes and
 * reads back data, reads several items at once and asks for CPU information until SECONDS have passed, connects
 * again when the connection is gone, and prints what happened as one line of JSON.
 */
public final class StressClient {
    private static final int DB = 2;
    private static final int DB_SIZE = 65536;
    private static final int LONGEST = 700;

    private final Random random;
    private int start;
    /** What the last successful write left at {@link #start}. */
    private byte[] written = {};
    private int mismatches;
    private int wrongSize;

    private StressClient(long seed) {
        random = new Random(seed);
    }

    private void compare(byte[] got, byte[] want) {
        if (got.length != want.length) {
            wrongSize++;
        } else if (!Arrays.equals(got, want)) {
            mismatches++;
        }
    }

    private void writeAndRead(Client client) throws IOException {
        written = new byte[0];
        byte[] data = new byte[1 + random.nextInt(LONGEST)];
        random.nextBytes(data);
        start = random.nextInt(DB_SIZE - data.length);
        client.dbWrite(DB, start, data);
        written = data;
        compare(client.dbRead(DB, start, data.length), data);
    }

    private void readItems(Client client) throws IOException {
        if (written.length < 8) {
            writeAndRead(client);
            return;
        }
        List<Client.DbRange> items = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            int size = 1 + random.nextInt(Math.min(200, written.length));
            items.add(new Client.DbRange(DB, start + random.nextInt(written.length - size + 1), size));
        }
        List<byte[]> got = client.dbReadMulti(items);
        if (got.size() != items.size()) {
            wrongSize++;
            return;
        }
        for (int i = 0; i < got.size(); i++) {
            if (got.get(i) == null) { // a damaged reply can say that the PLC could not read an item
                throw new S7CommPlusException("The PLC could not read item " + (i + 1));
            }
            int at = (int) items.get(i).start() - start;
            compare(got.get(i), Arrays.copyOfRange(written, at, at + items.get(i).size()));
        }
    }

    private void information(Client client) throws IOException {
        switch (random.nextInt(3)) {
            case 0 -> client.getCpuState();
            case 1 -> client.getPlcTime();
            default -> client.listDatablocks();
        }
    }

    /** The options of the session STRESS_SESSION names: plain, sessionkey or tls:SHA256. */
    private static Connection.Options options() {
        Connection.Options options = new Connection.Options().timeout(2000).requestTimeout(500).exploreTimeout(500);
        String[] session = System.getenv().getOrDefault("STRESS_SESSION", "plain").split(":");
        if (session[0].equals("tls")) {
            options.tls(new TlsOptions().pinnedFingerprint(session[1]));
        } else if (session[0].equals("sessionkey")) {
            byte[] key2 = new byte[24];
            for (int i = 0; i < key2.length; i++) {
                key2[i] = (byte) (100 + i);
            }
            options.sessionKeyKey2ForTesting(key2);
        }
        return options;
    }

    public static void main(String[] args) throws InterruptedException {
        if (args.length != 4) {
            System.err.println("usage: StressClient HOST PORT SECONDS SEED");
            System.exit(2);
        }
        java.util.logging.LogManager.getLogManager().reset();
        long end = System.nanoTime() + (long) (Double.parseDouble(args[2]) * 1e9);
        StressClient stress = new StressClient(Long.parseLong(args[3]));
        int ok = 0;
        int errors = 0;
        int connects = 0;
        long slowest = 0;
        boolean recovered = false;
        List<String> unexpected = new ArrayList<>();
        // One item in each request, so that one read has several of them on their way at once.
        Client client = new Client().maxItemsPerRequest(1);
        while (System.nanoTime() < end) {
            long began = System.nanoTime();
            try {
                if (!client.connected()) {
                    connects++;
                    client.connect(args[0], Integer.parseInt(args[1]), options());
                } else {
                    int choice = stress.random.nextInt(500);
                    if (choice == 0) {
                        client.close();
                    } else if (choice < 250) {
                        stress.writeAndRead(client);
                    } else if (choice < 400) {
                        stress.readItems(client);
                    } else {
                        stress.information(client);
                    }
                }
                ok++;
                recovered = true;
            } catch (IOException | RuntimeException e) {
                errors++;
                recovered = false;
                System.err.println(e);
                if (!(e instanceof IOException)) {
                    StackTraceElement[] trace = e.getStackTrace(); // empty when the JVM leaves it out
                    unexpected.add(e + (trace.length == 0 ? "" : " at " + trace[0]));
                }
                Thread.sleep(10);
            }
            slowest = Math.max(slowest, (System.nanoTime() - began) / 1_000_000);
        }
        client.close();
        StringBuilder list = new StringBuilder();
        for (String text : unexpected) {
            list.append(list.isEmpty() ? "" : ", ").append('"').append(text.replaceAll("[\"\\\\\\p{Cntrl}]", "'")).append('"');
        }
        System.out.println("{\"ok\": " + ok + ", \"errors\": " + errors + ", \"connects\": " + connects + ", \"mismatches\": "
                + stress.mismatches + ", \"wrong_size\": " + stress.wrongSize + ", \"unexpected\": [" + list
                + "], \"slowest_ms\": " + slowest + ", \"recovered\": " + recovered + "}");
    }
}
