package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** Reads of several requests against a server that plays back the replies of s7commplus's emulator. */
class ParallelReadTest {
    /** COTP confirm, CreateObject, SessionSetup, protection level (refused). */
    private static final List<String> SETUP = List.of(
            "0300000e09d00001000100c0010a",
            "0300004002f0807201003132000004ca00000000000002018780808001a100000001000000a38231000401a38232000201a38232000401a2"
                    + "0000000072010000",
            "0300001c02f0807201000d3200000542000000010000000072010000",
            "0300001f02f080720100103200000586000000020000001002000072010000");

    private interface Script {
        void play(Socket socket) throws Exception;
    }

    private static byte[] value(int sequence, int value) {
        byte[] reply = HexFormat.of().parseHex("0300002602f08072010017320000054c00000003000001001400040001020300000072010000");
        reply[19] = (byte) sequence;
        reply[27] = (byte) value;
        return reply;
    }

    private static byte[] refusal(int sequence) {
        byte[] reply = HexFormat.of().parseHex("0300001d02f0807201000e320000054c00000003001100000072010000");
        reply[19] = (byte) sequence;
        return reply;
    }

    private static void readRequest(Socket socket) throws IOException {
        DataInputStream in = new DataInputStream(socket.getInputStream());
        in.readUnsignedShort();
        in.readFully(new byte[in.readUnsignedShort() - 4]);
    }

    /** Answers the session setup and then runs the script. */
    private static CompletableFuture<Void> serve(ServerSocket server, Script script) {
        return CompletableFuture.runAsync(() -> {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(5000);
                for (String reply : SETUP) {
                    readRequest(socket);
                    socket.getOutputStream().write(HexFormat.of().parseHex(reply));
                }
                script.play(socket);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    private static Client client(ServerSocket server) throws IOException {
        Client client = new Client().maxItemsPerRequest(1).maxParallel(2);
        client.connect("127.0.0.1", server.getLocalPort());
        return client;
    }

    @Test
    void aLargeReadSendsAtMostMaxParallelRequestsAhead() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> plc = serve(server, socket -> {
                readRequest(socket);
                readRequest(socket);
                Thread.sleep(100);
                assertEquals(0, socket.getInputStream().available(), "a third request came before the first reply");
                socket.getOutputStream().write(value(3, 10));
                readRequest(socket);
                socket.getOutputStream().write(value(4, 11));
                socket.getOutputStream().write(value(5, 12));
            });
            try (Client client = client(server)) {
                List<byte[]> values = client.dbReadMulti(
                        List.of(new Client.DbRange(1, 0, 4), new Client.DbRange(1, 4, 4), new Client.DbRange(1, 8, 4)));
                assertEquals(List.of(10, 11, 12), values.stream().map(value -> (int) value[0]).toList());
            }
            plc.get(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void aRefusedRequestLeavesTheSessionUsable() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> plc = serve(server, socket -> {
                readRequest(socket);
                readRequest(socket);
                socket.getOutputStream().write(refusal(3));
                socket.getOutputStream().write(value(4, 11));
                readRequest(socket);
                socket.getOutputStream().write(value(5, 12));
            });
            try (Client client = client(server)) {
                List<byte[]> values = client.dbReadMulti(List.of(new Client.DbRange(1, 0, 4), new Client.DbRange(1, 4, 4)));
                assertNull(values.get(0));
                assertEquals(11, values.get(1)[0]);
                assertTrue(client.connected());
                assertEquals(12, client.dbRead(1, 8, 4)[0]);
            }
            plc.get(5, TimeUnit.SECONDS);
        }
    }
}
