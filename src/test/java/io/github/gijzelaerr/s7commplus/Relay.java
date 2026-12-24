package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

/**
 * A TCP relay between the client and the emulator that can add bytes of its own to what the PLC
 * sends, and counts what the client sent on each connection.
 */
final class Relay implements AutoCloseable {
    private final ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    private final int target;
    private final List<Socket> sockets = new ArrayList<>();
    private final List<Long> sent = new ArrayList<>();
    private OutputStream toClient;
    private byte[] beforeReply;

    Relay(int target) throws IOException {
        this.target = target;
        start(this::accept);
    }

    private static void start(Runnable body) {
        Thread thread = new Thread(body, "relay");
        thread.setDaemon(true);
        thread.start();
    }

    int port() {
        return listener.getLocalPort();
    }

    /** The bytes the client sent on each connection, in the order they were opened. */
    synchronized List<Long> sent() {
        return List.copyOf(sent);
    }

    /** Sends COTP data the PLC never sent to the client now. */
    synchronized void inject(byte[] data) throws IOException {
        toClient.write(tpdu(data));
    }

    /** Sends COTP data the PLC never sent to the client ahead of the PLC's next bytes. */
    synchronized void injectBeforeReply(byte[] data) {
        beforeReply = tpdu(data);
    }

    private static byte[] tpdu(byte[] data) {
        return new ByteWriter().u8(3).u8(0).u16(data.length + 7).u8(2).u8(0xf0).u8(0x80).bytes(data).toByteArray();
    }

    private void accept() {
        try {
            while (true) {
                Socket client = listener.accept();
                Socket plc = new Socket(InetAddress.getLoopbackAddress(), target);
                client.setTcpNoDelay(true);
                plc.setTcpNoDelay(true);
                int index;
                synchronized (this) {
                    sockets.add(client);
                    sockets.add(plc);
                    index = sent.size();
                    sent.add(0L);
                    toClient = client.getOutputStream();
                }
                start(() -> copy(client, plc, index));
                start(() -> copy(plc, client, -1));
            }
        } catch (IOException e) {
            // the relay is closed
        }
    }

    private void copy(Socket from, Socket to, int index) {
        byte[] buffer = new byte[65536];
        try (from; to) {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            for (int n = in.read(buffer); n > 0; n = in.read(buffer)) {
                synchronized (this) {
                    if (index >= 0) {
                        sent.set(index, sent.get(index) + n);
                    } else if (beforeReply != null) {
                        out.write(beforeReply);
                        beforeReply = null;
                    }
                    out.write(buffer, 0, n);
                }
            }
        } catch (IOException e) {
            // one side closed
        }
    }

    @Override
    public void close() throws IOException {
        listener.close();
        synchronized (this) {
            for (Socket socket : sockets) {
                socket.close();
            }
        }
    }
}
