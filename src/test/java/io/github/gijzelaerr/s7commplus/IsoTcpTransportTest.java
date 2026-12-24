package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class IsoTcpTransportTest {
    /** Each byte comes within the timeout, the whole frame does not. */
    @Test
    void aFrameThatTricklesInTimesOut() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread plc = new Thread(() -> trickle(server));
            plc.setDaemon(true);
            plc.start();
            try (IsoTcpTransport transport = new IsoTcpTransport(
                    server.getInetAddress().getHostAddress(), server.getLocalPort(), IsoTcpTransport.ConnectionType.HMI)) {
                transport.connect(5000);
                transport.setTimeout(500);
                assertTimeoutPreemptively(Duration.ofSeconds(5),
                        () -> assertThrows(S7CommPlusException.TimeoutException.class, transport::receive));
                assertFalse(transport.connected());
            }
        }
    }

    private static void trickle(ServerSocket server) {
        try (Socket socket = server.accept()) {
            socket.getOutputStream().write(HexFormat.of().parseHex("0300000e09d00001000100c0010a"));
            socket.getOutputStream().write(new byte[] {3, 0, 1, 0});
            while (true) {
                socket.getOutputStream().write(0);
                Thread.sleep(100);
            }
        } catch (IOException | InterruptedException e) {
            // the client closed the connection
        }
    }
}
