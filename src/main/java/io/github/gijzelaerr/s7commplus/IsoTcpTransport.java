package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

/**
 * TCP, RFC 1006 TPKT and ISO 8073 class 0 COTP, as s7commplus {@code transport.py} speaks them:
 * a connection request with calling TSAP {@code 0x0600}, called TSAP {@code SIMATIC-ROOT-HMI}
 * (or {@code -ES}, {@code -PG}) and TPDU size 1024, then data TPDUs.
 */
public final class IsoTcpTransport implements AutoCloseable {
    static final int COTP_CR = 0xe0;
    static final int COTP_CC = 0xd0;
    static final int COTP_DR = 0x80;
    static final int COTP_DT = 0xf0;
    /** The local TSAP of an S7CommPlus client. */
    public static final int LOCAL_TSAP = 0x0600;

    private final String host;
    private final int port;
    private final byte[] remoteTsap;
    private Socket socket;
    private InputStream in;
    private OutputStream out;
    private int dstRef;
    private int pduSize = 240;
    private int timeout;
    /** When, on {@link System#nanoTime()}, the reply being read is late. */
    private long deadline;
    /** A byte {@link #waitReadable} read ahead, or -1. */
    private int ahead = -1;

    /** The COTP called-TSAP identities of an S7CommPlus client. */
    public enum ConnectionType {
        /** An HMI connection, the default. */
        HMI("SIMATIC-ROOT-HMI"),
        /** An engineering station connection. */
        ES("SIMATIC-ROOT-ES"),
        /** A programming device connection. */
        PG("SIMATIC-ROOT-PG");

        final byte[] tsap;

        ConnectionType(String tsap) {
            this.tsap = tsap.getBytes(StandardCharsets.US_ASCII);
        }
    }

    /** A transport to {@code host:port}; nothing is sent until it connects. */
    public IsoTcpTransport(String host, int port, ConnectionType type) {
        this.host = host;
        this.port = port;
        this.remoteTsap = type.tsap;
    }

    /** Whether the socket is open. */
    public boolean connected() {
        return socket != null && !socket.isClosed();
    }

    /** The PDU size the peer confirmed. */
    public int pduSize() {
        return pduSize;
    }

    /** Opens the TCP connection and runs the COTP handshake within {@code timeoutMillis}. */
    public void connect(int timeoutMillis) throws IOException {
        ahead = -1;
        try {
            socket = connectTcp(timeoutMillis);
            setTimeout(timeoutMillis);
            in = socket.getInputStream();
            out = socket.getOutputStream();
            ByteWriter cr = new ByteWriter().u8(COTP_CR).u16(0).u16(1).u8(0)
                    .u8(0xc1).u8(2).u16(LOCAL_TSAP)
                    .u8(0xc2).u8(remoteTsap.length).bytes(remoteTsap)
                    .u8(0xc0).u8(1).u8(0x0a);
            byte[] body = cr.toByteArray();
            writeTpkt(ByteWriter.concat(new byte[] {(byte) body.length}, body));
            byte[] cc = readTpkt();
            parseConnectionConfirm(cc);
        } catch (IOException e) {
            close();
            throw e instanceof S7CommPlusException ? e : new S7CommPlusException("COTP connect to " + host + ":" + port + " failed: " + e.getMessage(), e);
        }
    }

    /** The first TCP connection one of the host's addresses accepts. */
    private Socket connectTcp(int timeoutMillis) throws IOException {
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        IOException failure = null;
        for (InetAddress address : InetAddress.getAllByName(host)) {
            // 0 is Java's "no timeout"
            long remaining = timeoutMillis == 0 ? 0 : (deadline - System.nanoTime()) / 1_000_000L;
            if (timeoutMillis != 0 && remaining <= 0) {
                break;
            }
            Socket candidate = new Socket();
            try {
                candidate.setTcpNoDelay(true);
                candidate.setKeepAlive(true);
                candidate.connect(new InetSocketAddress(address, port), (int) remaining);
                return candidate;
            } catch (IOException e) {
                candidate.close();
                failure = e;
            }
        }
        if (failure == null || failure instanceof SocketTimeoutException) {
            throw new S7CommPlusException.TimeoutException("TCP connect to " + host + ":" + port + " timed out");
        }
        throw failure;
    }

    private void parseConnectionConfirm(byte[] data) throws S7CommPlusException {
        if (data.length < 7) {
            throw new S7CommPlusException("Invalid COTP CC: too short");
        }
        if ((data[1] & 0xff) != COTP_CC) {
            throw new S7CommPlusException(String.format("Expected COTP CC, got 0x%02x", data[1] & 0xff));
        }
        dstRef = ((data[2] & 0xff) << 8) | (data[3] & 0xff);
        int offset = 7;
        while (offset + 2 <= data.length) {
            int code = data[offset] & 0xff;
            int length = data[offset + 1] & 0xff;
            if (offset + 2 + length > data.length) {
                break;
            }
            if (code == 0xc0 && length == 1) {
                int exponent = data[offset + 2] & 0xff;
                if (exponent >= 7 && exponent <= 13) {
                    pduSize = 1 << exponent;
                }
            } else if (code == 0xc0 && length == 2) {
                int raw = ((data[offset + 2] & 0xff) << 8) | (data[offset + 3] & 0xff);
                if (raw >= 128 && raw <= 8192) {
                    pduSize = raw;
                }
            }
            offset += 2 + length;
        }
    }

    /**
     * Sets how long a whole reply may take, however many reads and frames it comes in; 0 is no
     * limit. The time runs from this call, and again from each {@link #send}.
     */
    public void setTimeout(int millis) throws IOException {
        timeout = millis;
        restartDeadline();
        if (socket != null) {
            socket.setSoTimeout(millis);
        }
    }

    private void restartDeadline() {
        deadline = System.nanoTime() + timeout * 1_000_000L;
    }

    /** Waits up to {@code millis} for the peer to send something; a timeout leaves the connection open. */
    boolean waitReadable(int millis) throws IOException {
        if (!connected()) {
            throw new S7CommPlusException.ConnectionLostException("Connection lost");
        }
        try {
            if (ahead >= 0 || in.available() > 0) {
                return true;
            }
            // Only a read tells a closed connection from a silent one.
            socket.setSoTimeout(Math.max(1, millis));
            try {
                ahead = in.read();
            } catch (SocketTimeoutException e) {
                return false;
            } finally {
                socket.setSoTimeout(timeout);
            }
        } catch (IOException e) {
            close();
            throw new S7CommPlusException.ConnectionLostException("Receive failed: " + e.getMessage(), e);
        }
        if (ahead < 0) {
            close();
            throw new S7CommPlusException.ConnectionLostException("Connection closed by peer");
        }
        return true;
    }

    private void writeTpkt(byte[] payload) throws IOException {
        int length = payload.length + 4;
        if (length < 7 || length > 65535) {
            throw new S7CommPlusException("Invalid TPKT length: expected 7..65535 bytes");
        }
        out.write(new ByteWriter().u8(3).u8(0).u16(length).bytes(payload).toByteArray());
        out.flush();
    }

    private byte[] readExact(int count) throws IOException {
        byte[] buffer = new byte[count];
        int read = 0;
        if (ahead >= 0 && count > 0) {
            buffer[read++] = (byte) ahead;
            ahead = -1;
        }
        while (read < count) {
            int n;
            try {
                if (timeout != 0) {
                    long left = (deadline - System.nanoTime() + 999_999L) / 1_000_000L;
                    if (left <= 0) {
                        throw new SocketTimeoutException();
                    }
                    socket.setSoTimeout((int) left);
                }
                n = in.read(buffer, read, count - read);
            } catch (SocketTimeoutException e) {
                close();
                throw new S7CommPlusException.TimeoutException("Receive timeout");
            }
            if (n < 0) {
                close();
                throw new S7CommPlusException.ConnectionLostException("Connection closed by peer");
            }
            read += n;
        }
        return buffer;
    }

    private byte[] readTpkt() throws IOException {
        byte[] header = readExact(4);
        if (header[0] != 3) {
            throw new S7CommPlusException("Invalid TPKT version: " + (header[0] & 0xff));
        }
        int length = ((header[2] & 0xff) << 8) | (header[3] & 0xff);
        if (length < 7) {
            throw new S7CommPlusException("Invalid TPKT length");
        }
        return readExact(length - 4);
    }

    /** Sends one data TPDU. */
    public void send(byte[] data) throws IOException {
        if (!connected()) {
            throw new S7CommPlusException("Not connected");
        }
        try {
            writeTpkt(ByteWriter.concat(new byte[] {2, (byte) COTP_DT, (byte) 0x80}, data));
            restartDeadline();
        } catch (IOException e) {
            close();
            throw e instanceof S7CommPlusException ? e : new S7CommPlusException.ConnectionLostException("Send failed: " + e.getMessage(), e);
        }
    }

    /** Receives the data of one data TPDU. */
    public byte[] receive() throws IOException {
        if (!connected()) {
            throw new S7CommPlusException("Not connected");
        }
        byte[] pdu;
        try {
            pdu = readTpkt();
        } catch (S7CommPlusException e) {
            throw e;
        } catch (IOException e) {
            close();
            throw new S7CommPlusException.ConnectionLostException("Receive failed: " + e.getMessage(), e);
        }
        if (pdu.length < 3) {
            throw new S7CommPlusException("Invalid COTP DT: too short");
        }
        if ((pdu[0] & 0xff) != 2) {
            throw new S7CommPlusException("Invalid COTP DT header length");
        }
        if ((pdu[1] & 0xff) != COTP_DT) {
            throw new S7CommPlusException(String.format("Expected COTP DT, got 0x%02x", pdu[1] & 0xff));
        }
        if ((pdu[2] & 0x7f) != 0) {
            throw new S7CommPlusException("Invalid Class 0 COTP TPDU number");
        }
        return java.util.Arrays.copyOfRange(pdu, 3, pdu.length);
    }

    @Override
    public void close() {
        if (socket == null) {
            return;
        }
        try {
            if (out != null && !socket.isClosed()) {
                byte[] dr = new ByteWriter().u8(6).u8(COTP_DR).u16(dstRef).u16(1).u8(0).u8(0).toByteArray();
                out.write(new ByteWriter().u8(3).u8(0).u16(dr.length + 4).bytes(dr).toByteArray());
                out.flush();
            }
        } catch (IOException e) {
            // ignore errors while disconnecting
        }
        try {
            socket.close();
        } catch (IOException e) {
            // ignore
        }
        socket = null;
    }
}
