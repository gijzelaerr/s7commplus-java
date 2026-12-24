package io.github.gijzelaerr.s7commplus;

import java.io.IOException;

/** S7CommPlus bytes directly in COTP data TPDUs. */
final class PlainLink implements Link {
    private final IsoTcpTransport transport;
    private byte[] filled;

    PlainLink(IsoTcpTransport transport) {
        this.transport = transport;
    }

    @Override
    public void send(byte[] data) throws IOException {
        transport.send(data);
    }

    @Override
    public byte[] receive() throws IOException {
        if (filled != null) {
            byte[] ready = filled;
            filled = null;
            return ready;
        }
        while (true) {
            byte[] data = transport.receive();
            if (data.length > 0) {
                return data;
            }
        }
    }

    @Override
    public boolean waitReadable(int millis) throws IOException {
        return filled != null || transport.waitReadable(millis);
    }

    @Override
    public boolean fill() throws IOException {
        if (filled == null) {
            byte[] data = transport.receive();
            filled = data.length > 0 ? data : null;
        }
        return filled != null;
    }

    @Override
    public void setTimeout(int millis) throws IOException {
        transport.setTimeout(millis);
    }

    @Override
    public boolean connected() {
        return transport.connected();
    }

    @Override
    public void close() {
        transport.close();
    }
}
