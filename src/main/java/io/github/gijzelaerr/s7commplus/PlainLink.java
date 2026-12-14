package io.github.gijzelaerr.s7commplus;

import java.io.IOException;

/** S7CommPlus bytes directly in COTP data TPDUs. */
final class PlainLink implements Link {
    private final IsoTcpTransport transport;

    PlainLink(IsoTcpTransport transport) {
        this.transport = transport;
    }

    @Override
    public void send(byte[] data) throws IOException {
        transport.send(data);
    }

    @Override
    public byte[] receive() throws IOException {
        while (true) {
            byte[] data = transport.receive();
            if (data.length > 0) {
                return data;
            }
        }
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
