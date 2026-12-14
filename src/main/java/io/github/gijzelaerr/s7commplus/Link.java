package io.github.gijzelaerr.s7commplus;

import java.io.IOException;

/** Where S7CommPlus bytes travel: COTP data directly, or TLS records inside COTP data. */
interface Link extends AutoCloseable {
    void send(byte[] data) throws IOException;

    /** The next chunk of received bytes (never empty). */
    byte[] receive() throws IOException;

    void setTimeout(int millis) throws IOException;

    boolean connected();

    @Override
    void close();
}
