package io.github.gijzelaerr.s7commplus;

import java.io.IOException;

/** Where S7CommPlus bytes travel: COTP data directly, or TLS records inside COTP data. */
interface Link extends AutoCloseable {
    void send(byte[] data) throws IOException;

    /** The next chunk of received bytes (never empty). */
    byte[] receive() throws IOException;

    void setTimeout(int millis) throws IOException;

    boolean connected();

    /** Waits up to {@code millis} for bytes from the PLC; {@link #receive} gives them. */
    boolean waitReadable(int millis) throws IOException;

    /**
     * Reads one TPDU that has started to arrive, and returns whether {@link #receive} has bytes to
     * give without waiting: an empty TPDU or a TLS record without application data gives none.
     */
    boolean fill() throws IOException;

    @Override
    void close();
}
