package io.github.gijzelaerr.s7commplus;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;

/**
 * Reads S7CommPlus messages from a byte stream, reassembling replies a PLC splits over several
 * fragments: each fragment is {@code 72 VER LEN DATA}, and only the last one is followed by the
 * trailer {@code 72 VER 00 00} (s7commplus {@code SessionCore._reassemble}). SystemEvents between
 * fragments are checked and skipped.
 */
final class FrameReader {
    static final int MAX_BYTES = 16 * 1024 * 1024;
    static final int MAX_FRAGMENTS = 4096;
    static final int MAX_SYSTEM_EVENTS = 16;

    /** One message: the frame version and its data, fragments joined. */
    record Message(int version, byte[] data) {}

    /** Called with each fragment's data before it is joined, to authenticate it. */
    interface FragmentCheck {
        byte[] check(int version, byte[] fragment) throws IOException;
    }

    private final Link link;
    private byte[] buffer = new byte[0];
    private int start;

    FrameReader(Link link) {
        this.link = link;
    }

    void clear() {
        buffer = new byte[0];
        start = 0;
    }

    private void need(int count) throws IOException {
        while (buffer.length - start < count) {
            byte[] chunk = link.receive();
            byte[] joined = Arrays.copyOf(Arrays.copyOfRange(buffer, start, buffer.length), buffer.length - start + chunk.length);
            System.arraycopy(chunk, 0, joined, buffer.length - start, chunk.length);
            buffer = joined;
            start = 0;
        }
    }

    private byte[] take(int count) throws IOException {
        need(count);
        byte[] result = Arrays.copyOfRange(buffer, start, start + count);
        start += count;
        return result;
    }

    private int at(int index) {
        return buffer[start + index] & 0xff;
    }

    /** Reads the next message; {@code check} may verify or transform each fragment's data. */
    Message read(FragmentCheck check) throws IOException {
        return read(check, false);
    }

    /**
     * As {@link #read(FragmentCheck)}, for a client that waits for no reply: null when only
     * SystemEvents had arrived, so that it does not wait for a message that need not follow.
     */
    Message readUnsolicited(FragmentCheck check) throws IOException {
        return read(check, true);
    }

    private Message read(FragmentCheck check, boolean unsolicited) throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int fragments = 0;
        int systemEvents = 0;
        int version = -1;
        while (true) {
            need(4);
            if (at(0) != Protocol.PROTOCOL_ID) {
                throw new S7CommPlusException(String.format("Expected S7CommPlus fragment header (0x72), got 0x%02x", at(0)));
            }
            int fragmentVersion = at(1);
            int length = (at(2) << 8) | at(3);
            if (fragmentVersion == Protocol.SYSTEM_EVENT) {
                start += 4;
                byte[] event = take(length);
                SystemEvents.check(event);
                if (++systemEvents > MAX_SYSTEM_EVENTS) {
                    throw new S7CommPlusException("Too many S7CommPlus SystemEvents while waiting for a response");
                }
                skipTrailer(Protocol.SYSTEM_EVENT);
                if (unsolicited && version < 0 && drained()) {
                    return null;
                }
                continue;
            }
            if (version < 0) {
                version = fragmentVersion;
            } else if (fragmentVersion != version) {
                throw new S7CommPlusException("S7CommPlus response changed fragment version from " + version + " to "
                        + fragmentVersion);
            }
            start += 4;
            if (length == 0) {
                break;
            }
            byte[] fragment = take(length);
            data.writeBytes(check == null ? fragment : check.check(version, fragment));
            fragments++;
            if (fragments > MAX_FRAGMENTS || data.size() > MAX_BYTES) {
                throw new S7CommPlusException("Reassembled response exceeds limits");
            }
            need(4);
            if (at(0) == Protocol.PROTOCOL_ID && at(1) == version && at(2) == 0 && at(3) == 0) {
                start += 4;
                break;
            }
        }
        return new Message(version, data.toByteArray());
    }

    /** Whether every byte received so far has been read. */
    boolean drained() {
        return start == buffer.length;
    }

    /** Consumes a {@code 72 VER 00 00} trailer if one is already buffered. */
    private void skipTrailer(int version) {
        if (buffer.length - start >= 4 && at(0) == Protocol.PROTOCOL_ID && at(1) == version && at(2) == 0 && at(3) == 0) {
            start += 4;
        }
    }
}
