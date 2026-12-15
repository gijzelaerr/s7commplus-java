package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A subscription notification (opcode {@code 0x33}), from its opcode to the end of its item
 * list, as s7commplus-lean {@code Notification.lean} decodes it: the subscription object id,
 * three reserved words, the credit tick, the sequence number (VLQ), an optional timestamp
 * (present when the next byte is 0) and the change counter, then items up to status {@code 0x00}.
 *
 * @param timestamp microseconds, or -1 when absent
 */
public record Notification(long subscriptionId, int[] reserved, int creditTick, long sequenceNumber, long timestamp,
        int changeCounter, List<NotificationItem> items) {
    public static final int OPCODE = 0x33;

    public Notification {
        reserved = reserved.clone();
        items = Collections.unmodifiableList(new ArrayList<>(items));
    }

    public boolean hasTimestamp() {
        return timestamp >= 0;
    }

    /** One item of a notification. */
    public interface NotificationItem {
        /** The item's reference. */
        long reference();
    }

    /** Status {@code 0x92} (reference fixed-width) or {@code 0x9B} (reference VLQ): a value. */
    public record ValueItem(long reference, Value value, boolean vlqReference) implements NotificationItem {}

    /** Status {@code 0x03} or {@code 0x13}: the item could not be read. */
    public record ErrorItem(int status, long reference) implements NotificationItem {}

    public byte[] encode() {
        ByteWriter out = new ByteWriter().u8(OPCODE).u32(subscriptionId).u16(reserved[0]).u16(reserved[1])
                .u16(reserved[2]).u8(creditTick).vlqU32(sequenceNumber);
        if (hasTimestamp()) {
            out.u64(timestamp);
        }
        out.u8(changeCounter);
        for (NotificationItem item : items) {
            if (item instanceof ValueItem) {
                ValueItem v = (ValueItem) item;
                if (v.vlqReference()) {
                    out.u8(0x9b).vlqU32(v.reference());
                } else {
                    out.u8(0x92).u32(v.reference());
                }
                out.bytes(v.value().encode());
            } else {
                ErrorItem e = (ErrorItem) item;
                out.u8(e.status()).u32(e.reference());
            }
        }
        return out.u8(0).toByteArray();
    }

    /** Decodes a notification from its opcode to the end of its item list. */
    public static Notification decode(ByteReader in) throws DecodeException {
        int opcode = in.u8();
        if (opcode != OPCODE) {
            throw DecodeException.invalid("expected a notification, got opcode " + opcode);
        }
        long subscriptionId = in.u32();
        int[] reserved = {in.u16(), in.u16(), in.u16()};
        int creditTick = in.u8();
        long sequence = in.vlqU32();
        long timestamp = -1;
        int first = in.u8();
        int changeCounter;
        if (first == 0) {
            in.seek(in.offset() - 1);
            timestamp = in.u64();
            changeCounter = in.u8();
        } else {
            changeCounter = first;
        }
        List<NotificationItem> items = new ArrayList<>();
        while (true) {
            int status = in.u8();
            if (status == 0x00) {
                break;
            } else if (status == 0x92) {
                long reference = in.u32();
                items.add(new ValueItem(reference, Value.decode(in), false));
            } else if (status == 0x9b) {
                long reference = in.vlqU32();
                items.add(new ValueItem(reference, Value.decode(in), true));
            } else if (status == 0x03 || status == 0x13) {
                items.add(new ErrorItem(status, in.u32()));
            } else {
                throw DecodeException.invalid("unsupported notification item status " + status);
            }
        }
        return new Notification(subscriptionId, reserved, creditTick, sequence, timestamp, changeCounter, items);
    }
}
