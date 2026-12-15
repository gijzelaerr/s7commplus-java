package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A notification of an alarm subscription (s7commplus-lean {@code Alarm.lean}): a notification
 * head without data-change values and, when the next byte is present and not 0, the alarm part:
 * the alarm subscription id, a reserved word, the return value {@code 0x81} and object trees
 * while the next byte is {@code 0xA1}.
 *
 * @param alarms the alarm part, or null
 */
public record AlarmNotification(Notification head, Section alarms) {
    public static final int RETURN_VALUE = 0x81;
    /** The class of an alarm object. */
    public static final long ALARM_CLASS_ID = 2681;

    /** The alarm part: each alarm object as its tree items. */
    public record Section(long subscriptionId, int reserved, List<List<Item>> objects) {
        public Section {
            objects = Collections.unmodifiableList(new ArrayList<>(objects));
        }
    }

    public static AlarmNotification decode(ByteReader in) throws DecodeException {
        Notification head = Notification.decode(in);
        if (!head.items().isEmpty()) {
            throw DecodeException.invalid("alarm notification with data-change values");
        }
        int next = in.peek();
        if (next <= 0) {
            return new AlarmNotification(head, null);
        }
        long subscriptionId = in.u32();
        int reserved = in.u16();
        int returnValue = in.u8();
        if (returnValue != RETURN_VALUE) {
            throw DecodeException.invalid("unsupported alarm return value " + returnValue);
        }
        List<List<Item>> objects = new ArrayList<>();
        while (in.peek() == 0xa1) {
            objects.add(Item.decodeTree(in));
        }
        return new AlarmNotification(head, new Section(subscriptionId, reserved, objects));
    }

    /** The subscription id s7commplus reports: the alarm part's when the head's is 0. */
    public long subscriptionId() {
        if (alarms != null && head.subscriptionId() == 0) {
            return alarms.subscriptionId();
        }
        return head.subscriptionId();
    }

    /** The objects of the alarm class. */
    public List<List<Item>> alarmObjects() {
        List<List<Item>> result = new ArrayList<>();
        if (alarms != null) {
            for (List<Item> object : alarms.objects()) {
                if (!object.isEmpty() && object.get(0) instanceof Item.ObjectStart
                        && ((Item.ObjectStart) object.get(0)).classId() == ALARM_CLASS_ID) {
                    result.add(object);
                }
            }
        }
        return result;
    }
}
