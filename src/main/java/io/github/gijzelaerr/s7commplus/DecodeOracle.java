package io.github.gijzelaerr.s7commplus;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.TreeMap;

/**
 * Decoder oracle for the s7commplus-lean conformance corpus: {@code KIND HEX} lines in,
 * {@code ok RESULT CONSUMED} or {@code err} out, as {@code DecodeMain.lean} answers. Kinds this
 * library does not decode yet answer {@code err}.
 */
public final class DecodeOracle {
    private DecodeOracle() {}

    static String answer(String line) {
        String trimmed = line.replaceAll("[\r ]+$", "");
        int space = trimmed.indexOf(' ');
        String kind = space < 0 ? trimmed : trimmed.substring(0, space);
        String hex = space < 0 ? "" : trimmed.substring(space + 1);
        if (hex.indexOf(' ') >= 0) {
            return "err";
        }
        byte[] data = ByteWriter.unhex(hex);
        if (data == null) {
            return "err";
        }
        try {
            switch (kind) {
                case "u32": {
                    Vlq.Decoded d = Vlq.decodeUInt32(data, 0);
                    return "ok " + d.value() + " " + d.consumed();
                }
                case "u64": {
                    Vlq.Decoded d = Vlq.decodeUInt64(data, 0);
                    return "ok " + Long.toUnsignedString(d.value()) + " " + d.consumed();
                }
                case "i32": {
                    Vlq.Decoded d = Vlq.decodeInt32(data, 0);
                    return "ok " + d.value() + " " + d.consumed();
                }
                case "i64": {
                    Vlq.Decoded d = Vlq.decodeInt64(data, 0);
                    return "ok " + d.value() + " " + d.consumed();
                }
                case "pvalue": {
                    ByteReader in = new ByteReader(data);
                    PValue value = PValue.decode(in);
                    return "ok " + ByteWriter.hex(value.rawBytes()) + " " + in.offset();
                }
                case "challenge":
                    return "ok " + ByteWriter.hex(Legitimation.decodeChallenge(data)) + " 0";
                case "level":
                    return "ok " + Legitimation.decodeProtectionLevel(data) + " 0";
                case "mode": {
                    Legitimation.Mode mode = Legitimation.decideMode(Legitimation.sessionVersionString(data));
                    return "ok " + (mode == null ? "none" : mode.wireName()) + " 0";
                }
                case "vartypes": {
                    ByteReader in = new ByteReader(data);
                    TypeInfo.VartypeList list = TypeInfo.VartypeList.decode(in);
                    StringJoiner text = new StringJoiner(";");
                    for (TypeInfo.VartypeElement e : list.elements()) {
                        text.add(e.lid() + ":" + e.symbolCrc() + ":" + e.softdatatype() + ":" + e.attributeFlags() + ":"
                                + e.bitOffsetFlags());
                    }
                    return "ok " + text + " " + in.offset();
                }
                case "varnames": {
                    ByteReader in = new ByteReader(data);
                    TypeInfo.VarnameList list = TypeInfo.VarnameList.decode(in);
                    StringJoiner text = new StringJoiner(",");
                    for (byte[] name : list.names()) {
                        text.add(ByteWriter.hex(name));
                    }
                    return "ok " + text + " " + in.offset();
                }
                case "notification": {
                    ByteReader in = new ByteReader(data);
                    Notification n = Notification.decode(in);
                    return "ok " + notificationText(n) + " " + in.offset();
                }
                case "alarm": {
                    ByteReader in = new ByteReader(data);
                    AlarmNotification n = AlarmNotification.decode(in);
                    if (!in.atEnd()) {
                        return "err";
                    }
                    String text = alarmText(n);
                    return text == null ? "err" : "ok " + text + " " + in.offset();
                }
                case "alarmrecords":
                    return OracleKinds.alarmRecords(data);
                case "reflist":
                    return OracleKinds.referenceList(data);
                default: {
                    String text = OracleKinds.answer(kind, data);
                    return text == null ? "err" : "ok " + text + " 0";
                }
            }
        } catch (DecodeException | java.io.IOException | RuntimeException e) {
            return "err";
        }
    }

    private static String render(TreeMap<Long, String> entries) {
        StringJoiner text = new StringJoiner(",");
        for (Map.Entry<Long, String> entry : entries.entrySet()) {
            text.add(entry.getKey() + "=" + entry.getValue());
        }
        return text.toString();
    }

    static String notificationText(Notification n) {
        TreeMap<Long, String> values = new TreeMap<>();
        TreeMap<Long, String> errors = new TreeMap<>();
        for (Notification.NotificationItem item : n.items()) {
            if (item instanceof Notification.ValueItem) {
                values.put(item.reference(), ByteWriter.hex(((Notification.ValueItem) item).value().rawBytes()));
            } else {
                errors.put(item.reference(), Integer.toString(((Notification.ErrorItem) item).status()));
            }
        }
        return n.subscriptionId() + ":" + n.creditTick() + ":" + n.sequenceNumber() + ":"
                + (n.hasTimestamp() ? Long.toUnsignedString(n.timestamp()) : "-") + ":" + n.changeCounter() + ":"
                + render(values) + ":" + render(errors);
    }

    private static final long[] ALARM_FIELDS = {2670, 2671, 2672, 4079, 7917};

    static String alarmText(AlarmNotification n) {
        StringJoiner views = new StringJoiner(",");
        for (List<Item> object : n.alarmObjects()) {
            List<Item> attributes = ObjectTree.topAttributes(object);
            StringJoiner view = new StringJoiner("/");
            for (long id : ALARM_FIELDS) {
                Item found = null;
                for (Item item : attributes) {
                    long itemId = item instanceof Item.Attribute ? ((Item.Attribute) item).id()
                            : ((Item.AttributeStruct) item).id();
                    if (itemId == id) {
                        found = item;
                    }
                }
                if (found == null) {
                    view.add("0");
                } else if (found instanceof Item.AttributeStruct) {
                    return null;
                } else {
                    String integer = ObjectTree.pythonInt(((Item.Attribute) found).value());
                    if (integer == null) {
                        return null;
                    }
                    view.add(integer);
                }
            }
            views.add(view.toString());
        }
        AlarmNotification.Section s = n.alarms();
        Notification h = n.head();
        return n.subscriptionId() + ":" + h.creditTick() + ":" + h.sequenceNumber() + ":"
                + (h.hasTimestamp() ? Long.toUnsignedString(h.timestamp()) : "-") + ":" + h.changeCounter() + ":"
                + views + (s == null ? "" : "");
    }

    public static void main(String[] args) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        BufferedWriter out = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.US_ASCII));
        String line;
        while ((line = in.readLine()) != null) {
            out.write(answer(line));
            out.write('\n');
        }
        out.flush();
    }
}
