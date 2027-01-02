package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Alarms: the alarm-subscription CreateObject, the alarm EXPLORE, and the decoding of alarm
 * objects from its reply and from alarm notifications, ported from s7commplus {@code alarm.py}
 * (whose subscription request matches an S7-1500 reference trace).
 */
public final class Alarms {
    private Alarms() {}

    static final long SUBSCRIPTION_RELATION_ID = 0x7fffc001L;
    static final long REFERENCE_RELATION_ID = 0x51010001L;

    static final long NATIVE_THE_ALARM_SUBSYSTEM_RID = 8;
    static final long ALARM_DAI_CPU_ALARM_ID = 2670;
    static final long ALARM_DAI_ALL_STATES_INFO = 2671;
    static final long ALARM_DAI_DOMAIN = 2672;
    static final long ALARM_DAI_COMING = 2673;
    static final long ALARM_DAI_GOING = 2677;
    static final long ALARM_DAI_CLASS_RID = 2681;
    static final long ALARM_DAI_TEXTS = 2715;
    static final long ALARM_DAI_MESSAGE_TYPE = 4079;
    static final long ALARM_DAI_HMI_INFO = 7813;
    static final long ALARM_DAI_SEQUENCE_COUNTER = 7917;
    static final long ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN = 2659;
    static final long ALARM_SUBSCRIPTION_REF_ITS_ALARM_SUBSYSTEM = 2660;
    static final long ALARM_SUBSCRIPTION_REF_CLASS_RID = 2662;
    static final long ALARM_SUBSYSTEM_UPDATE_RELEVANT_DAI = 2667;
    static final long ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN_FILTER = 7731;
    static final long ALARM_SUBSCRIPTION_REF_SEND_TEXTS = 8173;
    static final long ALARM_SUBSCRIPTION_REF_TEXT_LANGUAGES = 8181;
    static final long SUBSCRIPTION_REFERENCE_TRIGGER_MODE = 1005;
    static final long SUBSCRIPTION_DELAY_TIME = 1050;

    static final Pattern S7_1200_ORDER_NUMBER = Pattern.compile("(?:^|;)\\s*(?:6ES7|6AG1) 21\\d-");
    /** The language id of alarm texts that hold for every language. */
    private static final long INVARIANT_LANGUAGE = 127;

    /** The texts of one alarm in one language (a Windows LCID, such as 1033 for US English). */
    public record AlarmText(long languageId, String infoText, String alarmText, List<String> additionalTexts) {
        public AlarmText {
            additionalTexts = List.copyOf(additionalTexts);
        }
    }

    /** An alarm's current state: "coming", "going" or "unknown". */
    public record Alarm(long cpuAlarmId, long allStatesInfo, long domain, long messageType, long sequenceCounter, String name,
            String state, Long timestamp, Long acknowledgeTimestamp, byte[] hmiInfo, List<byte[]> associatedValues,
            Map<Long, AlarmText> texts) {
        /** {@code hmiInfo} decoded, or null when it is cut short or has an unknown layout. */
        public HmiInfo hmi() {
            return HmiInfo.decode(hmiInfo);
        }
    }

    /**
     * What an alarm tells a display, decoded from {@link Alarm#hmiInfo}. The fields after the
     * priority are null when the PLC sends an older layout without them.
     *
     * @param syntaxId the layout: 256 up to the priority, 258 and more with every field
     * @param version its version
     * @param clientAlarmId the number TIA Portal gives the alarm
     * @param priority its priority
     * @param alarmClass the id of its class ({@link AlarmClass}), e.g. 34 for "No Acknowledgement"
     * @param producer the kind of producer, e.g. 5 for a motion control alarm
     * @param groupId its acknowledgement group
     * @param flags of unknown meaning
     */
    public record HmiInfo(int syntaxId, int version, long clientAlarmId, int priority, Integer alarmClass, Integer producer,
            Integer groupId, Integer flags) {
        static HmiInfo decode(byte[] data) {
            if (data.length < 9 || OracleKinds.u16(data, 0) < 256) {
                return null;
            }
            int syntaxId = OracleKinds.u16(data, 0);
            boolean all = syntaxId >= 258;
            if (all && data.length < 17) {
                return null;
            }
            return new HmiInfo(syntaxId, OracleKinds.u16(data, 2), OracleKinds.u32(data, 4), data[8] & 0xff,
                    all ? OracleKinds.u16(data, 12) : null, all ? data[14] & 0xff : null, all ? data[15] & 0xff : null,
                    all ? data[16] & 0xff : null);
        }
    }

    /**
     * An alarm the PLC can raise, with its texts in one language. Their tokens are not filled in.
     *
     * @param cpuAlarmId as {@link Alarm#cpuAlarmId}
     * @param texts its texts
     */
    public record ConfiguredAlarm(long cpuAlarmId, AlarmText texts) {}

    /**
     * An alarm class of the TIA project.
     *
     * @param id the id alarms use for it ({@link HmiInfo#alarmClass})
     * @param name its name
     * @param priority its priority, or null when the PLC does not say
     * @param acknowledge whether its alarms must be acknowledged, or null when the PLC does not say
     * @param displayNames its display name by Windows LCID
     * @param shortNames its short name by Windows LCID
     */
    public record AlarmClass(long id, String name, Long priority, Boolean acknowledge, Map<Long, String> displayNames,
            Map<Long, String> shortNames) {
        public AlarmClass {
            displayNames = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(displayNames));
            shortNames = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(shortNames));
        }

        AlarmClass mergedWith(AlarmClass later) {
            Map<Long, String> display = new LinkedHashMap<>(displayNames);
            display.putAll(later.displayNames);
            Map<Long, String> shorts = new LinkedHashMap<>(shortNames);
            shorts.putAll(later.shortNames);
            return new AlarmClass(id, later.name, later.priority, later.acknowledge, display, shorts);
        }
    }

    /** An alarm notification. */
    public record Notification(long subscriptionId, int creditTick, long sequenceNumber, int subscriptionChangeCounter,
            Long timestamp, List<Alarm> alarms) {}

    /** A BLOB value: its root id (a type-safe BLOB's softdatatype) and bytes. */
    record Blob(long rootId, byte[] value) {}

    /**
     * Whether an alarm subscription may carry the domain filter and the text attributes: an
     * S7-1200 refuses them with INVALID_AID (a CPU 1214C FW V4.2, s7commplus #173).
     */
    static boolean textsAndDomainFilter(boolean s71200Key, String device) {
        if (s71200Key) {
            return false;
        }
        return device == null || !S7_1200_ORDER_NUMBER.matcher(device).find();
    }

    private static ByteWriter attribute(ByteWriter out, long id, int datatype) {
        return out.u8(0xa3).vlqU32(id).u8(0).u8(datatype);
    }

    private static ByteWriter wstring(ByteWriter out, String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return out.vlqU32(bytes.length).bytes(bytes);
    }

    /** The alarm-subscription CreateObject (s7commplus {@code build_alarm_subscription_request}). */
    public static byte[] subscriptionRequest(long containerId, Collection<Long> languageIds, Collection<Integer> domains,
            int creditLimit, boolean textsAndDomainFilter) {
        if (creditLimit < -1 || creditLimit > 255) {
            throw new IllegalArgumentException("credit limit must be -1 (unlimited) or between 0 and 255");
        }
        if (!textsAndDomainFilter && (languageIds != null || domains != null)) {
            throw new IllegalArgumentException("this PLC refuses the alarm domain filter and text languages in an alarm "
                    + "subscription (s7commplus #173); pass no languages and no domains");
        }
        List<Long> languages = languageIds == null ? List.of() : List.copyOf(languageIds);
        List<Integer> filter = domains == null ? List.of(0xffff) : List.copyOf(domains);
        for (int domain : filter) {
            if (domain < 0 || domain > 0xffff) {
                throw new IllegalArgumentException("alarm domains must be UInt16 values");
            }
        }
        for (long language : languages) {
            if (language < 0 || language > 0xffffffffL) {
                throw new IllegalArgumentException("language IDs must be UInt32 values");
            }
        }
        ByteWriter out = new ByteWriter().u32(containerId).u8(0).u8(DataType.UDINT).vlqU32(0).u32(0);
        out.u8(0xa1).u32(SUBSCRIPTION_RELATION_ID).vlqU32(Protocol.Ids.CLASS_SUBSCRIPTION).vlqU32(0).vlqU32(0);
        wstring(attribute(out, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING), "Subscription_" + SUBSCRIPTION_RELATION_ID);
        attribute(out, Protocol.Ids.SUBSCRIPTION_FUNCTION_CLASS_ID, DataType.USINT).u8(2);
        attribute(out, Protocol.Ids.SUBSCRIPTION_MISSED_SENDINGS, DataType.UINT).u16(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_SUBSYSTEM_ERROR, DataType.LINT).vlqU32(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_ROUTE_MODE, DataType.USINT).u8(2);
        attribute(out, Protocol.Ids.SUBSCRIPTION_ACTIVE, DataType.BOOL).u8(1);
        out.u8(0xa3).vlqU32(Protocol.Ids.SUBSCRIPTION_REFERENCE_LIST).u8(0x20).u8(DataType.UDINT).vlqU32(3)
                .vlqU32(0x80010000L).vlqU32(0).vlqU32(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_CYCLE_TIME, DataType.UDINT).vlqU32(0);
        attribute(out, SUBSCRIPTION_DELAY_TIME, DataType.UDINT).vlqU32(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_DISABLED, DataType.USINT).u8(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_COUNT, DataType.USINT).u8(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_CREDIT_LIMIT, DataType.INT).u16(creditLimit & 0xffff);
        attribute(out, Protocol.Ids.SUBSCRIPTION_TICKS, DataType.UINT).u16(0xffff);

        out.u8(0xa1).u32(REFERENCE_RELATION_ID).vlqU32(ALARM_SUBSCRIPTION_REF_CLASS_RID).vlqU32(0).vlqU32(0);
        wstring(attribute(out, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING), "S7pDriver_Alarming");
        attribute(out, SUBSCRIPTION_REFERENCE_TRIGGER_MODE, DataType.USINT).u8(3);
        out.u8(0xa3).vlqU32(ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN).u8(0x10).u8(DataType.UINT).vlqU32(10).bytes(new byte[20]);
        if (textsAndDomainFilter) {
            out.u8(0xa3).vlqU32(ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN_FILTER).u8(0x20).u8(DataType.UINT).vlqU32(filter.size());
            for (int domain : filter) {
                out.u16(domain);
            }
            out.u8(0xa3).vlqU32(ALARM_SUBSCRIPTION_REF_TEXT_LANGUAGES).u8(0x20).u8(DataType.UDINT).vlqU32(languages.size());
            for (long language : languages) {
                out.vlqU32(language);
            }
            attribute(out, ALARM_SUBSCRIPTION_REF_SEND_TEXTS, DataType.BOOL).u8(1);
        }
        out.u8(0xa4).vlqU32(ALARM_SUBSCRIPTION_REF_ITS_ALARM_SUBSYSTEM).u32(NATIVE_THE_ALARM_SUBSYSTEM_RID);
        return out.u8(0xa2).u8(0xa2).u32(0).toByteArray();
    }

    /** The EXPLORE of the alarm subsystem's current alarms. */
    public static byte[] exploreRequest() {
        long[] attributes = {ALARM_DAI_CPU_ALARM_ID, ALARM_DAI_ALL_STATES_INFO, ALARM_DAI_DOMAIN, ALARM_DAI_COMING, ALARM_DAI_GOING,
            ALARM_DAI_MESSAGE_TYPE, ALARM_DAI_HMI_INFO, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, ALARM_DAI_SEQUENCE_COUNTER,
            ALARM_DAI_TEXTS};
        ByteWriter out = new ByteWriter().u32(NATIVE_THE_ALARM_SUBSYSTEM_RID).vlqU32(ALARM_SUBSYSTEM_UPDATE_RELEVANT_DAI)
                .bytes(1, 1, 0, 0).vlqU32(attributes.length);
        for (long attribute : attributes) {
            out.vlqU32(attribute);
        }
        return out.u32(0).u8(0).toByteArray();
    }

    /** A bounds-checked cursor over a reply. */
    private static final class Cursor {
        final byte[] data;
        int offset;

        Cursor(byte[] data, int offset) {
            this.data = data;
            this.offset = offset;
        }

        void need(int n) throws DecodeException {
            if (offset < 0 || n > data.length - offset) {
                throw DecodeException.invalid("alarm data truncated at offset " + offset);
            }
        }

        int u8() throws DecodeException {
            need(1);
            return data[offset++] & 0xff;
        }

        long be(int n) throws DecodeException {
            need(n);
            long v = 0;
            for (int i = 0; i < n; i++) {
                v = v << 8 | (data[offset + i] & 0xff);
            }
            offset += n;
            return v;
        }

        long vlq() throws DecodeException {
            need(1);
            Vlq.Decoded d = Vlq.decodeUInt32(data, offset);
            offset += d.consumed();
            return d.value();
        }

        long vlq64() throws DecodeException {
            need(1);
            Vlq.Decoded d = Vlq.decodeUInt64(data, offset);
            offset += d.consumed();
            return d.value();
        }

        long svlq32() throws DecodeException {
            need(1);
            Vlq.Decoded d = Vlq.decodeInt32(data, offset);
            offset += d.consumed();
            return d.value();
        }

        long svlq64() throws DecodeException {
            need(1);
            Vlq.Decoded d = Vlq.decodeInt64(data, offset);
            offset += d.consumed();
            return d.value();
        }

        byte[] bytes(long n) throws DecodeException {
            if (n < 0 || n > Integer.MAX_VALUE) {
                throw DecodeException.invalid("alarm data length out of range");
            }
            need((int) n);
            byte[] out = Arrays.copyOfRange(data, offset, offset + (int) n);
            offset += (int) n;
            return out;
        }
    }

    private static Blob blob(Cursor in) throws DecodeException {
        long root = in.vlq();
        if (root > 1) {
            in.need(8);
            in.offset += 8;
            long flags = in.vlq();
            if (flags != 0x02 && flags != 0x03 && flags != 0x83) {
                throw DecodeException.invalid(String.format("unsupported type-safe BLOB flags 0x%x", flags));
            }
        }
        return new Blob(root, in.bytes(in.vlq()));
    }

    private static Object scalar(Cursor in, int datatype) throws DecodeException {
        switch (datatype) {
            case DataType.NULL:
                return null;
            case DataType.BOOL:
                return in.u8() != 0;
            case DataType.USINT: case DataType.BYTE:
                return (long) in.u8();
            case DataType.SINT:
                return (long) (byte) in.u8();
            case DataType.UINT: case DataType.WORD:
                return in.be(2);
            case DataType.INT:
                return (long) (short) in.be(2);
            case DataType.UDINT: case DataType.AID:
                return in.vlq();
            case DataType.DINT:
                return in.svlq32();
            case DataType.ULINT:
                return in.vlq64();
            case DataType.LINT: case DataType.TIMESPAN:
                return in.svlq64();
            case DataType.DWORD: case DataType.RID:
                return in.be(4);
            case DataType.LWORD: case DataType.TIMESTAMP:
                return in.be(8);
            case DataType.REAL:
                return (double) Float.intBitsToFloat((int) in.be(4));
            case DataType.LREAL:
                return Double.longBitsToDouble(in.be(8));
            case DataType.WSTRING:
                return new String(in.bytes(in.vlq()), StandardCharsets.UTF_8);
            case DataType.BLOB:
                return blob(in);
            case DataType.STRUCT: {
                Map<Long, Object> members = new LinkedHashMap<>();
                members.put(0L, in.be(4));
                while (true) {
                    in.need(1);
                    if (in.data[in.offset] == 0) {
                        in.offset++;
                        return members;
                    }
                    long id = in.vlq();
                    members.put(id, value(in));
                }
            }
            default:
                throw DecodeException.invalid(String.format("unsupported alarm value datatype 0x%x", datatype));
        }
    }

    private static Object value(Cursor in) throws DecodeException {
        int flags = in.u8();
        int datatype = in.u8();
        if (flags == 0x40) {
            Map<Long, Object> values = new LinkedHashMap<>();
            for (long key = in.vlq(); key != 0; key = in.vlq()) {
                values.put(key, scalar(in, datatype));
            }
            return values;
        }
        if (flags == 0x10 || flags == 0x20) {
            long count = in.vlq();
            List<Object> values = new ArrayList<>();
            for (long i = 0; i < count; i++) {
                values.add(scalar(in, datatype));
            }
            return values;
        }
        return scalar(in, datatype);
    }

    private record Obj(long relationId, long classId, Map<Long, Object> attributes, List<Obj> children) {}

    private static Obj object(Cursor in, int depth) throws DecodeException {
        if (depth > 64) {
            throw DecodeException.invalid("alarm objects nested too deeply");
        }
        if (in.u8() != 0xa1) {
            throw DecodeException.invalid("expected an S7CommPlus object");
        }
        Obj obj = new Obj(in.be(4), in.vlq(), new LinkedHashMap<>(), new ArrayList<>());
        in.vlq();
        in.vlq();
        while (in.offset < in.data.length) {
            int tag = in.data[in.offset] & 0xff;
            if (tag == 0xa2) {
                in.offset++;
                return obj;
            } else if (tag == 0xa1) {
                obj.children().add(object(in, depth + 1));
            } else if (tag == 0xa3) {
                in.offset++;
                long id = in.vlq();
                obj.attributes().put(id, value(in));
            } else if (tag == 0xa4) {
                in.offset++;
                in.vlq();
                in.be(4);
            } else {
                throw DecodeException.invalid(String.format("unsupported object element 0x%x", tag));
            }
        }
        throw DecodeException.invalid("unterminated S7CommPlus object");
    }

    private static List<Obj> objects(Cursor in) throws DecodeException {
        List<Obj> list = new ArrayList<>();
        while (in.offset < in.data.length && (in.data[in.offset] & 0xff) == 0xa1) {
            list.add(object(in, 0));
        }
        return list;
    }

    private static final long SDT_BOOL = 0x02000001L;
    private static final long SDT_BYTE = 0x02000002L;
    private static final long SDT_CHAR = 0x02000003L;
    private static final long SDT_WORD = 0x02000004L;
    private static final long SDT_INT = 0x02000005L;
    private static final long SDT_DWORD = 0x02000006L;
    private static final long SDT_DINT = 0x02000007L;
    private static final long SDT_REAL = 0x02000008L;
    private static final long SDT_STRING = 0x02000013L;
    private static final long SDT_LREAL = 0x02000030L;
    private static final long SDT_USINT = 0x02000034L;
    private static final long SDT_UINT = 0x02000035L;
    private static final long SDT_UDINT = 0x02000036L;
    private static final long SDT_SINT = 0x02000037L;
    private static final long SDT_WCHAR = 0x0200003dL;
    private static final long SDT_WSTRING = 0x0200003eL;

    private static long be(byte[] v, int from, int n) {
        if (v.length < from + n) {
            throw new IndexOutOfBoundsException();
        }
        long r = 0;
        for (int i = 0; i < n; i++) {
            r = r << 8 | (v[from + i] & 0xff);
        }
        return r;
    }

    private static long exact(byte[] v, int n) {
        if (v.length != n) {
            throw new IndexOutOfBoundsException();
        }
        return be(v, 0, n);
    }

    /** An associated value by its softdatatype root id, or null when unknown or malformed. */
    static Object associatedValue(Blob blob) {
        long root = blob.rootId();
        byte[] v = blob.value();
        try {
            if (root == SDT_STRING || (root >= 0x020a0000L && root <= 0x020affffL)) {
                int size = v[1] & 0xff;
                return new String(v, 2, Math.min(size, v.length - 2), StandardCharsets.ISO_8859_1);
            }
            if (root == SDT_WSTRING || (root >= 0x020b0000L && root <= 0x020bffffL)) {
                int size = (int) be(v, 2, 2);
                return new String(v, 4, Math.min(2 * size, v.length - 4), StandardCharsets.UTF_16BE);
            }
            if (root == SDT_BOOL) {
                return v[0] != 0;
            }
            if (root == SDT_BYTE || root == SDT_USINT) {
                return (long) (v[0] & 0xff);
            }
            if (root == SDT_CHAR) {
                return new String(v, 0, Math.min(1, v.length), StandardCharsets.ISO_8859_1);
            }
            if (root == SDT_SINT) {
                return (long) (byte) exact(v, 1);
            }
            if (root == SDT_WORD || root == SDT_UINT) {
                return exact(v, 2);
            }
            if (root == SDT_INT) {
                return (long) (short) exact(v, 2);
            }
            if (root == SDT_DWORD || root == SDT_UDINT) {
                return exact(v, 4);
            }
            if (root == SDT_DINT) {
                return (long) (int) exact(v, 4);
            }
            if (root == SDT_REAL) {
                return (double) Float.intBitsToFloat((int) exact(v, 4));
            }
            if (root == SDT_LREAL) {
                return Double.longBitsToDouble(exact(v, 8));
            }
            if (root == SDT_WCHAR) {
                return new String(v, 0, Math.min(2, v.length), StandardCharsets.UTF_16BE);
            }
        } catch (IndexOutOfBoundsException e) {
            return null;
        }
        return null;
    }

    private static Map<Long, AlarmText> texts(Object value, Set<Long> languages, List<Blob> associated, TextLists lists) {
        Map<Long, Map<Long, String>> grouped = new LinkedHashMap<>();
        if (!(value instanceof Map)) {
            return Map.of();
        }
        for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
            if (!(e.getKey() instanceof Long) || !(e.getValue() instanceof Blob)) {
                continue;
            }
            long key = (Long) e.getKey();
            grouped.computeIfAbsent(key >>> 16, k -> new TreeMap<>())
                    .put(key & 0xffff, new String(((Blob) e.getValue()).value(), StandardCharsets.UTF_8));
        }
        Map<Long, String> invariant = grouped.get(INVARIANT_LANGUAGE);
        if (lists != null && invariant != null) { // only text lists translate the texts for every language
            for (long language : lists.languages()) {
                grouped.putIfAbsent(language, invariant);
            }
        }
        Map<Long, AlarmText> result = new LinkedHashMap<>();
        for (Map.Entry<Long, Map<Long, String>> e : grouped.entrySet()) {
            long language = e.getKey();
            if (languages != null && !languages.contains(language)) {
                continue;
            }
            List<String> filled = new ArrayList<>();
            for (long id = 1; id < 12; id++) {
                filled.add(AlarmTextFiller.fill(e.getValue().getOrDefault(id, ""), associated, lists, language));
            }
            result.put(language, new AlarmText(language, filled.get(0), filled.get(1), filled.subList(2, filled.size())));
        }
        return result;
    }

    private static long number(Object value) {
        if (value instanceof Long) {
            return (Long) value;
        }
        if (value instanceof Boolean) {
            return (Boolean) value ? 1 : 0;
        }
        if (value instanceof Double) {
            return (long) (double) (Double) value;
        }
        return 0;
    }

    private static Alarm alarm(Obj obj, Set<Long> languages, TextLists lists) {
        Map<Long, Object> attrs = obj.attributes();
        long stateId = attrs.containsKey(ALARM_DAI_COMING) ? ALARM_DAI_COMING : ALARM_DAI_GOING;
        Object stateValue = attrs.get(stateId);
        Long timestamp = null;
        Long acknowledge = null;
        List<Blob> associated = new ArrayList<>();
        if (stateValue instanceof Map) {
            Map<?, ?> state = (Map<?, ?>) stateValue;
            if (state.get(3475L) instanceof Long) {
                timestamp = (Long) state.get(3475L);
            }
            if (state.get(3646L) instanceof Long) {
                acknowledge = (Long) state.get(3646L);
            }
            if (state.get(3476L) instanceof List) {
                for (Object v : (List<?>) state.get(3476L)) {
                    if (v instanceof Blob) {
                        associated.add((Blob) v);
                    }
                }
            }
        }
        Object hmi = attrs.get(ALARM_DAI_HMI_INFO);
        Object name = attrs.get(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME);
        List<byte[]> associatedValues = new ArrayList<>();
        for (Blob b : associated) {
            associatedValues.add(b.value());
        }
        String stateName = stateValue == null ? "unknown" : stateId == ALARM_DAI_COMING ? "coming" : "going";
        return new Alarm(number(attrs.get(ALARM_DAI_CPU_ALARM_ID)), number(attrs.get(ALARM_DAI_ALL_STATES_INFO)),
                number(attrs.get(ALARM_DAI_DOMAIN)), number(attrs.get(ALARM_DAI_MESSAGE_TYPE)),
                number(attrs.get(ALARM_DAI_SEQUENCE_COUNTER)), name == null ? "" : name.toString(), stateName, timestamp, acknowledge,
                hmi instanceof Blob ? ((Blob) hmi).value() : new byte[0], List.copyOf(associatedValues),
                texts(attrs.get(ALARM_DAI_TEXTS), languages, associated, lists));
    }

    private static List<Alarm> alarms(List<Obj> objects, Collection<Long> languageIds, TextLists lists) {
        Set<Long> languages = languageIds == null ? null : Set.copyOf(languageIds);
        List<Alarm> result = new ArrayList<>();
        for (Obj obj : objects) {
            if (obj.classId() == ALARM_DAI_CLASS_RID) {
                result.add(alarm(obj, languages, lists));
            }
        }
        return result;
    }

    /** The alarms of an alarm EXPLORE reply, with texts in {@code languageIds} (all when null). */
    public static List<Alarm> parseExplore(byte[] reply, Collection<Long> languageIds) throws S7CommPlusException {
        return parseExplore(reply, languageIds, null);
    }

    /** {@link #parseExplore(byte[], Collection)} that also fills in the texts of text lists, unless {@code lists} is null. */
    public static List<Alarm> parseExplore(byte[] reply, Collection<Long> languageIds, TextLists lists)
            throws S7CommPlusException {
        int offset = Replies.checkReturnValue(reply, "Alarm browse");
        try {
            Cursor in = new Cursor(reply, offset);
            if (offset + 4 > reply.length) {
                throw DecodeException.invalid("alarm browse response is truncated");
            }
            in.offset += 4; // ExploreId
            while (in.offset < reply.length && (reply[in.offset] & 0xff) != 0xa1) {
                in.vlq(); // the IntegrityId of V2+ replies
            }
            return alarms(objects(in), languageIds, lists);
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("Alarm browse response is truncated or malformed: " + e.getMessage(), e);
        }
    }

    /** An alarm notification (from its opcode on). */
    public static Notification parseNotification(byte[] data, Collection<Long> languageIds) throws S7CommPlusException {
        return parseNotification(data, languageIds, null);
    }

    /** {@link #parseNotification(byte[], Collection)} that also fills in the texts of text lists, unless {@code lists} is null. */
    public static Notification parseNotification(byte[] data, Collection<Long> languageIds, TextLists lists)
            throws S7CommPlusException {
        try {
            Cursor in = new Cursor(data, 0);
            if (in.u8() != Protocol.OPCODE_NOTIFICATION) {
                throw DecodeException.invalid("expected an S7CommPlus notification opcode");
            }
            long subscriptionId = in.be(4);
            in.be(6);
            int creditTick = in.u8();
            long sequence = in.vlq();
            in.need(1);
            int changeCounter = data[in.offset] & 0xff;
            Long timestamp = null;
            if (changeCounter != 0) {
                in.offset++;
            } else {
                timestamp = in.be(8);
                changeCounter = in.u8();
            }
            if (in.offset < data.length && data[in.offset] != 0) {
                throw DecodeException.invalid("mixed data/alarm notifications are not supported");
            }
            in.offset++;
            List<Alarm> alarms = List.of();
            if (in.offset < data.length && data[in.offset] != 0) {
                long alarmSubscriptionId = in.be(4);
                in.be(2);
                int rv = in.u8();
                if (rv != 0x81) {
                    throw DecodeException.invalid(String.format("unsupported alarm notification return value 0x%x", rv));
                }
                alarms = alarms(objects(in), languageIds, lists);
                if (subscriptionId == 0) {
                    subscriptionId = alarmSubscriptionId;
                }
            }
            return new Notification(subscriptionId, creditTick, sequence, changeCounter, timestamp, List.copyOf(alarms));
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("Alarm notification is truncated or malformed: " + e.getMessage(), e);
        }
    }
}
