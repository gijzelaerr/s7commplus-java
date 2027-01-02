package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Trace jobs and block watch jobs of a PLC. Experimental, as in s7commplus {@code trace.py}, which
 * has the sources; only the reads of a PLC without trace jobs were tested on PLCs.
 *
 * <p>A trace job records tags in the PLC when its trigger comes; TIA Portal's trace editor shows
 * it. A watch job reports the values inside a block while it runs; TIA Portal's "Monitoring on" in
 * the block editor uses one. What a job records, and when, is in byte strings of an unpublished
 * format: the request and the trigger, and for a trace the interpretation, which tells how to read
 * its samples. They are sent and returned as they are. Take them from a trace that TIA Portal made
 * or from a recording of TIA Portal.
 */
public final class Traces {
    private Traces() {}

    static final long JOB_CONTAINER_RID = 7;
    static final long MEASUREMENTS_RID = 116;
    private static final long TRACE_JOB_CLASS = 8138;
    private static final long MEASUREMENT_CLASS = 8143;
    private static final long WATCH_JOB_CLASS = 2709;
    private static final long WATCH_REFERENCE_CLASS = 2712;
    private static final long WATCH_REFERENCE_JOB = 2697;
    static final long WATCH_REFERENCE_ADD_CREDIT = 2711;

    static final long JOB_ENABLED_CONFIGURED = 2687;
    private static final long JOB_ENABLED = 2688;
    private static final long JOB_CONTINUING = 2689;
    private static final long JOB_CREATED = 2690;
    private static final long JOB_MODIFYING = 2691;
    private static final long JOB_CREDIT = 2692;
    private static final long JOB_REQUEST = 2693;
    private static final long JOB_TRIGGER = 2694;
    private static final long JOB_RESULT = 2695;
    private static final long JOB_BUFFER_SIZE = 7647;
    private static final long JOB_CLIENT_DATA = 7648;
    private static final long JOB_INTERPRETATION = 8140;
    private static final long JOB_SAMPLES = 8142;

    private static final long MEASUREMENT_ACTIVATED = 8145;
    private static final long MEASUREMENT_INTERPRETATION = 8147;
    private static final long MEASUREMENT_SAMPLES = 8148;
    private static final long MEASUREMENT_BUFFER_SIZE = 8149;
    private static final long MEASUREMENT_SEQUENCE = 8150;
    private static final long MEASUREMENT_REQUEST = 8151;
    private static final long MEASUREMENT_RESULT = 8152;
    private static final long MEASUREMENT_SAVED = 8153;
    private static final long MEASUREMENT_TRIGGER = 8154;

    private static final long WATCH_RESULT = 9;
    private static final long WATCH_CREDIT = 10;
    private static final long WATCH_ENABLED = 11;

    private static final List<Long> TRACE_ATTRIBUTES = List.of(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, JOB_ENABLED_CONFIGURED,
            JOB_ENABLED, JOB_CONTINUING, JOB_CREATED, JOB_REQUEST, JOB_TRIGGER, JOB_BUFFER_SIZE, JOB_CLIENT_DATA, JOB_INTERPRETATION);
    private static final List<Long> MEASUREMENT_ATTRIBUTES = List.of(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, MEASUREMENT_ACTIVATED,
            MEASUREMENT_INTERPRETATION, MEASUREMENT_BUFFER_SIZE, MEASUREMENT_SEQUENCE, MEASUREMENT_REQUEST, MEASUREMENT_SAVED,
            MEASUREMENT_TRIGGER);

    /**
     * A trace job in a PLC. The byte strings are empty when the PLC does not send them, and the
     * other values null.
     *
     * @param objectId the object it is in the PLC, which {@link Client#setTraceEnabled} and {@link Client#deleteTrace} take
     * @param name its name
     * @param enabled whether it waits for its trigger or records
     * @param permanent whether it stays when the connection that made it ends
     * @param created when it was made
     * @param bufferSize the bytes reserved for its samples
     * @param request what it records, as the PLC holds it
     * @param trigger when it records
     * @param interpretation how to read its samples
     * @param clientData what the program that made it stored with it
     * @param result the state of the recording; empty unless it was read
     * @param samples what it recorded, as the PLC holds it; empty unless it was read
     */
    public record Trace(long objectId, String name, Boolean enabled, Boolean permanent, Instant created, Long bufferSize,
            byte[] request, byte[] trigger, byte[] interpretation, byte[] clientData, byte[] result, byte[] samples) {
        /** Whether the trigger came and the recording ended, by the first bytes of {@code result}. */
        public boolean completed() {
            return result.length > 18 && result[0] == 0x0c && result[16] != 0 && result[17] != 0 && result[18] != 0;
        }
    }

    /**
     * A trace measurement saved on the memory card of a PLC; its byte strings as in {@link Trace}.
     *
     * @param objectId the object it is in the PLC, which {@link Client#deleteStoredTrace} takes
     * @param name its name
     * @param activated when its trace job was enabled
     * @param saved when it was saved
     * @param sequenceNumber its number among those of the same trace
     * @param bufferSize the bytes reserved for its samples
     * @param request what it records
     * @param trigger when it records
     * @param interpretation how to read its samples
     * @param result the state of the recording
     * @param samples what it recorded
     */
    public record StoredTrace(long objectId, String name, Instant activated, Instant saved, Long sequenceNumber, Long bufferSize,
            byte[] request, byte[] trigger, byte[] interpretation, byte[] result, byte[] samples) {}

    /**
     * What {@link Client#createTrace} installs. The request, trigger and interpretation are those
     * of a trace that TIA Portal made, e.g. of {@link Client#getTraces}.
     *
     * @param name its name
     * @param request what to record
     * @param trigger when to record
     * @param interpretation how to read the samples
     * @param bufferSize the bytes to reserve for the samples
     * @param clientData anything to store with the job, or null
     * @param permanent whether the job stays when this connection ends
     * @param enabled whether it waits for the trigger at once, rather than after {@link Client#setTraceEnabled}
     */
    public record Job(String name, byte[] request, byte[] trigger, byte[] interpretation, long bufferSize, byte[] clientData,
            boolean permanent, boolean enabled) {
        /** A permanent job without client data that waits for its trigger at once. */
        public Job(String name, byte[] request, byte[] trigger, byte[] interpretation, long bufferSize) {
            this(name, request, trigger, interpretation, bufferSize, null, true, true);
        }

        byte[] payload() {
            check("request", request);
            check("trigger", trigger);
            check("interpretation", interpretation);
            ByteWriter body = new ByteWriter();
            nameAttribute(body, name);
            blobAttribute(body, JOB_REQUEST, request);
            blobAttribute(body, JOB_TRIGGER, trigger);
            attribute(body, JOB_BUFFER_SIZE, DataType.UDINT).vlqU32(bufferSize);
            blobAttribute(body, JOB_INTERPRETATION, interpretation);
            if (clientData != null) {
                blobAttribute(body, JOB_CLIENT_DATA, clientData);
            }
            if (!permanent) { // a trace job is permanent unless told otherwise
                attribute(body, JOB_CONTINUING, DataType.BOOL).u8(0);
            }
            return createObject(JOB_CONTAINER_RID, Protocol.Ids.GET_NEW_RID_ON_SERVER, TRACE_JOB_CLASS, 0x20, body);
        }
    }

    /**
     * How often a watch point was reached.
     *
     * @param executions how often it was reached
     * @param rlo its result of logic operation; null when it was not reached
     */
    public record WatchPoint(long executions, Boolean rlo) {}

    /**
     * One report of a block watch job.
     *
     * @param watchId the watch that {@link Client#createBlockWatch} returned
     * @param sequenceNumber the number of the report
     * @param enabled whether the job is enabled; null when the PLC did not send it
     * @param data the values, at the offsets its request gave them
     */
    public record BlockWatchResult(long watchId, long sequenceNumber, Boolean enabled, byte[] data) {
        /**
         * The watch point at an offset of the values.
         *
         * @throws IndexOutOfBoundsException if the values end before it
         */
        public WatchPoint watchPoint(int offset) {
            if (offset < 0 || offset > data.length - 4) {
                throw new IndexOutOfBoundsException("No watch point at " + offset + " in " + data.length + " bytes");
            }
            long word = OracleKinds.u32(data, offset);
            return new WatchPoint(word & 0x3fffffff, word == 0 ? null : word >>> 31 != 0);
        }
    }

    static List<Long> traceAttributes(boolean withResults) {
        return withResults ? joined(TRACE_ATTRIBUTES, JOB_RESULT, JOB_SAMPLES) : TRACE_ATTRIBUTES;
    }

    static List<Long> measurementAttributes(boolean withResults) {
        return withResults ? joined(MEASUREMENT_ATTRIBUTES, MEASUREMENT_RESULT, MEASUREMENT_SAMPLES) : MEASUREMENT_ATTRIBUTES;
    }

    private static List<Long> joined(List<Long> attributes, long... more) {
        List<Long> out = new ArrayList<>(attributes);
        for (long id : more) {
            out.add(id);
        }
        return out;
    }

    /** A timestamp attribute in nanoseconds; null without it or for zero. As s7commplus, in whole microseconds. */
    private static Instant time(Explored object, long id) {
        Long nanoseconds = object.unsigned(id);
        if (nanoseconds == null || nanoseconds == 0) {
            return null;
        }
        long microseconds = Long.divideUnsigned(nanoseconds, 1000);
        return Instant.ofEpochSecond(microseconds / 1_000_000, microseconds % 1_000_000 * 1000);
    }

    static List<Trace> traces(List<Explored> roots) throws S7CommPlusException {
        List<Trace> out = new ArrayList<>();
        for (Explored o : Explored.find(roots, JOB_CONTAINER_RID).walk()) {
            // The class of a trace job is said to differ by firmware.
            if (o.classId != TRACE_JOB_CLASS && !o.attributes.containsKey(JOB_INTERPRETATION)) {
                continue;
            }
            Boolean enabled = o.bool(JOB_ENABLED);
            out.add(new Trace(o.relationId, o.text(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME),
                    enabled != null ? enabled : o.bool(JOB_ENABLED_CONFIGURED), o.bool(JOB_CONTINUING), time(o, JOB_CREATED),
                    o.unsigned(JOB_BUFFER_SIZE), o.firstBlob(JOB_REQUEST), o.firstBlob(JOB_TRIGGER), o.firstBlob(JOB_INTERPRETATION),
                    o.firstBlob(JOB_CLIENT_DATA), o.firstBlob(JOB_RESULT), o.firstBlob(JOB_SAMPLES)));
        }
        return out;
    }

    static List<StoredTrace> storedTraces(List<Explored> roots) throws S7CommPlusException {
        List<StoredTrace> out = new ArrayList<>();
        for (Explored o : Explored.find(roots, MEASUREMENTS_RID).walk()) {
            if (o.classId == MEASUREMENT_CLASS) {
                out.add(new StoredTrace(o.relationId, o.text(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME), time(o, MEASUREMENT_ACTIVATED),
                        time(o, MEASUREMENT_SAVED), o.unsigned(MEASUREMENT_SEQUENCE), o.unsigned(MEASUREMENT_BUFFER_SIZE),
                        o.firstBlob(MEASUREMENT_REQUEST), o.firstBlob(MEASUREMENT_TRIGGER), o.firstBlob(MEASUREMENT_INTERPRETATION),
                        o.firstBlob(MEASUREMENT_RESULT), o.firstBlob(MEASUREMENT_SAMPLES)));
            }
        }
        return out;
    }

    private static ByteWriter attribute(ByteWriter out, long id, int datatype) {
        return out.u8(Protocol.Element.ATTRIBUTE).vlqU32(id).u8(0).u8(datatype);
    }

    private static void nameAttribute(ByteWriter out, String name) {
        byte[] text = name.getBytes(StandardCharsets.UTF_8);
        attribute(out, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING).vlqU32(text.length).bytes(text);
    }

    private static void blobAttribute(ByteWriter out, long id, byte[] value) {
        attribute(out, id, DataType.BLOB).u8(0).vlqU32(value.length).bytes(value);
    }

    /** A CreateObject payload of one object in {@code parent}. Its IntegrityId goes 11 bytes after its start. */
    private static byte[] createObject(long parent, long relationId, long classId, long classFlags, ByteWriter body) {
        return new ByteWriter().u32(parent).u8(0).u8(DataType.UDINT).u8(0).u32(0).u8(Protocol.Element.START_OF_OBJECT)
                .u32(relationId).vlqU32(classId).vlqU32(classFlags).u8(0).bytes(body.toByteArray())
                .u8(Protocol.Element.TERMINATING_OBJECT).u32(0).toByteArray();
    }

    static void check(String what, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            throw new IllegalArgumentException("a job needs a " + what);
        }
    }

    static byte[] watchPayload(long sessionId, String name, byte[] request, byte[] trigger) {
        check("request", request);
        check("trigger", trigger);
        ByteWriter body = new ByteWriter();
        nameAttribute(body, name);
        blobAttribute(body, JOB_REQUEST, request);
        blobAttribute(body, JOB_TRIGGER, trigger);
        attribute(body, JOB_MODIFYING, DataType.BOOL).u8(0);
        return createObject(sessionId, Protocol.Ids.GET_NEW_RID_ON_SERVER, WATCH_JOB_CLASS, 0, body);
    }

    /** The subscription to a block watch job with its reference object. */
    static byte[] watchSubscriptionPayload(long containerId, long sessionId, long job, String name) {
        ByteWriter body = new ByteWriter();
        nameAttribute(body, "Subscription_" + name);
        attribute(body, Protocol.Ids.SUBSCRIPTION_FUNCTION_CLASS_ID, DataType.USINT).u8(1);
        attribute(body, Protocol.Ids.SUBSCRIPTION_MISSED_SENDINGS, DataType.UINT).u16(0);
        attribute(body, Protocol.Ids.SUBSCRIPTION_SUBSYSTEM_ERROR, DataType.LINT).u8(0);
        attribute(body, Protocol.Ids.SUBSCRIPTION_ROUTE_MODE, DataType.USINT).u8(1);
        attribute(body, Protocol.Ids.SUBSCRIPTION_ACTIVE, DataType.BOOL).u8(1);
        body.u8(Protocol.Element.ATTRIBUTE).vlqU32(Protocol.Ids.SUBSCRIPTION_REFERENCE_LIST).u8(0x20).u8(DataType.UDINT)
                .vlqU32(3 + 3 * 6).vlqU32(0x80010000L).vlqU32(0).vlqU32(3);
        long[][] references = {{WATCH_RESULT, JOB_RESULT}, {WATCH_CREDIT, JOB_CREDIT}, {WATCH_ENABLED, JOB_ENABLED}};
        for (long[] reference : references) {
            body.vlqU32(0x80120001L).vlqU32(reference[0]).vlqU32(sessionId).vlqU32(job).vlqU32(0).vlqU32(reference[1]);
        }
        attribute(body, Protocol.Ids.SUBSCRIPTION_CYCLE_TIME, DataType.UDINT).u8(0);
        attribute(body, Protocol.Ids.SUBSCRIPTION_DISABLED, DataType.USINT).u8(0);
        attribute(body, Protocol.Ids.SUBSCRIPTION_COUNT, DataType.USINT).u8(0);
        attribute(body, Protocol.Ids.SUBSCRIPTION_CREDIT_LIMIT, DataType.INT).u16(0xffff);
        attribute(body, Protocol.Ids.SUBSCRIPTION_TICKS, DataType.UINT).u16(0xffff);
        attribute(body, 1055, DataType.USINT).u8(0);
        body.u8(Protocol.Element.START_OF_OBJECT).u32(Protocol.Ids.GET_NEW_RID_ON_SERVER).vlqU32(WATCH_REFERENCE_CLASS).u8(0).u8(0);
        nameAttribute(body, "TisSubscriptionRef_" + name);
        attribute(body, Alarms.SUBSCRIPTION_REFERENCE_TRIGGER_MODE, DataType.USINT).u8(1);
        attribute(body, WATCH_REFERENCE_ADD_CREDIT, DataType.USINT).u8(0);
        body.u8(Protocol.Element.RELATION).vlqU32(WATCH_REFERENCE_JOB).u32(job).u8(Protocol.Element.TERMINATING_OBJECT);
        return createObject(containerId, 0x7fffc001L, Protocol.Ids.CLASS_SUBSCRIPTION, 0, body);
    }

    static BlockWatchResult watchResult(Notification n) {
        Boolean enabled = null;
        byte[] data = new byte[0];
        for (Notification.NotificationItem item : n.items()) {
            if (item instanceof Notification.ValueItem value) {
                byte[] raw = value.value().rawBytes();
                if (item.reference() == WATCH_ENABLED) {
                    enabled = raw.length == 0 ? null : raw[0] != 0;
                } else if (item.reference() == WATCH_RESULT) {
                    data = raw;
                }
            }
        }
        return new BlockWatchResult(n.subscriptionId(), n.sequenceNumber(), enabled, data);
    }
}
