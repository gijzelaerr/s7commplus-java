package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Data subscriptions: the CreateObject request, notification parsing and the routing of
 * notifications to their subscriptions, ported from s7commplus {@code subscription.py} (whose
 * layout follows thomas-v2/S7CommPlusDriver and the TIA Portal captures of python-snap7 GH-710).
 */
public final class Subscriptions {
    /** One symbolic variable of a subscription; a {@code referenceId} of 0 means its 1-based position. */
    public record Item(long accessArea, List<Long> lids, Long accessSubArea, long symbolCrc, long referenceId) {
        public Item {
            lids = List.copyOf(lids);
            if (lids.isEmpty()) {
                throw new IllegalArgumentException("a subscription item requires at least one LID");
            }
            checkU32("access area", accessArea);
            checkU32("symbol CRC", symbolCrc);
            checkU32("reference id", referenceId);
            for (long lid : lids) {
                checkU32("LID", lid);
            }
            if (accessSubArea != null) {
                checkU32("access sub-area", accessSubArea);
            }
        }

        /** This item with another reference id (0: its 1-based position in the subscription). */
        public Item withReferenceId(long id) {
            return new Item(accessArea, lids, accessSubArea, symbolCrc, id);
        }

        /** An item for a browsed tag, with symbol CRC 0 like named reads (PLCs reject the browsed CRC). */
        public static Item of(Tag tag) {
            return new Item(tag.accessArea(), tag.lids(), null, 0, 0);
        }

        /** An item from a {@code browse()} access sequence such as {@code "8A0E0007.A.2"}. */
        public static Item of(String accessSequence) {
            String[] parts = accessSequence.split("\\.", -1);
            if (parts.length < 2) {
                throw new IllegalArgumentException("access sequence must contain an access area and at least one LID");
            }
            List<Long> lids = new ArrayList<>();
            for (int i = 1; i < parts.length; i++) {
                lids.add(Long.parseLong(parts[i], 16));
            }
            return new Item(Long.parseLong(parts[0], 16), lids, null, 0, 0);
        }

        /** The explicit sub-area, else a data block's value or a controller area's. */
        public long resolvedSubArea() {
            if (accessSubArea != null) {
                return accessSubArea;
            }
            return (accessArea & 0xffff0000L) == Protocol.Ids.DB_ACCESS_AREA_BASE ? Protocol.Ids.DB_VALUE_ACTUAL
                    : Protocol.Ids.CONTROLLER_AREA_VALUE_ACTUAL;
        }
    }

    private static void checkU32(String what, long value) {
        if (value < 0 || value > 0xffffffffL) {
            throw new IllegalArgumentException(what + " must fit in an unsigned 32-bit integer");
        }
    }

    /** One notification: values (raw big-endian bytes) and item errors by reference id. */
    public record Notification(long subscriptionId, int creditTick, long sequenceNumber, int changeCounter,
            Map<Long, byte[]> values, Map<Long, Integer> errors, Long timestampMicroseconds, byte[] trailingData) {}

    /** Queue and sequence-loss counters of one subscription. */
    public record Diagnostics(long subscriptionId, int queuedNotifications, long droppedNotifications,
            long missedSequenceUpdates) {}

    /** A CreateObject payload and the number of trailing bytes the IntegrityId goes before. */
    public record Request(byte[] payload, int integrityTail) {}

    private Subscriptions() {}

    private static ByteWriter attribute(ByteWriter out, long id) {
        return out.u8(0xa3).vlqU32(id);
    }

    private static byte[] referenceList(List<Item> items, int changeCounter) {
        List<Long> values = new ArrayList<>(List.of(0x80000000L | ((long) (changeCounter & 0xff) << 16), 0L, (long) items.size()));
        Set<Long> used = new HashSet<>();
        for (int i = 0; i < items.size(); i++) {
            Item item = items.get(i);
            long reference = item.referenceId() != 0 ? item.referenceId() : i + 1;
            if (!used.add(reference)) {
                throw new IllegalArgumentException("duplicate subscription reference id " + reference);
            }
            values.addAll(List.of(0x80040000L | (1 + item.lids().size()), reference, 0L, item.accessArea(), item.symbolCrc(),
                    item.resolvedSubArea()));
            values.addAll(item.lids());
        }
        ByteWriter out = new ByteWriter().u8(0x20).u8(DataType.UDINT).vlqU32(values.size());
        for (long value : values) {
            out.vlqU32(value);
        }
        return out.toByteArray();
    }

    /** The CreateObject of a subscription in the session's subscription container. */
    public static Request buildRequest(long containerId, List<Item> items, long cycleMs, int creditLimit, int changeCounter,
            long relationId) {
        if (items.isEmpty()) {
            throw new IllegalArgumentException("a subscription requires at least one item");
        }
        checkU32("cycle time", cycleMs);
        if (creditLimit < -1 || creditLimit > 0x7fff) {
            throw new IllegalArgumentException("credit limit must be -1 or a signed 16-bit positive value");
        }
        if (changeCounter < 1 || changeCounter > 0xff) {
            throw new IllegalArgumentException("change counter must be between 1 and 255");
        }
        ByteWriter out = new ByteWriter().u32(containerId).u8(0).u8(DataType.UDINT).vlqU32(0).u32(0);
        int requestSet = out.size();
        out.u8(0xa1).u32(relationId).vlqU32(Protocol.Ids.CLASS_SUBSCRIPTION).vlqU32(0).vlqU32(0);
        byte[] name = ("Subscription_" + relationId).getBytes(StandardCharsets.UTF_8);
        attribute(out, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME).u8(0).u8(DataType.WSTRING).vlqU32(name.length).bytes(name);
        attribute(out, Protocol.Ids.SUBSCRIPTION_FUNCTION_CLASS_ID).u8(0).u8(DataType.USINT).u8(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_MISSED_SENDINGS).u8(0).u8(DataType.UINT).u16(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_SUBSYSTEM_ERROR).u8(0).u8(DataType.LINT).vlqI64(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_ROUTE_MODE).u8(0).u8(DataType.USINT).u8(0x14);
        attribute(out, Protocol.Ids.SUBSCRIPTION_ACTIVE).u8(0).u8(DataType.BOOL).u8(1);
        attribute(out, Protocol.Ids.SUBSCRIPTION_REFERENCE_LIST).bytes(referenceList(items, changeCounter));
        attribute(out, Protocol.Ids.SUBSCRIPTION_CYCLE_TIME).u8(0).u8(DataType.UDINT).vlqU32(cycleMs);
        attribute(out, Protocol.Ids.SUBSCRIPTION_DISABLED).u8(0).u8(DataType.USINT).u8(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_COUNT).u8(0).u8(DataType.USINT).u8(0);
        attribute(out, Protocol.Ids.SUBSCRIPTION_CREDIT_LIMIT).u8(0).u8(DataType.INT).u16(creditLimit & 0xffff);
        attribute(out, Protocol.Ids.SUBSCRIPTION_TICKS).u8(0).u8(DataType.UINT).u16(0xffff);
        attribute(out, 1055).u8(0).u8(DataType.USINT).u8(0);
        out.u8(0xa2).u32(0);
        byte[] payload = out.toByteArray();
        return new Request(payload, payload.length - requestSet);
    }

    /** The DeleteObject of one subscription. */
    public static byte[] deleteRequest(long subscriptionId, int qualifierVersion) {
        return new ByteWriter().u32(subscriptionId).u8(0).bytes(Requests.objectQualifier(0, qualifierVersion)).u32(0)
                .toByteArray();
    }

    /** A CreateObject reply's return value and object ids (s7commplus {@code parse_create_object_session_id}). */
    record Created(long returnValue, List<Long> objectIds) {}

    static Created parseCreated(byte[] reply) throws S7CommPlusException {
        try {
            Vlq.Decoded returnValue = Vlq.decodeUInt64(reply, 0);
            int offset = returnValue.consumed();
            int count = offset < reply.length ? reply[offset] & 0xff : 0;
            offset++;
            List<Long> ids = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                Vlq.Decoded id = Vlq.decodeUInt32(reply, offset);
                offset += id.consumed();
                ids.add(id.value());
            }
            return new Created(returnValue.value(), ids);
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("Malformed CreateObject reply: " + e.getMessage(), e);
        }
    }

    private static long u32(byte[] data, int offset) throws DecodeException {
        if (offset + 4 > data.length) {
            throw DecodeException.invalid("truncated");
        }
        return (data[offset] & 0xffL) << 24 | (data[offset + 1] & 0xffL) << 16 | (data[offset + 2] & 0xffL) << 8
                | (data[offset + 3] & 0xffL);
    }

    /** A notification value, including the padded BLOB form Siemens sends: its bytes and length. */
    private static RawValues.Decoded value(byte[] data, int offset) throws DecodeException {
        if (data.length >= offset + 4 && (data[offset] & 0x70) == 0 && (data[offset + 1] & 0xff) == DataType.BLOB
                && data[offset + 2] == 0) {
            Vlq.Decoded length = Vlq.decodeUInt32(data, offset + 3);
            int start = offset + 3 + length.consumed();
            long end = start + length.value();
            if (end > data.length) {
                throw DecodeException.invalid("subscription BLOB value is truncated");
            }
            return new RawValues.Decoded(java.util.Arrays.copyOfRange(data, start, (int) end), (int) end - offset);
        }
        return RawValues.decode(data, offset);
    }

    /** The subscription id of a notification (from its opcode on). */
    public static long subscriptionId(byte[] data) throws S7CommPlusException {
        if (data.length < 5 || (data[0] & 0xff) != Protocol.OPCODE_NOTIFICATION) {
            throw new S7CommPlusException("expected an S7CommPlus notification with a subscription ID");
        }
        try {
            return u32(data, 1);
        } catch (DecodeException e) {
            throw new S7CommPlusException(e.getMessage(), e);
        }
    }

    /** Parses a notification (from its opcode on), as s7commplus {@code parse_subscription_notification}. */
    public static Notification parse(byte[] data) throws S7CommPlusException {
        try {
            if (data.length == 0 || (data[0] & 0xff) != Protocol.OPCODE_NOTIFICATION) {
                throw DecodeException.invalid("expected an S7CommPlus notification");
            }
            if (data.length < 12) {
                throw DecodeException.invalid("subscription notification header is truncated");
            }
            int offset = 1;
            long subscriptionId = u32(data, offset);
            offset += 4 + 6;
            int creditTick = data[offset++] & 0xff;
            Vlq.Decoded sequence = Vlq.decodeUInt32(data, offset);
            offset += sequence.consumed();
            if (offset >= data.length) {
                throw DecodeException.invalid("subscription notification change counter is missing");
            }
            Long timestamp = null;
            int changeCounter = data[offset] & 0xff;
            offset++;
            if (changeCounter == 0) {
                offset--;
                if (data.length < offset + 9) {
                    throw DecodeException.invalid("subscription notification timestamp is truncated");
                }
                long t = 0;
                for (int i = 0; i < 8; i++) {
                    t = t << 8 | (data[offset + i] & 0xff);
                }
                timestamp = t;
                offset += 8;
                changeCounter = data[offset++] & 0xff;
            }
            Map<Long, byte[]> values = new LinkedHashMap<>();
            Map<Long, Integer> errors = new LinkedHashMap<>();
            while (offset < data.length) {
                int status = data[offset++] & 0xff;
                if (status == 0) {
                    break;
                }
                if (status == 0x92) {
                    long reference = u32(data, offset);
                    offset += 4;
                    RawValues.Decoded v = value(data, offset);
                    offset += v.consumed();
                    values.put(reference, v.bytes());
                } else if (status == 0x9b) {
                    Vlq.Decoded reference = Vlq.decodeUInt32(data, offset);
                    offset += reference.consumed();
                    RawValues.Decoded v = value(data, offset);
                    offset += v.consumed();
                    values.put(reference.value(), v.bytes());
                } else if (status == 0x03 || status == 0x13) {
                    long reference = u32(data, offset);
                    offset += 4;
                    errors.put(reference, status);
                } else {
                    throw DecodeException.invalid(String.format("unsupported subscription item status 0x%02X", status));
                }
            }
            return new Notification(subscriptionId, creditTick, sequence.value(), changeCounter,
                    Collections.unmodifiableMap(values), Collections.unmodifiableMap(errors), timestamp,
                    java.util.Arrays.copyOfRange(data, offset, data.length));
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("Malformed subscription notification: " + e.getMessage(), e);
        }
    }

    /** What it takes to recreate one data subscription after a reconnect. */
    public record Spec(long subscriptionId, List<Item> items, long cycleMs, int creditLimit, int creditStep, int queueSize,
            List<Consumer<Notification>> callbacks) {
        public Spec {
            items = List.copyOf(items);
            callbacks = List.copyOf(callbacks);
        }
    }

    /**
     * Outcome of {@code Client.resubscribe()}: {@code restored} maps each old subscription id to
     * the id of the recreated subscription; {@code failed} maps the old id of every subscription
     * that could not be recreated to its error, and those stay pending for another try.
     */
    public record RestoreResult(Map<Long, Long> restored, Map<Long, Exception> failed) {
        public RestoreResult {
            restored = Collections.unmodifiableMap(new LinkedHashMap<>(restored));
            failed = Collections.unmodifiableMap(new LinkedHashMap<>(failed));
        }
    }

    private static final class State {
        List<Item> items = List.of();
        long cycleMs;
        final int changeCounter;
        final int creditLimit;
        final int creditStep;
        final int queueSize;
        final Deque<Notification> queue = new ArrayDeque<>();
        final List<Consumer<Notification>> callbacks = new ArrayList<>();
        long dropped;
        long missed;
        Long lastSequence;
        int nextCreditLimit;

        State(int changeCounter, int creditLimit, int creditStep, int queueSize) {
            this.changeCounter = changeCounter;
            this.creditLimit = creditLimit;
            this.creditStep = creditStep;
            this.queueSize = queueSize;
            this.nextCreditLimit = creditLimit;
        }

        void enqueue(Notification notification) {
            if (queue.size() >= queueSize) {
                queue.removeFirst();
                dropped++;
            }
            queue.addLast(notification);
        }
    }

    /** Bounded routing of notifications to subscriptions (s7commplus {@code SubscriptionRegistry}). */
    static final class Registry {
        private static final int ORPHAN_QUEUE_SIZE = 100;
        private final Map<Long, State> states = new LinkedHashMap<>();
        private final Deque<Notification> orphans = new ArrayDeque<>();
        private final Set<Long> retired = new HashSet<>();
        long unmatched;

        // In the order they were lost. Ids are per session: one waiting from an earlier session can
        // equal the id of a live one, so this is not keyed by id.
        private final List<Spec> restorable = new ArrayList<>();

        void register(long id, int changeCounter, int creditLimit, int creditStep, int queueSize) {
            register(id, List.of(), 100, changeCounter, creditLimit, creditStep, queueSize);
        }

        void register(long id, List<Item> items, long cycleMs, int changeCounter, int creditLimit, int creditStep,
                int queueSize) {
            if (queueSize <= 0) {
                throw new IllegalArgumentException("queue size must be positive");
            }
            State state = new State(changeCounter, creditLimit, creditStep, queueSize);
            state.items = List.copyOf(items);
            state.cycleMs = cycleMs;
            retired.remove(id);
            states.put(id, state);
            Deque<Notification> kept = new ArrayDeque<>();
            for (Notification n : orphans) {
                if (n.subscriptionId() == id && n.changeCounter() == changeCounter) {
                    state.enqueue(n);
                } else {
                    kept.addLast(n);
                }
            }
            orphans.clear();
            orphans.addAll(kept);
        }

        void unregister(long id) {
            states.remove(id);
            retired.add(id);
            orphans.removeIf(n -> n.subscriptionId() == id);
        }

        /**
         * Drops every subscription, remembering the live ones so they can be recreated. What an
         * earlier clear remembered and is not recreated yet stays remembered.
         */
        void clear() {
            states.forEach((id, state) -> restorable.add(new Spec(id, state.items, state.cycleMs, state.creditLimit,
                    state.creditStep, state.queueSize, state.callbacks)));
            states.clear();
            orphans.clear();
            retired.clear();
        }

        boolean contains(long id) {
            return states.containsKey(id);
        }

        boolean isEmpty() {
            return states.isEmpty();
        }

        /** Subscriptions lost with the last session and not recreated yet. */
        List<Spec> pendingRestore() {
            return List.copyOf(restorable);
        }

        /** Stops remembering {@code restored}, one of {@link #pendingRestore}: by identity, as two can be equal. */
        void markRestored(Spec restored) {
            restorable.removeIf(spec -> spec == restored);
        }

        void forgetPendingRestore() {
            restorable.clear();
        }

        private State state(long id) {
            State state = states.get(id);
            if (state == null) {
                throw new IllegalArgumentException(String.format("Unknown subscription: 0x%x", id));
            }
            return state;
        }

        void addCallback(long id, Consumer<Notification> callback) {
            state(id).callbacks.add(callback);
        }

        void removeCallback(long id, Consumer<Notification> callback) {
            state(id).callbacks.remove(callback);
        }

        /** Routes a notification; returns the credit limit to send, -1 for none, or null if unmatched. */
        Integer route(Notification notification) {
            State state = states.get(notification.subscriptionId());
            if (state == null) {
                if (retired.contains(notification.subscriptionId())) {
                    unmatched++;
                    return null;
                }
                if (orphans.size() >= ORPHAN_QUEUE_SIZE) {
                    unmatched++;
                    orphans.removeFirst();
                }
                orphans.addLast(notification);
                return null;
            }
            if (notification.changeCounter() != state.changeCounter) {
                state.dropped++;
                return null;
            }
            if (state.lastSequence != null && notification.sequenceNumber() > state.lastSequence + 1) {
                state.missed += notification.sequenceNumber() - state.lastSequence - 1;
            }
            state.lastSequence = notification.sequenceNumber();
            state.enqueue(notification);
            for (Consumer<Notification> callback : List.copyOf(state.callbacks)) {
                callback.accept(notification);
            }
            if (state.creditLimit > 0 && state.creditStep > 0 && notification.creditTick() >= state.nextCreditLimit - 1) {
                int next = (state.nextCreditLimit + state.creditStep) % 255;
                state.nextCreditLimit = next == 0 ? state.creditStep : next;
                return state.nextCreditLimit;
            }
            return -1;
        }

        Notification pop(long id) {
            return state(id).queue.pollFirst();
        }

        /** A queued notification of any subscription, or null. */
        Notification popAny() {
            for (State state : states.values()) {
                Notification notification = state.queue.pollFirst();
                if (notification != null) {
                    return notification;
                }
            }
            return null;
        }

        Diagnostics diagnostics(long id) {
            State state = state(id);
            return new Diagnostics(id, state.queue.size(), state.dropped, state.missed);
        }
    }
}
