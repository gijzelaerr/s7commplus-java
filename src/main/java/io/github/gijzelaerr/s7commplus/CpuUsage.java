package io.github.gijzelaerr.s7commplus;

import java.math.BigInteger;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The CPU's cycle time and memory usage, and what it lets its clients ask for, each from one read
 * of several variables of one object (s7commplus {@code cpu_usage.py} and {@code cpu_limits.py},
 * which say on which CPUs they were seen).
 */
public final class CpuUsage {
    private CpuUsage() {}

    static final long NATIVE_THE_CARD_READER_WRITER_RID = 51;
    private static final long OBJECT_ROOT = 201;
    private static final long SYSTEM_LIMITS = 1037;
    private static final long FREE_ITEMS = 1081;

    /** The variables in the order TIA Portal asks for them. */
    static final List<Long> CYCLE_TIME_VARIABLES = List.of(2171L, 2172L, 2173L, 2174L, 2175L);
    static final List<Long> MEMORY_VARIABLES = List.of(2343L, 2344L, 2416L, 2417L, 2418L, 2419L, 4554L, 4555L, 4556L, 4557L);
    static final List<Long> MEMORY_CARD_VARIABLES = List.of(2116L, 2117L);
    /** The array and element of each field of {@link CommunicationLimits}. */
    private static final long[][] LIMIT_VARIABLES = {{SYSTEM_LIMITS, 1000}, {SYSTEM_LIMITS, 1001}, {SYSTEM_LIMITS, 0},
        {FREE_ITEMS, 0}, {SYSTEM_LIMITS, 1}, {FREE_ITEMS, 1}, {SYSTEM_LIMITS, 2}, {FREE_ITEMS, 2}};
    static final int LIMIT_COUNT = LIMIT_VARIABLES.length;

    /**
     * The cycle time of the CPU. A value the PLC did not send is null.
     *
     * @param current the current or last cycle
     * @param shortest the shortest cycle measured
     * @param longest the longest cycle measured
     * @param minimum the configured minimum cycle time, zero when none is set
     * @param monitoring the configured cycle monitoring time
     */
    public record CycleTime(Duration current, Duration shortest, Duration longest, Duration minimum, Duration monitoring) {}

    /** The size of one of the CPU's memories and how much of it is in use, in bytes. */
    public record MemoryArea(long total, long used) {
        /** The bytes not in use. */
        public long free() {
            return total - used;
        }
    }

    /**
     * How much of the CPU's memories is in use. A memory the PLC does not report is null.
     *
     * @param load the load memory: the memory card of an S7-1500
     * @param work the work memory, on an S7-1500 code and data together
     * @param code the part of an S7-1500's work memory for code
     * @param data the part of an S7-1500's work memory for data
     * @param retain the retentive memory
     */
    public record MemoryUsage(MemoryArea load, MemoryArea work, MemoryArea code, MemoryArea data, MemoryArea retain) {}

    /**
     * What a CPU lets its clients ask for. A limit the PLC did not send is null. The
     * subscriptions are those of all clients together.
     *
     * @param tagsPerRead the most tags in one read request
     * @param tagsPerWrite the most tags in one write request
     * @param subscriptions the most subscriptions there may be
     * @param subscriptionsFree how many more can be made
     * @param subscribedTags the most tags in all subscriptions
     * @param subscribedTagsFree how many more can be subscribed to
     * @param subscriptionMemory the memory for subscriptions in bytes
     * @param subscriptionMemoryFree how much of it is free
     */
    public record CommunicationLimits(Long tagsPerRead, Long tagsPerWrite, Long subscriptions, Long subscriptionsFree,
            Long subscribedTags, Long subscribedTagsFree, Long subscriptionMemory, Long subscriptionMemoryFree) {}

    static byte[] variablesPayload(long object, List<Long> variables, int qualifierVersion) {
        ByteWriter out = new ByteWriter().u32(object).vlqU32(variables.size()).vlqU32(variables.size());
        for (long variable : variables) {
            out.vlqU32(variable);
        }
        return out.bytes(Requests.objectQualifier(0, qualifierVersion)).u32(0).toByteArray();
    }

    static byte[] limitsPayload(int qualifierVersion) {
        ByteWriter out = new ByteWriter().u32(0).vlqU32(LIMIT_COUNT).vlqU32(5L * LIMIT_COUNT);
        for (long[] variable : LIMIT_VARIABLES) {
            out.vlqU32(0).vlqU32(OBJECT_ROOT).vlqU32(2).vlqU32(variable[0]).vlqU32(variable[1]);
        }
        return out.bytes(Requests.objectQualifier(0, qualifierVersion)).u32(0).toByteArray();
    }

    /**
     * The integers a reply holds by the index of their variable. A variable the PLC refused is
     * left out; when it answered none and {@code operation} is not null, the refusal is thrown.
     */
    static Map<Integer, BigInteger> variables(byte[] reply, int count, String operation) throws S7CommPlusException {
        Map<Integer, BigInteger> values = new HashMap<>();
        try {
            ByteReader in = new ByteReader(reply);
            in.vlqU64();
            for (long item = in.vlqU32(); item != 0; item = in.vlqU32()) {
                if (item > count) {
                    throw DecodeException.invalid("unexpected item " + item);
                }
                Value value = Value.decode(in);
                int datatype = value.datatype();
                boolean known = datatype == DataType.UDINT || datatype == DataType.DINT || datatype == DataType.ULINT
                        || datatype == DataType.TIMESPAN;
                String number = known ? ObjectTree.pythonInt(value) : null;
                if (number == null) {
                    throw DecodeException.invalid(String.format("variable %d has datatype 0x%02X", item, datatype));
                }
                values.put((int) item - 1, new BigInteger(number));
            }
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed reply to the read of CPU variables: " + e.getMessage(), e);
        }
        if (values.isEmpty() && operation != null) {
            Replies.checkReturnValue(reply, operation);
        }
        return values;
    }

    private static Long number(Map<Integer, BigInteger> values, int index) {
        BigInteger value = values.get(index);
        return value == null || value.bitLength() > 63 ? null : value.longValue();
    }

    private static Duration time(Map<Integer, BigInteger> values, int index) {
        Long value = number(values, index);
        return value == null ? null : Duration.ofNanos(value);
    }

    static CycleTime cycleTime(Map<Integer, BigInteger> values) {
        return new CycleTime(time(values, 4), time(values, 3), time(values, 2), time(values, 1), time(values, 0));
    }

    private static MemoryArea area(Map<Integer, BigInteger> values, int size, int used) {
        Long total = number(values, size);
        Long inUse = number(values, used);
        // An S7-1200 answers 0 for the size of a memory it does not have.
        return total == null || inUse == null || total == 0 ? null : new MemoryArea(total, inUse);
    }

    static MemoryUsage memoryUsage(Map<Integer, BigInteger> values, Map<Integer, BigInteger> card) {
        MemoryArea code = area(values, 6, 9);
        MemoryArea onCard = area(card, 0, 1);
        return new MemoryUsage(onCard != null && code != null ? onCard : area(values, 0, 1), area(values, 4, 5), code,
                area(values, 7, 8), area(values, 2, 3));
    }

    static CommunicationLimits limits(Map<Integer, BigInteger> values) {
        return new CommunicationLimits(number(values, 0), number(values, 1), number(values, 2), number(values, 3),
                number(values, 4), number(values, 5), number(values, 6), number(values, 7));
    }
}
