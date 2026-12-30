package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.logging.Logger;

/**
 * The CPU's operating state, identification (I&amp;M records and module name) and clock, without
 * I/O: ports of s7commplus {@code _parse_cpu_state}, {@code _build_set_operating_state_payload}
 * and {@code identification.py} (TIA Portal V21 captures of a CPU 1211C FW V4.5.2 and a CPU
 * 1512SP F-1 PN FW V1.8.4).
 */
public final class PlcInfo {
    private static final Logger LOG = Logger.getLogger(PlcInfo.class.getName());

    private PlcInfo() {}

    static final long NATIVE_THE_IM_DATA_RID = 49;
    static final long NATIVE_THE_CPU_COMMON_RID = 50;
    static final long IM0_DATA = 3753;
    static final long IM1_DATA = 4063;
    static final long IM2_DATA = 4064;
    static final long IM3_DATA = 4065;
    static final long CPU_COMMON_TIME = 2421;
    static final long CPU_EXEC_UNIT_EXECUTING = 8064;
    static final long CPU_EXEC_UNIT_OPERATING_MODE = 8065;
    static final long CPU_EXEC_UNIT_OPERATING_STATE_STRUCT = 2237;
    static final long CPU_EXEC_UNIT_OPERATING_STATE_STRUCT_ID = 3481;
    static final long CPU_EXEC_UNIT_OPERATING_STATE = 3486;
    static final long CPU_EXEC_UNIT_OPERATING_STATE_REQ = 2167;
    /** OperatingState codes seen on PLCSIM Advanced (CPU 1511, FW V2.9). */
    static final long OPERATING_STATE_RUN = 8;
    static final long OPERATING_STATE_STOP = 4;

    /** The values {@code requestOperatingState} sends (s7commplus {@code OperatingStateRequest}). */
    public static final int STOP = 1;
    public static final int RESET_RETENTIVE = 2;
    public static final int RUN = 3;
    public static final int RUN_REDUNDANT = 4;

    /** What the CPU reports about itself; a field is null when the PLC refused the read it comes from or left the record empty. */
    public record Identification(String orderNumber, String serialNumber, Integer hardwareRevision, String firmware,
            String plantDesignation, String location, String installationDate, String additionalInformation, String moduleName) {}

    private static boolean scalarFlags(int flags) {
        return flags == 0 || flags == 0x80;
    }

    /**
     * "RUN", "STOP" or "UNKNOWN" from an EXPLORE of theCPUexecUnit: the OperatingState member of
     * struct 0xD99 when present, else the cycle attributes 0x1F80/0x1F81 (1/7 in RUN, 0/0 in STOP).
     */
    public static String parseCpuState(byte[] reply) {
        Set<Long> codes = new HashSet<>();
        Map<Long, Set<Long>> values = new LinkedHashMap<>();
        values.put(CPU_EXEC_UNIT_EXECUTING, new HashSet<>());
        values.put(CPU_EXEC_UNIT_OPERATING_MODE, new HashSet<>());
        int offset = 0;
        while (offset < reply.length) {
            int found = -1;
            for (int i = offset; i < reply.length; i++) {
                if ((reply[i] & 0xff) == 0xa3) {
                    found = i;
                    break;
                }
            }
            if (found < 0) {
                break;
            }
            offset = found + 1;
            Vlq.Decoded id;
            try {
                id = Vlq.decodeUInt32(reply, offset);
            } catch (DecodeException | RuntimeException e) {
                continue;
            }
            int valueOffset = offset + id.consumed();
            if (id.value() == CPU_EXEC_UNIT_OPERATING_STATE_STRUCT) {
                Long code = operatingStateStruct(reply, valueOffset);
                if (code != null) {
                    codes.add(code);
                }
                continue;
            }
            Set<Long> set = values.get(id.value());
            if (set == null) {
                continue;
            }
            if (valueOffset + 4 > reply.length || !scalarFlags(reply[valueOffset] & 0xff) || (reply[valueOffset + 1] & 0xff) != DataType.UINT) {
                continue;
            }
            set.add((long) ((reply[valueOffset + 2] & 0xff) << 8 | (reply[valueOffset + 3] & 0xff)));
        }
        if (!codes.isEmpty()) {
            if (codes.equals(Set.of(OPERATING_STATE_RUN))) {
                return "RUN";
            }
            if (codes.equals(Set.of(OPERATING_STATE_STOP))) {
                return "STOP";
            }
            return "UNKNOWN";
        }
        Set<Long> executing = values.get(CPU_EXEC_UNIT_EXECUTING);
        Set<Long> mode = values.get(CPU_EXEC_UNIT_OPERATING_MODE);
        if (executing.equals(Set.of(1L)) && mode.equals(Set.of(7L))) {
            return "RUN";
        }
        if (executing.equals(Set.of(0L)) && mode.equals(Set.of(0L))) {
            return "STOP";
        }
        return "UNKNOWN";
    }

    private static Long operatingStateStruct(byte[] reply, int offset) {
        if (offset + 6 > reply.length || reply[offset] != 0 || (reply[offset + 1] & 0xff) != DataType.STRUCT) {
            return null;
        }
        long structId = (reply[offset + 2] & 0xffL) << 24 | (reply[offset + 3] & 0xffL) << 16 | (reply[offset + 4] & 0xffL) << 8
                | (reply[offset + 5] & 0xffL);
        if (structId != CPU_EXEC_UNIT_OPERATING_STATE_STRUCT_ID) {
            return null;
        }
        offset += 6;
        try {
            while (offset < reply.length && reply[offset] != 0) {
                Vlq.Decoded member = Vlq.decodeUInt32(reply, offset);
                offset += member.consumed();
                if (offset + 2 > reply.length) {
                    return null;
                }
                int flags = reply[offset] & 0xff;
                int datatype = reply[offset + 1] & 0xff;
                if (member.value() == CPU_EXEC_UNIT_OPERATING_STATE) {
                    if (!scalarFlags(flags) || datatype != DataType.DINT || offset + 2 >= reply.length) {
                        return null;
                    }
                    return Vlq.decodeInt32(reply, offset + 2).value();
                }
                offset += RawValues.decode(reply, offset).consumed();
            }
        } catch (DecodeException | RuntimeException e) {
            return null;
        }
        return null;
    }

    /** The SetVariable of CPUexecUnit.OperatingStateREQ (a DINT), which a CPU 1512C-1 PN FW V2.9 accepted. */
    public static byte[] operatingStatePayload(int state) {
        byte[] value = new ByteWriter().u8(0).u8(DataType.DINT).vlqI32(state).toByteArray();
        return Requests.setVariablePayload(Protocol.Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, CPU_EXEC_UNIT_OPERATING_STATE_REQ, value);
    }

    /** The reads of the identification: I&amp;M0 to I&amp;M3 on object 49, then the module name on theCPUcommon. */
    public static Map<Long, byte[]> identificationReads() {
        Map<Long, byte[]> reads = new LinkedHashMap<>();
        for (long address : new long[] {IM0_DATA, IM1_DATA, IM2_DATA, IM3_DATA}) {
            reads.put(address, Requests.getVarSubstreamedPayload(NATIVE_THE_IM_DATA_RID, address));
        }
        reads.put(Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME,
                Requests.getVarSubstreamedPayload(NATIVE_THE_CPU_COMMON_RID, Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME));
        return reads;
    }

    /** A GetVarSubStreamed reply's datatype and raw value (BLOB data, WString UTF-8, Timestamp bytes). */
    record Variable(int datatype, byte[] value) {}

    static Variable parseVariableReply(byte[] reply, String operation) throws S7CommPlusException {
        int offset = Replies.checkReturnValue(reply, operation);
        try {
            boolean direct = offset + 2 <= reply.length && reply[offset] == 0 && isReplyType(reply[offset + 1] & 0xff);
            if (!direct && offset < reply.length && reply[offset] == 0) {
                offset++;
            }
            if (offset + 2 > reply.length) {
                throw DecodeException.invalid("missing PValue header");
            }
            int datatype = reply[offset + 1] & 0xff;
            return new Variable(datatype, RawValues.decode(reply, offset).bytes());
        } catch (DecodeException | RuntimeException e) {
            throw new S7CommPlusException("Malformed " + operation + " reply: " + e.getMessage(), e);
        }
    }

    private static boolean isReplyType(int datatype) {
        return datatype == DataType.BLOB || datatype == DataType.WSTRING || datatype == DataType.TIMESTAMP;
    }

    private static String text(byte[] record, int start, int length) {
        String s = new String(record, start, length, StandardCharsets.US_ASCII);
        int b = 0;
        int e = s.length();
        while (b < e && (s.charAt(b) == ' ' || s.charAt(b) == 0)) {
            b++;
        }
        while (e > b && (s.charAt(e - 1) == ' ' || s.charAt(e - 1) == 0)) {
            e--;
        }
        return s.substring(b, e);
    }

    private static void checkRecord(byte[] record, int blockType, int size) throws S7CommPlusException {
        if (record.length < size) {
            throw new S7CommPlusException(String.format("Malformed identification reply: I&M record 0x%04X is %d bytes, expected at least %d",
                    blockType, record.length, size));
        }
        int found = (record[0] & 0xff) << 8 | (record[1] & 0xff);
        if (found != blockType) {
            throw new S7CommPlusException(String.format("Malformed identification reply: expected I&M block type 0x%04X, got 0x%04X",
                    blockType, found));
        }
    }

    /** Decodes the replies to {@link #identificationReads}, keyed the same way; a refused read or an empty I&amp;M1 to I&amp;M3
     * record, which a CPU with no project loaded returns, leaves its fields null. */
    public static Identification identification(Map<Long, byte[]> replies) throws S7CommPlusException {
        Map<Long, byte[]> records = new LinkedHashMap<>();
        String moduleName = null;
        for (Map.Entry<Long, byte[]> e : replies.entrySet()) {
            boolean name = e.getKey() == Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME;
            String what = name ? "module name" : "I&M record " + e.getKey();
            Variable v;
            try {
                v = parseVariableReply(e.getValue(), "Read of the " + what);
            } catch (S7CommPlusException.ReturnValueException refused) {
                LOG.info(refused.getMessage());
                continue;
            }
            if (name) {
                if (v.datatype() != DataType.WSTRING) {
                    throw new S7CommPlusException(String.format("Malformed identification reply: expected the module name as a WString, got datatype 0x%02X", v.datatype()));
                }
                moduleName = new String(v.value(), StandardCharsets.UTF_8);
            } else if (v.datatype() != DataType.BLOB) {
                throw new S7CommPlusException(String.format("Malformed identification reply: expected the %s as a BLOB, got datatype 0x%02X", what, v.datatype()));
            } else if (v.value().length == 0 && e.getKey() != IM0_DATA) {
                LOG.info("The " + what + " is empty");
            } else {
                records.put(e.getKey(), v.value());
            }
        }
        String order = null;
        String serial = null;
        Integer hardware = null;
        String firmware = null;
        byte[] im0 = records.get(IM0_DATA);
        if (im0 != null) {
            checkRecord(im0, 0x0020, 60);
            order = text(im0, 8, 20);
            serial = text(im0, 28, 16);
            hardware = (im0[44] & 0xff) << 8 | (im0[45] & 0xff);
            int prefix = im0[46] & 0xff;
            if ("VRPUT".indexOf(prefix) < 0) {
                throw new S7CommPlusException(String.format("Malformed identification reply: unknown firmware revision prefix 0x%02X", prefix));
            }
            firmware = String.valueOf((char) prefix) + (im0[47] & 0xff) + "." + (im0[48] & 0xff) + "." + (im0[49] & 0xff);
        }
        String plant = null;
        String location = null;
        byte[] im1 = records.get(IM1_DATA);
        if (im1 != null) {
            checkRecord(im1, 0x0021, 60);
            plant = text(im1, 6, 32);
            location = text(im1, 38, 22);
        }
        String date = null;
        byte[] im2 = records.get(IM2_DATA);
        if (im2 != null) {
            checkRecord(im2, 0x0022, 22);
            date = text(im2, 6, 16);
        }
        String additional = null;
        byte[] im3 = records.get(IM3_DATA);
        if (im3 != null) {
            checkRecord(im3, 0x0023, 60);
            additional = text(im3, 6, 54);
        }
        return new Identification(order, serial, hardware, firmware, plant, location, date, additional, moduleName);
    }

    /** The GetVarSubStreamed of the PLC clock. */
    public static byte[] clockReadPayload() {
        return Requests.getVarSubstreamedPayload(NATIVE_THE_CPU_COMMON_RID, CPU_COMMON_TIME);
    }

    /** The PLC clock from its reply: nanoseconds since 1970 UTC, kept to the nanosecond. */
    public static Instant clockFromReply(byte[] reply) throws S7CommPlusException {
        Variable v = parseVariableReply(reply, "Read of the PLC time");
        if (v.datatype() != DataType.TIMESTAMP || v.value().length != 8) {
            throw new S7CommPlusException(String.format("Malformed PLC time reply: expected an 8-byte Timestamp, got datatype 0x%02X with %d bytes",
                    v.datatype(), v.value().length));
        }
        long ns = 0;
        for (byte b : v.value()) {
            ns = ns << 8 | (b & 0xff);
        }
        return Instant.ofEpochSecond(Long.divideUnsigned(ns, 1_000_000_000L), Long.remainderUnsigned(ns, 1_000_000_000L));
    }

    /** The SetVariable that sets the PLC clock, as TIA sends it. */
    public static byte[] clockWritePayload(Instant value) {
        if (value.isBefore(Instant.EPOCH)) {
            throw new IllegalArgumentException("the PLC time must be from 1970-01-01 UTC on, got " + value);
        }
        long ns;
        try {
            ns = Math.addExact(Math.multiplyExact(value.getEpochSecond(), 1_000_000_000L), value.getNano());
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException("the PLC time is out of range: " + value, e);
        }
        byte[] pvalue = new ByteWriter().u8(0).u8(DataType.TIMESTAMP).u64(ns).toByteArray();
        return Requests.setVariablePayload(NATIVE_THE_CPU_COMMON_RID, CPU_COMMON_TIME, pvalue);
    }

    static byte[] copy(byte[] data) {
        return Arrays.copyOf(data, data.length);
    }
}
