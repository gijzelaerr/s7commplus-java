package io.github.gijzelaerr.s7commplus;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.logging.Logger;

/** Reply payload parsers, following s7commplus {@code client.py}. */
public final class Replies {
    private static final Logger LOG = Logger.getLogger(Replies.class.getName());
    /** An S7-1200 wraps a single BOOL or USINT in {@code [value 00 | 00 04 00 00 00 00]}. */
    private static final byte[] SCALAR_SUFFIX = {0x00, 0x04, 0x00, 0x00, 0x00, 0x00};

    /** Block.KnowhowProtected. */
    static final long BLOCK_KNOWHOW_PROTECTED = 0x9dc;
    /** Block.Unlinked. */
    static final long BLOCK_UNLINKED = 0x9df;

    private Replies() {}

    /** Raises when a payload's leading return value is not 0. */
    public static int checkReturnValue(byte[] reply, String operation) throws S7CommPlusException {
        Vlq.Decoded value;
        try {
            value = Vlq.decodeUInt64(reply, 0);
        } catch (DecodeException e) {
            throw new S7CommPlusException(operation + ": truncated ReturnValue", e);
        }
        if (value.value() != 0) {
            ReturnValue decoded = ReturnValue.of(value.value());
            String message = operation + " failed: PLC returned " + decoded;
            if (decoded.failed() && decoded.source() == 0 && decoded.code() == ReturnValue.SERVICE_ACCESS_DENIED) {
                message += ". The session's access level does not allow it; log in with a password that grants this access";
            }
            throw new S7CommPlusException.ReturnValueException(message, value.value());
        }
        return value.consumed();
    }

    /**
     * The values of a GetMultiVariables reply for {@code count} items, null for an item the PLC
     * could not read (s7commplus {@code _db_read_values} and {@code _parse_read_response}). An item
     * answered both with an empty value and an error counts as an error; an answer that does not
     * account for every item exactly once raises.
     */
    public static List<byte[]> readValues(byte[] reply, int count) throws S7CommPlusException {
        if (reply.length == SCALAR_SUFFIX.length + 2 && reply[1] == 0
                && java.util.Arrays.equals(java.util.Arrays.copyOfRange(reply, 2, reply.length), SCALAR_SUFFIX) && count == 1) {
            List<byte[]> single = new ArrayList<>();
            single.add(new byte[] {reply[0]});
            return single;
        }
        try {
            Vlq.Decoded returnValue = Vlq.decodeUInt64(reply, 0);
            List<byte[]> results;
            if (returnValue.value() == 0) {
                results = readItems(reply, returnValue.consumed(), count);
            } else {
                try {
                    results = readItems(reply, returnValue.consumed(), count);
                } catch (DecodeException | S7CommPlusException e) {
                    results = new ArrayList<>();
                }
                if (!results.contains(null)) {
                    LOG.severe(String.format("Read: PLC returned error 0x%X", returnValue.value()));
                    results = new ArrayList<>();
                    for (int i = 0; i < count; i++) {
                        results.add(null);
                    }
                    return results;
                }
            }
            if (results.size() != count) {
                throw new S7CommPlusException("Multi-read failed: PLC returned " + results.size() + " of " + count + " items");
            }
            return results;
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed read response: " + e.getMessage(), e);
        }
    }

    private static List<byte[]> readItems(byte[] reply, int offset, int count) throws DecodeException, S7CommPlusException {
        Map<Long, byte[]> values = new HashMap<>();
        while (offset < reply.length) {
            Vlq.Decoded item = Vlq.decodeUInt32(reply, offset);
            offset += item.consumed();
            if (item.value() == 0) {
                break;
            }
            RawValues.Decoded value = RawValues.decode(reply, offset);
            offset += value.consumed();
            if (item.value() > count || values.containsKey(item.value())) {
                throw new S7CommPlusException("Multi-read failed: unexpected or duplicate item " + item.value());
            }
            values.put(item.value(), value.bytes());
        }
        Map<Long, Long> errors = new HashMap<>();
        while (offset < reply.length) {
            Vlq.Decoded item = Vlq.decodeUInt32(reply, offset);
            offset += item.consumed();
            if (item.value() == 0) {
                break;
            }
            Vlq.Decoded error = Vlq.decodeUInt64(reply, offset);
            offset += error.consumed();
            byte[] value = values.get(item.value());
            boolean duplicate = errors.containsKey(item.value()) || (value != null && value.length > 0);
            if (item.value() > count || duplicate) {
                throw new S7CommPlusException("Multi-read failed: unexpected or duplicate item " + item.value());
            }
            errors.put(item.value(), error.value());
        }
        java.util.Set<Long> answered = new java.util.HashSet<>(values.keySet());
        answered.addAll(errors.keySet());
        if (answered.size() != count) {
            throw new S7CommPlusException("Multi-read failed: PLC answered " + answered.size() + " of " + count + " items");
        }
        List<byte[]> results = new ArrayList<>();
        for (long i = 1; i <= count; i++) {
            results.add(errors.containsKey(i) ? null : values.get(i));
        }
        return results;
    }

    /**
     * The per-item errors of a SetMultiVariables reply, numbered from 1, or null when the PLC
     * refused the request as a whole (s7commplus {@code _write_errors_or_refusal}).
     */
    public static Map<Long, Long> writeErrors(byte[] reply, int count) throws S7CommPlusException {
        try {
            Vlq.Decoded returnValue = Vlq.decodeUInt64(reply, 0);
            if (returnValue.value() == 0) {
                return writeErrorList(reply, returnValue.consumed(), count);
            }
            ReturnValue decoded = ReturnValue.of(returnValue.value());
            if (decoded.source() != 0 || decoded.code() != ReturnValue.SERVICE_EXECUTED_WITH_PARTIAL_ERROR) {
                return null;
            }
            Map<Long, Long> errors;
            try {
                errors = writeErrorList(reply, returnValue.consumed(), count);
            } catch (DecodeException e) {
                return null;
            }
            return errors.isEmpty() ? null : errors;
        } catch (DecodeException e) {
            throw new S7CommPlusException("Malformed write response: " + e.getMessage(), e);
        }
    }

    private static Map<Long, Long> writeErrorList(byte[] reply, int offset, int count) throws DecodeException, S7CommPlusException {
        Map<Long, Long> errors = new java.util.LinkedHashMap<>();
        while (offset < reply.length) {
            Vlq.Decoded item = Vlq.decodeUInt32(reply, offset);
            offset += item.consumed();
            if (item.value() == 0) {
                break;
            }
            Vlq.Decoded error = Vlq.decodeUInt64(reply, offset);
            offset += error.consumed();
            if (item.value() > count || errors.containsKey(item.value())) {
                throw new S7CommPlusException("Multi-write failed: unexpected or duplicate item " + item.value());
            }
            errors.put(item.value(), error.value());
        }
        return errors;
    }

    /** Raises unless the PLC wrote every item. */
    public static void checkWrite(byte[] reply, int count) throws S7CommPlusException {
        Map<Long, Long> errors = writeErrors(reply, count);
        if (errors == null) {
            long value = 0;
            try {
                value = Vlq.decodeUInt64(reply, 0).value();
            } catch (DecodeException e) {
                // reported below
            }
            throw new S7CommPlusException.ReturnValueException("Write failed with return value " + ReturnValue.of(value), value);
        }
        if (!errors.isEmpty()) {
            StringBuilder text = new StringBuilder("Write failed:");
            for (Map.Entry<Long, Long> entry : errors.entrySet()) {
                text.append(String.format(Locale.ROOT, " item %d: error 0x%X;", entry.getKey(), entry.getValue()));
            }
            throw new S7CommPlusException(text.toString());
        }
    }

    /**
     * An object name such as a block name (s7commplus {@code decode_object_name}, issue #325):
     * UTF-16BE when it holds a zero byte, else UTF-8, or Latin-1 when it is not valid UTF-8; trailing
     * NULs removed.
     */
    static String blockName(byte[] value) {
        boolean wide = false;
        for (byte b : value) {
            if (b == 0) {
                wide = true;
                break;
            }
        }
        String name;
        if (wide) {
            name = new String(value, StandardCharsets.UTF_16BE);
        } else {
            name = Legitimation.strictUtf8(value);
            if (name == null) {
                name = new String(value, StandardCharsets.ISO_8859_1);
            }
        }
        int end = name.length();
        while (end > 0 && name.charAt(end - 1) == 0) {
            end--;
        }
        return name.substring(0, end);
    }

    /**
     * The objects of an EXPLORE reply's object tree, each listed when it closes (s7commplus
     * {@code _parse_program_objects}). The walk stops at the first value it cannot decode.
     */
    public static List<Client.ProgramObject> programObjects(byte[] reply) throws S7CommPlusException {
        List<Client.ProgramObject> objects = new ArrayList<>();
        Deque<Object[]> stack = new ArrayDeque<>();
        try {
            int offset = reply.length > 0 ? Vlq.decodeUInt64(reply, 0).consumed() : 0;
            while (offset < reply.length) {
                int tag = reply[offset] & 0xff;
                if (tag == Protocol.Element.START_OF_OBJECT) {
                    offset++;
                    if (offset + 4 > reply.length) {
                        break;
                    }
                    long rid = ((reply[offset] & 0xffL) << 24) | ((reply[offset + 1] & 0xffL) << 16)
                            | ((reply[offset + 2] & 0xffL) << 8) | (reply[offset + 3] & 0xffL);
                    offset += 4;
                    Vlq.Decoded classId = Vlq.decodeUInt32(reply, offset);
                    offset += classId.consumed();
                    Vlq.Decoded classFlags = Vlq.decodeUInt32(reply, offset);
                    offset += classFlags.consumed();
                    offset += Vlq.decodeUInt32(reply, offset).consumed();
                    stack.push(new Object[] {rid, classId.value(), "", null, null, false, false, classFlags.value()});
                } else if (tag == Protocol.Element.TERMINATING_OBJECT) {
                    offset++;
                    if (!stack.isEmpty()) {
                        Object[] o = stack.pop();
                        objects.add(new Client.ProgramObject((Long) o[0], (Long) o[1], (String) o[2], (Long) o[3], (Long) o[4],
                                (Boolean) o[5], (Boolean) o[6], (Long) o[7]));
                    }
                } else if (tag == Protocol.Element.ATTRIBUTE) {
                    offset++;
                    Vlq.Decoded id = Vlq.decodeUInt32(reply, offset);
                    offset += id.consumed();
                    int start = offset;
                    RawValues.Decoded value;
                    try {
                        value = RawValues.decode(reply, offset);
                    } catch (DecodeException e) {
                        LOG.warning("EXPLORE reply has an undecodable value of attribute " + id.value() + " at offset "
                                + start + "; object list is partial");
                        break;
                    }
                    int flags = reply[start] & 0xff;
                    int datatype = reply[start + 1] & 0xff;
                    offset = start + value.consumed();
                    if (stack.isEmpty()) {
                        continue;
                    }
                    byte[] bytes = value.bytes();
                    boolean scalar = (flags & 0x10) == 0;
                    if (id.value() == Protocol.Ids.OBJECT_VARIABLE_TYPE_NAME) {
                        stack.peek()[2] = blockName(bytes);
                    } else if (id.value() == BlockProperties.BLOCK_BLOCK_LANGUAGE) {
                        // a fixed-width USINT or UINT by firmware, never a VLQ
                        if (scalar && datatype == DataType.USINT && bytes.length >= 1) {
                            stack.peek()[4] = (long) (bytes[0] & 0xff);
                        } else if (scalar && (datatype == DataType.UINT || datatype == DataType.WORD) && bytes.length >= 2) {
                            stack.peek()[4] = (long) ((bytes[0] & 0xff) << 8 | (bytes[1] & 0xff));
                        }
                    } else if (id.value() == BLOCK_KNOWHOW_PROTECTED) {
                        // A WORD, 0 when not protected (lab, 2026-12-17); any other form counts as protected.
                        boolean integer = datatype == DataType.USINT || datatype == DataType.UINT || datatype == DataType.UDINT
                                || datatype == DataType.BYTE || datatype == DataType.WORD || datatype == DataType.DWORD;
                        boolean any = false;
                        for (byte b : bytes) {
                            any |= b != 0;
                        }
                        stack.peek()[5] = scalar && integer ? any : true;
                    } else if (id.value() == BLOCK_UNLINKED) {
                        if (bytes.length > 0) {
                            stack.peek()[6] = bytes[0] != 0;
                        }
                    } else if (id.value() == Protocol.Ids.BLOCK_BLOCK_NUMBER && value.bytes().length > 0
                            && (flags & 0x10) == 0 && (datatype == DataType.UINT || datatype == DataType.UDINT)) {
                        long number = 0;
                        for (byte b : value.bytes()) {
                            number = (number << 8) | (b & 0xff);
                        }
                        stack.peek()[3] = number;
                    }
                } else {
                    offset++;
                }
            }
        } catch (DecodeException e) {
            LOG.warning("EXPLORE reply is truncated; object list is partial");
        }
        if (!stack.isEmpty()) {
            LOG.warning("EXPLORE reply ends inside " + stack.size() + " open object(s)");
        }
        return objects;
    }
}
