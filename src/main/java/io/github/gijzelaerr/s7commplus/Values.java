package io.github.gijzelaerr.s7commplus;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.time.temporal.Temporal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java values for PLC tags, a port of s7commplus {@code values}: per-type conversion of a tag's
 * raw bytes (what {@link Client#readTags} returns and {@link Client#writeTags} sends) and the
 * assembly of structs and arrays from the browsed leaves.
 *
 * <p>The layouts follow s7commplus, which read and wrote them on PLCSIM Advanced and an
 * S7-1500 (CPU 1511 and 1512C-1 PN, FW V2.9); no S7-1200 has been checked. The value ranges are
 * the TIA Portal ones s7commplus uses, not verified on hardware: DATE 1990-01-01 to 2168-12-31,
 * DATE_AND_TIME 1990 to 2089, LDT and DTL 1970-01-01 to 2262-04-11 23:47:16.854775807, STRING up
 * to 254 and WSTRING up to 16382 characters.
 *
 * <p>Java types: BOOL is a {@link Boolean}; the integers, bit strings and system types (HW_*,
 * OB_*, EVENT_*, CONN_*, DB_*, PORT, RTM, PIP, AOM_IDENT, the OPC UA types) a {@link Long}, except
 * LWORD and ULINT, which are a {@link BigInteger}; REAL a {@link Float} and LREAL a {@link Double};
 * CHAR, WCHAR, STRING and WSTRING a {@link String}; DATE a {@link LocalDate}; TIME, LTIME and S5TIME
 * a {@link Duration}; TIME_OF_DAY and LTOD a {@link LocalTime}; DATE_AND_TIME, LDT and DTL a
 * {@link LocalDateTime}. Unlike Python's, these keep the nanoseconds of LTIME, LTOD, LDT and DTL.
 * No PLC date or time type stores a time zone: zoned and offset values are refused.
 */
public final class Values {
    private Values() {}

    private static final LocalDate EPOCH_1990 = LocalDate.of(1990, 1, 1);
    private static final LocalDateTime EPOCH_1970 = LocalDateTime.of(1970, 1, 1, 0, 0);
    private static final long MS_PER_DAY = 86_400_000L;
    private static final long NS_PER_DAY = 86_400_000_000_000L;
    private static final long DATE_MAX_DAYS = ChronoUnit.DAYS.between(EPOCH_1990, LocalDate.of(2168, 12, 31));
    private static final String LDT_RANGE = "1970-01-01 to 2262-04-11 23:47:16.854775807";
    private static final LocalDateTime LDT_MAX = EPOCH_1970.plusNanos(Long.MAX_VALUE);
    private static final int STRING_MAX = 254;
    private static final int WSTRING_MAX = 16382;
    private static final long[] S5_BASES_MS = {10, 100, 1000, 10000};
    private static final BigInteger TWO_64 = BigInteger.ONE.shiftLeft(64);

    /** The members of a DTL, which the catalog lists as leaves of the DTL tag. */
    static final List<String> DTL_MEMBERS =
            List.of("YEAR", "MONTH", "DAY", "WEEKDAY", "HOUR", "MINUTE", "SECOND", "NANOSECOND");

    private static final int REAL = 8;
    private static final int LREAL = 48;
    private static final int LWORD = 51;
    private static final int ULINT = 49;
    private static final int WCHAR = 61;
    private static final int DATE = 9;
    private static final int TIMEOFDAY = 10;
    private static final int TIME = 11;
    private static final int S5TIME = 12;
    private static final int DATEANDTIME = 14;
    private static final int LTIME = 64;
    private static final int LTOD = 65;
    private static final int LDT = 66;

    /** An integer format: its size in bytes and whether it is signed. */
    private record Format(int size, boolean signed) {}

    private static final Map<Integer, Format> FORMATS = new HashMap<>();

    private static void format(int id, int size, boolean signed) {
        FORMATS.put(id, new Format(size, signed));
    }

    static {
        // s7commplus values._FORMATS, without REAL and LREAL.
        format(2, 1, false); // BYTE
        format(4, 2, false); // WORD
        format(6, 4, false); // DWORD
        format(51, 8, false); // LWORD
        format(55, 1, true); // SINT
        format(5, 2, true); // INT
        format(7, 4, true); // DINT
        format(50, 8, true); // LINT
        format(52, 1, false); // USINT
        format(53, 2, false); // UINT
        format(54, 4, false); // UDINT
        format(49, 8, false); // ULINT
        format(128, 4, false); // AOMIDENT
        format(129, 4, false); // EVENT_ANY
        format(130, 4, false); // EVENT_ATT
        format(134, 4, false); // EVENT_HWINT
        for (int id = 144; id <= 156; id++) {
            format(id, 2, false); // HW_ANY .. HW_IEPORT
        }
        for (int id = 160; id <= 164; id++) {
            format(id, 2, true); // OB_ANY, OB_DELAY, OB_TOD, OB_CYCLIC, OB_ATT
        }
        format(168, 2, false); // CONN_ANY
        format(169, 2, false); // CONN_PRG
        format(170, 2, false); // CONN_OUC
        format(171, 4, false); // CONN_R_ID
        format(173, 2, false); // PORT
        format(174, 2, false); // RTM
        format(175, 2, false); // PIP
        format(192, 2, true); // OB_PCYCLE
        format(193, 2, true); // OB_HWINT
        format(195, 2, true); // OB_DIAG
        format(196, 2, true); // OB_TIMEERROR
        format(197, 2, true); // OB_STARTUP
        format(200, 1, false); // OPC_UA_LOCALIZEDTEXTENCODINGMASK
        format(201, 4, false); // OPC_UA_BYTESTRINGACTUALLENGTH
        format(208, 2, false); // DB_ANY
        format(209, 2, false); // DB_WWW
        format(210, 2, false); // DB_DYN
    }

    /** The raw bytes do not hold a valid value of the type; keep them as bytes. */
    private static final class Undecodable extends Exception {
        private static final long serialVersionUID = 1L;

        Undecodable() {
            super(null, null, false, false);
        }
    }

    // --- Decoding ------------------------------------------------------------------------------

    /**
     * The Java value of {@code raw} for a tag of {@code softdatatype} (see the class
     * documentation), or a copy of {@code raw} itself when the bytes have the wrong length or lie
     * outside the type's range, or the type has no conversion.
     */
    public static Object decode(int softdatatype, byte[] raw) {
        try {
            return decodeOrThrow(softdatatype, raw);
        } catch (Undecodable e) {
            return raw.clone();
        }
    }

    private static long unsigned(byte[] raw, int offset, int size) {
        long value = 0;
        for (int i = 0; i < size; i++) {
            value = value << 8 | (raw[offset + i] & 0xffL);
        }
        return value;
    }

    private static void length(byte[] raw, int size) throws Undecodable {
        if (raw.length != size) {
            throw new Undecodable();
        }
    }

    private static int bcd(int b) throws Undecodable {
        int high = (b >> 4) & 0x0f;
        int low = b & 0x0f;
        if (high > 9 || low > 9) {
            throw new Undecodable();
        }
        return high * 10 + low;
    }

    private static String utf16(byte[] raw, int offset, int length) throws Undecodable {
        try {
            return StandardCharsets.UTF_16BE.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw, offset, length))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new Undecodable();
        }
    }

    private static Object decodeOrThrow(int sdt, byte[] raw) throws Undecodable {
        if (sdt == Softdatatype.BOOL || sdt == Softdatatype.BBOOL) {
            length(raw, 1);
            return raw[0] != 0;
        }
        Format format = FORMATS.get(sdt);
        if (format != null) {
            length(raw, format.size());
            long value = unsigned(raw, 0, format.size());
            if (format.size() == 8 && !format.signed()) {
                BigInteger big = BigInteger.valueOf(value);
                return value < 0 ? big.add(TWO_64) : big;
            }
            if (format.signed()) {
                int shift = 64 - 8 * format.size();
                value = value << shift >> shift;
            }
            return value;
        }
        switch (sdt) {
            case REAL -> {
                length(raw, 4);
                return Float.intBitsToFloat((int) unsigned(raw, 0, 4));
            }
            case LREAL -> {
                length(raw, 8);
                return Double.longBitsToDouble(unsigned(raw, 0, 8));
            }
            case Softdatatype.CHAR -> {
                length(raw, 1);
                return String.valueOf((char) (raw[0] & 0xff));
            }
            case WCHAR -> {
                length(raw, 2);
                return utf16(raw, 0, 2);
            }
            case Softdatatype.STRING -> {
                // [max length][current length][characters, padded to max length]
                if (raw.length < 2) {
                    throw new Undecodable();
                }
                int maximum = raw[0] & 0xff;
                int current = raw[1] & 0xff;
                if (maximum > STRING_MAX || current > maximum || 2 + current > raw.length) {
                    throw new Undecodable();
                }
                return new String(raw, 2, current, StandardCharsets.ISO_8859_1);
            }
            case Softdatatype.WSTRING -> {
                if (raw.length < 4) {
                    throw new Undecodable();
                }
                long maximum = unsigned(raw, 0, 2);
                long current = unsigned(raw, 2, 2);
                if (maximum > WSTRING_MAX || current > maximum || 4 + 2 * current > raw.length) {
                    throw new Undecodable();
                }
                return utf16(raw, 4, (int) (2 * current));
            }
            case DATE -> {
                length(raw, 2);
                long days = unsigned(raw, 0, 2);
                if (days > DATE_MAX_DAYS) {
                    throw new Undecodable();
                }
                return EPOCH_1990.plusDays(days);
            }
            case TIME -> {
                length(raw, 4);
                return Duration.ofMillis((int) unsigned(raw, 0, 4));
            }
            case LTIME -> {
                length(raw, 8);
                return Duration.ofNanos(unsigned(raw, 0, 8));
            }
            case TIMEOFDAY -> {
                length(raw, 4);
                long ms = unsigned(raw, 0, 4);
                if (ms >= MS_PER_DAY) {
                    throw new Undecodable();
                }
                return LocalTime.ofNanoOfDay(ms * 1_000_000L);
            }
            case LTOD -> {
                length(raw, 8);
                long ns = unsigned(raw, 0, 8);
                if (ns < 0 || ns >= NS_PER_DAY) {
                    throw new Undecodable();
                }
                return LocalTime.ofNanoOfDay(ns);
            }
            case LDT -> {
                length(raw, 8);
                long ns = unsigned(raw, 0, 8);
                if (ns < 0) {
                    throw new Undecodable();
                }
                return EPOCH_1970.plusNanos(ns);
            }
            case DATEANDTIME -> {
                // BCD: year, month, day, hour, minute, second, two and a half bytes of
                // milliseconds, then the weekday nibble (1 = Sunday).
                length(raw, 8);
                int[] fields = new int[6];
                for (int i = 0; i < 6; i++) {
                    fields[i] = bcd(raw[i] & 0xff);
                }
                int lastDigit = (raw[7] & 0xff) >> 4;
                if (lastDigit > 9) {
                    throw new Undecodable();
                }
                int millis = bcd(raw[6] & 0xff) * 10 + lastDigit;
                int year = fields[0] + (fields[0] >= 90 ? 1900 : 2000);
                try {
                    return LocalDateTime.of(year, fields[1], fields[2], fields[3], fields[4], fields[5], millis * 1_000_000);
                } catch (DateTimeException e) {
                    throw new Undecodable();
                }
            }
            case S5TIME -> {
                length(raw, 2);
                int word = (int) unsigned(raw, 0, 2);
                long base = S5_BASES_MS[(word >> 12) & 0x3];
                long value = bcd((word >> 8) & 0x0f) * 100L + bcd(word & 0xff);
                return Duration.ofMillis(value * base);
            }
            default -> throw new Undecodable();
        }
    }

    // --- Encoding ------------------------------------------------------------------------------

    /**
     * The raw bytes of {@code value} for a tag of {@code softdatatype}, in the layout
     * {@link #decode} takes. Accepts the types {@code decode} returns. BOOL also takes 0 or 1 and
     * the integer types any integral {@link Number} ({@link Byte}, {@link Short}, {@link Integer},
     * {@link Long}, {@link BigInteger}) in range; REAL and LREAL any {@link Number}, including the
     * infinities and NaN; CHAR and WCHAR also a {@link Character}. Time types also take an integral
     * number in their own unit (milliseconds for TIME, TIME_OF_DAY and S5TIME, nanoseconds for
     * LTIME, LTOD and LDT). {@code stringLength} is the declared length of a STRING (1 to 254) or
     * WSTRING (1 to 16382), as the tag catalog gives it; the header and the zero padding are built
     * from it, so it is required for these two types.
     *
     * @throws IllegalArgumentException if {@code value} has the wrong type, is out of range for
     *     the PLC type or carries a time zone, if a STRING or WSTRING length is unknown (0) or out
     *     of range, or if the type cannot be written
     */
    public static byte[] encode(int softdatatype, Object value, int stringLength) {
        String name = Softdatatype.name(softdatatype);
        if (softdatatype == Softdatatype.BOOL || softdatatype == Softdatatype.BBOOL) {
            if (value instanceof Boolean b) {
                return new byte[] {(byte) (b ? 1 : 0)};
            }
            if (!isIntegral(value)) {
                throw new IllegalArgumentException(name + " takes a Boolean, got " + typeName(value));
            }
            BigInteger number = integral(value);
            if (!number.equals(BigInteger.ZERO) && !number.equals(BigInteger.ONE)) {
                throw new IllegalArgumentException(name + " takes a Boolean, 0 or 1, got " + value);
            }
            return new byte[] {number.byteValue()};
        }
        Format format = FORMATS.get(softdatatype);
        if (format != null) {
            if (!isIntegral(value)) {
                throw new IllegalArgumentException(name + " takes an integer, got " + typeName(value));
            }
            return pack(integral(value), format.size(), format.signed(), name);
        }
        switch (softdatatype) {
            case REAL, LREAL -> {
                if (!(value instanceof Number number)) {
                    throw new IllegalArgumentException(name + " takes a floating-point number, got " + typeName(value));
                }
                double d = number.doubleValue();
                if (Double.isInfinite(d) && !(value instanceof Double || value instanceof Float)) {
                    throw new IllegalArgumentException(value + " does not fit a " + name);
                }
                if (softdatatype == LREAL) {
                    return bytes(Double.doubleToRawLongBits(d), 8);
                }
                float f = (float) d;
                if (Float.isInfinite(f) && !Double.isInfinite(d)) {
                    throw new IllegalArgumentException(value + " does not fit a REAL");
                }
                return bytes(Float.floatToRawIntBits(f) & 0xffffffffL, 4);
            }
            case Softdatatype.CHAR, WCHAR -> {
                String text = value instanceof Character c ? String.valueOf(c) : value instanceof String s ? s : null;
                if (text == null || text.codePointCount(0, text.length()) != 1) {
                    throw new IllegalArgumentException(name + " takes a one-character String, got " + describe(value));
                }
                byte[] raw = softdatatype == Softdatatype.CHAR ? latin1(text, name) : utf16(text, name);
                if (raw.length != (softdatatype == Softdatatype.CHAR ? 1 : 2)) {
                    throw new IllegalArgumentException(describe(value) + " cannot be stored in a " + name);
                }
                return raw;
            }
            case Softdatatype.STRING, Softdatatype.WSTRING -> {
                if (!(value instanceof String text)) {
                    throw new IllegalArgumentException(name + " takes a String, got " + typeName(value));
                }
                boolean wide = softdatatype == Softdatatype.WSTRING;
                int limit = wide ? WSTRING_MAX : STRING_MAX;
                if (stringLength == 0) {
                    // A guessed maximum would not match a shorter declaration: PLCSIM Advanced V8
                    // (CPU 1511) refused a STRING[10] written with a maximum length of 254.
                    throw new IllegalArgumentException(
                            "A " + name + " is written with its declared length, which is unknown (string length 0)");
                }
                if (stringLength < 1 || stringLength > limit) {
                    throw new IllegalArgumentException(
                            "A " + name + " is declared with 1 to " + limit + " characters, got " + stringLength);
                }
                byte[] chars = wide ? utf16(text, name) : latin1(text, name);
                int length = wide ? chars.length / 2 : chars.length;
                if (length > stringLength) {
                    throw new IllegalArgumentException(
                            name + "[" + stringLength + "] holds at most " + stringLength + " characters, got " + length);
                }
                // Padded to the declared length: an element of an Array of String is rejected
                // otherwise (PLCSIM Advanced, CPU 1511, FW V2.9).
                int header = wide ? 4 : 2;
                int unit = wide ? 2 : 1;
                ByteBuffer out = ByteBuffer.allocate(header + stringLength * unit);
                if (wide) {
                    out.putShort((short) stringLength).putShort((short) length);
                } else {
                    out.put((byte) stringLength).put((byte) length);
                }
                return out.put(chars).array();
            }
            case DATE -> {
                if (!(value instanceof LocalDate date)) {
                    throw new IllegalArgumentException("DATE takes a LocalDate, got " + typeName(value));
                }
                long days = ChronoUnit.DAYS.between(EPOCH_1990, date);
                if (days < 0 || days > DATE_MAX_DAYS) {
                    throw new IllegalArgumentException("DATE holds 1990-01-01 to 2168-12-31, got " + date);
                }
                return bytes(days, 2);
            }
            case TIME, LTIME, S5TIME -> {
                long amount;
                if (value instanceof Duration duration) {
                    amount = softdatatype == LTIME ? nanos(duration, name) : wholeMillis(duration, name);
                } else if (isIntegral(value)) {
                    amount = toLong(value, name);
                } else {
                    throw new IllegalArgumentException(name + " takes a Duration or an integer, got " + typeName(value));
                }
                if (softdatatype == TIME) {
                    return pack(BigInteger.valueOf(amount), 4, true, name);
                }
                if (softdatatype == LTIME) {
                    return bytes(amount, 8);
                }
                for (int index = 0; index < S5_BASES_MS.length; index++) {
                    long base = S5_BASES_MS[index];
                    if (amount >= 0 && amount % base == 0 && amount / base <= 999) {
                        long count = amount / base;
                        return bytes((long) index << 12 | (count / 100) << 8 | toBcd(count % 100), 2);
                    }
                }
                throw new IllegalArgumentException(
                        "S5TIME cannot hold " + amount + " ms (0 to 9990 s, in steps of its time base)");
            }
            case TIMEOFDAY, LTOD -> {
                boolean nanos = softdatatype == LTOD;
                long amount;
                if (value instanceof LocalTime time) {
                    long ns = time.toNanoOfDay();
                    if (!nanos && ns % 1_000_000L != 0) {
                        throw new IllegalArgumentException("TIME_OF_DAY holds whole milliseconds, got " + time);
                    }
                    amount = nanos ? ns : ns / 1_000_000L;
                } else if (isIntegral(value)) {
                    amount = toLong(value, name);
                } else {
                    rejectZoned(value, name);
                    throw new IllegalArgumentException(name + " takes a LocalTime or an integer, got " + typeName(value));
                }
                if (amount < 0 || amount >= (nanos ? NS_PER_DAY : MS_PER_DAY)) {
                    throw new IllegalArgumentException(name + " must be within one day, got " + amount);
                }
                return bytes(amount, nanos ? 8 : 4);
            }
            case LDT -> {
                long amount;
                if (value instanceof LocalDateTime dateTime) {
                    if (dateTime.isBefore(EPOCH_1970) || dateTime.isAfter(LDT_MAX)) {
                        throw new IllegalArgumentException("LDT holds " + LDT_RANGE + ", got " + dateTime);
                    }
                    amount = ChronoUnit.NANOS.between(EPOCH_1970, dateTime);
                } else if (isIntegral(value)) {
                    amount = toLong(value, name);
                } else {
                    rejectZoned(value, name);
                    throw new IllegalArgumentException("LDT takes a LocalDateTime or an integer, got " + typeName(value));
                }
                if (amount < 0) {
                    throw new IllegalArgumentException("LDT holds " + LDT_RANGE + ", got " + value);
                }
                return bytes(amount, 8);
            }
            case DATEANDTIME -> {
                if (!(value instanceof LocalDateTime dateTime)) {
                    rejectZoned(value, "DATE_AND_TIME");
                    throw new IllegalArgumentException("DATE_AND_TIME takes a LocalDateTime, got " + typeName(value));
                }
                if (dateTime.getYear() < 1990 || dateTime.getYear() > 2089) {
                    throw new IllegalArgumentException("DATE_AND_TIME holds 1990 to 2089, got " + dateTime.getYear());
                }
                if (dateTime.getNano() % 1_000_000 != 0) {
                    throw new IllegalArgumentException("DATE_AND_TIME holds whole milliseconds, got " + dateTime);
                }
                int millis = dateTime.getNano() / 1_000_000;
                int weekday = dateTime.getDayOfWeek().getValue() % 7 + 1; // 1 = Sunday
                int[] fields = {
                    dateTime.getYear() % 100, dateTime.getMonthValue(), dateTime.getDayOfMonth(), dateTime.getHour(),
                    dateTime.getMinute(), dateTime.getSecond(), millis / 10
                };
                byte[] out = new byte[8];
                for (int i = 0; i < fields.length; i++) {
                    out[i] = (byte) toBcd(fields[i]);
                }
                out[7] = (byte) ((millis % 10) << 4 | weekday);
                return out;
            }
            default -> throw new IllegalArgumentException("Writing " + name + " values is not supported");
        }
    }

    private static boolean isIntegral(Object value) {
        return value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long
                || value instanceof BigInteger;
    }

    private static BigInteger integral(Object value) {
        return value instanceof BigInteger big ? big : BigInteger.valueOf(((Number) value).longValue());
    }

    private static long toLong(Object value, String name) {
        BigInteger big = integral(value);
        if (big.bitLength() > 63) {
            throw new IllegalArgumentException(value + " does not fit a " + name);
        }
        return big.longValue();
    }

    private static byte[] pack(BigInteger value, int size, boolean signed, String name) {
        BigInteger min = signed ? BigInteger.ONE.shiftLeft(8 * size - 1).negate() : BigInteger.ZERO;
        BigInteger max = signed ? BigInteger.ONE.shiftLeft(8 * size - 1).subtract(BigInteger.ONE)
                : BigInteger.ONE.shiftLeft(8 * size).subtract(BigInteger.ONE);
        if (value.compareTo(min) < 0 || value.compareTo(max) > 0) {
            throw new IllegalArgumentException(value + " does not fit a " + name);
        }
        return bytes(value.longValue(), size);
    }

    private static byte[] bytes(long value, int size) {
        byte[] out = new byte[size];
        for (int i = size - 1; i >= 0; i--) {
            out[i] = (byte) value;
            value >>>= 8;
        }
        return out;
    }

    private static long toBcd(long value) {
        return (value / 10) << 4 | value % 10;
    }

    private static long wholeMillis(Duration duration, String name) {
        if (duration.getNano() % 1_000_000 != 0) {
            throw new IllegalArgumentException(name + " holds whole milliseconds, got " + duration);
        }
        try {
            return duration.toMillis();
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException(duration + " does not fit a " + name, e);
        }
    }

    private static long nanos(Duration duration, String name) {
        try {
            return duration.toNanos();
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException(duration + " does not fit a " + name, e);
        }
    }

    private static void rejectZoned(Object value, String name) {
        if (value instanceof Temporal temporal && temporal.isSupported(java.time.temporal.ChronoField.OFFSET_SECONDS)
                || value instanceof ZoneOffset || value instanceof java.time.Instant) {
            throw new IllegalArgumentException(name + " stores no time zone; convert " + value + " to a local value first");
        }
    }

    private static byte[] latin1(String text, String name) {
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) > 0xff) {
                throw new IllegalArgumentException(describe(text) + " cannot be stored in a " + name);
            }
        }
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] utf16(String text, String name) {
        try {
            ByteBuffer buffer = StandardCharsets.UTF_16BE.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(text));
            byte[] out = new byte[buffer.remaining()];
            buffer.get(out);
            return out;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException(describe(text) + " cannot be stored in a " + name, e);
        }
    }

    private static String typeName(Object value) {
        return value == null ? "null" : value.getClass().getSimpleName();
    }

    private static String describe(Object value) {
        return value instanceof String s ? "\"" + s + "\"" : String.valueOf(value);
    }

    // --- Structs and arrays from catalog leaves ------------------------------------------------

    private static final Pattern TOKEN = Pattern.compile("\\.([^.\\[\\]]+)|\\[(-?\\d+(?:,-?\\d+)*)\\]");

    /**
     * The part of {@code name} after {@code prefix}, split into member names ({@link String}) and
     * array indices ({@code List<Integer>}, one per dimension): {@code "DB.s.arr[1].x"} below
     * {@code "DB.s"} is {@code ["arr", [1], "x"]}.
     */
    static List<Object> memberPath(String prefix, String name) {
        String rest = name.substring(prefix.length());
        List<Object> path = new ArrayList<>();
        Matcher matcher = TOKEN.matcher(rest);
        int position = 0;
        while (position < rest.length()) {
            matcher.region(position, rest.length());
            if (!matcher.lookingAt()) {
                throw new IllegalArgumentException("Cannot split " + name + " below " + prefix);
            }
            if (matcher.group(1) != null) {
                path.add(matcher.group(1));
            } else {
                List<Integer> indices = new ArrayList<>();
                for (String index : matcher.group(2).split(",")) {
                    indices.add(Integer.parseInt(index));
                }
                path.add(List.copyOf(indices));
            }
            position = matcher.end();
        }
        return List.copyOf(path);
    }

    /** Whether the catalog name {@code name} lies inside the struct or array {@code prefix}. */
    public static boolean isMember(String prefix, String name) {
        return name.length() > prefix.length() && name.startsWith(prefix)
                && (name.charAt(prefix.length()) == '.' || name.charAt(prefix.length()) == '[');
    }

    /**
     * The struct ({@code Map<String, Object>} in member order) or array ({@code List<Object>} in
     * index order, nested per dimension; element 0 is the declared lower bound) at {@code prefix},
     * built from its decoded leaves. A struct whose members are exactly a DTL's becomes a
     * {@link LocalDateTime}; one with an invalid date stays a map.
     *
     * @throws IllegalArgumentException if a leaf is not inside {@code prefix} or two leaves clash
     */
    public static Object assemble(String prefix, List<Map.Entry<String, Object>> leaves) {
        Map<Object, Object> root = new LinkedHashMap<>();
        for (Map.Entry<String, Object> leaf : leaves) {
            String name = leaf.getKey();
            List<Object> path = memberPath(prefix, name);
            if (path.isEmpty()) {
                throw new IllegalArgumentException(name + " is not inside " + prefix);
            }
            Map<Object, Object> node = root;
            for (Object step : path.subList(0, path.size() - 1)) {
                Object child = node.computeIfAbsent(step, key -> new LinkedHashMap<>());
                if (!(child instanceof Map<?, ?>)) {
                    throw new IllegalArgumentException(name + " nests below the leaf " + step);
                }
                @SuppressWarnings("unchecked")
                Map<Object, Object> next = (Map<Object, Object>) child;
                node = next;
            }
            Object last = path.get(path.size() - 1);
            if (node.containsKey(last)) {
                throw new IllegalArgumentException(name + " names a leaf twice or below another leaf");
            }
            node.put(last, leaf.getValue());
        }
        return finish(root);
    }

    private static Object finish(Object node) {
        if (!(node instanceof Map<?, ?> map)) {
            return node;
        }
        if (!map.isEmpty() && map.keySet().stream().allMatch(key -> key instanceof List<?>)) {
            Map<List<Integer>, Object> elements = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                @SuppressWarnings("unchecked")
                List<Integer> index = (List<Integer>) entry.getKey();
                elements.put(index, finish(entry.getValue()));
            }
            return nestIndices(elements);
        }
        Map<String, Object> members = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            members.put(String.valueOf(entry.getKey()), finish(entry.getValue()));
        }
        if (members.keySet().equals(Set.copyOf(DTL_MEMBERS))) {
            LocalDateTime dateTime = dtl(members);
            if (dateTime != null) {
                return dateTime;
            }
        }
        return members;
    }

    private static LocalDateTime dtl(Map<String, Object> members) {
        int[] fields = new int[DTL_MEMBERS.size()];
        for (int i = 0; i < fields.length; i++) {
            Object value = members.get(DTL_MEMBERS.get(i));
            if (!(value instanceof Long number) || number < Integer.MIN_VALUE || number > Integer.MAX_VALUE) {
                return null;
            }
            fields[i] = number.intValue();
        }
        if (fields[0] < 1 || fields[0] > 9999) {
            return null;
        }
        try {
            return LocalDateTime.of(fields[0], fields[1], fields[2], fields[4], fields[5], fields[6], fields[7]);
        } catch (DateTimeException e) {
            return null;
        }
    }

    /** {@code {(i, j, ...): value}} as nested lists ordered by index. */
    private static List<Object> nestIndices(Map<List<Integer>, Object> elements) {
        Comparator first = new Comparator();
        if (elements.keySet().stream().allMatch(index -> index.size() == 1)) {
            TreeMap<List<Integer>, Object> sorted = new TreeMap<>(first);
            sorted.putAll(elements);
            return new ArrayList<>(sorted.values());
        }
        TreeMap<Integer, Map<List<Integer>, Object>> groups = new TreeMap<>();
        for (Map.Entry<List<Integer>, Object> entry : elements.entrySet()) {
            List<Integer> index = entry.getKey();
            groups.computeIfAbsent(index.get(0), key -> new LinkedHashMap<>())
                    .put(index.subList(1, index.size()), entry.getValue());
        }
        List<Object> out = new ArrayList<>();
        for (Map<List<Integer>, Object> group : groups.values()) {
            out.add(nestIndices(group));
        }
        return out;
    }

    /** Orders index tuples lexicographically. */
    private static final class Comparator implements java.util.Comparator<List<Integer>> {
        @Override
        public int compare(List<Integer> a, List<Integer> b) {
            for (int i = 0; i < Math.min(a.size(), b.size()); i++) {
                int c = Integer.compare(a.get(i), b.get(i));
                if (c != 0) {
                    return c;
                }
            }
            return Integer.compare(a.size(), b.size());
        }
    }

    private static Map<String, Object> dtlMembers(LocalDateTime value) {
        if (value.isBefore(EPOCH_1970) || value.isAfter(LDT_MAX)) {
            throw new IllegalArgumentException("DTL holds " + LDT_RANGE + ", got " + value);
        }
        Map<String, Object> members = new LinkedHashMap<>();
        members.put("YEAR", (long) value.getYear());
        members.put("MONTH", (long) value.getMonthValue());
        members.put("DAY", (long) value.getDayOfMonth());
        members.put("WEEKDAY", (long) (value.getDayOfWeek().getValue() % 7 + 1)); // 1 = Sunday
        members.put("HOUR", (long) value.getHour());
        members.put("MINUTE", (long) value.getMinute());
        members.put("SECOND", (long) value.getSecond());
        members.put("NANOSECOND", (long) value.getNano());
        return members;
    }

    /**
     * {@code value} for the struct or array at {@code prefix} mapped onto its leaf names: the
     * inverse of {@link #assemble}. A {@link Map} may give only some members (the others are not
     * written) but no unknown ones; a {@link List} must give every element of its array (nested
     * lists for a multi-dimensional one), and a map keyed by index ({@link Integer} for one
     * dimension, {@code List<Integer>} for any) may give some. A {@link LocalDateTime} is accepted
     * for a DTL, and only for a DTL.
     *
     * @throws IllegalArgumentException if a struct is not given as a map (or a DTL as a
     *     LocalDateTime), an array not as a list, a map names an unknown member, a list has the
     *     wrong length, or a DTL's value is out of range
     */
    public static Map<String, Object> split(String prefix, Object value, Collection<String> leafNames) {
        Map<String, List<Object>> paths = new LinkedHashMap<>();
        Map<List<Object>, List<Object>> children = new HashMap<>();
        for (String name : leafNames) {
            List<Object> path = memberPath(prefix, name);
            paths.put(name, path);
            for (int depth = 0; depth < path.size(); depth++) {
                List<Object> known = children.computeIfAbsent(path.subList(0, depth), key -> new ArrayList<>());
                if (!known.contains(path.get(depth))) {
                    known.add(path.get(depth));
                }
            }
        }
        Set<List<Object>> checked = new HashSet<>();
        Map<String, Object> result = new LinkedHashMap<>();
        leaves:
        for (Map.Entry<String, List<Object>> entry : paths.entrySet()) {
            List<Object> path = entry.getValue();
            Object node = value;
            for (int depth = 0; depth < path.size(); depth++) {
                List<Object> here = path.subList(0, depth);
                Object step = path.get(depth);
                if (node instanceof LocalDateTime dateTime
                        && Set.copyOf(children.get(here)).equals(Set.copyOf(DTL_MEMBERS))) {
                    node = dtlMembers(dateTime);
                }
                if (node instanceof Map<?, ?> map) {
                    if (checked.add(here)) {
                        checkKeys(prefix, here, map, children.get(here));
                    }
                    Object key = key(map, step);
                    if (key == null) {
                        continue leaves; // not given: this leaf is left unwritten
                    }
                    node = map.get(key);
                } else if (step instanceof List<?> index) {
                    if (!(node instanceof List<?> list)) {
                        throw new IllegalArgumentException(
                                prefix + render(here) + " is an array; give a List, got " + typeName(node));
                    }
                    @SuppressWarnings("unchecked")
                    List<Integer> indices = (List<Integer>) index;
                    node = element(list, indices, children.get(here), prefix + render(here));
                } else {
                    throw new IllegalArgumentException(prefix + render(here) + " is a struct; give a Map, got " + typeName(node));
                }
            }
            result.put(entry.getKey(), node);
        }
        return result;
    }

    private static Object key(Map<?, ?> node, Object step) {
        if (node.containsKey(step)) {
            return step;
        }
        if (step instanceof List<?> index && index.size() == 1 && node.containsKey(index.get(0))) {
            return index.get(0); // a one-dimensional index given as a plain Integer
        }
        return null;
    }

    private static void checkKeys(String prefix, List<Object> here, Map<?, ?> node, List<Object> allowed) {
        for (Object key : node.keySet()) {
            if (!allowed.contains(key) && !(key instanceof Integer index && allowed.contains(List.of(index)))) {
                throw new IllegalArgumentException(prefix + render(here) + " has no member or element " + key);
            }
        }
    }

    /** Element {@code step} of an array given as a list (nested lists per dimension). */
    private static Object element(List<?> node, List<Integer> step, List<Object> indices, String where) {
        Object current = node;
        for (int dimension = 0; dimension < step.size(); dimension++) {
            TreeSet<Integer> values = new TreeSet<>();
            for (Object full : indices) {
                if (full instanceof List<?> index && index.size() > dimension
                        && index.subList(0, dimension).equals(step.subList(0, dimension))) {
                    values.add((Integer) index.get(dimension));
                }
            }
            if (!(current instanceof List<?> list)) {
                throw new IllegalArgumentException(
                        where + " dimension " + (dimension + 1) + " must be a List, got " + typeName(current));
            }
            if (list.size() != values.size()) {
                throw new IllegalArgumentException(
                        where + " dimension " + (dimension + 1) + " has " + values.size() + " elements, got " + list.size());
            }
            current = list.get(values.headSet(step.get(dimension)).size());
        }
        return current;
    }

    private static String render(List<Object> path) {
        StringBuilder out = new StringBuilder();
        for (Object step : path) {
            if (step instanceof List<?> index) {
                out.append('[');
                for (int i = 0; i < index.size(); i++) {
                    out.append(i == 0 ? "" : ",").append(index.get(i));
                }
                out.append(']');
            } else {
                out.append('.').append(step);
            }
        }
        return out.toString();
    }
}
