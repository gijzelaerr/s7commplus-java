package io.github.gijzelaerr.s7commplus;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Password legitimation: the replies a client reads (challenge, protection level) and the
 * exchange a PLC's firmware expects, as s7commplus-lean {@code Legitimation.lean} and
 * {@code TlsLegitimation.lean} define them (ported there from s7commplus {@code legitimation.py},
 * {@code _session_core.py} and {@code _handshake.py}).
 */
public final class Legitimation {
    private Legitimation() {}

    /** The legitimation exchange a firmware expects. */
    public enum Mode {
        /** SHA-1(password) XOR challenge, to address 304. */
        LEGACY,
        /** An AES-256-CBC encrypted struct under the TLS OMS secret, to address 1846. */
        NEW;

        public String wireName() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    interface HeaderTest {
        boolean accepts(int flags, int datatype);
    }

    /**
     * Where a value starts after a return value: right there when a flags and datatype byte
     * that {@code header} accepts are there, else after a zero marker.
     */
    private static void valueStart(HeaderTest header, ByteReader in) {
        int start = in.offset();
        if (in.remaining() < 2) {
            return;
        }
        int flags = in.data()[start] & 0xff;
        int datatype = in.data()[start + 1] & 0xff;
        if (!header.accepts(flags, datatype) && flags == 0) {
            in.seek(start + 1);
        }
    }

    private static void checkReturnValue(ByteReader in, String what) throws DecodeException {
        long returnValue = in.vlqU64();
        if (returnValue != 0) {
            throw new DecodeException(DecodeException.Reason.REMOTE_FAILURE,
                    what + " failed with return value 0x" + Long.toHexString(returnValue).toUpperCase(Locale.ROOT));
        }
    }

    /**
     * The challenge in a GetVarSubstreamed reply: the return value, an optional zero marker, then
     * a BLOB or a USINT array.
     */
    public static byte[] decodeChallenge(byte[] payload) throws DecodeException {
        ByteReader in = new ByteReader(payload);
        checkReturnValue(in, "GetVarSubstreamed");
        valueStart((flags, datatype) -> datatype == 0x14 || (datatype == 0x02 && (flags & 0x10) != 0), in);
        int flags = in.u8();
        int datatype = in.u8();
        if (datatype == 0x14) {
            in.vlqU32();
        } else if (!(datatype == 0x02 && (flags & 0x10) != 0)) {
            throw DecodeException.invalid("unexpected challenge value flags " + flags + " type " + datatype);
        }
        long length = in.vlqU32();
        return in.bytes(length);
    }

    /**
     * The effective protection level in a GetVarSubstreamed reply: the return value, an optional
     * zero marker, then a scalar UDInt. 0 no protection, 1 full access, 2 read access, 3 HMI
     * access, 4 no access.
     */
    public static long decodeProtectionLevel(byte[] payload) throws DecodeException {
        ByteReader in = new ByteReader(payload);
        checkReturnValue(in, "GetVarSubstreamed for the protection level");
        valueStart((flags, datatype) -> datatype == 0x04 && (flags & 0x10) == 0, in);
        int flags = in.u8();
        int datatype = in.u8();
        if (datatype != 0x04 || (flags & 0x10) != 0) {
            throw DecodeException.invalid("expected a scalar UDInt, got flags " + flags + " type " + datatype);
        }
        return in.vlqU32();
    }

    static String strictUtf8(byte[] data) {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /**
     * The device string of a ServerSessionVersion, such as {@code 1;6ES7 512-1CK01-0AB0;V2.9}: the
     * first place where element 319 is followed by a valid UTF-8 WString, or null.
     */
    public static String sessionVersionString(byte[] raw) {
        for (int index = 0; index + 2 <= raw.length; index++) {
            if ((raw[index] & 0xff) != 0x82 || (raw[index + 1] & 0xff) != 0x3f) {
                continue;
            }
            try {
                ByteReader in = new ByteReader(raw, index + 2, raw.length);
                in.u8();
                if (in.u8() != DataType.WSTRING) {
                    continue;
                }
                long length = in.vlqU32();
                String text = strictUtf8(in.bytes(length));
                if (text != null) {
                    return text;
                }
            } catch (DecodeException e) {
                // not here
            }
        }
        return null;
    }

    /**
     * (SystemOMS, ProjectOMS) of a ServerSessionVersion struct: elements 315 and 316, read by
     * walking the struct at its element boundaries. Null when it has no readable SystemOMS (a
     * bare UDInt ServerSessionVersion); the second entry is null when element 316 is absent,
     * which is not the same as an explicit 0 (no project loaded).
     */
    public static long[] sessionOmsVersion(byte[] raw) {
        Map<Long, Long> elements = new HashMap<>();
        if (raw == null || raw.length < 2 || (raw[1] & 0xff) != DataType.STRUCT) {
            return null;
        }
        int offset = 6; // flags, datatype, 4-byte struct id
        try {
            while (offset < raw.length) {
                Vlq.Decoded key = Vlq.decodeUInt32(raw, offset);
                offset += key.consumed();
                if (key.value() == 0 || offset + 2 > raw.length) {
                    break;
                }
                int flags = raw[offset] & 0xff;
                int datatype = raw[offset + 1] & 0xff;
                int valueStart = offset + 2;
                if ((flags & 0x10) != 0) {
                    break;
                }
                Vlq.Decoded first = Vlq.decodeUInt32(raw, valueStart);
                if (datatype == DataType.UDINT) {
                    elements.put(key.value(), first.value());
                    offset = valueStart + first.consumed();
                } else if (datatype == DataType.WSTRING || datatype == DataType.BLOB || datatype == DataType.S7STRING) {
                    long end = valueStart + first.consumed() + first.value();
                    if (end > raw.length) {
                        break;
                    }
                    offset = (int) end;
                } else {
                    break;
                }
            }
        } catch (DecodeException | RuntimeException e) {
            // keep what decoded before the damage
        }
        Long system = elements.get(315L);
        if (system == null) {
            return null;
        }
        Long project = elements.get(316L);
        return project == null ? new long[] {system} : new long[] {system, project};
    }

    private static boolean isAsciiSpace(int c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0b || c == 0x0c || (c >= 0x1c && c <= 0x1f);
    }

    private static boolean isAsciiDigit(int c) {
        return c >= '0' && c <= '9';
    }

    /** The series digit of the last model number in an order number, or -1. */
    static int modelSeries(int[] field) {
        int found = -1;
        for (int i = 0; i < field.length; i++) {
            if (field[i] != '1' && field[i] != '7') {
                continue;
            }
            int j = i + 1;
            while (j < field.length && isAsciiSpace(field[j])) {
                j++;
            }
            if (j + 2 < field.length && isAsciiDigit(field[j]) && isAsciiDigit(field[j + 1]) && isAsciiDigit(field[j + 2])) {
                found = field[j];
            }
        }
        return found;
    }

    /** The index past the upper-case ASCII prefix at {@code at}, matched in any case, or -1. */
    private static int skipPrefix(int[] field, int at, String prefix) {
        if (at + prefix.length() > field.length) {
            return -1;
        }
        for (int i = 0; i < prefix.length(); i++) {
            int c = field[at + i];
            if (c >= 'a' && c <= 'z') {
                c -= 32;
            }
            if (c != prefix.charAt(i)) {
                return -1;
            }
        }
        return at + prefix.length();
    }

    private static int skipSpaces(int[] field, int at) {
        while (at < field.length && isAsciiSpace(field[at])) {
            at++;
        }
        return at;
    }

    /**
     * The series digit of an order number as s7commplus {@code _parse_paom_string} picks it: 5 for a SINUMERIK ONE
     * (6FC5 5xx, 6FC5 317), the 2 or 5 after 6AG2 for a SIPLUS RAIL number, else {@link #modelSeries}; or -1.
     */
    static int orderNumberSeries(int[] field) {
        int at = skipPrefix(field, 0, "6FC5");
        if (at >= 0) {
            at = skipSpaces(field, at);
            if (at + 2 < field.length
                    && ((field[at] == '5' && isAsciiDigit(field[at + 1]) && isAsciiDigit(field[at + 2]))
                            || (field[at] == '3' && field[at + 1] == '1' && field[at + 2] == '7'))) {
                return '5';
            }
        }
        at = skipPrefix(field, skipSpaces(field, 0), "6AG2");
        if (at >= 0) {
            at = skipSpaces(field, at);
            if (at + 2 < field.length && (field[at] == '2' || field[at] == '5') && isAsciiDigit(field[at + 1])
                    && isAsciiDigit(field[at + 2])) {
                return field[at];
            }
        }
        return modelSeries(field);
    }

    private static boolean isAsciiLetter(int c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    /**
     * Whether an order number is an S7-1200 G2's, as s7commplus {@code _S7_1200_G2_ORDER_NUMBER} matches it: an
     * S7-1200 number (21x) whose second group has a 5 in its fourth place (6ES7 214-1AH50-0XB0, 6ES7 216-1AL51-0XB0,
     * 6AG1 214-1AF50-2XB0).
     */
    static boolean isS71200G2(int[] field) {
        int at = skipSpaces(field, 0);
        if (at >= field.length || field[at] != '6') {
            return false;
        }
        int next = skipPrefix(field, at + 1, "ES7");
        if (next < 0) {
            next = skipPrefix(field, at + 1, "AG");
            if (next < 0 || next >= field.length || !isAsciiDigit(field[next])) {
                return false;
            }
            next++;
        }
        int p = skipSpaces(field, next);
        return p + 10 <= field.length && field[p] == '2' && field[p + 1] == '1' && isAsciiDigit(field[p + 2])
                && field[p + 3] == '-' && isAsciiDigit(field[p + 4]) && isAsciiLetter(field[p + 5])
                && isAsciiLetter(field[p + 6]) && field[p + 7] == '5' && isAsciiDigit(field[p + 8])
                && field[p + 9] == '-';
    }

    /** {@code major * 100 + minor} of a field that is exactly V or S, 1-2 digits, a dot and 1-4 digits; or -1. */
    static int firmwareNumber(int[] field) {
        if (field.length == 0 || "VvSs".indexOf(field[0]) < 0) {
            return -1;
        }
        int i = 1;
        int major = 0;
        while (i < field.length && isAsciiDigit(field[i])) {
            major = major * 10 + (field[i] - '0');
            i++;
        }
        int majorDigits = i - 1;
        if (i >= field.length || field[i] != '.') {
            return -1;
        }
        i++;
        int minorDigits = field.length - i;
        int minor = 0;
        for (; i < field.length; i++) {
            if (!isAsciiDigit(field[i])) {
                return -1;
            }
            minor = minor * 10 + (field[i] - '0');
        }
        if (majorDigits < 1 || majorDigits > 2 || minorDigits < 1 || minorDigits > 4) {
            return -1;
        }
        return major * 100 + minor;
    }

    /** The exchange the firmware of a device string expects, or null when it does not support legitimation. */
    public static Mode decideMode(String text) {
        if (text == null || text.indexOf('\n') >= 0) {
            return null;
        }
        String[] fields = text.split(";", -1);
        if (fields.length < 3) {
            return null;
        }
        int[] model = fields[1].codePoints().toArray();
        int series = orderNumberSeries(model);
        int firmware = firmwareNumber(fields[fields.length - 1].codePoints().toArray());
        if (series < 0 || firmware < 0) {
            return null;
        }
        if (series == '5') {
            return firmware < 209 ? null : firmware < 301 ? Mode.LEGACY : Mode.NEW;
        } else if (series == '2' && isS71200G2(model)) {
            return Mode.NEW;
        } else if (series == '2') {
            return firmware < 403 ? null : firmware < 407 ? Mode.LEGACY : Mode.NEW;
        } else if (series == '6') {
            return firmware < 2109 ? null : Mode.LEGACY;
        }
        return null;
    }

    /** The legacy response: SHA-1(password) XORed with the 20-byte challenge. */
    public static byte[] legacyResponse(String password, byte[] challenge) {
        byte[] hash = Crypto.sha1(password.getBytes(StandardCharsets.UTF_8));
        byte[] response = new byte[20];
        for (int i = 0; i < 20; i++) {
            response[i] = (byte) (hash[i] ^ challenge[i]);
        }
        return response;
    }

    private static byte[] blobValue(byte[] data) {
        return new ByteWriter().u8(0).u8(DataType.BLOB).vlqU32(0).vlqU32(data.length).bytes(data).toByteArray();
    }

    /**
     * The plaintext of the new exchange: a struct with the legitimation type, the user name and
     * the password, each a BLOB. Without a user name the type is 1 and the password travels as its
     * SHA-1 hash; with one the type is 2 and it travels as UTF-8.
     */
    static byte[] newPayload(String password, String username) {
        boolean user = !username.isEmpty();
        byte[] secret = user ? password.getBytes(StandardCharsets.UTF_8) : Crypto.sha1(password.getBytes(StandardCharsets.UTF_8));
        return new ByteWriter().u8(0).u8(DataType.STRUCT).u32(40400)
                .vlqU32(40401).u8(0).u8(DataType.UDINT).vlqU32(user ? 2 : 1)
                .vlqU32(40402).bytes(blobValue(username.getBytes(StandardCharsets.UTF_8)))
                .vlqU32(40403).bytes(blobValue(secret)).u8(0).toByteArray();
    }

    /**
     * The new response: the payload under AES-256-CBC with key SHA-256(OMS secret) and the first 16
     * challenge bytes as the IV.
     */
    public static byte[] newResponse(String password, String username, byte[] challenge, byte[] omsSecret) {
        return Crypto.aesCbcEncrypt(Crypto.sha256(omsSecret), java.util.Arrays.copyOf(challenge, 16),
                newPayload(password, username));
    }

    /** The SetVariable value of a response: a USINT array (legacy, address 304) or a BLOB (new, address 1846). */
    static byte[] responseValue(Mode mode, byte[] response) {
        if (mode == Mode.LEGACY) {
            return new ByteWriter().u8(0x10).u8(DataType.USINT).vlqU32(response.length).bytes(response).toByteArray();
        }
        return new ByteWriter().u8(0).u8(DataType.BLOB).u8(0).vlqU32(response.length).bytes(response).toByteArray();
    }

    /** Whether a return value names refused credentials. */
    static boolean credentialsRefused(long value) {
        ReturnValue decoded = ReturnValue.of(value);
        return decoded.code() == ReturnValue.SERVICE_SESSION_DELEGITIMATED
                || decoded.code() == ReturnValue.SERVICE_SESSION_DELEGITIMATED_LEGACY
                || (decoded.source() == 24 && decoded.generic() == 3);
    }
}
