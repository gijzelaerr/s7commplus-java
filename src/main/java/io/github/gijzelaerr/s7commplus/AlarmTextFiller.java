package io.github.gijzelaerr.s7commplus;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.MathContext;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fills the tokens of one alarm text (s7commplus {@code alarm._interpolate_associated_values}).
 * An alarm of a Program_Alarm has one typed value per number, as in {@code @1%d@}. A system
 * diagnostics alarm has one block of bytes instead: untyped BLOBs, of which the second holds them,
 * and {@code @3W%d@} is its third word. A token may also name a text list, whose text may hold
 * tokens itself: {@code @1%t#280K@} uses list 280, {@code @1W%t#7W@} the list whose number is in
 * word 7 and {@code @1%t#Name@} a named one.
 */
final class AlarmTextFiller {
    private static final Pattern TOKEN = Pattern.compile("@(\\d{1,9})([BCDIORTWXY]?)(%[^@]+)@");
    private static final Pattern LIST_CONVERSION = Pattern.compile("%\\d*t#(.+)", Pattern.DOTALL);
    private static final Pattern LIST_NUMBER = Pattern.compile("(\\d{1,9})([BCDIWXYK]?)");
    private static final Pattern HEX_OR_BINARY = Pattern.compile("%(\\d{0,3})([xXb])");
    private static final Pattern ANY_CONVERSION = Pattern.compile("%[-+ #0]*\\d*(?:\\.\\d*)?[hlL]?([a-zA-Z])");
    /** A width or precision of four digits or more: no alarm text has one, and it would make a text of that size. */
    private static final Pattern HUGE_CONVERSION = Pattern.compile("%[^%a-zA-Z]*\\d{4}");
    private static final Pattern PERCENT = Pattern.compile("%([-+ #0]*)(\\d*)(\\.(\\d*))?[hlL]?([diouxXeEfFgGcrsa])(.*)",
            Pattern.DOTALL);
    /** How deep texts of text lists may use other text lists, and how many texts one alarm text may look up. */
    private static final int MAX_DEPTH = 8;
    private static final int MAX_LOOKUPS = 1000;

    private final List<Alarms.Blob> values;
    /** The bytes of a system diagnostics alarm, or null. */
    private final byte[] packed;
    private final TextLists lists;
    private final long languageId;
    private int lookups;

    private AlarmTextFiller(List<Alarms.Blob> values, TextLists lists, long languageId) {
        this.values = values;
        this.lists = lists;
        this.languageId = languageId;
        packed = values.size() > 1 && values.stream().allMatch(value -> value.rootId() == 0) ? values.get(1).value() : null;
    }

    /** The text with its tokens filled in; one that cannot be stays as it is. Without lists those of text lists do. */
    static String fill(String text, List<Alarms.Blob> values, TextLists lists, long languageId) {
        return new AlarmTextFiller(values, lists, languageId).fill(text, 0);
    }

    private String fill(String text, int depth) {
        return TOKEN.matcher(text).replaceAll((MatchResult token) -> {
            int index = Integer.parseInt(token.group(1));
            String element = token.group(2);
            Matcher list = LIST_CONVERSION.matcher(token.group(3));
            String filled;
            if (list.matches()) {
                filled = listed(index, element, list.group(1), depth);
            } else {
                Object value = value(index, element);
                filled = value == null ? null : show(value, index, element, token.group(3));
            }
            return Matcher.quoteReplacement(filled == null ? token.group() : filled);
        });
    }

    /** The size of an element type a token can name, as in {@code @5W%d@}; 0 for none. */
    private static int elementSize(String element) {
        return switch (element) {
            case "B", "C", "Y" -> 1;
            case "W", "I" -> 2;
            case "D", "X", "R" -> 4;
            case "O" -> 8;
            default -> 0;
        };
    }

    /**
     * Value {@code index}: bytes for an integer's element or an element of the packed values, else
     * what {@link Alarms#associatedValue} returns; null without one.
     */
    private Object value(int index, String element) {
        int size = elementSize(element);
        if (packed != null) {
            return size == 0 || index < 1 || (long) index * size > packed.length ? null
                    : java.util.Arrays.copyOfRange(packed, (index - 1) * size, index * size);
        }
        Object value = index < values.size() ? Alarms.associatedValue(values.get(index)) : null;
        BigInteger number = integer(value);
        if (size == 0 || number == null) {
            return value;
        }
        byte[] bytes = new ByteWriter().u64(number.longValue()).toByteArray();
        return java.util.Arrays.copyOfRange(bytes, 8 - size, 8);
    }

    private static BigInteger integer(Object value) {
        if (value instanceof Boolean b) {
            return b ? BigInteger.ONE : BigInteger.ZERO;
        }
        return value instanceof Long number ? BigInteger.valueOf(number) : value instanceof BigInteger big ? big : null;
    }

    /** A value as the unsigned number of its bytes; null for one that is no integer. */
    private BigInteger unsigned(Object value, int index) {
        if (value instanceof byte[] bytes) {
            return new BigInteger(1, bytes);
        }
        BigInteger number = integer(value);
        return number == null || number.signum() >= 0 ? number
                : number.add(BigInteger.ONE.shiftLeft(8 * values.get(index).value().length));
    }

    private String listed(int index, String element, String name, int depth) {
        BigInteger value = unsigned(value(index, element), index);
        if (lists == null || value == null || depth >= MAX_DEPTH || lookups >= MAX_LOOKUPS) {
            return null;
        }
        lookups++;
        long key = value.bitLength() > 62 ? -1 : value.longValue();
        String text;
        Matcher number = LIST_NUMBER.matcher(name);
        if (number.matches()) {
            long list = Long.parseLong(number.group(1));
            String from = number.group(2);
            if (!from.isEmpty() && !from.equals("K")) {
                BigInteger named = unsigned(value((int) list, from), (int) list);
                if (named == null) {
                    return null;
                }
                list = named.bitLength() > 62 ? -1 : named.longValue();
            }
            text = lists.find(list, key, languageId);
        } else {
            text = lists.find(name, key, languageId);
        }
        return text == null ? null : fill(text, depth + 1);
    }

    /** A value as the conversion of a token shows it, or null. */
    private String show(Object value, int index, String element, String conversion) {
        Matcher kind = ANY_CONVERSION.matcher(conversion);
        if (!kind.find() || HUGE_CONVERSION.matcher(conversion).find()) {
            return null;
        }
        char type = kind.group(1).charAt(0);
        Object shown = value;
        BigInteger number = unsigned(value, index);
        if (number != null && "xXbuo".indexOf(type) >= 0) {
            // Padded with zeros: system diagnostics texts show a MAC address as @35Y%2X@-@36Y%2X@.
            Matcher m = HEX_OR_BINARY.matcher(conversion);
            if (m.matches()) {
                String digits = number.toString(type == 'b' ? 2 : 16);
                int width = m.group(1).isEmpty() ? 0 : Integer.parseInt(m.group(1));
                return "0".repeat(Math.max(0, width - digits.length()))
                        + (type == 'X' ? digits.toUpperCase(Locale.ROOT) : digits);
            }
            shown = number;
        } else if (value instanceof byte[] bytes) {
            if ("eEfFgG".indexOf(type) >= 0) {
                switch (element) {
                    case "O" -> shown = Double.longBitsToDouble(number.longValue());
                    case "R", "X", "D" -> shown = (double) Float.intBitsToFloat(number.intValue());
                    default -> {
                        return null;
                    }
                }
            } else if (type == 's') {
                shown = printable(new String(bytes, StandardCharsets.ISO_8859_1));
            } else {
                shown = type == 'd' || type == 'i' ? new BigInteger(bytes) : number;
            }
        }
        return percent(conversion, shown);
    }

    private static String printable(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toCharArray()) {
            out.append(c < 0x20 || c >= 0x7f && c <= 0xa0 || c == 0xad ? ' ' : c);
        }
        int start = 0;
        int end = out.length();
        while (start < end && out.charAt(start) == ' ') {
            start++;
        }
        while (end > start && out.charAt(end - 1) == ' ') {
            end--;
        }
        return out.substring(start, end);
    }

    // --- Python's % operator with one value -----------------------------------------------------

    /** {@code format % value} for a Long, BigInteger, Boolean, Double or String; null where Python raises. */
    static String percent(String format, Object value) {
        Matcher m = PERCENT.matcher(format);
        if (!m.matches() || m.group(6).contains("%")) { // a second conversion needs a tuple in Python
            return null;
        }
        String flags = m.group(1);
        int width = m.group(2).isEmpty() ? 0 : Integer.parseInt(m.group(2));
        int precision = m.group(3) == null ? -1 : m.group(4).isEmpty() ? 0 : Integer.parseInt(m.group(4));
        char type = m.group(5).charAt(0);
        String sign = "";
        String body;
        switch (type) {
            case 'd', 'i', 'u', 'o', 'x', 'X' -> {
                BigInteger number = integer(value);
                if (number == null && value instanceof Double d && "diu".indexOf(type) >= 0 && !d.isNaN() && !d.isInfinite()) {
                    number = new BigDecimal(d).toBigInteger();
                }
                if (number == null) {
                    return null;
                }
                int radix = type == 'o' ? 8 : type == 'x' || type == 'X' ? 16 : 10;
                body = number.abs().toString(radix);
                body = "0".repeat(Math.max(0, precision - body.length())) + (type == 'X' ? body.toUpperCase(Locale.ROOT) : body);
                sign = sign(number.signum() < 0, flags) + (radix != 10 && flags.contains("#") ? "0" + type : "");
            }
            case 'e', 'E', 'f', 'F', 'g', 'G' -> {
                BigInteger number = integer(value);
                if (number == null && !(value instanceof Double)) {
                    return null;
                }
                double d = number != null ? number.doubleValue() : (Double) value;
                body = real(Math.abs(d), Character.toLowerCase(type), precision < 0 ? 6 : precision, flags.contains("#"));
                body = Character.isUpperCase(type) ? body.toUpperCase(Locale.ROOT) : body;
                sign = sign(d < 0 || 1 / d < 0, flags);
            }
            default -> {
                body = type == 'c' ? character(value) : text(value, type != 's');
                if (body == null) {
                    return null;
                }
                if (precision >= 0 && type != 'c' && body.codePointCount(0, body.length()) > precision) {
                    body = body.substring(0, body.offsetByCodePoints(0, precision));
                }
                flags = flags.replace("0", "");
            }
        }
        int padding = Math.max(0, width - sign.length() - body.codePointCount(0, body.length()));
        String filled = flags.contains("-") ? sign + body + " ".repeat(padding)
                : flags.contains("0") ? sign + "0".repeat(padding) + body : " ".repeat(padding) + sign + body;
        return filled + m.group(6);
    }

    private static String sign(boolean negative, String flags) {
        return negative ? "-" : flags.contains("+") ? "+" : flags.contains(" ") ? " " : "";
    }

    private static String character(Object value) {
        BigInteger number = integer(value);
        if (number != null) {
            return number.signum() < 0 || number.compareTo(BigInteger.valueOf(Character.MAX_CODE_POINT)) > 0 ? null
                    : Character.toString(number.intValue());
        }
        return value instanceof String s && s.codePointCount(0, s.length()) == 1 ? s : null;
    }

    /** Python's {@code str()}, or {@code repr()}. */
    private static String text(Object value, boolean repr) {
        if (value instanceof Boolean b) {
            return b ? "True" : "False";
        }
        if (value instanceof Double d) {
            return repr(d);
        }
        String text = value.toString();
        return repr && value instanceof String ? "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'" : text;
    }

    /** Python's {@code repr()} of a float: the fewest digits that give it back. */
    private static String repr(double value) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            return Double.isNaN(value) ? "nan" : value > 0 ? "inf" : "-inf";
        }
        double d = Math.abs(value);
        String sign = value < 0 || 1 / value < 0 ? "-" : "";
        if (d == 0) {
            return sign + "0.0";
        }
        BigDecimal shortest = new BigDecimal(d);
        for (int digits = 1; digits <= 17; digits++) {
            BigDecimal candidate = new BigDecimal(d).round(new MathContext(digits, RoundingMode.HALF_EVEN));
            if (candidate.doubleValue() == d) {
                shortest = candidate.stripTrailingZeros();
                break;
            }
        }
        if (d < 1e-4 || d >= 1e16) {
            String digits = shortest.unscaledValue().toString();
            return sign + digits.charAt(0) + (digits.length() > 1 ? "." + digits.substring(1) : "")
                    + exponent(digits.length() - 1 - shortest.scale());
        }
        String plain = shortest.toPlainString();
        return sign + (plain.contains(".") ? plain : plain + ".0");
    }

    private static String exponent(int exponent) {
        return String.format(Locale.ROOT, "e%s%02d", exponent < 0 ? "-" : "+", Math.abs(exponent));
    }

    /** A float that is not negative as C's {@code %e}, {@code %f} or {@code %g} prints it. */
    private static String real(double value, char type, int precision, boolean alternate) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            return Double.isNaN(value) ? "nan" : "inf";
        }
        BigDecimal exact = new BigDecimal(value);
        if (type == 'f') {
            return exact.setScale(precision, RoundingMode.HALF_EVEN).toPlainString() + (alternate && precision == 0 ? "." : "");
        }
        int significant = type == 'e' ? precision + 1 : Math.max(1, precision);
        BigDecimal rounded = exact.round(new MathContext(significant, RoundingMode.HALF_EVEN));
        String digits = rounded.unscaledValue().toString();
        int exponent = value == 0 ? 0 : digits.length() - 1 - rounded.scale();
        if (type == 'g' && exponent >= -4 && exponent < significant) {
            String plain = exact.setScale(significant - 1 - exponent, RoundingMode.HALF_EVEN).toPlainString();
            return alternate ? plain : withoutTrailingZeros(plain);
        }
        digits = value == 0 ? "0".repeat(significant) : digits + "0".repeat(significant - digits.length());
        String mantissa = digits.charAt(0) + (significant > 1 || alternate ? "." : "") + digits.substring(1);
        return (type == 'g' && !alternate ? withoutTrailingZeros(mantissa) : mantissa) + exponent(exponent);
    }

    private static String withoutTrailingZeros(String number) {
        if (!number.contains(".")) {
            return number;
        }
        int end = number.length();
        while (number.charAt(end - 1) == '0') {
            end--;
        }
        return number.substring(0, number.charAt(end - 1) == '.' ? end - 1 : end);
    }
}
