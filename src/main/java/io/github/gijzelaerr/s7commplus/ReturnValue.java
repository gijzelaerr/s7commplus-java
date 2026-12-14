package io.github.gijzelaerr.s7commplus;

/**
 * A decoded 64-bit S7CommPlus return value (s7commplus {@code protocol.ReturnValue}): bit 63 the
 * failure flag, bits 46..40 the generic category, bits 39..32 the source subsystem (0 = OMS), and
 * the code: the signed low 16 bits for source 0, the signed low 32 bits otherwise.
 */
public record ReturnValue(long raw, boolean failed, int generic, int source, long code) {
    public static final int OK = 0;
    public static final int SESSION_PRE_LEGITIMIZED = 17;
    public static final int SERVICE_EXECUTED_WITH_PARTIAL_ERROR = 19;
    public static final int SERVICE_SESSION_DELEGITIMATED = 22;
    public static final int SERVICE_ACCESS_DENIED = -100;
    public static final int SERVICE_TOO_MANY_SESSIONS = -113;
    public static final int SERVICE_SESSION_DELEGITIMATED_LEGACY = -118;
    public static final int SERVICE_TLS_ONLY = -520;

    public static ReturnValue of(long raw) {
        int source = (int) ((raw >>> 32) & 0xff);
        long code = source != 0 ? (int) raw : (short) raw;
        return new ReturnValue(raw, raw < 0, (int) ((raw >>> 40) & 0x7f), source, code);
    }

    @Override
    public String toString() {
        return String.format("0x%016X (code %d, generic %d, source %d)", raw, code, generic, source);
    }
}
