package io.github.gijzelaerr.s7commplus;

/** A decoder refused its input. */
public final class DecodeException extends Exception {
    private static final long serialVersionUID = 1L;

    /** Why the input was refused. */
    public enum Reason {
        /** The input ends inside the value. */
        TRUNCATED,
        /** The value has more groups than its type allows. */
        TOO_LONG,
        /** The value does not fit its type. */
        RANGE,
        /** A field holds a value the decoder does not accept. */
        INVALID,
        /** The PLC answered with a failing return value. */
        REMOTE_FAILURE
    }

    private final Reason reason;

    /** A refusal whose message is the reason's name. */
    public DecodeException(Reason reason) {
        super(reason.name().toLowerCase(java.util.Locale.ROOT));
        this.reason = reason;
    }

    /** A refusal with a message. */
    public DecodeException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    /** An {@link Reason#INVALID} field. */
    public static DecodeException invalid(String message) {
        return new DecodeException(Reason.INVALID, message);
    }

    /** Why the input was refused. */
    public Reason reason() {
        return reason;
    }
}
