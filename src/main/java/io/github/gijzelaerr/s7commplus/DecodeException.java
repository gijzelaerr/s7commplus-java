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
        RANGE
    }

    private final Reason reason;

    public DecodeException(Reason reason) {
        super(reason.name().toLowerCase(java.util.Locale.ROOT));
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
