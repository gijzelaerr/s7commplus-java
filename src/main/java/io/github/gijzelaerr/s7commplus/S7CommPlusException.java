package io.github.gijzelaerr.s7commplus;

import java.io.IOException;

/** A connection, protocol or PLC failure. */
public class S7CommPlusException extends IOException {
    private static final long serialVersionUID = 1L;

    public S7CommPlusException(String message) {
        super(message);
    }

    public S7CommPlusException(String message, Throwable cause) {
        super(message, cause);
    }

    /** The PLC answered with a failing return value. */
    public static class ReturnValueException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;
        private final long returnValue;

        public ReturnValueException(String message, long returnValue) {
            super(message);
            this.returnValue = returnValue;
        }

        /** The 64-bit return value. */
        public long returnValue() {
            return returnValue;
        }
    }

    /**
     * The connection to the PLC was lost (closed by the peer, reset, or found closed). A read on
     * a client with auto-reconnect on is run once more on a fresh session.
     */
    public static class ConnectionLostException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        public ConnectionLostException(String message) {
            super(message);
        }

        public ConnectionLostException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * A multi-item write split over several requests that a failure interrupted after its first
     * request. Positions are 0-based across the whole batch: the {@link #answered()} items before
     * the request in flight were answered (refusals in {@link #itemErrors()}), the {@link #inFlight()}
     * items of that request may or may not have been written, and the rest were never sent. The
     * interrupting failure is the cause.
     */
    public static class WriteInterruptedException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;
        private final transient java.util.Map<Long, Long> itemErrors;
        private final int answered;
        private final int inFlight;
        private final int total;

        public WriteInterruptedException(java.util.Map<Long, Long> itemErrors, int answered, int inFlight, int total,
                Throwable cause) {
            super(message(answered, inFlight, total) + " (" + cause.getMessage() + ")", cause);
            this.itemErrors = java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(itemErrors));
            this.answered = answered;
            this.inFlight = inFlight;
            this.total = total;
        }

        private static String message(int answered, int inFlight, int total) {
            String text = String.format("Write interrupted after %d of %d items were answered: items %d-%d may or may "
                    + "not have been written", answered, total, answered, answered + inFlight - 1);
            if (answered + inFlight < total) {
                text += String.format(" and items %d-%d were not sent", answered + inFlight, total - 1);
            }
            return text;
        }

        /** The PLC error of each item refused before the interruption, by 0-based position. */
        public java.util.Map<Long, Long> itemErrors() {
            return itemErrors;
        }

        public int answered() {
            return answered;
        }

        public int inFlight() {
            return inFlight;
        }

        public int total() {
            return total;
        }
    }

    /**
     * {@code Client.createSubscriptions} failed after creating some subscriptions, which stay
     * active ({@link #created()}); the failure is the cause.
     */
    public static class SubscriptionsInterruptedException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;
        private final transient java.util.List<Long> created;

        public SubscriptionsInterruptedException(java.util.List<Long> created, int total, Throwable cause) {
            super(String.format("created %d of %d subscriptions, then: %s", created.size(), total, cause.getMessage()), cause);
            this.created = java.util.List.copyOf(created);
        }

        /** The ids of the subscriptions created before the failure, in item order. */
        public java.util.List<Long> created() {
            return created;
        }
    }

    /** A tag name the browsed catalog does not have. */
    public static class UnknownTagException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        public UnknownTagException(String message) {
            super(message);
        }
    }

    /**
     * Something did not arrive in time. A connect, or a request whose reply did not come, closes
     * the session; a wait for a notification leaves it open.
     */
    public static class TimeoutException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        public TimeoutException(String message) {
            super(message);
        }
    }

    /** The PLC refused the password or user name. */
    public static class AuthenticationException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        public AuthenticationException(String message) {
            super(message);
        }
    }

    /** A frame failed its integrity check; the session can no longer be trusted. */
    public static class IntegrityException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        public IntegrityException(String message) {
            super(message);
        }
    }
}
