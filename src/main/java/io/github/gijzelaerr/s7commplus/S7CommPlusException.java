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

    /** A tag name the browsed catalog does not have. */
    public static class UnknownTagException extends S7CommPlusException {
        private static final long serialVersionUID = 1L;

        public UnknownTagException(String message) {
            super(message);
        }
    }

    /** The reply did not arrive in time; the session is closed. */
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
