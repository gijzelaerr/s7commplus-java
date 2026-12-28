package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/** ServerSession.Role (attribute 299) in the CreateObject request (gijzelaerr/s7commplus-python#11). */
class SessionRoleTest {
    /** The end of attribute 298 and the start of attribute 300, which the role stands between. */
    private static final String BEFORE = HexFormat.of().formatHex("s7commplus".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    private static final String AFTER = "a3822c001280c3c901";

    private static String request(Long role) {
        return HexFormat.of().formatHex(Requests.createObjectPayload(role));
    }

    @Test
    void sendsNoRoleByDefault() {
        assertTrue(request(new Connection.Options().sessionRole).contains(BEFORE + AFTER));
        assertFalse(request(null).contains("a3822b"));
    }

    @Test
    void sendsTheRoleAskedFor() {
        assertTrue(request(2L).contains(BEFORE + "a3822b000402" + AFTER));
        assertTrue(request(0xffffffffL).contains(BEFORE + "a3822b00048fffffff7f" + AFTER));
    }

    @Test
    void refusesARoleThatDoesNotFit() {
        Connection.Options options = new Connection.Options();
        assertThrows(IllegalArgumentException.class, () -> options.sessionRole(-1L));
        assertThrows(IllegalArgumentException.class, () -> options.sessionRole(0x100000000L));
    }
}
