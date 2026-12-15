package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The request layout of V1 SessionKey sessions (s7commplus's default V1 SessionKey profile). */
class V1SessionKeyProfileTest {
    /**
     * A GetMultiVariables that s7commplus sent to a CPU 1512SP F-1 PN FW V1.8.4 (key family 00) on
     * a V1 SessionKey session, which the CPU answered: a symbolic read of DB1 LID 1 with the V2
     * ObjectQualifier layout and IntegrityId 2 before the four-byte fill. The CPU reset the
     * connection on the V1 layout, which is two bytes longer (a fixed-width key qualifier).
     */
    private static final String PLC2_REQUEST = "310000054c00000005000003a334"
            + "0000000001050088d0b8800102937601000004e88969001200000000896a001300896b00040000020000000072030000";

    @Test
    void dataRequestsUseTheV2QualifierOnAV1SessionKeySession() {
        assertEquals(Protocol.V2, Connection.qualifierVersion(Protocol.V1, true));
        assertEquals(Protocol.V1, Connection.qualifierVersion(Protocol.V1, false));
        assertEquals(Protocol.V2, Connection.qualifierVersion(Protocol.V2, false));
        assertEquals(Protocol.V3, Connection.qualifierVersion(Protocol.V3, false));
    }

    @Test
    void symbolicReadMatchesTheCapturedRequest() {
        byte[] payload = Requests.readPayload(List.of(Requests.symbolicAddress(Requests.dbArea(1), List.of(1L), 0)),
                Connection.qualifierVersion(Protocol.V1, true));
        byte[] body = ByteWriter.concat(Arrays.copyOf(payload, payload.length - 4), Vlq.encodeUInt32(2),
                Arrays.copyOfRange(payload, payload.length - 4, payload.length));
        byte[] header = ByteWriter.unhex("310000054c00000005000003a334");
        String frame = ByteWriter.hex(ByteWriter.concat(header, body, ByteWriter.unhex("72030000")));
        assertEquals(PLC2_REQUEST, frame);
    }
}
