package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Operating state, identification and clock requests against s7commplus vectors. */
class PlcInfoTest {
    @Test
    void requestsMatchPython() {
        assertEquals("00000034019077000801000004e88969001200000000896a001300896b000400000000000000",
                ByteWriter.hex(PlcInfo.operatingStatePayload(PlcInfo.STOP)));
        assertEquals("00000034019077000803000004e88969001200000000896a001300896b000400000000000000",
                ByteWriter.hex(PlcInfo.operatingStatePayload(PlcInfo.RUN)));
        assertEquals("0000003201927500101886caf223f1fc00000004e88969001200000000896a001300896b000400000000000000",
                ByteWriter.hex(PlcInfo.clockWritePayload(Instant.parse("2026-01-02T03:04:05.123456Z"))));
        assertEquals("000000322004019275000004e88969001200000000896a001300896b00040000000100000000",
                ByteWriter.hex(PlcInfo.clockReadPayload()));
        List<String> reads = new ArrayList<>();
        for (byte[] payload : PlcInfo.identificationReads().values()) {
            reads.add(ByteWriter.hex(payload));
        }
        assertEquals(List.of("000000312004019d29000004e88969001200000000896a001300896b00040000000100000000",
                "000000312004019f5f000004e88969001200000000896a001300896b00040000000100000000",
                "000000312004019f60000004e88969001200000000896a001300896b00040000000100000000",
                "000000312004019f61000004e88969001200000000896a001300896b00040000000100000000",
                "000000322004018169000004e88969001200000000896a001300896b00040000000100000000"), reads);
        assertThrows(IllegalArgumentException.class, () -> PlcInfo.clockWritePayload(Instant.parse("1969-12-31T23:59:59Z")));
    }

    @Test
    void cpuStateFromTheFallbackAttributes() {
        // a39f00 (8064) and a39f01 (8065) as scalar UINTs.
        assertEquals("RUN", PlcInfo.parseCpuState(ByteWriter.unhex("00a3bf0000030001a3bf0100030007")));
        assertEquals("STOP", PlcInfo.parseCpuState(ByteWriter.unhex("00a3bf0000030000a3bf0100030000")));
        assertEquals("UNKNOWN", PlcInfo.parseCpuState(ByteWriter.unhex("00a3bf0000030001")));
        assertEquals("UNKNOWN", PlcInfo.parseCpuState(new byte[0]));
    }
}
