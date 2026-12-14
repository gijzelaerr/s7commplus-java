package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class VlqTest {
    private static byte[] bytes(int... values) {
        byte[] data = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            data[i] = (byte) values[i];
        }
        return data;
    }

    @Test
    void knownValues() throws DecodeException {
        assertEquals(new Vlq.Decoded(128, 2), Vlq.decodeUInt32(bytes(0x81, 0x00), 0));
        assertEquals(new Vlq.Decoded(-64, 1), Vlq.decodeInt32(bytes(0x40), 0));
        byte[] nine = new byte[9];
        Arrays.fill(nine, (byte) 0xff);
        assertEquals(new Vlq.Decoded(-1, 9), Vlq.decodeUInt64(nine, 0));
        assertEquals("18446744073709551615", Long.toUnsignedString(Vlq.decodeUInt64(nine, 0).value()));
        assertEquals(new Vlq.Decoded(-1, 9), Vlq.decodeInt64(nine, 0));
    }

    @Test
    void rejections() {
        DecodeException tooLong = assertThrows(DecodeException.class,
                () -> Vlq.decodeUInt32(bytes(0x80, 0x80, 0x80, 0x80, 0x80, 0x00), 0));
        assertEquals(DecodeException.Reason.TOO_LONG, tooLong.reason());
        DecodeException truncated = assertThrows(DecodeException.class, () -> Vlq.decodeUInt32(bytes(0x81), 0));
        assertEquals(DecodeException.Reason.TRUNCATED, truncated.reason());
    }

    @Test
    void oracleLines() {
        assertEquals("ok 5 2", DecodeOracle.answer("u32 8005"));
        assertEquals("err", DecodeOracle.answer("u32"));
        assertEquals("err", DecodeOracle.answer("pvalue 00"));
    }
}
