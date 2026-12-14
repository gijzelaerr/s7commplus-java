package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/** ServerSessionVersion OMS versions and device strings, with what s7commplus gives for the same input. */
class SessionInfoTest {
    private static long[] oms(String hex) {
        return Legitimation.sessionOmsVersion(HexFormat.of().parseHex(hex));
    }

    @Test
    void omsVersionMatchesPython() {
        // s7commplus legitimation.extract_session_oms_version on the same bytes
        assertArrayEquals(new long[] {192, 0}, oms("001700000000823b00048140823f00151a313b36455337203531322d31534b30312d"
                + "304142303b56312e38823c00040000"));
        assertArrayEquals(new long[] {448}, oms("001700000000823f00151a313b36455337203531322d31534b30312d304142303b"
                + "56312e38823b0004834000"));
        assertNull(oms("001700000000823d000201823b00044000")); // stops at an element it cannot size
        assertNull(oms("000405")); // a bare UDInt
        assertArrayEquals(new long[] {192}, oms("001700000000823b00048140823c00"));
        assertNull(Legitimation.sessionOmsVersion(null));
    }

    @Test
    void deviceStrings() {
        assertEquals(new DeviceInfo("1;6ES7 215-1AG40-0XB0 ;V4.2", "6ES7 215-1AG40-0XB0", "V4.2", "CPU 1215C DC/DC/DC",
                "s7-1200"), DeviceInfo.parse("1;6ES7 215-1AG40-0XB0 ;V4.2"));
        assertEquals("s7-1500-sp", DeviceInfo.parse("1;6ES7 512-1SM03-0AB0;V4.1").family());
        assertEquals("plcsim", DeviceInfo.family("6ES7 SIM-01500-VPLC"));
        assertEquals("s7-1500", DeviceInfo.family("6ES7 516-3AN01-0AB0"));
        assertEquals("CPU 1215C DC/DC/DC", DeviceInfo.name("1;6ES7 215-1AG40-0XB0;V4.2"));
        DeviceInfo unknown = DeviceInfo.parse("1;6ES7 999-9XX99-0AB0;V1.0");
        assertNull(unknown.name());
        assertNull(unknown.family());
        assertNull(DeviceInfo.parse("garbage"));
        assertNull(DeviceInfo.parse("1;;V1.0"));
    }
}
