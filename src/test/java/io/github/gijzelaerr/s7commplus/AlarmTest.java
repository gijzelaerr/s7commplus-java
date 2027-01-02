package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Alarm requests and decoding against s7commplus {@code alarm.py}: the S7-1500 reference trace
 * and the explore reply and notifications its tests/test_s7_alarm.py builds.
 */
class AlarmTest {
    private static final String REFERENCE = "70000cb800040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f3231343734363732"
            + "3635a3883a000202a3876a00030000a3876b000900a38810000202a38811000101a3881820040388808480000000a38819000400a3881a"
            + "000400a3881b000200a3881c000200a3881d0007000aa3881e0003ffffa15101000194660000a381690015125337704472697665725f41"
            + "6c61726d696e67a3876d000203a3946310030a0000000000000000000000000000000000000000a3bc33200301ffffa3bf75200400a3bf"
            + "6d000101a4946400000008a2a200000000";
    private static final String TEXTS_AND_FILTER = "a3bc33200301ffffa3bf75200400a3bf6d000101";
    private static final String ALARM_OBJECT = "a18a7e000194790000a3946e000d8a7e0001002a0000a3946f000203a3947000030100a39f6f000801a3bd6d"
            + "000411a381690015064d6f746f7231a3bd0500140003686d69a39471001700000a719b13001000000000075bcd159b141014060109747970"
            + "652d696e666f9080800500000000000000000302000401000100010090a8817e0000000000000000030bfe093d46362b53322d473100";
    private static final String TEXTS = "a3951b4014a09c80010004496e666fa09c80020011416c61726d204031256440204035257340a0a480020005416c65727400";

    private static byte[] unhex(String text) {
        return ByteWriter.unhex(text);
    }

    @Test
    void subscriptionMatchesTheReferenceTrace() {
        assertEquals(REFERENCE, ByteWriter.hex(Alarms.subscriptionRequest(0x70000cb8L, null, null, 10, true)));
        assertEquals(REFERENCE.replace(TEXTS_AND_FILTER, ""), ByteWriter.hex(Alarms.subscriptionRequest(0x70000cb8L, null, null, 10, false)));
        String filters = ByteWriter.hex(Alarms.subscriptionRequest(0x12345678L, List.of(1031L, 1033L), List.of(256, 257), -1, true));
        assertTrue(filters.contains("a3bc3320030201000101a3bf7520040288078809"), filters);
        assertTrue(filters.contains("a3881d0007ffff"), filters);
        assertThrows(IllegalArgumentException.class, () -> Alarms.subscriptionRequest(1, List.of(1033L), null, 10, false));
        assertThrows(IllegalArgumentException.class, () -> Alarms.subscriptionRequest(1, null, null, 256, true));
        assertEquals("00000008946b010100000a946e946f9470947194759f6fbd058169bd6d951b0000000000", ByteWriter.hex(Alarms.exploreRequest()));
        assertTrue(Alarms.textsAndDomainFilter(false, "1;6ES7 512-1DK01-0AB0 ;V2.9"));
        assertEquals(false, Alarms.textsAndDomainFilter(false, "1;6ES7 214-1AG40-0XB0 ;V4.2"));
        assertEquals(false, Alarms.textsAndDomainFilter(true, null));
    }

    @Test
    void parsesTheExploreReply() throws Exception {
        byte[] reply = unhex("000000000804" + ALARM_OBJECT + TEXTS + "a2");
        List<Alarms.Alarm> alarms = Alarms.parseExplore(reply, List.of(1031L));
        assertEquals(1, alarms.size());
        Alarms.Alarm alarm = alarms.get(0);
        assertEquals(0x8a7e0001002a0000L, alarm.cpuAlarmId());
        assertEquals(3, alarm.allStatesInfo());
        assertEquals(256, alarm.domain());
        assertEquals(1, alarm.messageType());
        assertEquals(17, alarm.sequenceCounter());
        assertEquals("Motor1", alarm.name());
        assertEquals("coming", alarm.state());
        assertEquals(123456789L, alarm.timestamp());
        assertArrayEquals("hmi".getBytes(StandardCharsets.UTF_8), alarm.hmiInfo());
        assertArrayEquals(new byte[] {0, 4}, alarm.associatedValues().get(1));
        assertArrayEquals(unhex("fe093d46362b53322d4731"), alarm.associatedValues().get(5));
        assertEquals(1, alarm.texts().size());
        Alarms.AlarmText text = alarm.texts().get(1031L);
        assertEquals("Info", text.infoText());
        assertEquals("Alarm 4 =F6+S2-G1", text.alarmText());
        assertEquals(9, text.additionalTexts().size());
        assertEquals("Alert", Alarms.parseExplore(reply, null).get(0).texts().get(1033L).alarmText());

        S7CommPlusException e = assertThrows(S7CommPlusException.class,
                () -> Alarms.parseExplore(unhex("c0808080808081ffff00000000"), null));
        assertTrue(e.getMessage().contains("Alarm browse failed"), e.getMessage());
        assertThrows(S7CommPlusException.class, () -> Alarms.parseExplore(unhex("0000"), null));
    }

    @Test
    void parsesNotifications() throws Exception {
        String head = "3311223344000000000000050c0100" + "11223344000081";
        Alarms.Notification n = Alarms.parseNotification(unhex(head + ALARM_OBJECT + TEXTS + "a2"), null);
        assertEquals(0x11223344L, n.subscriptionId());
        assertEquals(5, n.creditTick());
        assertEquals(12, n.sequenceNumber());
        assertEquals(1, n.subscriptionChangeCounter());
        assertEquals("Alert", n.alarms().get(0).texts().get(1033L).alarmText());

        Alarms.Notification noTexts = Alarms.parseNotification(unhex(head + ALARM_OBJECT + "a2"), null);
        assertEquals(0x8a7e0001002a0000L, noTexts.alarms().get(0).cpuAlarmId());
        assertTrue(noTexts.alarms().get(0).texts().isEmpty());

        String timed = "3311223344000000000000050c" + "0000000000000102" + "07" + "00" + "11223344000081";
        Alarms.Notification t = Alarms.parseNotification(unhex(timed + ALARM_OBJECT + "a2"), null);
        assertEquals(0x102L, t.timestamp());
        assertEquals(7, t.subscriptionChangeCounter());
        assertEquals(1, t.alarms().size());
        assertThrows(S7CommPlusException.class, () -> Alarms.parseNotification(unhex("33112233440000"), null));
    }

    @Test
    void interpolatesAssociatedValuesAsPython() {
        List<Alarms.Blob> values = List.of(new Alarms.Blob(0x02000008L, unhex("40200000")), new Alarms.Blob(0x02000007L, unhex("fffffff9")),
                new Alarms.Blob(0x02000001L, unhex("01")), new Alarms.Blob(0x0200003eL, unhex("0005000200680069")));
        assertEquals("v= 2.50", AlarmTextFiller.fill("v=@0%5.2f@", values, null, 0));
        assertEquals("-7 fffffff9 -7", AlarmTextFiller.fill("@1%d@ @1%x@ @1%s@", values, null, 0));
        assertEquals("True", AlarmTextFiller.fill("@2%s@", values, null, 0));
        assertEquals("hi!", AlarmTextFiller.fill("@3%s@!", values, null, 0));
        assertEquals("@9%d@", AlarmTextFiller.fill("@9%d@", values, null, 0));
        assertEquals("2", AlarmTextFiller.fill("@0%d@", values, null, 0));
        assertEquals("-7.000000", AlarmTextFiller.fill("@1%f@", values, null, 0));
    }
}
