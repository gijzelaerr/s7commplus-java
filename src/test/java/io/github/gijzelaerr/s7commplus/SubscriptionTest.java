package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Subscription requests and notifications against s7commplus {@code subscription.py} vectors. */
class SubscriptionTest {
    @Test
    void requestMatchesPython() {
        Subscriptions.Request request = Subscriptions.buildRequest(0x3c2, List.of(
                new Subscriptions.Item(0x8a0e0006L, List.of(0x10L), null, 0, 0),
                new Subscriptions.Item(82, List.of(1L, 2L), null, 0x1234, 7)), 250, 10, 3, 0x7fffc001L);
        assertEquals("000003c200040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635"
                + "a3883a000200a3876a00030000a3876b000900a38810000214a38811000101a3881820041288808c800000028880908002010088"
                + "d0b88006009376108880908003070052a4349d180102a388190004817aa3881b000200a3881c000200a3881d0007000aa3881e00"
                + "03ffffa3881f000200a200000000", ByteWriter.hex(request.payload()));
        assertEquals(156, request.integrityTail());
        assertEquals("7040002500000004e88969001200000000896a001300896b0004000000000000",
                ByteWriter.hex(Subscriptions.deleteRequest(0x70400025L, 2)));
        assertThrows(IllegalArgumentException.class, () -> Subscriptions.buildRequest(1, List.of(
                new Subscriptions.Item(82, List.of(1L), null, 0, 1), new Subscriptions.Item(82, List.of(2L), null, 0, 1)),
                100, 10, 1, 1));
    }

    @Test
    void parsesTheTiaPortalNotificationOfIssue710() throws Exception {
        // python-snap7 GH-710, after the V3 frame header and HMAC (s7commplus tests/test_s7_subscription.py).
        byte[] data = ByteWriter.unhex("337040002504000000000000050192000000070014001801000006278ab08c18c456364dfc0dd0800000000f000000"
                + "920000000800020092000000090001000000000000");
        Subscriptions.Notification n = Subscriptions.parse(data);
        assertEquals(0x70400025L, n.subscriptionId());
        assertEquals(5, n.sequenceNumber());
        assertEquals(1, n.changeCounter());
        assertNull(n.timestampMicroseconds());
        assertEquals("01000006278ab08c18c456364dfc0dd0800000000f000000", ByteWriter.hex(n.values().get(7L)));
        assertArrayEquals(new byte[] {0}, n.values().get(8L));
        assertArrayEquals(new byte[] {0}, n.values().get(9L));
        assertEquals(0x70400025L, Subscriptions.subscriptionId(data));
        assertThrows(S7CommPlusException.class, () -> Subscriptions.parse(ByteWriter.unhex("3370400025040000")));
        assertThrows(S7CommPlusException.class, () -> Subscriptions.parse(ByteWriter.unhex("33704000250400000000000005017700")));
    }

    @Test
    void creditsAreReplenishedAsPythonDoes() throws Exception {
        Subscriptions.Registry registry = new Subscriptions.Registry();
        registry.register(5, 1, 3, 2, 10);
        // Ticks 0 and 1 need nothing; at tick 2 (limit - 1) the limit moves on to 5, then at 4 to 7.
        int[] expected = {-1, -1, 5, -1, 7};
        for (int tick = 0; tick < expected.length; tick++) {
            Subscriptions.Notification n = new Subscriptions.Notification(5, tick, tick + 1, 1, java.util.Map.of(),
                    java.util.Map.of(), null, new byte[0]);
            assertEquals(expected[tick], registry.route(n), "tick " + tick);
        }
        assertEquals(5, registry.diagnostics(5).queuedNotifications());
        // A wrong change counter is dropped; an unknown id is held until it is registered.
        assertNull(registry.route(new Subscriptions.Notification(5, 0, 9, 2, java.util.Map.of(), java.util.Map.of(), null, new byte[0])));
        assertEquals(1, registry.diagnostics(5).droppedNotifications());
        assertNull(registry.route(new Subscriptions.Notification(6, 0, 1, 4, java.util.Map.of(), java.util.Map.of(), null, new byte[0])));
        registry.register(6, 4, 10, 5, 10);
        assertEquals(1, registry.diagnostics(6).queuedNotifications());
    }

    @Test
    void clearRemembersTheLiveSubscriptionsForResubscribe() {
        Subscriptions.Registry registry = new Subscriptions.Registry();
        Subscriptions.Item a = Subscriptions.Item.of("8A0E0007.A");
        registry.register(5, List.of(a), 250, 1, 20, 7, 3);
        registry.register(6, List.of(a), 100, 2, 10, 5, 10);
        registry.unregister(6); // deleted ones are not restored
        java.util.function.Consumer<Subscriptions.Notification> callback = n -> { };
        registry.addCallback(5, callback);
        registry.clear();
        registry.clear(); // nothing live: keeps what the first clear remembered
        assertEquals(List.of(new Subscriptions.Spec(5, List.of(a), 250, 20, 7, 3, List.of(callback))), registry.pendingRestore());
        registry.markRestored(registry.pendingRestore().get(0));
        assertEquals(List.of(), registry.pendingRestore());
        registry.register(7, List.of(a), 100, 3, 10, 5, 10);
        registry.clear();
        registry.forgetPendingRestore();
        assertEquals(List.of(), registry.pendingRestore());
    }

    private static List<Integer> pendingQueueSizes(Subscriptions.Registry registry) {
        return registry.pendingRestore().stream().map(Subscriptions.Spec::queueSize).toList();
    }

    @Test
    void waitingSubscriptionsSurviveAnotherLostSession() {
        // s7commplus-python #317: one that could not be restored yet, then others live when the next session ends.
        Subscriptions.Registry registry = new Subscriptions.Registry();
        registry.register(5, 1, 10, 5, 1);
        registry.clear();
        registry.register(6, 1, 10, 5, 2);
        registry.clear();
        assertEquals(List.of(1, 2), pendingQueueSizes(registry));
    }

    @Test
    void waitingSubscriptionsWithTheSameOldIdStayApart() {
        // s7commplus-python #318: ids are per session, so the PLC gives the same id again.
        Subscriptions.Registry registry = new Subscriptions.Registry();
        registry.register(5, 1, 10, 5, 1);
        registry.clear();
        registry.register(5, 1, 10, 5, 2);
        registry.unregister(5); // deletes the live one only
        assertEquals(List.of(1), pendingQueueSizes(registry));
        registry.register(5, 1, 10, 5, 3);
        registry.register(6, 1, 10, 5, 4);
        registry.clear();
        assertEquals(List.of(1, 3, 4), pendingQueueSizes(registry));
        registry.markRestored(registry.pendingRestore().get(1));
        assertEquals(List.of(1, 4), pendingQueueSizes(registry));
    }
}
