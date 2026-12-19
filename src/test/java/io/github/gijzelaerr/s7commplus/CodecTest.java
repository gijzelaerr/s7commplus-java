package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

class CodecTest {
    private static byte[] hex(String text) {
        return ByteWriter.unhex(text.replace(" ", ""));
    }

    @Test
    void vlqEncodersMatchPython() {
        // Values and encodings from s7commplus tests/test_vlq.py and the encoder's branches.
        assertEquals("00", ByteWriter.hex(Vlq.encodeUInt32(0)));
        assertEquals("7f", ByteWriter.hex(Vlq.encodeUInt32(127)));
        assertEquals("8100", ByteWriter.hex(Vlq.encodeUInt32(128)));
        assertEquals("8fffffff7f", ByteWriter.hex(Vlq.encodeUInt32(0xffffffffL)));
        assertEquals("40", ByteWriter.hex(Vlq.encodeInt32(-64)));
        assertEquals("ff3f", ByteWriter.hex(Vlq.encodeInt32(-65)));
        assertEquals("8040", ByteWriter.hex(Vlq.encodeInt32(64)));
        assertEquals("ffffffffffffffffff", ByteWriter.hex(Vlq.encodeUInt64(-1L)));
        assertEquals("7f", ByteWriter.hex(Vlq.encodeInt64(-1L)));
        assertEquals("c08080808080808000", ByteWriter.hex(Vlq.encodeInt64(Long.MIN_VALUE)));
    }

    @Test
    void vlqRoundTrips() throws DecodeException {
        Random random = new Random(1);
        for (int i = 0; i < 20000; i++) {
            long value = random.nextLong() >> random.nextInt(64);
            long u32 = value & 0xffffffffL;
            byte[] e = Vlq.encodeUInt32(u32);
            assertEquals(new Vlq.Decoded(u32, e.length), Vlq.decodeUInt32(e, 0));
            e = Vlq.encodeUInt64(value);
            assertEquals(new Vlq.Decoded(value, e.length), Vlq.decodeUInt64(e, 0));
            e = Vlq.encodeInt32((int) value);
            assertEquals(new Vlq.Decoded((int) value, e.length), Vlq.decodeInt32(e, 0));
            e = Vlq.encodeInt64(value);
            assertEquals(new Vlq.Decoded(value, e.length), Vlq.decodeInt64(e, 0));
        }
    }

    @Test
    void pvalueRoundTrips() throws DecodeException {
        List<PValue> values = List.of(PValue.nullValue(), PValue.of(DataType.BOOL, 1), PValue.of(DataType.INT, 0xfffe),
                PValue.of(DataType.DINT, -5), PValue.of(DataType.LINT, Long.MIN_VALUE), PValue.of(DataType.ULINT, -1L),
                PValue.of(DataType.REAL, Float.floatToIntBits(1.5f) & 0xffffffffL), PValue.wstring("Grüße"),
                PValue.blob(0, hex("010203")), PValue.typedBlob(5, 0x1122334455667788L, 0x83, hex("aa")));
        for (PValue value : values) {
            ByteReader in = new ByteReader(value.encode());
            assertEquals(value, PValue.decode(in));
            in.finish();
        }
        assertArrayEquals(hex("fffffffb"), PValue.of(DataType.DINT, -5).rawBytes());
        assertThrows(DecodeException.class, () -> PValue.decode(new ByteReader(hex("1001"))));
        assertThrows(DecodeException.class, () -> PValue.decode(new ByteReader(hex("0014050000000000000000"))));
    }

    @Test
    void treeRoundTrip() throws DecodeException {
        List<Item> items = List.of(new Item.ObjectStart(211, 287, 0, 0, 0),
                new Item.Attribute(233, new Value.Scalar(PValue.wstring("s7commplus"))),
                new Item.AttributeStruct(306, 314),
                new Item.Member(315, new Value.Scalar(PValue.udint(1))),
                new Item.MemberStruct(316, 99),
                new Item.StructEnd(),
                new Item.StructEnd(),
                new Item.Attribute(303, new Value.Array(DataType.USINT, hex("0102"))),
                new Item.ObjectStart(211, 255, 0, 7, 1),
                new Item.Relation(5, 0x8a0e0001L),
                new Item.ObjectEnd(),
                new Item.ObjectEnd());
        byte[] encoded = Item.encodeAll(items);
        ByteReader in = new ByteReader(ByteWriter.concat(encoded, hex("ff")));
        assertEquals(items, Item.decodeTree(in));
        assertEquals(encoded.length, in.offset());
        assertEquals(3, ObjectTree.topAttributes(items).size());
        assertThrows(DecodeException.class, () -> Item.decodeTree(new ByteReader(hex("a2"))));
        assertThrows(DecodeException.class, () -> Item.decodeTree(new ByteReader(java.util.Arrays.copyOf(encoded, 20))));
    }

    @Test
    void legitimationMode() {
        assertEquals(Legitimation.Mode.LEGACY, Legitimation.decideMode("1;6ES7 512-1CK01-0AB0;V2.9"));
        assertEquals(Legitimation.Mode.NEW, Legitimation.decideMode("1;6ES7 512-1CK01-0AB0;V3.1"));
        assertEquals(null, Legitimation.decideMode("1;6ES7 214-1AG40-0XB0;V4.2"));
        // S7-1200 G2, SIPLUS RAIL and SINUMERIK ONE numbers of TIA Portal V21.1's catalog.
        String[][] modes = {
            {"1;6ES7 212-1AE50-0XB0 ;V1.0", "NEW"}, {"1;6ES7 216-1AL51-0XB0;V4.2", "NEW"},
            {"1;6ES7 217-1AM51-0XB0 ;V4.2", "NEW"}, {"1;6AG1 214-1AH50-7XB0;V4.2", "NEW"},
            {"1;6AG1 214-1AF50-2XB0;V4.2", "NEW"}, {"1;6AG2 214-1HH50-4XB0;V4.1", "NEW"},
            {"1; 6ag1 214-1ah50-7xb0;V4.2", "NEW"}, {"1;6AG2 212-1AE40-1XB0;V4.2", null},
            {"1;6AG2 214-1AG40-1XB0;V4.7", "NEW"}, {"1;6AG2 516-3FP03-4AB0;V3.0", "LEGACY"},
            {"1;6AG2 516-3FP03-4AB0;V4.2", "NEW"}, {"1;6AG1 214-1AG40-2XB0;V4.2", null},
            {"1;60S7 212-1AE50-0XB0 ;V1.0", null}, {"1;6FC5 518-4FP00-5AB1;V3.1", "NEW"},
            {"1;6FC5 317-4AA01-0AB0;V2.9", "LEGACY"}, {"1;6FC5 371-0AA30-0AA0;V3.1", null},
        };
        for (String[] row : modes) {
            Legitimation.Mode expected = row[1] == null ? null : Legitimation.Mode.valueOf(row[1]);
            assertEquals(expected, Legitimation.decideMode(row[0]), row[0]);
        }
        assertEquals(Legitimation.Mode.NEW, Legitimation.decideMode("1;6ES7 212-1AE50-0XB0;V1.0"));
    }
}
