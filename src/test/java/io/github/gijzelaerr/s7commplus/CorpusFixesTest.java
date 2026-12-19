package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Regression tests for the bugs the s7commplus-lean conformance corpus found. */
class CorpusFixesTest {
    @Test
    void objectNamesAreUtf8ThenLatin1() {
        assertEquals("Pumpe_Öl", Replies.blockName("Pumpe_Öl".getBytes(StandardCharsets.UTF_8)));
        assertEquals("Ö", Replies.blockName(new byte[] {(byte) 0xd6}));
        assertEquals("Mé", Replies.blockName(new byte[] {0, 'M', 0, (byte) 0xe9, 0, 0}));
    }

    private static byte[] explore(int knowhowDatatype, byte... knowhow) {
        ByteWriter out = new ByteWriter().vlqU64(0).u8(0xa1).u32(0x8a120001L).vlqU32(2578).vlqU32(0).vlqU32(0);
        out.u8(0xa3).vlqU32(Replies.BLOCK_KNOWHOW_PROTECTED).u8(0).u8(knowhowDatatype).bytes(knowhow);
        out.u8(0xa3).vlqU32(BlockProperties.BLOCK_BLOCK_LANGUAGE).u8(0).u8(DataType.UINT).bytes(0, 4);
        out.u8(0xa3).vlqU32(Replies.BLOCK_UNLINKED).u8(0).u8(DataType.BOOL).bytes(1);
        return out.u8(0xa2).toByteArray();
    }

    @Test
    void programObjectsReadLanguageKnowhowAndUnlinked() throws Exception {
        Client.ProgramObject unprotected = Replies.programObjects(explore(DataType.WORD, (byte) 0, (byte) 0)).get(0);
        assertFalse(unprotected.knowhowProtected());
        assertEquals(4L, unprotected.languageCode());
        assertEquals("SCL", unprotected.language());
        assertTrue(unprotected.unlinked());
        assertTrue(Replies.programObjects(explore(DataType.WORD, (byte) 1, (byte) 0)).get(0).knowhowProtected());
    }

    @Test
    void pythonIntRefusesWhatPythonRefuses() throws Exception {
        assertEquals(1000, BlockInterface.pyInt(" 1_000\n", 10));
        assertEquals(255, BlockInterface.pyInt("0x_ff", 16));
        for (String bad : List.of("1__0", "_1", "1_", "", "+", "\u00a012")) {
            assertNull(BlockInterface.pyBigInt(bad, 10), bad);
        }
    }

    @Test
    void anUnboundNamespacePrefixIsNotWellFormed() {
        assertThrows(S7CommPlusException.class, () -> Blobs.parseXml("<a R:ID=\"1\"/>"));
    }

    @Test
    void shortMessagesSortAsTheReply() throws Exception {
        assertEquals(Connection.Incoming.REPLY, Connection.sortIncoming(new byte[] {0x33}, 1));
        byte[] stale = {0x32, 0, 0, 0, 0, 0, 0, 0, 1, 0};
        assertEquals(Connection.Incoming.STALE, Connection.sortIncoming(stale, 2));
        assertThrows(S7CommPlusException.class, () -> Connection.sortIncoming(new byte[] {0x31, 0, 0, 0, 0, 0, 0, 0, 1, 0}, 1));
    }
}
