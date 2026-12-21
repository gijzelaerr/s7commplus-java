package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Block properties and zlib blobs against s7commplus: src/test/resources/block_properties.txt
 * (integration/block_property_vectors.py) holds replies captured from a CPU 1512SP F-1 PN FW
 * V1.8.4 with what s7commplus parses from them.
 */
class BlockPropertiesTest {
    /** The "field<TAB>value" lines of integration/block_property_vectors.py for a result. */
    static List<String> lines(BlockProperties props) {
        List<String> out = new ArrayList<>();
        try {
            for (RecordComponent component : BlockProperties.class.getRecordComponents()) {
                Object value = component.getAccessor().invoke(props);
                String text;
                if (value == null) {
                    text = "-";
                } else if (value instanceof Map<?, ?> map) {
                    List<String> parts = new ArrayList<>();
                    map.forEach((key, item) -> parts.add(key + "=" + item));
                    text = String.join("|", parts);
                } else {
                    text = value.toString();
                }
                out.add(snake(component.getName()) + "\t" + text);
            }
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
        return out;
    }

    private static String snake(String name) {
        return name.replaceAll("([A-Z])", "_$1").toLowerCase(java.util.Locale.ROOT);
    }

    @Test
    void capturedRepliesMatchPython() throws IOException {
        String text;
        try (InputStream in = BlockPropertiesTest.class.getResourceAsStream("/block_properties.txt")) {
            text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        int blocks = 0;
        for (String block : text.split("\\r?\\n\\r?\\n")) {
            if (block.isBlank()) {
                continue;
            }
            List<String> lines = List.of(block.strip().split("\\r?\\n"));
            String[] head = lines.get(0).split("\t");
            BlockProperties props = BlockProperties.parse(ByteWriter.unhex(head[2]), Long.parseLong(head[1], 16));
            assertEquals(lines.subList(1, lines.size()), lines(props), head[0]);
            blocks++;
        }
        assertEquals(5, blocks);
    }

    @Test
    void accessors() throws IOException {
        BlockProperties props = BlockProperties.parse(ByteWriter.unhex(
                "000000000305a18a0e000a940e2800a3816900151147545f456c656d656e746172795f4f7074a2"), 0x8a0e000aL);
        assertEquals("GT_Elementary_Opt", props.name());
        assertEquals("DB", props.blockType());
        assertEquals("unknown", props.dbKind()); // neither an IdentES document nor a type-info RID
        assertNull(props.lastLoaded());
        assertEquals("DB", BlockProperties.languageName(5));
        assertEquals("language 9", BlockProperties.languageName(9));
        assertEquals("en-US", BlockProperties.languageTag(1033));
        assertEquals("1081", BlockProperties.languageTag(1081));
        BlockProperties loaded = new BlockProperties(null, null, null, null, null, null, null, null, 1797101775546246001L,
                Map.of(), Map.of(), null, null, null, null, null, null, null, null, null, null);
        assertEquals(Instant.parse("2026-12-12T18:56:15.546246001Z"), loaded.lastLoaded());
        assertThrows(S7CommPlusException.class, () -> BlockProperties.parse(ByteWriter.unhex("00a18a0e000a"), 0x8a0e000aL));
        assertThrows(S7CommPlusException.class, () -> BlockProperties.parse(ByteWriter.unhex("00"), 0x8a0e000aL));
    }

    @Test
    void technologyObject() throws IOException {
        // The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600, type info 0x02040035 (lab, 2026-12-17)
        BlockProperties props = BlockProperties.parse(ByteWriter.unhex(
                "000000000305a18a0e014da3782800a38169001505417869735fa2"), 0x8a0e014dL);
        assertEquals("DB", props.blockType());
        assertEquals("technology_object", BlockProperties.datablockKind(Map.of(), 0x02040035L, 333L));
        assertEquals("technology_object",
                BlockProperties.datablockKind(Map.of("type", "IDBofFBT", "oftype", "FBT"), 0x02040035L, 333L));
        assertEquals("instance", BlockProperties.datablockKind(Map.of(), 0x02050087L, 30000L)); // an F-runtime DB
        Client.ProgramObject axis = new Client.ProgramObject(0x8a0e014dL, Protocol.Ids.TECHNOLOGY_OBJECT_CLASS_RID,
                "SpeedAxis_1", null);
        assertTrue(axis.isDatablock());
        assertEquals(333L, axis.number());
        assertFalse(new Client.ProgramObject(0x02040035L, Protocol.Ids.TECHNOLOGY_OBJECT_CLASS_RID, "", null)
                .isDatablock());
    }

    @Test
    void blobs() throws IOException {
        // s7commplus compress_blob against LineComm 0x98000001, behind a two-byte prefix
        byte[] data = ByteWriter.unhex("0102787d3c55436ab3c17024d41843a01c36ed608d4a76ee4587f71c9e9f6aa30f576367a30f3501"
                + "c12ab6030073952293");
        String expected = "<Comments><Comment Path=\"1\"><DictEntry Language=\"en-US\">Grüße</DictEntry></Comment></Comments>";
        assertEquals(expected, Blobs.decompress(data, 2));
        List<Blobs.PresetStream> streams = Blobs.presetStreams(data);
        assertEquals(1, streams.size());
        assertEquals("LineComm", streams.get(0).preset().kind());
        assertEquals(0x98000001L, streams.get(0).preset().version());
        assertEquals("Comments", streams.get(0).xml().getDocumentElement().getTagName());
        assertEquals(expected, Blobs.findAndDecompress(data));
        assertEquals("plain <x/>", Blobs.findAndDecompress(ByteWriter.unhex("ff789c2bc849cccc53b0a9d0b7030014450356")));
        assertNull(Blobs.findAndDecompress(ByteWriter.unhex("0001020304")));
        assertEquals(19, Blobs.presets().size());
        assertThrows(S7CommPlusException.class, () -> Blobs.decompress(ByteWriter.unhex("787d01020304ffff"), 0));
        assertThrows(S7CommPlusException.class, () -> Blobs.decompress(ByteWriter.unhex("789c2bc849cccc53b0"), 0));
        assertThrows(S7CommPlusException.class, () -> Blobs.parseXml("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>"));
    }

    @Test
    void dictionariesLoadFromAFolder(@TempDir Path dir) throws IOException {
        for (Blobs.Preset preset : Blobs.presets().values()) {
            assertTrue(Blobs.dictionaryLoaded(preset.adler()), preset.kind()); // the test class path has them
        }
        String file = "4b8416f0_IntfDesc_90000001.xml";
        try (InputStream in = Blobs.class.getResourceAsStream("zlib_dicts/" + file)) {
            Files.write(dir.resolve(file), in.readAllBytes());
        }
        assertEquals(1, Blobs.loadDictionaries(dir));
        Files.writeString(dir.resolve(file), "not the dictionary");
        assertThrows(IOException.class, () -> Blobs.loadDictionaries(dir));
        assertEquals(0, Blobs.loadDictionaries(dir.resolve("missing")));
    }
}
