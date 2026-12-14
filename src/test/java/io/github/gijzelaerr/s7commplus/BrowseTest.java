package io.github.gijzelaerr.s7commplus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Browse helpers against values s7commplus computes (vectors from its codec and typeinfo modules). */
class BrowseTest {
    private static String hex(byte[] data) {
        return ByteWriter.hex(data);
    }

    private static byte[] unhex(String text) {
        return ByteWriter.unhex(text);
    }

    @Test
    void typedValuesMatchPython() {
        assertEquals("0007ff9c", hex(Requests.typedValue(7, unhex("ff9c"))));
        assertEquals("00087e", hex(Requests.typedValue(8, unhex("fffffffe"))));
        assertEquals("000887c440", hex(Requests.typedValue(8, unhex("0001e240"))));
        assertEquals("000487c440", hex(Requests.typedValue(4, unhex("0001e240"))));
        assertEquals("0005c08080808080808001", hex(Requests.typedValue(5, unhex("8000000000000001"))));
        assertEquals("0009ffc080808080808000", hex(Requests.typedValue(9, unhex("ff00000000000000"))));
        assertEquals("00118064", hex(Requests.typedValue(17, unhex("0000000000000064"))));
        assertEquals("000e3fc00000", hex(Requests.typedValue(14, unhex("3fc00000"))));
        assertEquals("00140003010203", hex(Requests.typedValue(20, unhex("010203"))));
        assertEquals("001904fe026869", hex(Requests.typedValue(25, unhex("fe026869"))));
        assertEquals("0015026869", hex(Requests.typedValue(21, unhex("6869"))));
        assertEquals("000101", hex(Requests.typedValue(1, unhex("01"))));
        assertEquals("1002040a026869", hex(Requests.arrayValue(2, unhex("0a026869"))));
        assertEquals("100303000a00020068", hex(Requests.arrayValue(3, unhex("000a00020068"))));
        assertThrows(IllegalArgumentException.class, () -> Requests.typedValue(7, unhex("01")));
        assertThrows(IllegalArgumentException.class, () -> Requests.arrayValue(3, unhex("010203")));
    }

    @Test
    void sizesMatchPython() {
        // s7commplus typeinfo.datatype_size(code, string_len=7) for every Softdatatype.
        String python = "0:0,1:1,2:1,3:1,4:2,5:2,6:4,7:4,8:4,9:2,10:4,11:4,12:2,14:8,15:0,16:0,17:0,18:0,19:9,20:6,21:0,22:10,23:0,24:0,25:0,26:0,28:0,29:0,40:1,48:8,49:8,50:8,51:8,52:1,53:2,54:4,55:1,61:2,62:18,63:0,64:8,65:8,66:8,67:12,96:10,128:4,129:4,130:4,134:4,144:2,145:2,146:2,147:2,148:2,149:2,150:2,151:2,152:2,153:2,154:2,155:2,156:2,160:2,161:2,162:2,163:2,164:2,168:2,169:2,170:2,171:4,173:2,174:2,175:2,192:2,193:2,195:2,196:2,197:2,200:1,201:4,208:2,209:2,210:2";
        for (String pair : python.split(",")) {
            String[] kv = pair.split(":");
            int id = Integer.parseInt(kv[0]);
            assertEquals(Integer.parseInt(kv[1]), Softdatatype.size(id, 7), "softdatatype " + id);
        }
    }

    @Test
    void symbolicAddressPicksTheSubArea() {
        assertEquals("0088d0b8800602937609", hex(Requests.symbolicAddress(0x8a0e0006L, List.of(9L), 0).bytes()));
        assertEquals("0052019d18", hex(Requests.symbolicAddress(82, List.of(), 0).bytes()));
    }

    @Test
    void malformedTypeInfoIsRefused() throws Exception {
        // A container object whose child type object is cut inside its vartype list.
        byte[] reply = unhex("00" + "a100000219" + "8416" + "00" + "00" + "a192000029" + "837f" + "00" + "00" + "ab" + "0010" + "00000000");
        assertThrows(S7CommPlusException.class, () -> TypeInfoTree.extractTypeInfoObjects(reply));
        assertEquals(List.of(), TypeInfoTree.extractTypeInfoObjects(unhex("00")));
    }
}
