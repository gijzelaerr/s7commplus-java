package io.github.gijzelaerr.s7commplus;

import java.util.HashMap;
import java.util.Map;

/**
 * PLC software datatype ids (the type of a browsed tag, not the PValue wire type), as
 * s7commplus {@code typeinfo.Softdatatype} lists them, with the PValue type each is read as
 * and the form {@code write_tags} sends (s7commplus {@code catalog._WIRE_TYPES} and
 * {@code _WRITE_FORMS}).
 */
public final class Softdatatype {
    private Softdatatype() {}

    public static final int BOOL = 1;
    public static final int CHAR = 3;
    public static final int STRING = 19;
    public static final int POINTER = 20;
    public static final int ANY = 22;
    public static final int BBOOL = 40;
    public static final int WSTRING = 62;
    public static final int DTL = 67;
    public static final int REMOTE = 96;

    /**
     * One datatype: its name, whether browse lists it as a tag, its PValue type (-1: none) and
     * the PValue type writes send (-1: not writable), as an array of that element when
     * {@code writeArray}.
     */
    public record Entry(int id, String name, boolean leaf, int wireType, int writeType, boolean writeArray) {}

    private static final Map<Integer, Entry> ENTRIES = new HashMap<>();

    private static void add(int id, String name, boolean leaf, int wireType, int writeType, boolean writeArray) {
        ENTRIES.put(id, new Entry(id, name, leaf, wireType, writeType, writeArray));
    }

    static {
        add(0, "VOID", false, -1, -1, false);
        add(1, "BOOL", true, 1, 1, false);
        add(2, "BYTE", true, 10, 10, false);
        add(3, "CHAR", true, 10, 2, false);
        add(4, "WORD", true, 11, 11, false);
        add(5, "INT", true, 7, 7, false);
        add(6, "DWORD", true, 12, 12, false);
        add(7, "DINT", true, 8, 8, false);
        add(8, "REAL", true, 14, 14, false);
        add(9, "DATE", true, 3, 3, false);
        add(10, "TIMEOFDAY", true, 4, 4, false);
        add(11, "TIME", true, 8, 8, false);
        add(12, "S5TIME", true, 11, 11, false);
        add(14, "DATEANDTIME", true, 16, 2, true);
        add(15, "INTERNETTIME", false, -1, -1, false);
        add(16, "ARRAY", false, -1, -1, false);
        add(17, "STRUCT", false, -1, -1, false);
        add(18, "ENDSTRUCT", false, -1, -1, false);
        add(19, "STRING", true, 25, 2, true);
        add(20, "POINTER", true, -1, -1, false);
        add(21, "MULTIFB", false, -1, -1, false);
        add(22, "ANY", true, -1, -1, false);
        add(23, "BLOCKFB", false, -1, -1, false);
        add(24, "BLOCKFC", false, -1, -1, false);
        add(25, "BLOCKDB", false, -1, -1, false);
        add(26, "BLOCKSDB", false, -1, -1, false);
        add(28, "COUNTER", false, -1, -1, false);
        add(29, "TIMER", false, -1, -1, false);
        add(40, "BBOOL", true, 1, 1, false);
        add(48, "LREAL", true, 15, 15, false);
        add(49, "ULINT", true, 5, 5, false);
        add(50, "LINT", true, 9, 9, false);
        add(51, "LWORD", true, 13, 13, false);
        add(52, "USINT", true, 2, 2, false);
        add(53, "UINT", true, 3, 3, false);
        add(54, "UDINT", true, 4, 4, false);
        add(55, "SINT", true, 6, 6, false);
        add(61, "WCHAR", true, 3, 3, false);
        add(62, "WSTRING", true, 21, 3, true);
        add(63, "VARIANT", false, -1, -1, false);
        add(64, "LTIME", true, 17, 17, false);
        add(65, "LTOD", true, 5, 5, false);
        add(66, "LDT", true, 16, 16, false);
        add(67, "DTL", false, -1, -1, false);
        add(96, "REMOTE", false, -1, -1, false);
        add(128, "AOMIDENT", true, 12, 12, false);
        add(129, "EVENT_ANY", true, 12, 12, false);
        add(130, "EVENT_ATT", true, 12, 12, false);
        add(134, "EVENT_HWINT", true, 12, 12, false);
        add(144, "HW_ANY", true, 11, 11, false);
        add(145, "HW_IOSYSTEM", true, 11, 11, false);
        add(146, "HW_DPMASTER", true, 11, 11, false);
        add(147, "HW_DEVICE", true, 11, 11, false);
        add(148, "HW_DPSLAVE", true, 11, 11, false);
        add(149, "HW_IO", true, 11, 11, false);
        add(150, "HW_MODULE", true, 11, 11, false);
        add(151, "HW_SUBMODULE", true, 11, 11, false);
        add(152, "HW_HSC", true, 11, 11, false);
        add(153, "HW_PWM", true, 11, 11, false);
        add(154, "HW_PTO", true, 11, 11, false);
        add(155, "HW_INTERFACE", true, 11, 11, false);
        add(156, "HW_IEPORT", true, 11, 11, false);
        add(160, "OB_ANY", true, 7, 7, false);
        add(161, "OB_DELAY", true, 7, 7, false);
        add(162, "OB_TOD", true, 7, 7, false);
        add(163, "OB_CYCLIC", true, 7, 7, false);
        add(164, "OB_ATT", true, 7, 7, false);
        add(168, "CONN_ANY", true, 11, 11, false);
        add(169, "CONN_PRG", true, 11, 11, false);
        add(170, "CONN_OUC", true, 11, 11, false);
        add(171, "CONN_R_ID", true, 12, 12, false);
        add(173, "PORT", true, 3, 3, false);
        add(174, "RTM", true, 3, 3, false);
        add(175, "PIP", true, 3, 3, false);
        add(192, "OB_PCYCLE", true, 7, 7, false);
        add(193, "OB_HWINT", true, 7, 7, false);
        add(195, "OB_DIAG", true, 7, 7, false);
        add(196, "OB_TIMEERROR", true, 7, 7, false);
        add(197, "OB_STARTUP", true, 7, 7, false);
        add(200, "OPC_UA_LOCALIZEDTEXTENCODINGMASK", true, 10, 10, false);
        add(201, "OPC_UA_BYTESTRINGACTUALLENGTH", true, 4, 4, false);
        add(208, "DB_ANY", true, 3, 3, false);
        add(209, "DB_WWW", true, 3, 3, false);
        add(210, "DB_DYN", true, 3, 3, false);
    }

    /** The datatype, or null for an id s7commplus does not know. */
    public static Entry get(int id) {
        return ENTRIES.get(id);
    }

    /** The datatype's name, or its decimal id when unknown (as s7commplus browse() reports it). */
    public static String name(int id) {
        Entry entry = ENTRIES.get(id);
        return entry == null ? Integer.toString(id) : entry.name();
    }

    /** Whether browse lists a member of this type as a tag. */
    public static boolean isLeaf(int id) {
        Entry entry = ENTRIES.get(id);
        return entry != null && entry.leaf();
    }

    /**
     * An element's byte stride (s7commplus {@code typeinfo.datatype_size}); {@code stringLength}
     * is only used for STRING and WSTRING.
     */
    public static int size(int id, int stringLength) {
        switch (id) {
            case 1: case 2: case 3: case 52: case 55: case 40: case 200:
                return 1;
            case 4: case 5: case 53: case 9: case 12: case 61:
            case 144: case 145: case 146: case 147: case 148: case 149: case 150: case 151: case 152: case 153:
            case 154: case 155: case 156: case 160: case 161: case 162: case 163: case 164: case 168: case 169:
            case 170: case 173: case 174: case 175: case 192: case 193: case 195: case 196: case 197:
            case 208: case 209: case 210:
                return 2;
            case 6: case 7: case 8: case 10: case 11: case 54: case 128: case 129: case 130: case 134: case 171: case 201:
                return 4;
            case 48: case 49: case 50: case 51: case 14: case 64: case 65: case 66:
                return 8;
            case DTL:
                return 12;
            case POINTER:
                return 6;
            case ANY: case REMOTE:
                return 10;
            case STRING:
                return stringLength + 2;
            case WSTRING:
                return 2 * (stringLength + 2);
            default:
                return 0;
        }
    }
}
