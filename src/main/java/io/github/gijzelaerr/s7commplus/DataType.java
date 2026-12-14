package io.github.gijzelaerr.s7commplus;

/** S7CommPlus wire datatypes (the second byte of a PValue). */
public final class DataType {
    private DataType() {}

    public static final int NULL = 0x00;
    public static final int BOOL = 0x01;
    public static final int USINT = 0x02;
    public static final int UINT = 0x03;
    public static final int UDINT = 0x04;
    public static final int ULINT = 0x05;
    public static final int SINT = 0x06;
    public static final int INT = 0x07;
    public static final int DINT = 0x08;
    public static final int LINT = 0x09;
    public static final int BYTE = 0x0a;
    public static final int WORD = 0x0b;
    public static final int DWORD = 0x0c;
    public static final int LWORD = 0x0d;
    public static final int REAL = 0x0e;
    public static final int LREAL = 0x0f;
    public static final int TIMESTAMP = 0x10;
    public static final int TIMESPAN = 0x11;
    public static final int RID = 0x12;
    public static final int AID = 0x13;
    public static final int BLOB = 0x14;
    public static final int WSTRING = 0x15;
    public static final int VARIANT = 0x16;
    public static final int STRUCT = 0x17;
    public static final int S7STRING = 0x19;

    /**
     * The size of an array element of a fixed-size datatype, or 0 when arrays of it are not
     * accepted (as {@code arrayElementSize} in lean-s7commplus {@code Tree.lean}).
     */
    public static int arrayElementSize(int datatype) {
        switch (datatype) {
            case BOOL: case USINT: case BYTE: case SINT:
                return 1;
            case UINT: case WORD: case INT:
                return 2;
            case REAL: case RID:
                return 4;
            case LREAL: case TIMESTAMP:
                return 8;
            default:
                return 0;
        }
    }
}
