package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.List;

/** Queries over a decoded object tree. */
public final class ObjectTree {
    private ObjectTree() {}

    /**
     * The attributes ({@link Item.Attribute} or {@link Item.AttributeStruct}) of the tree's
     * outermost object, in order, leaving out those of nested objects and struct members.
     */
    public static List<Item> topAttributes(List<Item> items) {
        List<Item> result = new ArrayList<>();
        int objects = 0;
        int structs = 0;
        for (Item item : items) {
            if (objects == 1 && structs == 0 && (item instanceof Item.Attribute || item instanceof Item.AttributeStruct)) {
                result.add(item);
            }
            if (item instanceof Item.ObjectStart) {
                objects++;
            } else if (item instanceof Item.ObjectEnd) {
                objects--;
            } else if (item instanceof Item.AttributeStruct || item instanceof Item.MemberStruct) {
                structs++;
            } else if (item instanceof Item.StructEnd) {
                structs--;
            }
        }
        return result;
    }

    /** The last attribute value with this id anywhere in the tree, or null. */
    public static Value attribute(List<Item> items, long id) {
        Value found = null;
        for (Item item : items) {
            if (item instanceof Item.Attribute && ((Item.Attribute) item).id() == id) {
                found = ((Item.Attribute) item).value();
            }
        }
        return found;
    }

    /**
     * The decimal integer Python's {@code int()} gives a scalar of an integer datatype, or null
     * for other values.
     */
    public static String pythonInt(Value value) {
        if (!(value instanceof Value.Scalar)) {
            return null;
        }
        PValue v = ((Value.Scalar) value).value();
        long bits = v.bits();
        switch (v.datatype()) {
            case DataType.BOOL:
                return bits == 0 ? "0" : "1";
            case DataType.USINT: case DataType.BYTE: case DataType.UINT: case DataType.WORD:
            case DataType.UDINT: case DataType.AID: case DataType.DWORD: case DataType.RID:
                return Long.toString(bits);
            case DataType.SINT:
                return Long.toString((byte) bits);
            case DataType.INT:
                return Long.toString((short) bits);
            case DataType.DINT: case DataType.LINT: case DataType.TIMESPAN:
                return Long.toString(bits);
            case DataType.ULINT: case DataType.LWORD: case DataType.TIMESTAMP:
                return Long.toUnsignedString(bits);
            default:
                return null;
        }
    }
}
