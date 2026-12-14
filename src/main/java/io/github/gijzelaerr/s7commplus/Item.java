package io.github.gijzelaerr.s7commplus;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * One element of an object tree, read as a flat sequence with a stack of open objects and
 * structs (lean-s7commplus {@code Tree.lean}):
 *
 * <ul>
 *   <li>{@code A1} relation id (big-endian), class id, class flags, attribute id (VLQs) and,
 *       when the attribute id is not 0, its flags: start of an object;
 *   <li>{@code A2}: end of an object;
 *   <li>{@code A3} attribute id and a value (a struct value opens a struct);
 *   <li>{@code A4} relation id and a big-endian target;
 *   <li>{@code AB}, {@code AC}: vartype and varname lists;
 *   <li>inside a struct, a key and a value, or {@code 0x00} to close it.
 * </ul>
 */
public interface Item {
    byte[] encode();

    /** Whether the item belongs inside a struct. */
    default boolean inStruct() {
        return false;
    }

    record ObjectStart(long relationId, long classId, long classFlags, long attributeId, long attributeFlags)
            implements Item {
        @Override
        public byte[] encode() {
            ByteWriter out = new ByteWriter().u8(0xa1).u32(relationId).vlqU32(classId).vlqU32(classFlags)
                    .vlqU32(attributeId);
            if (attributeId != 0) {
                out.vlqU32(attributeFlags);
            }
            return out.toByteArray();
        }
    }

    record ObjectEnd() implements Item {
        @Override
        public byte[] encode() {
            return new byte[] {(byte) 0xa2};
        }
    }

    record Attribute(long id, Value value) implements Item {
        @Override
        public byte[] encode() {
            return new ByteWriter().u8(0xa3).vlqU32(id).bytes(value.encode()).toByteArray();
        }
    }

    record AttributeStruct(long id, long structId) implements Item {
        @Override
        public byte[] encode() {
            return new ByteWriter().u8(0xa3).vlqU32(id).u8(0).u8(DataType.STRUCT).u32(structId).toByteArray();
        }
    }

    record Relation(long id, long target) implements Item {
        @Override
        public byte[] encode() {
            return new ByteWriter().u8(0xa4).vlqU32(id).u32(target).toByteArray();
        }
    }

    record Vartypes(TypeInfo.VartypeList list) implements Item {
        @Override
        public byte[] encode() {
            return ByteWriter.concat(new byte[] {(byte) 0xab}, list.encode());
        }
    }

    record Varnames(TypeInfo.VarnameList list) implements Item {
        @Override
        public byte[] encode() {
            return ByteWriter.concat(new byte[] {(byte) 0xac}, list.encode());
        }
    }

    record Member(long key, Value value) implements Item {
        @Override
        public byte[] encode() {
            return new ByteWriter().vlqU32(key).bytes(value.encode()).toByteArray();
        }

        @Override
        public boolean inStruct() {
            return true;
        }
    }

    record MemberStruct(long key, long structId) implements Item {
        @Override
        public byte[] encode() {
            return new ByteWriter().vlqU32(key).u8(0).u8(DataType.STRUCT).u32(structId).toByteArray();
        }

        @Override
        public boolean inStruct() {
            return true;
        }
    }

    record StructEnd() implements Item {
        @Override
        public byte[] encode() {
            return new byte[] {0};
        }

        @Override
        public boolean inStruct() {
            return true;
        }
    }

    /** The items back to back. */
    static byte[] encodeAll(List<Item> items) {
        ByteWriter out = new ByteWriter();
        for (Item item : items) {
            out.bytes(item.encode());
        }
        return out.toByteArray();
    }

    /** Whether the next value opens a struct ({@code 00 17}); then reads its id, else returns -1. */
    private static long structSlot(ByteReader in) throws DecodeException {
        int start = in.offset();
        int flags = in.u8();
        int datatype = in.u8();
        if (flags == 0x00 && datatype == DataType.STRUCT) {
            return in.u32();
        }
        in.seek(start);
        return -1;
    }

    private static Item decodeObjectItem(ByteReader in) throws DecodeException {
        int tag = in.u8();
        switch (tag) {
            case 0xa1: {
                long relationId = in.u32();
                long classId = in.vlqU32();
                long classFlags = in.vlqU32();
                long attributeId = in.vlqU32();
                long attributeFlags = attributeId == 0 ? 0 : in.vlqU32();
                return new ObjectStart(relationId, classId, classFlags, attributeId, attributeFlags);
            }
            case 0xa2:
                return new ObjectEnd();
            case 0xa3: {
                long id = in.vlqU32();
                long structId = structSlot(in);
                return structId >= 0 ? new AttributeStruct(id, structId) : new Attribute(id, Value.decode(in));
            }
            case 0xa4: {
                long id = in.vlqU32();
                return new Relation(id, in.u32());
            }
            case 0xab:
                return new Vartypes(TypeInfo.VartypeList.decode(in));
            case 0xac:
                return new Varnames(TypeInfo.VarnameList.decode(in));
            default:
                throw DecodeException.invalid("unsupported object element " + tag);
        }
    }

    private static Item decodeStructItem(ByteReader in) throws DecodeException {
        if (in.peek() == 0x00) {
            in.u8();
            return new StructEnd();
        }
        long key = in.vlqU32();
        if (key == 0) {
            throw DecodeException.invalid("struct member key 0");
        }
        long structId = structSlot(in);
        return structId >= 0 ? new MemberStruct(key, structId) : new Member(key, Value.decode(in));
    }

    /** Decodes one complete object tree, from its {@code A1} until the outermost object closes. */
    static List<Item> decodeTree(ByteReader in) throws DecodeException {
        List<Item> items = new ArrayList<>();
        Deque<Boolean> stack = new ArrayDeque<>(); // true: struct
        while (true) {
            boolean inStruct = !stack.isEmpty() && stack.peek();
            Item item = inStruct ? decodeStructItem(in) : decodeObjectItem(in);
            if (stack.isEmpty() && !(item instanceof ObjectStart)) {
                throw DecodeException.invalid("object tree does not start with an object");
            }
            items.add(item);
            if (item instanceof ObjectStart) {
                stack.push(false);
            } else if (item instanceof ObjectEnd || item instanceof StructEnd) {
                stack.pop();
                if (stack.isEmpty()) {
                    return items;
                }
            } else if (item instanceof AttributeStruct || item instanceof MemberStruct) {
                stack.push(true);
            }
        }
    }
}
