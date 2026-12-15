package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The vartype ({@code 0xAB}) and varname ({@code 0xAC}) lists of a type object, as
 * s7commplus-lean {@code TypeInfo.lean} decodes them: blocks that each start with a big-endian
 * 16-bit length, closed by a block of length 0. The first block of a vartype list starts with a
 * 4-byte FirstId. An element must end exactly at its block's end.
 */
public final class TypeInfo {
    private TypeInfo() {}

    /** The byte size of each POffsetInfoType, by the selector in bits 12-15 of the attribute flags. */
    static int offsetInfoSize(int kind) {
        switch (kind) {
            case 0: return 104;
            case 1: case 8: return 4;
            case 2: case 9: return 12;
            case 3: case 10: return 20;
            case 4: case 11: return 68;
            case 5: case 12: return 32;
            case 6: case 13: return 48;
            case 7: case 14: return 96;
            case 15: return 40;
            default: return 0;
        }
    }

    /** One vartype entry: a 12-byte header and the POffsetInfoType its flags select. */
    public record VartypeElement(byte[] header, byte[] offsetInfo) {
        private static long le32(byte[] data, int index) {
            return (data[index] & 0xffL) | (data[index + 1] & 0xffL) << 8 | (data[index + 2] & 0xffL) << 16
                    | (data[index + 3] & 0xffL) << 24;
        }

        public long lid() {
            return le32(header, 0);
        }

        public long symbolCrc() {
            return le32(header, 4);
        }

        public int softdatatype() {
            return header[8] & 0xff;
        }

        public int attributeFlags() {
            return (header[9] & 0xff) << 8 | (header[10] & 0xff);
        }

        public int bitOffsetFlags() {
            return header[11] & 0xff;
        }

        /** The POffsetInfoType selector. */
        public int kind() {
            return (header[9] & 0xff) >>> 4;
        }

        byte[] encode() {
            return ByteWriter.concat(header, offsetInfo);
        }

        static VartypeElement decode(ByteReader in) throws DecodeException {
            byte[] header = in.bytes(12);
            byte[] info = in.bytes(offsetInfoSize((header[9] & 0xff) >>> 4));
            return new VartypeElement(header, info);
        }
    }

    interface ElementDecoder<T> {
        T decode(ByteReader in) throws DecodeException;
    }

    interface ElementEncoder<T> {
        byte[] encode(T element);
    }

    /** A blocked list: the first block's prefix and the elements of each block. */
    public record Blocked<T>(byte[] firstPrefix, List<List<T>> blocks) {
        public Blocked {
            List<List<T>> copy = new ArrayList<>();
            for (List<T> block : blocks) {
                copy.add(Collections.unmodifiableList(new ArrayList<>(block)));
            }
            blocks = Collections.unmodifiableList(copy);
        }

        public List<T> elements() {
            List<T> all = new ArrayList<>();
            for (List<T> block : blocks) {
                all.addAll(block);
            }
            return all;
        }

        byte[] encode(ElementEncoder<T> encoder) {
            ByteWriter out = new ByteWriter();
            boolean first = true;
            for (List<T> block : blocks) {
                ByteWriter body = new ByteWriter();
                if (first) {
                    body.bytes(firstPrefix);
                    first = false;
                }
                for (T element : block) {
                    body.bytes(encoder.encode(element));
                }
                out.u16(body.size()).bytes(body.toByteArray());
            }
            return out.u16(0).toByteArray();
        }

        private static <T> List<T> untilEnd(ElementDecoder<T> decoder, byte[] body, int start) throws DecodeException {
            ByteReader in = new ByteReader(body, start, body.length);
            List<T> elements = new ArrayList<>();
            while (!in.atEnd()) {
                elements.add(decoder.decode(in));
            }
            return elements;
        }

        static <T> Blocked<T> decode(ElementDecoder<T> decoder, int prefixSize, ByteReader in) throws DecodeException {
            int length = in.u16();
            if (length == 0) {
                return new Blocked<>(new byte[0], List.of());
            }
            byte[] body = in.bytes(length);
            if (body.length < prefixSize) {
                throw DecodeException.invalid("list block shorter than its prefix");
            }
            List<List<T>> blocks = new ArrayList<>();
            blocks.add(untilEnd(decoder, body, prefixSize));
            while (true) {
                length = in.u16();
                if (length == 0) {
                    break;
                }
                blocks.add(untilEnd(decoder, in.bytes(length), 0));
            }
            return new Blocked<>(java.util.Arrays.copyOf(body, prefixSize), blocks);
        }
    }

    /** A vartype list (after its {@code 0xAB} tag). */
    public record VartypeList(Blocked<VartypeElement> list) {
        public List<VartypeElement> elements() {
            return list.elements();
        }

        public byte[] encode() {
            return list.encode(VartypeElement::encode);
        }

        public static VartypeList decode(ByteReader in) throws DecodeException {
            return new VartypeList(Blocked.decode(VartypeElement::decode, 4, in));
        }
    }

    /** A varname list (after its {@code 0xAC} tag): names as bytes. */
    public record VarnameList(Blocked<byte[]> list) {
        public List<byte[]> names() {
            return list.elements();
        }

        public byte[] encode() {
            return list.encode(name -> new ByteWriter().u8(name.length).bytes(name).u8(0).toByteArray());
        }

        static byte[] decodeName(ByteReader in) throws DecodeException {
            int length = in.u8();
            byte[] name = in.bytes(length);
            if (in.u8() != 0) {
                throw DecodeException.invalid("name not followed by a zero byte");
            }
            return name;
        }

        public static VarnameList decode(ByteReader in) throws DecodeException {
            return new VarnameList(Blocked.decode(VarnameList::decodeName, 0, in));
        }
    }
}
