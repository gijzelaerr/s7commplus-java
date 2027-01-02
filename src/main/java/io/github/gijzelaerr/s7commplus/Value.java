package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * An attribute or member value: a scalar PValue, a fixed-size array, an array of BLOBs or a
 * sparse array of BLOBs or WSTRINGs (s7commplus-lean {@code Tree.lean}).
 */
public interface Value {
    /** The value's datatype byte. */
    int datatype();

    /** The value on the wire, flags byte first. */
    byte[] encode();

    /** The value's bytes as s7commplus {@code decode_pvalue_to_bytes} returns them. */
    byte[] rawBytes();

    /** A scalar value. */
    record Scalar(PValue value) implements Value {
        @Override
        public int datatype() {
            return value.datatype();
        }

        @Override
        public byte[] encode() {
            return value.encode();
        }

        @Override
        public byte[] rawBytes() {
            return value.rawBytes();
        }
    }

    /** Flags {@code 0x10}, {@code 0x20} or {@code 0x90}: a count and fixed-size elements, kept as their bytes. */
    record Array(int datatype, byte[] elements) implements Value {
        public Array {
            elements = elements.clone();
        }

        @Override
        public byte[] elements() {
            return elements.clone();
        }

        public int count() {
            return elements.length / DataType.arrayElementSize(datatype);
        }

        @Override
        public byte[] encode() {
            return new ByteWriter().u8(0x10).u8(datatype).vlqU32(count()).bytes(elements).toByteArray();
        }

        @Override
        public byte[] rawBytes() {
            return elements.clone();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Array && ((Array) other).datatype == datatype
                    && java.util.Arrays.equals(((Array) other).elements, elements);
        }

        @Override
        public int hashCode() {
            return 31 * datatype + java.util.Arrays.hashCode(elements);
        }
    }

    /** Flags {@code 0x10}, datatype BLOB: a count and that many BLOB bodies. */
    record BlobArray(List<PValue> values) implements Value {
        public BlobArray {
            values = Collections.unmodifiableList(new ArrayList<>(values));
        }

        @Override
        public int datatype() {
            return DataType.BLOB;
        }

        @Override
        public byte[] encode() {
            ByteWriter out = new ByteWriter().u8(0x10).u8(DataType.BLOB).vlqU32(values.size());
            for (PValue value : values) {
                out.bytes(value.encodeBody());
            }
            return out.toByteArray();
        }

        @Override
        public byte[] rawBytes() {
            ByteWriter out = new ByteWriter();
            for (PValue value : values) {
                out.bytes(value.rawBytes());
            }
            return out.toByteArray();
        }
    }

    /** One entry of a sparse array. */
    record Entry(long key, PValue value) {}

    /** Flags {@code 0x40}: entries of a nonzero key and a value body, closed by key 0. */
    record Sparse(int datatype, List<Entry> entries) implements Value {
        public Sparse {
            entries = Collections.unmodifiableList(new ArrayList<>(entries));
        }

        @Override
        public byte[] encode() {
            ByteWriter out = new ByteWriter().u8(0x40).u8(datatype);
            for (Entry entry : entries) {
                out.vlqU32(entry.key()).bytes(entry.value().encodeBody());
            }
            return out.vlqU32(0).toByteArray();
        }

        @Override
        public byte[] rawBytes() {
            ByteWriter out = new ByteWriter();
            for (Entry entry : entries) {
                out.bytes(entry.value().rawBytes());
            }
            return out.toByteArray();
        }
    }

    /**
     * Decodes a scalar value (flags {@code 0x00} or {@code 0x80}), a fixed-size array or an array
     * of BLOBs (flags {@code 0x10}, {@code 0x20} or {@code 0x90}), or a sparse array of BLOBs or WSTRINGs (flags
     * {@code 0x40}).
     */
    static Value decode(ByteReader in) throws DecodeException {
        int flags = in.peek();
        if (flags == 0x10 || flags == 0x20 || flags == 0x90) { // 0x20: an S7-1500 sends its project languages so
            in.u8();
            int datatype = in.u8();
            if (datatype == DataType.BLOB) {
                long count = in.vlqU32();
                List<PValue> values = new ArrayList<>();
                for (long i = 0; i < count; i++) {
                    values.add(PValue.decodeBlobBody(in));
                }
                return new BlobArray(values);
            }
            int size = DataType.arrayElementSize(datatype);
            if (size == 0) {
                throw DecodeException.invalid("unsupported array element datatype " + datatype);
            }
            long count = in.vlqU32();
            return new Array(datatype, in.bytes(count * size));
        }
        if (flags == 0x40) {
            in.u8();
            int datatype = in.u8();
            if (datatype != DataType.BLOB && datatype != DataType.WSTRING) {
                throw DecodeException.invalid("unsupported sparse array datatype " + datatype);
            }
            List<Entry> entries = new ArrayList<>();
            while (true) {
                long key = in.vlqU32();
                if (key == 0) {
                    return new Sparse(datatype, entries);
                }
                entries.add(new Entry(key, PValue.decodeBody(datatype, in)));
            }
        }
        return new Scalar(PValue.decode(in));
    }
}
