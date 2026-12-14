package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.List;

/**
 * One tag that {@link Client#browse()} lists, with the fields of s7commplus {@code browse()}:
 * the symbolic name, the access sequence (hex: the access area, then the LIDs), the software
 * datatype, the optimized and standard-access byte and bit offsets, the symbol CRC, the array
 * dimensions it sits in and the declared length of a STRING or WSTRING.
 */
public record Tag(
        String name,
        String accessSequence,
        int softdatatype,
        long optAddress,
        int optBitOffset,
        long nonoptAddress,
        long nonoptBitOffset,
        long symbolCrc,
        List<Dimension> arrayDimensions,
        int stringLength) {

    /** One array dimension: its lower bound and element count. */
    public record Dimension(long lowerBound, long elementCount) {}

    public Tag {
        arrayDimensions = List.copyOf(arrayDimensions);
    }

    /** The datatype name s7commplus reports, or the id in decimal when unknown. */
    public String dataType() {
        return Softdatatype.name(softdatatype);
    }

    private long[] parts() {
        String[] text = accessSequence.split("\\.", -1);
        if (text.length < 2) {
            throw new IllegalArgumentException("Tag " + name + " has an invalid access sequence");
        }
        long[] parts = new long[text.length];
        for (int i = 0; i < text.length; i++) {
            if (text[i].isEmpty()) {
                throw new IllegalArgumentException("Tag " + name + " has an invalid access sequence");
            }
            parts[i] = Long.parseLong(text[i], 16);
        }
        return parts;
    }

    /** The access area: a data block's RID, or a native area's. */
    public long accessArea() {
        return parts()[0];
    }

    /** The LID path below the access area. */
    public List<Long> lids() {
        long[] parts = parts();
        List<Long> lids = new ArrayList<>();
        for (int i = 1; i < parts.length; i++) {
            lids.add(parts[i]);
        }
        return lids;
    }

    /**
     * This tag's raw bytes as a Java value ({@link Values#decode}); bytes that are not a value
     * of its type come back unchanged.
     */
    public Object decodeValue(byte[] raw) {
        return Values.decode(softdatatype, raw);
    }

    /**
     * A Java value as this tag's raw bytes ({@link Values#encode}), in the layout
     * {@link Client#readTags} returns and {@link Client#writeTags} takes.
     *
     * @throws IllegalArgumentException if the value does not fit the tag
     */
    public byte[] encodeValue(Object value) {
        return Values.encode(softdatatype, value, stringLength);
    }
}
