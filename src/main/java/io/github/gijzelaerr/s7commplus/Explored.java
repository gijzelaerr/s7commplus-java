package io.github.gijzelaerr.s7commplus;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** An object of an EXPLORE reply with its own attributes and the objects in it. */
final class Explored {
    final long relationId;
    final long classId;
    /** The attributes by id; null for one that is a struct. */
    final Map<Long, Value> attributes = new LinkedHashMap<>();
    final List<Explored> children = new ArrayList<>();

    private Explored(long relationId, long classId) {
        this.relationId = relationId;
        this.classId = classId;
    }

    /** The outermost objects of decoded trees. */
    static List<Explored> of(List<List<Item>> trees) {
        List<Explored> roots = new ArrayList<>();
        for (List<Item> tree : trees) {
            Deque<Explored> open = new ArrayDeque<>();
            for (Item item : tree) {
                if (item instanceof Item.ObjectStart start) {
                    Explored object = new Explored(start.relationId(), start.classId());
                    (open.isEmpty() ? roots : open.peek().children).add(object);
                    open.push(object);
                } else if (item instanceof Item.ObjectEnd) {
                    open.pop();
                } else if (item instanceof Item.Attribute attribute) {
                    open.peek().attributes.put(attribute.id(), attribute.value());
                } else if (item instanceof Item.AttributeStruct struct) {
                    open.peek().attributes.put(struct.id(), null);
                }
            }
        }
        return roots;
    }

    /**
     * The outermost objects of an EXPLORE reply whose return value was checked. A PLC sends the
     * ExploreId, and the IntegrityId in a session with one, before the objects.
     */
    static List<Explored> parse(byte[] reply, boolean integrityId) throws S7CommPlusException {
        try {
            ByteReader in = new ByteReader(reply);
            in.vlqU64();
            if (!in.atEnd() && in.peek() != Protocol.Element.START_OF_OBJECT) {
                in.u32();
                if (integrityId) {
                    in.vlqU32();
                }
            }
            return of(OracleKinds.trees(in));
        } catch (DecodeException e) {
            throw new S7CommPlusException("EXPLORE reply is truncated or malformed: " + e.getMessage(), e);
        }
    }

    /** The object and everything in it, each object before its children. */
    List<Explored> walk() {
        List<Explored> out = new ArrayList<>();
        Deque<Explored> pending = new ArrayDeque<>(List.of(this));
        while (!pending.isEmpty()) {
            Explored object = pending.pop();
            out.add(object);
            for (int i = object.children.size() - 1; i >= 0; i--) {
                pending.push(object.children.get(i));
            }
        }
        return out;
    }

    static Explored find(List<Explored> roots, long relationId) throws S7CommPlusException {
        for (Explored root : roots) {
            for (Explored object : root.walk()) {
                if (object.relationId == relationId) {
                    return object;
                }
            }
        }
        throw new S7CommPlusException(String.format("EXPLORE reply holds no object 0x%08X", relationId));
    }

    private PValue scalar(long id, int datatype) {
        return attributes.get(id) instanceof Value.Scalar s && s.value().datatype() == datatype ? s.value() : null;
    }

    /** A BLOB attribute, or null. */
    byte[] blob(long id) {
        PValue value = scalar(id, DataType.BLOB);
        return value == null ? null : value.data();
    }

    /** The BLOBs of a sparse array by key; of a repeated key the last one counts. */
    Map<Long, byte[]> sparseBlobs(long id) {
        Map<Long, byte[]> out = new TreeMap<>();
        if (attributes.get(id) instanceof Value.Sparse sparse && sparse.datatype() == DataType.BLOB) {
            for (Value.Entry entry : sparse.entries()) {
                out.put(entry.key(), entry.value().data());
            }
        }
        return out;
    }

    /** A BLOB attribute, or the first BLOB of a sparse array that holds something; empty without one. */
    byte[] firstBlob(long id) {
        byte[] blob = blob(id);
        if (blob != null) {
            return blob;
        }
        for (byte[] entry : sparseBlobs(id).values()) {
            if (entry.length > 0) {
                return entry;
            }
        }
        return new byte[0];
    }

    /** An integer attribute that is not negative, as its unsigned 64 bits; null without one. */
    Long unsigned(long id) {
        Value value = attributes.get(id);
        String text = value == null || value.datatype() == DataType.BOOL ? null : ObjectTree.pythonInt(value);
        BigInteger number = text == null ? null : new BigInteger(text);
        return number == null || number.signum() < 0 ? null : number.longValue();
    }

    /** A BOOL attribute, or null. */
    Boolean bool(long id) {
        PValue value = scalar(id, DataType.BOOL);
        return value == null ? null : value.bits() != 0;
    }

    /** A WSTRING attribute; empty without one. */
    String text(long id) {
        PValue value = scalar(id, DataType.WSTRING);
        return value == null ? "" : new String(value.data(), StandardCharsets.UTF_8);
    }
}
