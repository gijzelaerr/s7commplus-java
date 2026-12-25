package io.github.gijzelaerr.s7commplus.sessionkey;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Checks the HMACs of a V3 reply split over several fragments (s7commplus {@code _fragment_hmac.py}).
 * The first fragment carries the standard HMAC-SHA256 under the session key. Later ones use, fixed
 * for the whole reply, one of: their own HMAC (independent, accepted from an S7-1200 only),
 * the state-resume chain of real firmware (the HMAC's inner and outer SHA-256 continued over each fragment), or PLCSIM's
 * feed-forward chain (HMAC over the previous tag and the data).
 */
public final class FragmentHmac {
    private static final int[] K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private enum Mode { UNKNOWN, INDEPENDENT, LEGACY, FEED_FORWARD }

    private final byte[] key;
    private byte[] inner;
    private byte[] outer;
    private long innerCount = 64;
    private long outerCount = 64;
    private byte[] last = new byte[0];
    private Mode mode = Mode.UNKNOWN;
    private final boolean acceptIndependent;

    /** Checks one reply of a PLC of the given key family. */
    public FragmentHmac(byte[] sessionKey, KeyFamily family) {
        if (sessionKey.length < 24) {
            throw new IllegalArgumentException("A V3 SessionKey must contain at least 24 bytes");
        }
        key = Arrays.copyOf(sessionKey, 24);
        acceptIndependent = family == KeyFamily.S7_1200;
    }

    /** SHA-256 continued from a digest state over data, padded for a total of {@code total} bytes. */
    static byte[] continueSha256(byte[] digest, byte[] data, long total) {
        int[] h = new int[8];
        for (int i = 0; i < 8; i++) {
            h[i] = ((digest[4 * i] & 0xff) << 24) | ((digest[4 * i + 1] & 0xff) << 16) | ((digest[4 * i + 2] & 0xff) << 8)
                    | (digest[4 * i + 3] & 0xff);
        }
        int pad = Math.floorMod(55 - data.length, 64);
        byte[] raw = new byte[data.length + 1 + pad + 8];
        System.arraycopy(data, 0, raw, 0, data.length);
        raw[data.length] = (byte) 0x80;
        long bits = total * 8;
        for (int i = 0; i < 8; i++) {
            raw[raw.length - 1 - i] = (byte) (bits >>> (8 * i));
        }
        int[] w = new int[64];
        for (int off = 0; off < raw.length; off += 64) {
            for (int j = 0; j < 16; j++) {
                int p = off + 4 * j;
                w[j] = ((raw[p] & 0xff) << 24) | ((raw[p + 1] & 0xff) << 16) | ((raw[p + 2] & 0xff) << 8) | (raw[p + 3] & 0xff);
            }
            for (int j = 16; j < 64; j++) {
                int a = w[j - 15];
                int b = w[j - 2];
                w[j] = w[j - 16] + (Integer.rotateRight(a, 7) ^ Integer.rotateRight(a, 18) ^ (a >>> 3)) + w[j - 7]
                        + (Integer.rotateRight(b, 17) ^ Integer.rotateRight(b, 19) ^ (b >>> 10));
            }
            int a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], z = h[7];
            for (int j = 0; j < 64; j++) {
                int t1 = z + (Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25))
                        + ((e & f) ^ (~e & g)) + K[j] + w[j];
                int t2 = (Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22))
                        + ((a & b) ^ (a & c) ^ (b & c));
                z = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + t2;
            }
            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
            h[5] += f;
            h[6] += g;
            h[7] += z;
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 8; i++) {
            out[4 * i] = (byte) (h[i] >>> 24);
            out[4 * i + 1] = (byte) (h[i] >>> 16);
            out[4 * i + 2] = (byte) (h[i] >>> 8);
            out[4 * i + 3] = (byte) h[i];
        }
        return out;
    }

    /** Checks one fragment's {@code 20 <tag> <data>} and returns the data; throws on a bad tag. */
    public byte[] verify(byte[] protectedData) throws IntegrityFailure {
        if (protectedData.length < 33 || protectedData[0] != 32) {
            throw new IntegrityFailure("Invalid V3 HMAC prefix");
        }
        byte[] received = Arrays.copyOfRange(protectedData, 1, 33);
        byte[] data = Arrays.copyOfRange(protectedData, 33, protectedData.length);
        if (inner == null) {
            byte[] independent = Bytes.hmacSha256(key, data);
            if (!MessageDigest.isEqual(received, independent)) {
                throw new IntegrityFailure("Invalid V3 HMAC");
            }
            byte[] ipad = new byte[64];
            for (int i = 0; i < 64; i++) {
                ipad[i] = (byte) ((i < key.length ? key[i] : 0) ^ 0x36);
            }
            inner = Bytes.sha256(ipad, data);
            outer = independent;
            innerCount += data.length;
            outerCount += 32;
            last = received;
            return data;
        }
        if (mode == Mode.INDEPENDENT) {
            check(received, Bytes.hmacSha256(key, data));
            last = received;
            return data;
        }
        if (mode == Mode.FEED_FORWARD) {
            check(received, Bytes.hmacSha256(key, last, data));
            last = received;
            return data;
        }
        long nextInnerCount = innerCount + data.length;
        long nextOuterCount = outerCount + 32;
        byte[] nextInner = continueSha256(inner, data, nextInnerCount);
        byte[] nextOuter = continueSha256(outer, nextInner, nextOuterCount);
        if (mode == Mode.LEGACY) {
            check(received, nextOuter);
        } else if (acceptIndependent && MessageDigest.isEqual(received, Bytes.hmacSha256(key, data))) {
            mode = Mode.INDEPENDENT;
            last = received;
            return data;
        } else if (MessageDigest.isEqual(received, nextOuter)) {
            mode = Mode.LEGACY;
        } else if (MessageDigest.isEqual(received, Bytes.hmacSha256(key, last, data))) {
            mode = Mode.FEED_FORWARD;
            last = received;
            return data;
        } else {
            throw new IntegrityFailure("Invalid V3 continuation HMAC");
        }
        inner = nextInner;
        outer = nextOuter;
        innerCount = nextInnerCount;
        outerCount = nextOuterCount;
        last = received;
        return data;
    }

    private static void check(byte[] received, byte[] expected) throws IntegrityFailure {
        if (!MessageDigest.isEqual(received, expected)) {
            throw new IntegrityFailure("Invalid V3 continuation HMAC");
        }
    }

    /** A tag that does not match. */
    public static final class IntegrityFailure extends Exception {
        private static final long serialVersionUID = 1L;

        IntegrityFailure(String message) {
            super(message);
        }
    }
}
