package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/**
 * AES-GCM as the PLCSIM blob uses it: a 16-byte IV hashed into J0, and a 24-bit counter in the
 * last three bytes (s7commplus {@code aes_gcm.py}).
 */
final class AesGcm24 {
    private static final BigInteger R = BigInteger.valueOf(225).shiftLeft(120);
    private final byte[] key;
    private BigInteger h;
    private byte[] j0 = new byte[16];
    private final byte[] counter = new byte[16];
    private byte[] keystream = new byte[16];
    private final byte[] ghash = new byte[16];
    private long length;

    AesGcm24(byte[] key) {
        if (key.length != 16) {
            throw new IllegalArgumentException("key must be 16 bytes");
        }
        this.key = key.clone();
    }

    /** X·H in GCM's bit order. */
    static byte[] multiply(byte[] x, BigInteger h) {
        BigInteger a = new BigInteger(1, x);
        BigInteger b = h;
        BigInteger product = BigInteger.ZERO;
        for (int bit = 127; bit >= 0; bit--) {
            if (a.testBit(bit)) {
                product = product.xor(b);
            }
            BigInteger shifted = b.shiftRight(1);
            b = b.testBit(0) ? shifted.xor(R) : shifted;
        }
        return Bytes.toBe(product, 16);
    }

    private void ghashBlock() {
        System.arraycopy(multiply(ghash, h), 0, ghash, 0, 16);
    }

    private void fold(byte[] block, int offset) {
        for (int i = 0; i < 16; i++) {
            ghash[i] ^= block[offset + i];
        }
        ghashBlock();
    }

    void start(byte[] iv) {
        if (iv.length == 0 || iv.length % 16 != 0) {
            throw new IllegalArgumentException("only IVs of a multiple of 16 bytes are implemented");
        }
        h = new BigInteger(1, Bytes.aesEcb(key, new byte[16]));
        java.util.Arrays.fill(ghash, (byte) 0);
        for (int offset = 0; offset < iv.length; offset += 16) {
            fold(iv, offset);
        }
        fold(Bytes.toBe(BigInteger.valueOf(8L * iv.length), 16), 0);
        j0 = ghash.clone();
        System.arraycopy(j0, 0, counter, 0, 16);
        java.util.Arrays.fill(ghash, (byte) 0);
        length = 0;
    }

    private void incrementCounter() {
        int value = (((counter[13] & 0xff) << 16) | ((counter[14] & 0xff) << 8) | (counter[15] & 0xff)) + 1;
        counter[13] = (byte) (value >> 16);
        counter[14] = (byte) (value >> 8);
        counter[15] = (byte) value;
    }

    byte[] encrypt(byte[] plaintext) {
        byte[] out = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i++) {
            int position = (int) (length % 16);
            if (position == 0) {
                incrementCounter();
                keystream = Bytes.aesEcb(key, counter);
            }
            out[i] = (byte) (plaintext[i] ^ keystream[position]);
            ghash[position] ^= out[i];
            length++;
            if (position == 15) {
                ghashBlock();
            }
        }
        return out;
    }

    byte[] tag() {
        if (length % 16 != 0) {
            ghashBlock();
        }
        fold(Bytes.toBe(BigInteger.valueOf(8L * length), 16), 0);
        return Bytes.xor(ghash, Bytes.aesEcb(key, j0), 16);
    }
}
