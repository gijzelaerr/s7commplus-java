package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/**
 * The PRESENT-80 variant of the real-PLC blob (s7commplus {@code real_plc/present.py}, recovered
 * from HarpoS7's Family 0 code). Blocks are 64-bit, keys 80-bit; byte order as there.
 */
final class Present {
    private static final BigInteger KEY_OFFSET = new BigInteger("641256765409215788694990");
    private static final long FIRST_ROUND_KEY_OFFSET = 8864812498944L;
    private static final BigInteger VALUE_MASK = BigInteger.ONE.shiftLeft(160).subtract(BigInteger.ONE);
    private static final BigInteger KEY_MASK = BigInteger.ONE.shiftLeft(80).subtract(BigInteger.ONE);
    private static final BigInteger LOW76 = BigInteger.ONE.shiftLeft(76).subtract(BigInteger.ONE);
    private static final int[] SBOX = {12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2};
    private static final long[][] SP = new long[8][256];

    static {
        for (int b = 0; b < 8; b++) {
            for (int value = 0; value < 256; value++) {
                int substituted = (SBOX[value >> 4] << 4) | SBOX[value & 15];
                long out = 0;
                for (int bit = 0; bit < 8; bit++) {
                    if (((substituted >> bit) & 1) != 0) {
                        int from = 8 * b + bit;
                        int to = from == 63 ? 63 : (16 * from) % 63;
                        out |= 1L << to;
                    }
                }
                SP[b][value] = out;
            }
        }
    }

    private Present() {}

    private static BigInteger update(BigInteger register, int counter) {
        register = register.shiftLeft(61).or(register.shiftRight(19)).and(KEY_MASK);
        BigInteger top = BigInteger.valueOf(SBOX[register.shiftRight(76).intValue()]).shiftLeft(76);
        return top.or(register.and(LOW76)).xor(BigInteger.valueOf(counter).shiftLeft(15));
    }

    static long[] roundKeys(BigInteger key) {
        long[] keys = new long[32];
        keys[0] = key.shiftRight(16).longValue() ^ FIRST_ROUND_KEY_OFFSET;
        BigInteger register = update(key.xor(KEY_OFFSET), 1);
        for (int counter = 1; counter < 32; counter++) {
            keys[counter] = register.shiftRight(16).longValue();
            register = update(register, counter + 1);
            if (counter == 1) {
                register = register.xor(BigInteger.valueOf(64));
            }
        }
        return keys;
    }

    static long rounds(long state, long[] keys) {
        for (int i = 0; i < keys.length - 1; i++) {
            state ^= keys[i];
            long next = 0;
            for (int b = 0; b < 8; b++) {
                next |= SP[b][(int) ((state >>> (8 * b)) & 0xff)];
            }
            state = next;
        }
        return state ^ keys[keys.length - 1];
    }

    static long encrypt(long block, BigInteger key) {
        return Long.reverseBytes(rounds(Long.reverseBytes(block), roundKeys(key)));
    }

    /** {@code int.from_bytes(half.to_bytes(10, "little"), "big")}: the 80-bit value byte-reversed. */
    static BigInteger keyRegister(BigInteger half) {
        byte[] le = Bytes.toLe(half, 10);
        return new BigInteger(1, le);
    }

    static BigInteger[] keyHalves(BigInteger value) {
        return new BigInteger[] {keyRegister(value.and(KEY_MASK)), keyRegister(value.shiftRight(80))};
    }

    /** Encrypts up to three blocks under their keys and packs the results little-endian into 160 bits. */
    static BigInteger encryptBlocks(long[] blocks, BigInteger[] keys) {
        BigInteger sum = BigInteger.ZERO;
        for (int i = 0; i < blocks.length; i++) {
            sum = sum.add(Bytes.unsigned(encrypt(blocks[i], keys[i])).shiftLeft(64 * i));
        }
        return sum.and(VALUE_MASK);
    }
}
