package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/** The 60-byte seed of the real-PLC blob and the keys derived from it (s7commplus {@code real_plc/seed.py}). */
final class Seed {
    static final int KEY1_LENGTH = 24;
    static final int LENGTH = 60;
    static final int PUBLIC_KEY_LENGTH = 40;
    private static final BigInteger PRE_SEED_KEY = new BigInteger("800697627298666837595023");
    private static final long[] KEY_PLAINTEXTS = {
        Long.parseUnsignedLong("17292900584521229565"), 2357142351736160020L, 6991846048821249604L,
        Long.parseUnsignedLong("18408682098335469276"), Long.parseUnsignedLong("14260806390857550561"), 3090237153465963510L
    };
    private static final long[] SEED_MASK_PLAINTEXTS = {
        Long.parseUnsignedLong("17720009123583463153"), Long.parseUnsignedLong("17637556205280828698"),
        Long.parseUnsignedLong("12534467884206204126")
    };

    private Seed() {}

    /** The challenge key, the checksum key and the checksum multiplier. */
    record BlobKeys(byte[] challengeKey, byte[] checksumKey, BigInteger hashKey) {}

    static BigInteger preSeed(byte[] key1) {
        if (key1.length < KEY1_LENGTH) {
            throw new IllegalArgumentException("key1 too small");
        }
        long[] blocks = {Bytes.leLong(key1, 0), Bytes.leLong(key1, 8), Bytes.leLong(key1, 16)};
        return Present.encryptBlocks(blocks, new BigInteger[] {PRE_SEED_KEY, PRE_SEED_KEY, PRE_SEED_KEY});
    }

    static BigInteger seedMask(BigInteger sharedX) {
        BigInteger[] halves = Present.keyHalves(sharedX);
        return Present.encryptBlocks(SEED_MASK_PLAINTEXTS, new BigInteger[] {halves[0], halves[0], halves[1]});
    }

    static void write(byte[] destination, int offset, byte[] publicKey, BigInteger preSeed, Bytes.RandomSource random) {
        if (publicKey.length < PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException("public key too small");
        }
        byte[] blinding = random.next(20);
        BigInteger scalar;
        BigInteger ephemeral;
        do {
            scalar = Curve.ladderScalar(random.next(20));
            ephemeral = Curve.xMultiply(scalar, Curve.GENERATOR_X);
        } while (ephemeral.signum() == 0);
        BigInteger shared = Curve.xMultiply(scalar, Bytes.le(publicKey, 0, 20));
        System.arraycopy(Bytes.toLe(preSeed.xor(seedMask(shared)), 20), 0, destination, offset, 20);
        System.arraycopy(Bytes.toLe(ephemeral, 20), 0, destination, offset + 20, 20);
        System.arraycopy(blinding, 0, destination, offset + 40, 20);
    }

    static BlobKeys deriveKeys(BigInteger preSeed) {
        BigInteger[] halves = Present.keyHalves(preSeed);
        byte[] derived = new byte[48];
        for (int i = 0; i < 6; i++) {
            Bytes.putLeLong(derived, 8 * i, Present.encrypt(KEY_PLAINTEXTS[i], i < 3 ? halves[0] : halves[1]));
        }
        return new BlobKeys(java.util.Arrays.copyOfRange(derived, 0, 16), java.util.Arrays.copyOfRange(derived, 16, 32),
                Bytes.le(derived, 32, 48));
    }
}
