package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/**
 * The encryption of the real-PLC blob (s7commplus {@code real_plc/authenticator.py}, a port of
 * HarpoS7's LegacyAuthenticationScheme): a seed under the PLC's public key, then the challenge and
 * key2 in a counter mode with a GF(2^128) checksum.
 */
final class RealPlcAuthenticator {
    private static final BigInteger R = BigInteger.valueOf(225).shiftLeft(120);
    private final byte[] key1;
    private final byte[] key2;
    private byte[] iv;
    private final Bytes.RandomSource random;
    private BigInteger hashKey = BigInteger.ZERO;
    private BigInteger checksum = BigInteger.ZERO;
    private byte[] challengeKey = new byte[16];
    private byte[] checksumKey = new byte[16];
    private long encryptedBytes;

    RealPlcAuthenticator(byte[] key1, byte[] key2, Bytes.RandomSource random) {
        this.random = random;
        this.key2 = key2 != null ? key2.clone() : random.next(24);
        this.key1 = key1 != null ? key1.clone() : random.next(24);
        this.iv = random.next(16);
    }

    int key2LeftoverLength() {
        return key2.length % 16;
    }

    byte[] key2() {
        return key2.clone();
    }

    int writeMetadata(byte[] blob, byte[] publicKey, KeyFamily family) {
        if (family == KeyFamily.PLCSIM) {
            throw new IllegalArgumentException("PLCSIM is not supported by this authenticator");
        }
        return BlobMetadata.write(blob, publicKey, key2, family);
    }

    int writeSeed(byte[] blob, int offset, byte[] publicKey) {
        BigInteger preSeed = Seed.preSeed(key1);
        Seed.write(blob, offset, publicKey, preSeed, random);
        Seed.BlobKeys keys = Seed.deriveKeys(preSeed);
        challengeKey = keys.challengeKey();
        checksumKey = keys.checksumKey();
        hashKey = keys.hashKey();
        checksum = Checksum.multiply(Bytes.le(iv), hashKey);
        return Seed.LENGTH;
    }

    int encryptFullBlocks(byte[] blob, int offset, byte[] challenge) {
        int start = offset;
        System.arraycopy(iv, 0, blob, offset, 16);
        offset += 16;
        byte[] block = Bytes.xor(Bytes.aesEcb(challengeKey, iv), java.util.Arrays.copyOfRange(challenge, 2, 18), 16);
        offset = emit(blob, offset, block);
        for (int i = 0; i < key2.length / 16; i++) {
            block = Bytes.xor(Bytes.aesEcb(challengeKey, iv), java.util.Arrays.copyOfRange(key2, 16 * i, 16 * i + 16), 16);
            offset = emit(blob, offset, block);
        }
        return offset - start;
    }

    private int emit(byte[] blob, int offset, byte[] block) {
        System.arraycopy(block, 0, blob, offset, 16);
        encryptedBytes += 16;
        advanceCounter();
        updateChecksum(block);
        return offset + 16;
    }

    int encryptFinalBlock(byte[] blob, int offset) {
        int leftover = key2LeftoverLength();
        int leftoverStart = key2.length - leftover;
        byte[] keystream = Bytes.aesEcb(challengeKey, iv);
        byte[] padded = new byte[16];
        for (int i = 0; i < leftover; i++) {
            padded[i] = (byte) (keystream[i] ^ key2[leftoverStart + i]);
        }
        System.arraycopy(padded, 0, blob, offset, leftover);
        encryptedBytes += leftover;
        updateChecksum(padded);
        BigInteger finalChecksum = Checksum.multiply(checksum.xor(BigInteger.valueOf(encryptedBytes).shiftLeft(96)), hashKey);
        byte[] encrypted = Bytes.aesEcb(checksumKey, Bytes.toLe(finalChecksum, 16));
        System.arraycopy(encrypted, 0, blob, offset + leftover, 16);
        return leftover + 16;
    }

    private void advanceCounter() {
        BigInteger value = Bytes.le(iv);
        BigInteger next = value.shiftRight(1);
        if (value.testBit(0)) {
            next = next.xor(R);
        }
        iv = Bytes.toLe(next, 16);
    }

    private void updateChecksum(byte[] block) {
        checksum = Checksum.multiply(checksum.xor(Bytes.le(block, 0, 16)), hashKey);
    }
}
