package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;
import java.util.Arrays;

/** The PLCSIM blob (key family 03): an ECIES seed over P-256 and AES-GCM (s7commplus {@code plcsim/}). */
final class Plcsim {
    static final int SEED_LENGTH = 96;

    private Plcsim() {}

    static BigInteger randomScalar(Bytes.RandomSource random) {
        while (true) {
            BigInteger scalar = new BigInteger(1, random.next(32));
            if (scalar.signum() > 0 && scalar.compareTo(P256.N) < 0) {
                return scalar;
            }
        }
    }

    static byte[] encryptSeed(byte[] publicKey, byte[] challengeKey, BigInteger scalar) {
        if (publicKey.length != 64) {
            throw new IllegalArgumentException("public key must be 64 bytes");
        }
        BigInteger[] peer = {new BigInteger(1, Arrays.copyOf(publicKey, 32)), new BigInteger(1, Arrays.copyOfRange(publicKey, 32, 64))};
        if (!P256.onCurve(peer)) {
            throw new IllegalArgumentException("public key is not a P-256 point");
        }
        BigInteger[] ephemeral = P256.multiply(scalar, P256.G);
        byte[] ephemeralXy = Bytes.concat(Bytes.toBe(ephemeral[0], 32), Bytes.toBe(ephemeral[1], 32));
        byte[] sharedX = Bytes.toBe(P256.multiply(scalar, peer)[0], 32);
        byte[] reversed = new byte[32];
        for (int i = 0; i < 32; i++) {
            reversed[i] = sharedX[31 - i];
        }
        byte[] keyIv = KeyDerivation.seedEncryptionKeyAndIv(reversed, ephemeralXy);
        AesGcm24 gcm = new AesGcm24(Arrays.copyOf(keyIv, 16));
        gcm.start(Arrays.copyOfRange(keyIv, 32, 48));
        byte[] encrypted = gcm.encrypt(challengeKey);
        return Bytes.concat(ephemeralXy, encrypted, gcm.tag());
    }

    /** The 216-byte blob and the session key. */
    static byte[][] authenticate(byte[] challenge, byte[] publicKey, Bytes.RandomSource random) {
        byte[] key1 = random.next(24);
        byte[] key2 = random.next(24);
        byte[] iv = random.next(16);
        return authenticate(challenge, publicKey, key1, key2, iv, randomScalar(random));
    }

    static byte[][] authenticate(byte[] challenge, byte[] publicKey, byte[] key1, byte[] key2, byte[] iv, BigInteger scalar) {
        byte[] challengeKey = KeyDerivation.challengeEncryptionKey(key2);
        byte[] blob = new byte[KeyFamily.PLCSIM.blobLength];
        int offset = BlobMetadata.write(blob, publicKey, key1, KeyFamily.PLCSIM);
        byte[] seed = encryptSeed(publicKey, challengeKey, scalar);
        System.arraycopy(seed, 0, blob, offset, SEED_LENGTH);
        offset += SEED_LENGTH;
        System.arraycopy(iv, 0, blob, offset, 16);
        offset += 16;
        AesGcm24 gcm = new AesGcm24(challengeKey);
        gcm.start(iv);
        byte[] encrypted = Bytes.concat(gcm.encrypt(Arrays.copyOfRange(challenge, 2, 18)), gcm.encrypt(key1));
        System.arraycopy(encrypted, 0, blob, offset, encrypted.length);
        offset += encrypted.length;
        System.arraycopy(gcm.tag(), 0, blob, offset, 16);
        return new byte[][] {blob, KeyDerivation.sessionKey(key1, challenge)};
    }
}
