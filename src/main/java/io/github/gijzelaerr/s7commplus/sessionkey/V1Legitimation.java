package io.github.gijzelaerr.s7commplus.sessionkey;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * The password legitimation blob of a V1 SessionKey session (s7commplus
 * {@code v1_session_key/legitimation.py}, after HarpoS7): the "BEEF" fragments around the seed,
 * the SHA-1 of the password and the challenge, encrypted as in the SessionKey blob.
 */
final class V1Legitimation {
    private static final long DEADBEEF = 3735928559L;
    private static final int FRAGMENT_METADATA_LENGTH = 12;
    private static final int SEED_METADATA_LENGTH = 64;

    private V1Legitimation() {}

    private static void fragment(byte[] buf, int offset, int index, int length) {
        Bytes.putLeInt(buf, offset, DEADBEEF);
        Bytes.putLeInt(buf, offset + 4, index);
        Bytes.putLeInt(buf, offset + 8, length);
    }

    private static void seedMetadata(byte[] buf, byte[] publicKey, KeyFamily family, byte[] symmetricKey) {
        int seedLength = family.encryptedSeedLength;
        Bytes.putLeInt(buf, 0, DEADBEEF);
        Bytes.putLeInt(buf, 4, SEED_METADATA_LENGTH + seedLength);
        Bytes.putLeInt(buf, 8, 1);
        Bytes.putLeInt(buf, 12, 2);
        buf[21] = 4;
        System.arraycopy(BlobMetadata.keyId(publicKey), 0, buf, 28, 8);
        Bytes.putLeInt(buf, 36, family.publicKeyFlags);
        Bytes.putLeInt(buf, 40, 0);
        System.arraycopy(BlobMetadata.keyId(symmetricKey), 0, buf, 44, 8);
        Bytes.putLeInt(buf, 52, family.symmetricKeyFlagsLegitimation());
        Bytes.putLeInt(buf, 56, 0);
        Bytes.putLeInt(buf, 60, seedLength);
    }

    static byte[] realPlc(byte[] challenge, byte[] publicKey, KeyFamily family, byte[] sessionKey, String password,
            Bytes.RandomSource random) {
        byte[] passwordHash = Bytes.sha1(password.getBytes(StandardCharsets.UTF_8));
        byte[] challengeKey = KeyDerivation.legitimationChallengeKey(sessionKey);
        byte[] key2 = Bytes.concat(passwordHash, Arrays.copyOf(challenge, 20));
        byte[] blob = new byte[180 + 68];
        seedMetadata(blob, publicKey, family, challengeKey);
        int offset = SEED_METADATA_LENGTH;
        RealPlcAuthenticator auth = new RealPlcAuthenticator(challengeKey, key2, random);
        offset += auth.writeSeed(blob, offset, publicKey);
        fragment(blob, offset, 0, 16 + 48);
        offset += FRAGMENT_METADATA_LENGTH;
        offset += auth.encryptFullBlocks(blob, offset, new byte[20]);
        fragment(blob, offset, 1, auth.key2LeftoverLength() + 16);
        offset += FRAGMENT_METADATA_LENGTH;
        offset += auth.encryptFinalBlock(blob, offset);
        fragment(blob, offset, 2, 0);
        return blob;
    }

    static byte[] plcsim(byte[] challenge, byte[] publicKey, byte[] sessionKey, String password, Bytes.RandomSource random) {
        byte[] passwordHash = Bytes.sha1(password.getBytes(StandardCharsets.UTF_8));
        byte[] symmetricKey = KeyDerivation.legitimationChallengeKey(sessionKey);
        byte[] challengeKey = KeyDerivation.challengeEncryptionKey(symmetricKey);
        byte[] seed = Plcsim.encryptSeed(publicKey, challengeKey, Plcsim.randomScalar(random));
        byte[] iv = random.next(16);
        byte[] blob = new byte[KeyFamily.PLCSIM.blobLength + 68];
        seedMetadata(blob, publicKey, KeyFamily.PLCSIM, symmetricKey);
        int offset = SEED_METADATA_LENGTH;
        System.arraycopy(seed, 0, blob, offset, Plcsim.SEED_LENGTH);
        offset += Plcsim.SEED_LENGTH;
        fragment(blob, offset, 0, 64);
        offset += FRAGMENT_METADATA_LENGTH;
        System.arraycopy(iv, 0, blob, offset, 16);
        offset += 16;
        AesGcm24 gcm = new AesGcm24(challengeKey);
        gcm.start(iv);
        System.arraycopy(gcm.encrypt(new byte[16]), 0, blob, offset, 16);
        offset += 16;
        System.arraycopy(gcm.encrypt(Bytes.concat(Arrays.copyOf(passwordHash, 20), Arrays.copyOf(challenge, 12))), 0, blob, offset, 32);
        offset += 32;
        fragment(blob, offset, 1, 24);
        offset += FRAGMENT_METADATA_LENGTH;
        System.arraycopy(gcm.encrypt(Arrays.copyOfRange(challenge, 12, 20)), 0, blob, offset, 8);
        offset += 8;
        System.arraycopy(gcm.tag(), 0, blob, offset, 16);
        fragment(blob, offset + 16, 2, 0);
        return blob;
    }
}
