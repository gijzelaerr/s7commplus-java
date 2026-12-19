package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * The PLCSIM primitives with their random draws given, for the conformance decoder oracle. Not
 * part of the API.
 */
public final class OracleHooks {
    private OracleHooks() {}

    /**
     * AES-GCM with a 24-byte tag state as PLCSIM uses it: the ciphertext and the 16-byte tag.
     *
     * @param key the 16-byte key
     * @param iv the 16-byte IV
     * @param plaintext the data to seal
     * @return the ciphertext and the tag
     */
    public static byte[][] gcm24(byte[] key, byte[] iv, byte[] plaintext) {
        AesGcm24 gcm = new AesGcm24(key);
        gcm.start(iv);
        byte[] sealed = gcm.encrypt(plaintext);
        return new byte[][] {sealed, gcm.tag()};
    }

    private static boolean validScalar(byte[] scalar) {
        BigInteger value = new BigInteger(1, scalar);
        return value.signum() > 0 && value.compareTo(P256.N) < 0;
    }

    /** A source that hands out the given draws in order. */
    private static Bytes.RandomSource draws(byte[]... values) {
        return new Bytes.RandomSource() {
            private int next;

            @Override
            public byte[] next(int length) {
                byte[] value = values[next++];
                if (value.length != length) {
                    throw new IllegalStateException("draw of " + length + " bytes, have " + value.length);
                }
                return value;
            }
        };
    }

    /**
     * The PLCSIM SessionKey blob and the session key, or null for a scalar outside the group.
     *
     * @param challenge the 20-byte challenge
     * @param publicKey the 64-byte P-256 public key
     * @param key1 the 24-byte key 1
     * @param key2 the 24-byte key 2
     * @param iv the 16-byte IV
     * @param scalar the 32-byte ephemeral scalar
     * @return the blob and the session key
     */
    public static byte[][] plcsimBlob(byte[] challenge, byte[] publicKey, byte[] key1, byte[] key2, byte[] iv, byte[] scalar) {
        if (!validScalar(scalar)) {
            return null;
        }
        return Plcsim.authenticate(challenge, publicKey, key1, key2, iv, new BigInteger(1, scalar));
    }

    /**
     * The PLCSIM password legitimation blob, or null for a scalar outside the group.
     *
     * @param challenge the 20-byte challenge
     * @param publicKey the 64-byte P-256 public key
     * @param sessionKey the 24-byte session key
     * @param password the password
     * @param iv the 16-byte IV
     * @param scalar the 32-byte ephemeral scalar
     * @return the blob
     */
    public static byte[] plcsimLegitimation(byte[] challenge, byte[] publicKey, byte[] sessionKey, String password, byte[] iv,
            byte[] scalar) {
        if (!validScalar(scalar)) {
            return null;
        }
        return V1Legitimation.plcsim(challenge, publicKey, sessionKey, password, draws(Arrays.copyOf(scalar, 32), iv));
    }
}
