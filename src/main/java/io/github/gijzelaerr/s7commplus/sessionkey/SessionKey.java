package io.github.gijzelaerr.s7commplus.sessionkey;

import java.util.Arrays;

/**
 * The S7CommPlus V1 SessionKey handshake: the SecurityKeyEncryptedKey blob that V1 firmware
 * without TLS requires, the 24-byte session key that then seals every frame (HMAC-SHA256), and the
 * password legitimation that follows it.
 *
 * <p>Ported from s7commplus {@code v1_session_key}, itself a port of the legacy-challenge half of
 * <a href="https://github.com/bonk-dev/HarpoS7">HarpoS7</a> (MIT; see {@code LICENSE-HarpoS7}),
 * a clean-room re-implementation of the authentication in Siemens' {@code OMSp_core_managed.dll}.
 */
public final class SessionKey {
    private SessionKey() {}

    /** A blob, the session key it carries, and the key and family it was made for. */
    public record Handshake(byte[] blob, byte[] sessionKey, byte[] publicKey, KeyFamily family) {}

    /** Builds the handshake blob for a 20-byte challenge and a bundled public key. */
    public static Handshake authenticate(byte[] challenge, String fingerprint) {
        return authenticate(challenge, fingerprint, null);
    }

    /**
     * As {@link #authenticate(byte[], String)}, with a fixed key2 for a real-PLC family, which a
     * test emulator needs to know the session key up front; null draws it at random.
     */
    public static Handshake authenticate(byte[] challenge, String fingerprint, byte[] key2) {
        return authenticate(challenge, fingerprint, key2, Bytes.RandomSource.SECURE);
    }

    /**
     * As {@link #authenticate(byte[], String, byte[])}, for a PLC that verifies frames with the key
     * inside the blob: the session key is key2 itself. A CPU 1215C on FW V4.0 does.
     */
    public static Handshake authenticateBlobKey(byte[] challenge, String fingerprint, byte[] key2) {
        byte[] key = key2 != null ? Arrays.copyOf(key2, 24) : Bytes.RandomSource.SECURE.next(24);
        Handshake derived = authenticate(challenge, fingerprint, key);
        return new Handshake(derived.blob(), key, derived.publicKey(), derived.family());
    }

    static Handshake authenticate(byte[] challenge, String fingerprint, byte[] key2, Bytes.RandomSource random) {
        if (challenge.length < 18) {
            throw new IllegalArgumentException("challenge must be at least 18 bytes");
        }
        KeyFamily family = PublicKeys.parse(fingerprint).family();
        byte[] publicKey = PublicKeys.get(fingerprint);
        if (publicKey == null) {
            throw new IllegalArgumentException("No public key for fingerprint " + fingerprint);
        }
        if (family == KeyFamily.PLCSIM) {
            byte[][] result = Plcsim.authenticate(challenge, publicKey, random);
            return new Handshake(result[0], result[1], publicKey, family);
        }
        byte[] blob = new byte[family.blobLength];
        RealPlcAuthenticator auth = new RealPlcAuthenticator(null, key2, random);
        int offset = auth.writeMetadata(blob, publicKey, family);
        offset += auth.writeSeed(blob, offset, publicKey);
        offset += auth.encryptFullBlocks(blob, offset, challenge);
        auth.encryptFinalBlock(blob, offset);
        return new Handshake(blob, KeyDerivation.sessionKey(auth.key2(), challenge), publicKey, family);
    }

    /** The session key a real-PLC handshake with this key2 and challenge yields. */
    public static byte[] deriveSessionKey(byte[] key2, byte[] challenge) {
        return KeyDerivation.sessionKey(key2, challenge);
    }

    /** The blob that answers a legitimation challenge with a password. */
    public static byte[] legitimationBlob(byte[] challenge, byte[] publicKey, KeyFamily family, byte[] sessionKey,
            String password) {
        return legitimationBlob(challenge, publicKey, family, sessionKey, password, Bytes.RandomSource.SECURE);
    }

    static byte[] legitimationBlob(byte[] challenge, byte[] publicKey, KeyFamily family, byte[] sessionKey, String password,
            Bytes.RandomSource random) {
        if (challenge.length < 20) {
            throw new IllegalArgumentException("challenge must be at least 20 bytes");
        }
        if (family == KeyFamily.PLCSIM) {
            return V1Legitimation.plcsim(challenge, publicKey, sessionKey, password, random);
        }
        return V1Legitimation.realPlc(challenge, publicKey, family, sessionKey, password, random);
    }

    /** The 8-byte key id (HarpoS7 DeriveKeyId) of a public or session key. */
    public static byte[] keyId(byte[] key) {
        return BlobMetadata.keyId(key);
    }

    /** The public-key flags of the SecurityKey struct. */
    public static int publicKeyFlags(KeyFamily family) {
        return family.publicKeyFlags();
    }

    /** The symmetric-key flags of the SecurityKey struct. */
    public static int symmetricKeyFlags(KeyFamily family) {
        return family.symmetricKeyFlags();
    }

    static byte[] copy(byte[] data, int length) {
        return Arrays.copyOf(data, length);
    }
}
