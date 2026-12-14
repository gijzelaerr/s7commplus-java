package io.github.gijzelaerr.s7commplus.sessionkey;

/** The 48-byte header of the SecurityKeyEncryptedKey blob (s7commplus {@code blob_metadata.py}). */
final class BlobMetadata {
    static final int LENGTH = 48;
    private static final long MAGIC = 4276215469L;

    private BlobMetadata() {}

    /** SHA-256 over the first 24 key bytes and "DERIVE", truncated to 8 bytes (HarpoS7 DeriveKeyId). */
    static byte[] keyId(byte[] key) {
        if (key.length < 24) {
            throw new IllegalArgumentException("key must be at least 24 bytes");
        }
        return java.util.Arrays.copyOf(Bytes.sha256(java.util.Arrays.copyOf(key, 24), "DERIVE".getBytes(java.nio.charset.StandardCharsets.US_ASCII)), 8);
    }

    static int write(byte[] blob, byte[] publicKey, byte[] symmetricKey, KeyFamily family) {
        if (publicKey.length < family.publicKeyLength) {
            throw new IllegalArgumentException("public key too short for family " + family);
        }
        Bytes.putLeInt(blob, 0, MAGIC);
        Bytes.putLeInt(blob, 4, family.blobLength);
        Bytes.putLeInt(blob, 8, 1);
        Bytes.putLeInt(blob, 12, 1);
        System.arraycopy(keyId(symmetricKey), 0, blob, 16, 8);
        Bytes.putLeInt(blob, 24, family.symmetricKeyFlags);
        Bytes.putLeInt(blob, 28, 0);
        System.arraycopy(keyId(publicKey), 0, blob, 32, 8);
        Bytes.putLeInt(blob, 40, family.publicKeyFlags);
        Bytes.putLeInt(blob, 44, 0);
        return LENGTH;
    }
}
