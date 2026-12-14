package io.github.gijzelaerr.s7commplus.sessionkey;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Key derivations of the V1 SessionKey handshake (s7commplus {@code key_derivation.py}). */
final class KeyDerivation {
    private KeyDerivation() {}

    static byte[] challengeEncryptionKey(byte[] randomKey) {
        byte[] magic = new byte[16];
        Bytes.putLeInt(magic, 0, 67305985L);
        Bytes.putLeInt(magic, 4, 134678021L);
        Bytes.putLeInt(magic, 8, 202050057L);
        Bytes.putLeInt(magic, 12, 986637L);
        return Arrays.copyOf(Bytes.sha256(Arrays.copyOf(randomKey, 24), magic), 16);
    }

    static byte[] seedEncryptionKeyAndIv(byte[] a2, byte[] a3) {
        byte[] reversed = new byte[32];
        for (int i = 0; i < 32; i++) {
            reversed[i] = a2[31 - i];
        }
        byte[] out = new byte[48];
        for (int offset = 0; offset < 48; offset += 32) {
            byte[] digest = Bytes.sha256(reversed, Arrays.copyOf(a3, 64), new byte[] {(byte) offset});
            System.arraycopy(digest, 0, out, offset, Math.min(48 - offset, 32));
        }
        return out;
    }

    static byte[] legitimationChallengeKey(byte[] sessionKey) {
        byte[] digest = Bytes.sha256(Arrays.copyOf(sessionKey, 24), "MISTRUST".getBytes(StandardCharsets.US_ASCII));
        return Arrays.copyOfRange(digest, 4, 28);
    }

    /** The 24-byte session key: HMAC-SHA256 under key, over the challenge fingerprint and challenge bytes 2..18. */
    static byte[] sessionKey(byte[] key, byte[] challenge) {
        byte[] source = Bytes.concat(Fingerprint.of(challenge), Arrays.copyOfRange(challenge, 2, 18));
        return Arrays.copyOf(Bytes.hmacSha256(Arrays.copyOf(key, 24), source), 24);
    }
}
