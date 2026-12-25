package io.github.gijzelaerr.s7commplus.sessionkey;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Known answers from Python s7commplus ({@code integration/sessionkey_vectors.py}): the same
 * random bytes give the same blobs, byte for byte.
 */
class SessionKeyTest {
    /** Python's {@code Stream}: SHA-256 of the label and a 4-byte counter, concatenated. */
    static final class Stream implements Bytes.RandomSource {
        private final byte[] label;
        private int counter;

        Stream(String label) {
            this.label = label.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public byte[] next(int length) {
            byte[] out = new byte[0];
            while (out.length < length) {
                out = Bytes.concat(out, Bytes.sha256(label, new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16),
                    (byte) (counter >>> 8), (byte) counter}));
                counter++;
            }
            return java.util.Arrays.copyOf(out, length);
        }
    }

    /** Hands out fixed byte strings in order. */
    static Bytes.RandomSource fixed(byte[]... values) {
        return new Bytes.RandomSource() {
            private int index;

            @Override
            public byte[] next(int length) {
                byte[] value = values[index++];
                assertEquals(length, value.length);
                return value;
            }
        };
    }

    static List<Map<String, String>> vectors() throws IOException {
        List<Map<String, String>> cases = new ArrayList<>();
        try (InputStream in = SessionKeyTest.class.getResourceAsStream("/sessionkey_vectors.txt");
                BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                Map<String, String> fields = new HashMap<>();
                for (String field : line.split(" ")) {
                    int eq = field.indexOf('=');
                    fields.put(field.substring(0, eq), field.substring(eq + 1));
                }
                cases.add(fields);
            }
        }
        return cases;
    }

    @Test
    void realPlcBlobsMatchPython() throws IOException {
        int count = 0;
        for (Map<String, String> c : vectors()) {
            if (!c.get("kind").equals("real")) {
                continue;
            }
            count++;
            byte[] challenge = Bytes.of(c.get("challenge"));
            assertArrayEquals(Bytes.of(c.get("fingerprintOut")), Fingerprint.of(challenge));
            SessionKey.Handshake handshake = SessionKey.authenticate(challenge, c.get("fingerprint"), null,
                    new Stream("auth" + c.get("label")));
            assertEquals(c.get("blob"), hex(handshake.blob()), c.get("fingerprint"));
            assertEquals(c.get("sessionKey"), hex(handshake.sessionKey()));
            byte[] legit = SessionKey.legitimationBlob(Bytes.of(c.get("legitChallenge")), handshake.publicKey(), handshake.family(),
                    handshake.sessionKey(), "sécret", new Stream(c.get("legitLabel")));
            assertEquals(c.get("legitBlob"), hex(legit));
        }
        assertEquals(3, count);
    }

    @Test
    void plcsimBlobsMatchPython() throws IOException {
        for (Map<String, String> c : vectors()) {
            if (!c.get("kind").equals("plcsim")) {
                continue;
            }
            byte[] publicKey = PublicKeys.get(c.get("fingerprint"));
            byte[][] result = Plcsim.authenticate(Bytes.of(c.get("challenge")), publicKey, Bytes.of(c.get("key1")),
                    Bytes.of(c.get("key2")), Bytes.of(c.get("iv")), new BigInteger(c.get("scalar"), 16));
            assertEquals(c.get("blob"), hex(result[0]));
            assertEquals(c.get("sessionKey"), hex(result[1]));
            byte[] scalar = Bytes.toBe(new BigInteger(c.get("legitScalar"), 16), 32);
            byte[] legit = SessionKey.legitimationBlob(Bytes.of(c.get("legitChallenge")), publicKey, KeyFamily.PLCSIM, result[1],
                    "secret", fixed(scalar, Bytes.of(c.get("legitIv"))));
            assertEquals(c.get("legitBlob"), hex(legit));
        }
    }

    @Test
    void fingerprints() {
        assertEquals(13, PublicKeys.fingerprintsFor(KeyFamily.S7_1500).size());
        assertEquals(3, PublicKeys.fingerprintsFor(KeyFamily.S7_1200).size());
        assertEquals(KeyFamily.S7_1200, PublicKeys.parse("01:bd426b091f08731a").family());
        assertEquals(null, PublicKeys.get("01:0000000000000000"));
        assertThrows(IllegalArgumentException.class, () -> PublicKeys.parse("01-BD426B091F08731A"));
        assertThrows(IllegalArgumentException.class, () -> PublicKeys.parse("02:BD426B091F08731A"));
        assertEquals(KeyFamily.S7_1500, PublicKeys.parseFamily("00"));
    }

    /** Known answers of s7commplus {@code _fragment_hmac._continue_sha256}. */
    private static final String[][] CONTINUED_SHA256 = {
        {"290a11a975fd3c956331c2cc4e1becd682c611435af44d336d9260d205166b52", "", "192", "bc56b7b644196a7799e8b4f6cb633ce422710877cb97b40e6700be87e96526c8"},
        {"ee8f4d7ea69744e74dce81d69c3601a2b63073ae5707905475a8fead8de2b1a3", "0d141b222930373e454c535a61", "205", "948f7613c39e8397e5657ccc0f1743ec59c23635a383b057db4a6ee3c2043575"},
        {"bd3f456322c9f8610b2572cf7b1b8ea3d16ac180044b57b584aa20564a8006ce", "373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1", "247", "c239215498b3f5ed6b97623c572d774d2c6b190d578b30848d9c8ac5f194ffa0"},
        {"8ce928d3169719190375d6cff71706c023a08e899cb745c02b4c05ee67bdd76e", "383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9", "248", "019c79737d46d118e9db494f45803811231de62adc578a59f7ba40de384f5cbd"},
        {"bacf6a16f231ec2453f5c830e55c1010bc9cecafd85c267e34610f4c6848881d", "40474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f9", "256", "4461b65aa447889c608128dbb0569d88676c58ac5a6c42e306f31fdbd5640c80"},
        {"737a95371409e1cc6b9cea940900213c936f4433e1154d43a28bc472ed43d2e6", "c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b3239", "392", "f790cf1f32ae9333cc55eb280d00d5bdb4c2a0a8175153fe06e9b75f87a79b03"},
    };

    @Test
    void continuedSha256MatchesPython() {
        for (String[] row : CONTINUED_SHA256) {
            assertEquals(row[3], hex(FragmentHmac.continueSha256(Bytes.of(row[0]), Bytes.of(row[1]), Long.parseLong(row[2]))));
        }
    }

    @Test
    void fragmentHmacChains() throws FragmentHmac.IntegrityFailure {
        byte[] key = Bytes.of("000102030405060708090a0b0c0d0e0f1011121314151617");
        byte[] first = "first".getBytes(StandardCharsets.UTF_8);
        byte[] second = "second".getBytes(StandardCharsets.UTF_8);
        // Independent tags, from an S7-1200 only.
        FragmentHmac verifier = new FragmentHmac(key, KeyFamily.S7_1200);
        assertArrayEquals(first, verifier.verify(sealed(Bytes.hmacSha256(key, first), first)));
        assertArrayEquals(second, verifier.verify(sealed(Bytes.hmacSha256(key, second), second)));
        for (KeyFamily family : new KeyFamily[] {KeyFamily.S7_1500, KeyFamily.PLCSIM}) {
            FragmentHmac other = new FragmentHmac(key, family);
            other.verify(sealed(Bytes.hmacSha256(key, first), first));
            assertThrows(FragmentHmac.IntegrityFailure.class, () -> other.verify(sealed(Bytes.hmacSha256(key, second), second)));
        }
        // Feed-forward: the second tag covers the first tag and the data.
        verifier = new FragmentHmac(key, KeyFamily.PLCSIM);
        byte[] tag = Bytes.hmacSha256(key, first);
        verifier.verify(sealed(tag, first));
        assertArrayEquals(second, verifier.verify(sealed(Bytes.hmacSha256(key, tag, second), second)));
        // A wrong tag is refused.
        FragmentHmac strict = new FragmentHmac(key, KeyFamily.S7_1500);
        assertThrows(FragmentHmac.IntegrityFailure.class, () -> strict.verify(sealed(new byte[32], first)));
    }

    private static byte[] sealed(byte[] tag, byte[] data) {
        return Bytes.concat(new byte[] {32}, tag, data);
    }

    private static String hex(byte[] data) {
        StringBuilder out = new StringBuilder();
        for (byte b : data) {
            out.append(String.format("%02x", b));
        }
        return out.toString();
    }
}
