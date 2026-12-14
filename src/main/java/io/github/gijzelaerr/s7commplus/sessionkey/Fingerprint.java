package io.github.gijzelaerr.s7commplus.sessionkey;

/**
 * The 8-byte challenge fingerprint that the session key derivation mixes in (s7commplus
 * {@code real_plc/fingerprint.py}; the tables are recovered from HarpoS7's Family 0 code).
 */
final class Fingerprint {
    static final int LENGTH = 8;

    static final byte[] INV_SBOX = Bytes.of("52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd12572f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d8490d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af41fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cefa0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d");
    static final byte[] INPUT_KEY = Bytes.of("84bf37e056af421191579ebc641c9fb3");
    static final byte[][] ROUND_KEYS = {Bytes.of("3be4b25d87bcc3db"), Bytes.of("ad4c460f7324d5cf"), Bytes.of("643ee25f3892b80e"), Bytes.of("d352fe09ba330dea"), Bytes.of("2525c6a827cee55b"), Bytes.of("71f7c262b60c0900"), Bytes.of("54f7229eba99cbc6"), Bytes.of("40a2f2cad7bfe29d"), Bytes.of("bda945cd3d9beef6"), Bytes.of("d2a3717b0ee1b5a4"), Bytes.of("daa465fa78e749e0"), Bytes.of("7600329783ca7cfe"), Bytes.of("fe5240529c64dfd6")};
    static final int[][][] ROUND_WIRING = {
        {{1, 7, 6, 5, 4}, {0, 3, 2, 1, 0}, {0, 7, 6, 5, 4}, {1, 3, 2, 1, 0}, {2, 7, 6, 5, 4}, {2, 3, 2, 1, 0}, {3, 7, 6, 5, 4}, {3, 3, 2, 1, 0}},
        {{2, 2, 1, 0, 3}, {3, 2, 1, 0, 3}, {1, 2, 1, 0, 3}, {0, 2, 1, 0, 3}, {2, 4, 5, 6, 7}, {3, 4, 5, 6, 7}, {1, 4, 5, 6, 7}, {0, 4, 5, 6, 7}},
        {{3, 0, 4, 1, 5}, {2, 0, 4, 1, 5}, {0, 0, 4, 1, 5}, {1, 0, 4, 1, 5}, {3, 3, 7, 2, 6}, {2, 3, 7, 2, 6}, {0, 3, 7, 2, 6}, {1, 3, 7, 2, 6}},
        {{2, 5, 1, 4, 0}, {1, 5, 1, 4, 0}, {0, 5, 1, 4, 0}, {3, 5, 1, 4, 0}, {2, 6, 2, 7, 3}, {3, 6, 2, 7, 3}, {1, 6, 2, 7, 3}, {0, 6, 2, 7, 3}},
        {{3, 4, 0, 5, 3}, {2, 4, 0, 5, 3}, {1, 4, 0, 5, 3}, {0, 4, 0, 5, 3}, {0, 7, 2, 6, 1}, {1, 7, 2, 6, 1}, {3, 7, 2, 6, 1}, {2, 7, 2, 6, 1}},
        {{1, 4, 3, 5, 2}, {3, 4, 3, 5, 2}, {0, 4, 3, 5, 2}, {2, 4, 3, 5, 2}, {2, 7, 1, 6, 0}, {0, 7, 1, 6, 0}, {1, 7, 1, 6, 0}, {3, 7, 1, 6, 0}},
        {{0, 3, 4, 1, 7}, {2, 2, 5, 0, 6}, {3, 2, 5, 0, 6}, {2, 3, 4, 1, 7}, {1, 3, 4, 1, 7}, {3, 3, 4, 1, 7}, {1, 2, 5, 0, 6}, {0, 2, 5, 0, 6}},
        {{3, 1, 3, 2, 5}, {2, 1, 3, 2, 5}, {0, 1, 3, 2, 5}, {2, 7, 0, 6, 4}, {1, 1, 3, 2, 5}, {0, 7, 0, 6, 4}, {1, 7, 0, 6, 4}, {3, 7, 0, 6, 4}},
        {{0, 5, 2, 6, 4}, {1, 3, 1, 7, 0}, {1, 5, 2, 6, 4}, {3, 3, 1, 7, 0}, {2, 5, 2, 6, 4}, {2, 3, 1, 7, 0}, {3, 5, 2, 6, 4}, {0, 3, 1, 7, 0}},
        {{2, 0, 7, 2, 1}, {0, 4, 5, 6, 3}, {3, 0, 7, 2, 1}, {1, 4, 5, 6, 3}, {3, 4, 5, 6, 3}, {1, 0, 7, 2, 1}, {2, 4, 5, 6, 3}, {0, 0, 7, 2, 1}},
        {{2, 0, 6, 2, 4}, {3, 0, 6, 2, 4}, {0, 0, 6, 2, 4}, {3, 7, 1, 5, 3}, {2, 7, 1, 5, 3}, {1, 7, 1, 5, 3}, {1, 0, 6, 2, 4}, {0, 7, 1, 5, 3}},
        {{3, 4, 0, 3, 1}, {0, 4, 0, 3, 1}, {2, 4, 0, 3, 1}, {1, 7, 2, 5, 6}, {2, 7, 2, 5, 6}, {0, 7, 2, 5, 6}, {3, 7, 2, 5, 6}, {1, 4, 0, 3, 1}},
        {{3, 4, 2, 6, 0}, {1, 4, 2, 6, 0}, {2, 5, 1, 3, 7}, {2, 4, 2, 6, 0}, {0, 4, 2, 6, 0}, {1, 5, 1, 3, 7}, {3, 5, 1, 3, 7}, {0, 5, 1, 3, 7}}};
    static final int[][] OUTPUT_CRUMBS = {{3, 0, 6}, {3, 3, 2}, {3, 1, 5}, {3, 4, 7}, {2, 0, 6}, {2, 3, 2}, {2, 1, 5}, {2, 4, 7}, {1, 0, 6}, {1, 3, 2}, {1, 1, 5}, {1, 4, 7}, {0, 0, 6}, {0, 3, 2}, {0, 1, 5}, {0, 4, 7}};
    static final byte[][] OUTPUT_ENCODING = {Bytes.of("03090f0c060a040701000b0e0d020805"),
        Bytes.of("0d030e0008060109020c0b0407050f0a"),
        Bytes.of("040801030e0b000705020d0f0a090c06"),
        Bytes.of("080f050a0c070201090d0400060e030b"),
        Bytes.of("01060d090f030e040a0b02050c080700"),
        Bytes.of("0608070c0103090a0f0005020d0b0e04"),
        Bytes.of("050c0b020a0d07030608000e04090f01"),
        Bytes.of("0d090a04020f0108070b06050e00030c"),
        Bytes.of("010c030e09020d0508070b0f0a040006"),
        Bytes.of("0201080b0d0407000a030c0f0e060509"),
        Bytes.of("01040a0f060d0b0e0907000c05080302"),
        Bytes.of("020008050f0d0e09010c0a0307060b04"),
        Bytes.of("0f020d050a080906010b0e030c070004"),
        Bytes.of("0801040e000603050d090c0f070a0b02"),
        Bytes.of("030e0c040701050b020608000f0a0d09"),
        Bytes.of("0e08070d0904060c020a050b00030f01")};
    /** {@code _CRUMB_AT[j][k][v]}: two bits of {@code v} (bit j and bit j+4) moved to bits 2k and 2k+1. */
    private static final int[][][] CRUMB_AT = new int[4][4][256];

    static {
        for (int j = 0; j < 4; j++) {
            for (int k = 0; k < 4; k++) {
                for (int v = 0; v < 256; v++) {
                    int crumb = ((v >> j) & 1) | (((v >> (j + 4)) & 1) << 1);
                    CRUMB_AT[j][k][v] = (crumb << (2 * k)) & 0xff;
                }
            }
        }
    }

    private Fingerprint() {}

    static byte[] of(byte[] challenge) {
        if (challenge.length < 18) {
            throw new IllegalArgumentException("challenge must be at least 18 bytes");
        }
        int[] y = new int[16];
        for (int i = 0; i < 16; i++) {
            y[i] = INV_SBOX[(challenge[2 + i] ^ INPUT_KEY[i]) & 0xff] & 0xff;
        }
        int[] state = new int[8];
        for (int i = 0; i < 8; i++) {
            state[i] = y[i] ^ y[i + 8];
        }
        for (int round = 0; round < ROUND_KEYS.length; round++) {
            int[] next = new int[8];
            for (int i = 0; i < 8; i++) {
                int[] w = ROUND_WIRING[round][i];
                int[][] c = CRUMB_AT[w[0]];
                int mixed = c[0][state[w[1]]] | c[1][state[w[2]]] | c[2][state[w[3]]] | c[3][state[w[4]]];
                next[i] = INV_SBOX[(mixed ^ ROUND_KEYS[round][i]) & 0xff] & 0xff;
            }
            state = next;
        }
        byte[] out = new byte[LENGTH];
        for (int index = 0; index < LENGTH; index++) {
            int high = output(state, 2 * index);
            int low = output(state, 2 * index + 1);
            out[index] = (byte) ((high << 4) | low);
        }
        return out;
    }

    private static int output(int[] state, int n) {
        int[] crumbs = OUTPUT_CRUMBS[n];
        int[][] c = CRUMB_AT[crumbs[0]];
        return OUTPUT_ENCODING[n][c[0][state[crumbs[1]]] | c[1][state[crumbs[2]]]] & 0xff;
    }
}
