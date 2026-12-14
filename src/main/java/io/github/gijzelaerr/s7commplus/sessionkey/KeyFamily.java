package io.github.gijzelaerr.s7commplus.sessionkey;

/** The public-key family of a V1 SessionKey PLC: the first byte of its fingerprint. */
public enum KeyFamily {
    S7_1500(0, 40, 180, 1, 16, 60),
    S7_1200(1, 40, 180, 0x101, 0x110, 60),
    PLCSIM(3, 64, 216, 0x301, 0x310, 96);

    public final int id;
    final int publicKeyLength;
    final int blobLength;
    final int symmetricKeyFlags;
    final int publicKeyFlags;
    final int encryptedSeedLength;

    KeyFamily(int id, int publicKeyLength, int blobLength, int symmetricKeyFlags, int publicKeyFlags, int encryptedSeedLength) {
        this.id = id;
        this.publicKeyLength = publicKeyLength;
        this.blobLength = blobLength;
        this.symmetricKeyFlags = symmetricKeyFlags;
        this.publicKeyFlags = publicKeyFlags;
        this.encryptedSeedLength = encryptedSeedLength;
    }

    /** The symmetric-key flags of the legitimation blob: 1 for real PLCs. */
    int symmetricKeyFlagsLegitimation() {
        return this == PLCSIM ? symmetricKeyFlags : 1;
    }

    int publicKeyFlags() {
        return publicKeyFlags;
    }

    int symmetricKeyFlags() {
        return symmetricKeyFlags;
    }

    public static KeyFamily of(int id) {
        for (KeyFamily family : values()) {
            if (family.id == id) {
                return family;
            }
        }
        throw new IllegalArgumentException(String.format("Unsupported public-key family 0x%02X", id));
    }
}
