package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/** The blob checksum's multiplication in GF(2^128) (s7commplus {@code real_plc/checksum.py}). */
final class Checksum {
    private static final BigInteger POLYNOMIAL = BigInteger.ONE.shiftLeft(128).or(BigInteger.ONE.shiftLeft(32))
            .or(BigInteger.ONE.shiftLeft(15)).or(BigInteger.valueOf(4)).or(BigInteger.ONE);

    private Checksum() {}

    static BigInteger multiply(BigInteger a, BigInteger b) {
        BigInteger product = BigInteger.ZERO;
        while (b.signum() != 0) {
            if (b.testBit(0)) {
                product = product.xor(a);
            }
            b = b.shiftRight(1);
            a = a.shiftLeft(1);
            if (a.testBit(128)) {
                a = a.xor(POLYNOMIAL);
            }
        }
        return product;
    }
}
