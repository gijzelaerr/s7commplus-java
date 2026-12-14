package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/**
 * The 160-bit curve of the real-PLC seed: x-only Montgomery ladder (s7commplus
 * {@code real_plc/curve.py}).
 */
final class Curve {
    static final BigInteger P = BigInteger.ONE.shiftLeft(160).subtract(BigInteger.valueOf(47));
    static final BigInteger A = BigInteger.valueOf(-1);
    static final BigInteger B = new BigInteger("1449645187308234845829387212745771000333948893775");
    static final BigInteger GENERATOR_X = new BigInteger("714668573965719583546219668104776227916546378894");
    static final BigInteger SCALAR_MASK = new BigInteger("1420962935476778860636191118003057742366462993480");
    private static final BigInteger TWO = BigInteger.TWO;
    private static final BigInteger FOUR = BigInteger.valueOf(4);
    private static final BigInteger EIGHT = BigInteger.valueOf(8);

    private Curve() {}

    private static BigInteger[] dbl(BigInteger x, BigInteger z) {
        BigInteger xx = x.multiply(x).mod(P);
        BigInteger zz = z.multiply(z).mod(P);
        BigInteger first = xx.subtract(A.multiply(zz)).pow(2).subtract(EIGHT.multiply(B).multiply(x).multiply(z).multiply(zz));
        BigInteger second = FOUR.multiply(z).multiply(x.multiply(xx).add(A.multiply(x).multiply(zz)).add(B.multiply(z).multiply(zz)));
        return new BigInteger[] {first, second};
    }

    private static BigInteger[] add(BigInteger x1, BigInteger z1, BigInteger x2, BigInteger z2, BigInteger difference) {
        BigInteger cross = x1.multiply(z2).subtract(x2.multiply(z1));
        BigInteger z1z2 = z1.multiply(z2);
        BigInteger first = TWO.multiply(x1.multiply(z2).add(x2.multiply(z1))).multiply(x1.multiply(x2).add(A.multiply(z1z2)))
                .add(FOUR.multiply(B).multiply(z1z2.pow(2)))
                .subtract(difference.multiply(cross).multiply(cross));
        return new BigInteger[] {first, cross.multiply(cross)};
    }

    static BigInteger xMultiply(BigInteger scalar, BigInteger x) {
        if (scalar.signum() < 0) {
            throw new IllegalArgumentException("scalar must be non-negative");
        }
        x = x.mod(P);
        BigInteger[] low = {BigInteger.ONE, BigInteger.ZERO};
        BigInteger[] high = {x, BigInteger.ONE};
        for (int bit = scalar.bitLength() - 1; bit >= 0; bit--) {
            BigInteger[] total = add(low[0], low[1], high[0], high[1], x);
            if (scalar.testBit(bit)) {
                low = total;
                high = dbl(high[0], high[1]);
            } else {
                high = total;
                low = dbl(low[0], low[1]);
            }
            low = new BigInteger[] {low[0].mod(P), low[1].mod(P)};
            high = new BigInteger[] {high[0].mod(P), high[1].mod(P)};
        }
        if (low[1].signum() == 0) {
            return BigInteger.ZERO;
        }
        return low[0].multiply(low[1].modInverse(P)).mod(P);
    }

    static BigInteger ladderScalar(byte[] random) {
        return Bytes.le(random, 0, 20).xor(SCALAR_MASK);
    }
}
