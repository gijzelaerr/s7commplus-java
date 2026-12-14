package io.github.gijzelaerr.s7commplus.sessionkey;

import java.math.BigInteger;

/**
 * Point multiplication on NIST P-256 in affine coordinates, for the PLCSIM seed's ECDH with a
 * caller-chosen ephemeral scalar. Not constant-time: the scalar is ephemeral and used once.
 */
final class P256 {
    static final BigInteger P = new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    static final BigInteger A = P.subtract(BigInteger.valueOf(3));
    static final BigInteger B = new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    static final BigInteger N = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    static final BigInteger[] G = {
        new BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16),
        new BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
    };

    private P256() {}

    static boolean onCurve(BigInteger[] point) {
        BigInteger x = point[0];
        BigInteger y = point[1];
        return y.multiply(y).subtract(x.pow(3).add(A.multiply(x)).add(B)).mod(P).signum() == 0;
    }

    private static BigInteger[] add(BigInteger[] p, BigInteger[] q) {
        if (p == null) {
            return q;
        }
        if (q == null) {
            return p;
        }
        BigInteger lambda;
        if (p[0].equals(q[0])) {
            if (p[1].add(q[1]).mod(P).signum() == 0) {
                return null;
            }
            lambda = BigInteger.valueOf(3).multiply(p[0].pow(2)).add(A).multiply(p[1].shiftLeft(1).modInverse(P)).mod(P);
        } else {
            lambda = q[1].subtract(p[1]).multiply(q[0].subtract(p[0]).modInverse(P)).mod(P);
        }
        BigInteger x = lambda.pow(2).subtract(p[0]).subtract(q[0]).mod(P);
        BigInteger y = lambda.multiply(p[0].subtract(x)).subtract(p[1]).mod(P);
        return new BigInteger[] {x, y};
    }

    static BigInteger[] multiply(BigInteger scalar, BigInteger[] point) {
        BigInteger[] result = null;
        for (int bit = scalar.bitLength() - 1; bit >= 0; bit--) {
            result = add(result, result);
            if (scalar.testBit(bit)) {
                result = add(result, point);
            }
        }
        return result;
    }
}
