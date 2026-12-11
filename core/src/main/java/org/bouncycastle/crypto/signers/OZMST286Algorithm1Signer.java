package org.bouncycastle.crypto.signers;

import java.math.BigInteger;

import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;

/**
 * Experimental explicit-domain O'z DSt 1092:2009 algorithm 1 integer API.
 * No byte encoding, production parameters or constant-time guarantee is implied.
 * Private scalar arguments and intermediate BigIntegers cannot be reliably wiped.
 */
public final class OZMST286Algorithm1Signer
{
    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.valueOf(2);
    private final BigInteger p, q, parameter, generator;

    /** Caller must define the integer serialization and hash parameter profile. */
    public interface IntegerHash
    {
        BigInteger calculate(BigInteger integer);
    }

    /** Indicates that section 6.2 requires advancing the nonce. */
    public static final class RetryNonceException extends IllegalArgumentException
    {
        private RetryNonceException()
        {
            super("Nonce requires retry");
        }
    }

    /** Structural domain checks only; primality/strength certification is external. */
    public OZMST286Algorithm1Signer(BigInteger p, BigInteger q,
        BigInteger parameter, BigInteger generator)
    {
        if (p == null || q == null || parameter == null || generator == null
            || p.compareTo(BigInteger.valueOf(3)) <= 0 || q.compareTo(TWO) <= 0
            || q.compareTo(p) >= 0 || !p.subtract(ONE).mod(q).equals(ZERO)
            || !positiveBelow(parameter, q) || !positiveBelow(generator, p))
        {
            throw new IllegalArgumentException("Invalid explicit domain");
        }
        this.p = p;
        this.q = q;
        this.parameter = parameter;
        this.generator = generator;
        constraints(CryptoServicePurpose.ANY);
        if (!power(generator, q, parameter).equals(ZERO))
        {
            throw new IllegalArgumentException("Generator q-order relation failed");
        }
    }

    public boolean isValidPublicKey(BigInteger y, BigInteger z)
    {
        constraints(CryptoServicePurpose.VERIFYING);
        return member(y, parameter) && member(z, parameter);
    }

    public BigInteger[] generatePublicKey(BigInteger x, BigInteger u)
    {
        checkPrivate(x, u);
        constraints(CryptoServicePurpose.KEYGEN);
        return new BigInteger[]{ power(generator, x, parameter), power(generator, u, parameter) };
    }

    /** Steps 3-9 with an explicit positive nonce. Null control selects no-session mode. */
    public BigInteger[] generateSignatureWithNonce(BigInteger digest, BigInteger x,
        BigInteger u, BigInteger nonce, BigInteger control)
    {
        checkInputs(digest, x, u, control);
        if (!positiveBelow(nonce, p))
        {
            throw new IllegalArgumentException("Nonce outside range");
        }
        constraints(CryptoServicePurpose.SIGNING);
        return candidate(digest, x, u, nonce, control);
    }

    /** Full integer signing flow with an explicit hash callback and attempt bound. */
    public BigInteger[] generateSignature(BigInteger digest, BigInteger x, BigInteger u,
        IntegerHash hash, BigInteger control, int maxAttempts)
    {
        checkInputs(digest, x, u, control);
        if (hash == null || maxAttempts <= 0)
        {
            throw new IllegalArgumentException("Hash callback and positive attempt bound required");
        }
        constraints(CryptoServicePurpose.SIGNING);
        BigInteger c = x, k = ZERO;
        boolean derive = true;
        for (int i = 0; i < maxAttempts; ++i)
        {
            if (derive)
            {
                k = hash.calculate(digest.add(ONE.add(digest.multiply(parameter)).multiply(c)));
                if (k == null || k.signum() < 0 || k.bitLength() > 256)
                {
                    throw new IllegalArgumentException("Nonce hash must return a 256-bit integer");
                }
                if (k.signum() == 0)
                {
                    c = c.add(TWO);
                    continue;
                }
                if (k.compareTo(p) >= 0)
                {
                    throw new IllegalArgumentException("Nonce outside explicit domain");
                }
                derive = false;
            }
            try
            {
                return candidate(digest, x, u, k, control);
            }
            catch (RetryNonceException retry)
            {
                k = k.add(ONE).mod(p);
            }
        }
        throw new IllegalStateException("Signing attempt bound exhausted");
    }

    /** Canonical integer ranges and subgroup membership are required. */
    public boolean verifySignature(BigInteger digest, BigInteger[] publicKey,
        BigInteger[] signature, BigInteger control)
    {
        constraints(CryptoServicePurpose.VERIFYING);
        if (!validDigest(digest) || publicKey == null || publicKey.length != 2
            || signature == null || signature.length != (control == null ? 2 : 3)
            || (control != null && !positiveBelow(control, q)))
        {
            return false;
        }
        BigInteger r = signature[0], s = signature[1];
        if (!positiveBelow(r, p) || !positiveBelow(s, q) || r.mod(q).equals(ZERO)
            || !member(publicKey[0], parameter) || !member(publicKey[1], parameter))
        {
            return false;
        }
        BigInteger rp = r.mod(q);
        BigInteger z1 = multiply(power(publicKey[1], s, parameter),
            power(publicKey[0], rp, parameter), parameter);
        if (!multiply(z1, r, parameter).equals(digest))
        {
            return false;
        }
        if (control == null)
        {
            return true;
        }
        BigInteger sessionParameter = parameter.multiply(control);
        if (!member(signature[2], sessionParameter))
        {
            return false;
        }
        BigInteger inverse = control.modInverse(p);
        BigInteger g3 = z1.multiply(inverse).mod(p);
        BigInteger s1 = s.multiply(control).mod(q);
        BigInteger r1 = control.add(rp.multiply(ONE.add(sessionParameter))).mod(q);
        BigInteger z2 = publicKey[1].multiply(inverse).mod(p);
        BigInteger g4 = multiply(power(z2, s1, sessionParameter),
            power(signature[2], r1, sessionParameter), sessionParameter);
        return g3.equals(g4);
    }

    private BigInteger[] candidate(BigInteger m, BigInteger x, BigInteger u,
        BigInteger k, BigInteger control)
    {
        BigInteger t = power(generator, k.negate(), parameter);
        BigInteger r = multiply(m, t, parameter);
        BigInteger s1 = k.subtract(r.multiply(x)).mod(q);
        if (r.mod(q).equals(ZERO) || s1.equals(ZERO))
        {
            throw new RetryNonceException();
        }
        BigInteger s = s1.multiply(u.modInverse(q)).mod(q);
        if (control == null)
        {
            return new BigInteger[]{ r, s };
        }
        BigInteger r1 = control.add(ONE.add(parameter.multiply(control)).multiply(r)).mod(q);
        if (r1.equals(ZERO))
        {
            throw new RetryNonceException();
        }
        BigInteger x1 = k.subtract(s.multiply(u).multiply(control)).multiply(r1.modInverse(q)).mod(q);
        if (x1.equals(ZERO))
        {
            throw new RetryNonceException();
        }
        BigInteger y1 = power(generator.multiply(control.modInverse(p)), x1, parameter.multiply(control));
        return new BigInteger[]{ r, s, y1 };
    }

    private BigInteger multiply(BigInteger a, BigInteger b, BigInteger par)
    {
        return a.add(ONE.add(a.multiply(par)).multiply(b)).mod(p);
    }

    private BigInteger power(BigInteger a, BigInteger exponent, BigInteger par)
    {
        // Expressed via the multiplicative isomorphism, independently of the
        // binary parametric-power formulation in the Python reference.
        BigInteger base = ONE.add(par.multiply(a)).mod(p);
        if (exponent.signum() < 0)
        {
            base = base.modInverse(p);
            exponent = exponent.negate();
        }
        return base.modPow(exponent, p).subtract(ONE).multiply(par.modInverse(p)).mod(p);
    }

    private boolean member(BigInteger value, BigInteger par)
    {
        return positiveBelow(value, p) && power(value, q, par).equals(ZERO);
    }

    private boolean validDigest(BigInteger digest)
    {
        return digest != null && digest.signum() >= 0 && digest.bitLength() <= 256 && digest.compareTo(p) < 0;
    }

    private static boolean positiveBelow(BigInteger value, BigInteger upper)
    {
        return value != null && value.signum() > 0 && value.compareTo(upper) < 0;
    }

    private void checkPrivate(BigInteger x, BigInteger u)
    {
        // u=1 is allowed only for the public-generator special case.
        if (x == null || x.compareTo(ONE) <= 0 || x.compareTo(q) >= 0 || !positiveBelow(u, q))
        {
            throw new IllegalArgumentException("Private scalar outside range");
        }
    }

    private void checkInputs(BigInteger digest, BigInteger x, BigInteger u, BigInteger control)
    {
        checkPrivate(x, u);
        if (!validDigest(digest) || (control != null && !positiveBelow(control, q)))
        {
            throw new IllegalArgumentException("Digest/control outside range");
        }
    }

    private static void constraints(CryptoServicePurpose purpose)
    {
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("OZMST286-ALG1", 0, null, purpose));
    }
}
