package org.bouncycastle.crypto.signers;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.DSAExt;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.math.ec.ECAlgorithms;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.Arrays;

/**
 * O'zMSt 286 algorithm 2 signer. The digest scalar is one when
 * the little-endian digest integer is zero modulo the group order.
 */
public class OZMST286Algorithm2Signer
    implements DSAExt
{
    private ECGOST3410Signer signer;
    private boolean forSigning;
    private NonceRandom nonceRandom;

    /**
     * Create a message signer with a caller-supplied O'zMSt 285 substitution table.
     * Signatures contain big-endian r followed by s, each padded to the
     * byte length of the subgroup order.
     */
    public static Signer createMessageSigner(byte[] sBox)
    {
        return new MessageSigner(new OZMST286Algorithm2Signer(), sBox);
    }

    public void init(boolean forSigning, CipherParameters parameters)
    {
        clearState();
        ECKeyParameters key = checkKeyType(forSigning, parameters);
        validateDomain(key.getParameters());
        if (!forSigning)
        {
            ECPoint point = ((ECPublicKeyParameters)key).getQ();
            if (point.isInfinity() || !point.isValid()
                || !point.multiply(key.getParameters().getN()).isInfinity())
            {
                throw new IllegalArgumentException("Invalid OZMST public subgroup point");
            }
        }
        ECGOST3410Signer next = new ECGOST3410Signer();
        NonceRandom random = null;
        if (forSigning)
        {
            SecureRandom source = parameters instanceof ParametersWithRandom
                ? ((ParametersWithRandom)parameters).getRandom() : null;
            random = new NonceRandom(CryptoServicesRegistrar.getSecureRandom(source));
            next.init(true, new ParametersWithRandom(key, random));
        }
        else
        {
            next.init(false, key);
        }
        this.nonceRandom = random;
        this.signer = next;
        this.forSigning = forSigning;
    }

    public BigInteger getOrder()
    {
        return activeSigner().getOrder();
    }

    public BigInteger[] generateSignature(byte[] message)
    {
        ECGOST3410Signer current = activeSigner();
        if (!forSigning)
        {
            throw new IllegalStateException("OZMST signer not initialized for signing");
        }
        nonceRandom.beginSignature();
        boolean completed = false;
        try
        {
            BigInteger[] signature = current.generateSignature(normalize(message, current.getOrder()));
            completed = true;
            return signature;
        }
        finally
        {
            if (!completed)
            {
                clearState();
            }
        }
    }

    public boolean verifySignature(byte[] message, BigInteger r, BigInteger s)
    {
        ECGOST3410Signer current = activeSigner();
        if (forSigning)
        {
            throw new IllegalStateException("OZMST signer not initialized for verification");
        }
        return current.verifySignature(normalize(message, current.getOrder()), r, s);
    }

    private void clearState()
    {
        signer = null;
        nonceRandom = null;
        forSigning = false;
    }

    private ECGOST3410Signer activeSigner()
    {
        if (signer == null)
        {
            throw new IllegalStateException("OZMST signer not initialized");
        }
        return signer;
    }

    private static ECKeyParameters checkKeyType(boolean signing, CipherParameters parameters)
    {
        CipherParameters key = parameters;
        if (key instanceof ParametersWithRandom)
        {
            key = ((ParametersWithRandom)key).getParameters();
        }
        if (signing ? !(key instanceof ECPrivateKeyParameters) : !(key instanceof ECPublicKeyParameters))
        {
            throw new IllegalArgumentException("OZMST requires an EC key of the selected operation type");
        }
        return (ECKeyParameters)key;
    }

    /* Supplied 1092:2009 section 5.2.3, with this prototype's 256-bit p cap. */
    private static void validateDomain(ECDomainParameters domain)
    {
        ECCurve curve = domain.getCurve();
        if (!ECAlgorithms.isFpCurve(curve))
        {
            throw new IllegalArgumentException("OZMST requires a prime field");
        }
        BigInteger p = curve.getField().getCharacteristic(), q = domain.getN();
        BigInteger a = curve.getA().toBigInteger(), b = curve.getB().toBigInteger();
        if (p.bitLength() != 256 || q.signum() <= 0 || q.bitLength() < 255 || q.bitLength() > 256
            || a.signum() == 0 || b.signum() == 0 || a.signum() < 0 || b.signum() < 0
            || a.compareTo(p) >= 0 || b.compareTo(p) >= 0
            || !p.isProbablePrime(128) || !q.isProbablePrime(128)
            || a.pow(3).shiftLeft(2).add(b.pow(2).multiply(BigInteger.valueOf(27))).mod(p).signum() == 0)
        {
            throw new IllegalArgumentException("Invalid OZMST domain bounds or curve");
        }
        BigInteger h = domain.getH();
        if (h == null)
        {
            // Hasse interval contains at most one multiple of q under these bounds.
            h = p.add(BigInteger.ONE).add(q.shiftRight(1)).divide(q);
        }
        BigInteger w = h.multiply(q), distance = p.add(BigInteger.ONE).subtract(w);
        if (h.signum() <= 0 || h.compareTo(BigInteger.valueOf(4)) > 0 || w.equals(p)
            || distance.multiply(distance).compareTo(p.shiftLeft(2)) > 0)
        {
            throw new IllegalArgumentException("Invalid OZMST group cardinality");
        }
        BigInteger power = BigInteger.ONE;
        for (int i = 1; i <= 31; ++i)
        {
            power = power.multiply(p).mod(q);
            if (power.equals(BigInteger.ONE))
            {
                throw new IllegalArgumentException("Invalid OZMST embedding degree");
            }
        }
        ECPoint generator = domain.getG();
        if (generator.isInfinity() || !generator.isValid() || !generator.multiply(q).isInfinity())
        {
            throw new IllegalArgumentException("Invalid OZMST generator");
        }
    }

    // The generic GOST signer already enforces 0 < k < q. Bound all of its
    // nonce/r/s retries without changing that arithmetic or selecting another RNG.
    private static final class NonceRandom extends SecureRandom
    {
        private static final long serialVersionUID = 1L;
        private final NonceRandomSpi nonceSpi;

        NonceRandom(SecureRandom source)
        {
            this(new NonceRandomSpi(source));
        }

        private NonceRandom(NonceRandomSpi spi)
        {
            super(spi, null);
            nonceSpi = spi;
        }

        void beginSignature()
        {
            // Resource policy, not an additional standard parameter.
            nonceSpi.remaining = 128;
        }
    }

    private static final class NonceRandomSpi extends SecureRandomSpi
    {
        private static final long serialVersionUID = 1L;
        private final SecureRandom source;
        private int remaining;

        NonceRandomSpi(SecureRandom source)
        {
            this.source = source;
        }

        protected void engineNextBytes(byte[] bytes)
        {
            boolean completed = false;
            try
            {
                if (bytes.length != 32)
                {
                    throw new IllegalArgumentException("Unexpected OZMST nonce buffer");
                }
                if (remaining == 0)
                {
                    throw new IllegalStateException("OZMST nonce sampling retries exhausted");
                }
                --remaining;
                source.nextBytes(bytes);
                completed = true;
            }
            finally
            {
                if (!completed)
                {
                    Arrays.fill(bytes, (byte)0);
                }
            }
        }

        protected void engineSetSeed(byte[] seed)
        {
            throw new UnsupportedOperationException("Internal OZMST nonce adapter");
        }

        protected byte[] engineGenerateSeed(int size)
        {
            throw new UnsupportedOperationException("Internal OZMST nonce adapter");
        }
    }

    private static final class MessageSigner extends DSADigestSigner
    {
        private final OZMST286Algorithm2Signer algorithm;

        MessageSigner(OZMST286Algorithm2Signer algorithm, byte[] sBox)
        {
            super(algorithm, new OZMST285Algorithm2Digest(sBox), PlainDSAEncoding.INSTANCE);
            this.algorithm = algorithm;
        }

        public void init(boolean forSigning, CipherParameters parameters)
        {
            algorithm.clearState();
            checkKeyType(forSigning, parameters);
            super.init(forSigning, parameters);
        }
    }

    private static byte[] normalize(byte[] message, BigInteger order)
    {
        if (message.length == 0)
        {
            return new byte[]{ 1 };
        }
        BigInteger e = new BigInteger(1, Arrays.reverse(message)).mod(order);
        if (e.signum() != 0)
        {
            return message;
        }
        byte[] one = new byte[Math.max(1, message.length)];
        one[0] = 1;
        return one;
    }
}
