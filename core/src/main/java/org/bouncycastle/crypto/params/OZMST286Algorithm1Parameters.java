package org.bouncycastle.crypto.params;
import java.math.BigInteger;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1Signer;

/** Explicit prototype domain; prime checks are not production approval. */
public final class OZMST286Algorithm1Parameters implements CipherParameters
{
    private final BigInteger p,q,r,g;
    public OZMST286Algorithm1Parameters(BigInteger p,BigInteger q,BigInteger r,BigInteger g)
    {
        if(p==null || q==null || p.signum()<=0 || p.bitLength()<256 || p.bitLength()>4096
            || q.signum()<=0 || q.bitLength()<255 || q.bitLength()>256)
            throw new IllegalArgumentException("Unsupported OZMST domain size");
        new OZMST286Algorithm1Signer(p,q,r,g);
        if(!p.isProbablePrime(128) || !q.isProbablePrime(128))
            throw new IllegalArgumentException("Prime OZMST p/q required");
        this.p=p;this.q=q;this.r=r;this.g=g;
    }
    public BigInteger getP() { return p; }
    public BigInteger getQ() { return q; }
    public BigInteger getR() { return r; }
    public BigInteger getG() { return g; }
    public OZMST286Algorithm1Signer createSigner() { return new OZMST286Algorithm1Signer(p,q,r,g); }
}
