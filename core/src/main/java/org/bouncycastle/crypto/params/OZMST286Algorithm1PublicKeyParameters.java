package org.bouncycastle.crypto.params;
import java.math.BigInteger;
public final class OZMST286Algorithm1PublicKeyParameters extends OZMST286Algorithm1KeyParameters
{
    private final BigInteger y,z;
    public OZMST286Algorithm1PublicKeyParameters(BigInteger y,BigInteger z,OZMST286Algorithm1Parameters parameters)
    {
        super(false,parameters);
        if(!parameters.createSigner().isValidPublicKey(y,z)) throw new IllegalArgumentException("Invalid OZMST public values");
        this.y=y;this.z=z;
    }
    public BigInteger getY() { return y; }
    public BigInteger getZ() { return z; }
}
