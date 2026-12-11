package org.bouncycastle.crypto.params;
import java.math.BigInteger;
public final class OZMST286Algorithm1PrivateKeyParameters extends OZMST286Algorithm1KeyParameters
{
    private final BigInteger x,u;
    private final OZMST286Algorithm1PublicKeyParameters publicKey;
    public OZMST286Algorithm1PrivateKeyParameters(BigInteger x,BigInteger u,OZMST286Algorithm1Parameters parameters)
    {
        super(true,parameters);
        BigInteger[] values=parameters.createSigner().generatePublicKey(x,u);
        this.x=x;this.u=u;this.publicKey=new OZMST286Algorithm1PublicKeyParameters(values[0],values[1],parameters);
    }
    public BigInteger getX() { return x; }
    public BigInteger getU() { return u; }
    public OZMST286Algorithm1PublicKeyParameters getPublicKey() { return publicKey; }
}
