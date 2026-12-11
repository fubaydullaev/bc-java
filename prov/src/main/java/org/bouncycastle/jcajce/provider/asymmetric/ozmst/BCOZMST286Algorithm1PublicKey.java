package org.bouncycastle.jcajce.provider.asymmetric.ozmst;

import java.io.IOException;
import java.io.NotSerializableException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.PublicKey;
import org.bouncycastle.crypto.params.OZMST286Algorithm1PublicKeyParameters;

/** Explicit numerical key for in-memory use; no portable key encoding is assigned. */
public final class BCOZMST286Algorithm1PublicKey implements PublicKey
{
    private static final long serialVersionUID = 1L;
    private final OZMST286Algorithm1PublicKeyParameters parameters;

    public BCOZMST286Algorithm1PublicKey(OZMST286Algorithm1PublicKeyParameters parameters)
    {
        if (parameters == null) throw new NullPointerException("parameters");
        this.parameters = parameters;
    }

    public OZMST286Algorithm1PublicKeyParameters getKeyParameters() { return parameters; }
    public String getAlgorithm() { return "OZMST286-ALG1-EXPLICIT"; }
    public String getFormat() { return null; }
    public byte[] getEncoded() { return null; }

    private void writeObject(ObjectOutputStream output) throws IOException
    {
        throw new NotSerializableException("Explicit OZMST keys have no serialization profile");
    }
    private void readObject(ObjectInputStream input) throws IOException, ClassNotFoundException
    {
        throw new NotSerializableException("Explicit OZMST keys have no serialization profile");
    }
}
