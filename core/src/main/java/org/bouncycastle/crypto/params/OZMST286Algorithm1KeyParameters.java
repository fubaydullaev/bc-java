package org.bouncycastle.crypto.params;
public abstract class OZMST286Algorithm1KeyParameters extends AsymmetricKeyParameter
{
    private final OZMST286Algorithm1Parameters parameters;
    protected OZMST286Algorithm1KeyParameters(boolean privateKey,OZMST286Algorithm1Parameters parameters)
    {
        super(privateKey);
        if(parameters==null) throw new IllegalArgumentException("Explicit domain required");
        this.parameters=parameters;
    }
    public OZMST286Algorithm1Parameters getParameters() { return parameters; }
}
