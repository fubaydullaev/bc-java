package org.bouncycastle.crypto.signers;
import java.math.BigInteger;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;

/** Explicit BE-MINIMAL/algorithm-2-hash prototype, not an ASN.1/PKI profile. */
public final class OZMST286Algorithm1MessageSigner implements Signer
{
    public enum Encoding { BE_MINIMAL }
    public enum InputMode { MESSAGE, PREHASH }
    private static final String NAME="OZMST286-ALG1-EXPLICIT-BE";
    private final byte[] table;
    private final InputMode mode;
    private final BigInteger control;
    private final OZMST285Algorithm2Digest digest;
    private final byte[] prehash=new byte[32];
    private int used;
    private OZMST286Algorithm1KeyParameters key;
    private OZMST286Algorithm1Signer algorithm;
    private boolean signing;

    public OZMST286Algorithm1MessageSigner(byte[] table,Encoding encoding,InputMode mode,BigInteger control)
    {
        if(encoding!=Encoding.BE_MINIMAL || mode==null || table==null
            || (control!=null && (control.signum()<=0 || control.bitLength()>256)))
            throw new IllegalArgumentException("Explicit OZMST profile required");
        this.table=Arrays.clone(table);this.digest=new OZMST285Algorithm2Digest(this.table);
        this.mode=mode;this.control=control;
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(NAME,0));
    }
    public String getAlgorithmName() { return NAME; }
    public void init(boolean forSigning,CipherParameters parameters)
    {
        clear();
        if(parameters instanceof ParametersWithRandom) parameters=((ParametersWithRandom)parameters).getParameters();
        if((forSigning && !(parameters instanceof OZMST286Algorithm1PrivateKeyParameters))
            || (!forSigning && !(parameters instanceof OZMST286Algorithm1PublicKeyParameters)))
            throw new IllegalArgumentException("Wrong OZMST key type");
        OZMST286Algorithm1KeyParameters candidate=(OZMST286Algorithm1KeyParameters)parameters;
        OZMST286Algorithm1Parameters domain=candidate.getParameters();
        if(control!=null && control.compareTo(domain.getQ())>=0) throw new IllegalArgumentException("Control outside range");
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(NAME,0,candidate,
            forSigning?CryptoServicePurpose.SIGNING:CryptoServicePurpose.VERIFYING));
        OZMST286Algorithm1Signer next=domain.createSigner();
        this.key=candidate;this.algorithm=next;this.signing=forSigning;
    }
    private void ready()
    {
        if(key==null) throw new IllegalStateException("OZMST signer not initialized");
    }
    public void update(byte input)
    {
        ready();
        if(mode==InputMode.MESSAGE) { digest.update(input);return; }
        if(used==32) { reset();throw new DataLengthException("Prehash exceeds 32 bytes"); }
        prehash[used++]=input;
    }
    public void update(byte[] input,int offset,int length)
    {
        ready();
        if(input==null || offset<0 || length<0 || offset>input.length-length)
        { reset();throw new DataLengthException("Invalid input range"); }
        if(mode==InputMode.MESSAGE) { digest.update(input,offset,length);return; }
        if(length>32-used) { reset();throw new DataLengthException("Prehash exceeds 32 bytes"); }
        System.arraycopy(input,offset,prehash,used,length);used+=length;
    }
    private byte[] finish()
    {
        byte[] output=new byte[32];
        if(mode==InputMode.MESSAGE) digest.doFinal(output,0);
        else
        {
            if(used!=32) { reset();throw new DataLengthException("Prehash must be 32 bytes"); }
            System.arraycopy(prehash,0,output,0,32);
        }
        reset();return output;
    }
    private BigInteger hashInteger(BigInteger value)
    {
        byte[] encoded=value.toByteArray(),input=encoded,output=new byte[32];
        if(encoded.length>1 && encoded[0]==0) input=Arrays.copyOfRange(encoded,1,encoded.length);
        try
        {
            OZMST285Algorithm2Digest hash=new OZMST285Algorithm2Digest(table);
            hash.update(input,0,input.length);hash.doFinal(output,0);
            return new BigInteger(1,output);
        }
        finally { Arrays.fill(encoded,(byte)0);Arrays.fill(input,(byte)0);Arrays.fill(output,(byte)0); }
    }
    public int getMaxSignatureSize()
    {
        ready();OZMST286Algorithm1Parameters p=key.getParameters();
        return ((p.getP().bitLength()+7)/8)*(control==null?1:2)+(p.getQ().bitLength()+7)/8;
    }
    public byte[] generateSignature()
    {
        ready();if(!signing) throw new IllegalStateException("OZMST signer is a verifier");
        byte[] hash=finish();
        try
        {
            OZMST286Algorithm1PrivateKeyParameters privateKey=(OZMST286Algorithm1PrivateKeyParameters)key;
            BigInteger[] values=algorithm.generateSignature(new BigInteger(1,hash),privateKey.getX(),privateKey.getU(),
                new OZMST286Algorithm1Signer.IntegerHash() {
                    public BigInteger calculate(BigInteger value) { return hashInteger(value); }
                },control,128);
            int p=(key.getParameters().getP().bitLength()+7)/8,q=(key.getParameters().getQ().bitLength()+7)/8;
            byte[] output=new byte[getMaxSignatureSize()];int offset=0;
            for(int i=0;i<values.length;++i)
            {
                byte[] part=BigIntegers.asUnsignedByteArray(i==1?q:p,values[i]);
                System.arraycopy(part,0,output,offset,part.length);offset+=part.length;
            }
            return output;
        }
        finally { Arrays.fill(hash,(byte)0);reset(); }
    }
    public boolean verifySignature(byte[] signature)
    {
        ready();if(signing) throw new IllegalStateException("OZMST signer is not a verifier");
        byte[] hash=finish();
        try
        {
            if(signature==null || signature.length!=getMaxSignatureSize()) return false;
            int p=(key.getParameters().getP().bitLength()+7)/8,q=(key.getParameters().getQ().bitLength()+7)/8;
            BigInteger[] values=new BigInteger[control==null?2:3];
            values[0]=BigIntegers.fromUnsignedByteArray(signature,0,p);
            values[1]=BigIntegers.fromUnsignedByteArray(signature,p,q);
            if(control!=null) values[2]=BigIntegers.fromUnsignedByteArray(signature,p+q,p);
            OZMST286Algorithm1PublicKeyParameters pub=(OZMST286Algorithm1PublicKeyParameters)key;
            return algorithm.verifySignature(new BigInteger(1,hash),new BigInteger[]{pub.getY(),pub.getZ()},values,control);
        }
        finally { Arrays.fill(hash,(byte)0);reset(); }
    }
    public void reset() { digest.reset();Arrays.fill(prehash,(byte)0);used=0; }
    /** Release key references and reset input; explicit profile values are retained. */
    public void clear() { reset();key=null;algorithm=null;signing=false; }
}
