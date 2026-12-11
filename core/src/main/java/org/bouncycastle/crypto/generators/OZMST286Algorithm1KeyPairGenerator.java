package org.bouncycastle.crypto.generators;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.Arrays;

/** Source section 5.2.2 explicit-domain key generation; variable-time prototype. */
public final class OZMST286Algorithm1KeyPairGenerator implements AsymmetricCipherKeyPairGenerator
{
    private OZMST286Algorithm1KeyGenerationParameters parameters;

    public void init(KeyGenerationParameters value)
    {
        parameters=null;
        if(!(value instanceof OZMST286Algorithm1KeyGenerationParameters))
            throw new IllegalArgumentException("OZMST algorithm 1 generation parameters required");
        OZMST286Algorithm1KeyGenerationParameters candidate=(OZMST286Algorithm1KeyGenerationParameters)value;
        check(candidate);
        parameters=candidate;
    }
    public AsymmetricCipherKeyPair generateKeyPair()
    {
        OZMST286Algorithm1KeyGenerationParameters current=parameters;
        if(current==null) throw new IllegalStateException("Generator not initialized");
        check(current);
        OZMST286Algorithm1Parameters domain=current.getParameters();
        BigInteger x=sample(domain.getQ(),current.getRandom());
        BigInteger u=current.getGeneratorMode()==OZMST286Algorithm1KeyGenerationParameters.GeneratorMode.PUBLIC_GENERATOR
            ? BigInteger.ONE : sample(domain.getQ(),current.getRandom());
        OZMST286Algorithm1PrivateKeyParameters key=new OZMST286Algorithm1PrivateKeyParameters(x,u,domain);
        return new AsymmetricCipherKeyPair(key.getPublicKey(),key);
    }
    private static void check(OZMST286Algorithm1KeyGenerationParameters value)
    {
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("OZMST286-ALG1-KEYGEN",0,
            value.getParameters(),CryptoServicePurpose.KEYGEN));
    }
    private static BigInteger sample(BigInteger q,SecureRandom random)
    {
        byte[] bytes=new byte[(q.bitLength()+7)/8];
        int unused=bytes.length*8-q.bitLength();
        try
        {
            for(int attempt=0;attempt<128;++attempt)
            {
                random.nextBytes(bytes);bytes[0]&=(byte)(255>>>unused);
                BigInteger candidate=new BigInteger(1,bytes);
                if(candidate.compareTo(BigInteger.ONE)>0 && candidate.compareTo(q)<0) return candidate;
            }
            throw new IllegalStateException("Private scalar rejection bound exhausted");
        }
        finally { Arrays.fill(bytes,(byte)0); }
    }
}
