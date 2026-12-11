package org.bouncycastle.jce.provider.test;
import java.io.*;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.generators.OZMST286Algorithm1ParametersGenerator.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner.Encoding;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner.InputMode;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;

public class OZMST286Algorithm1ParametersGeneratorTest
{
    private static final BigInteger ONE=BigInteger.ONE,TWO=BigInteger.valueOf(2);
    private static GenerationLimits limits() { return new GenerationLimits(65536,2048,1048576); }
    private static class Trace
    {
        int pBits,qBits,candidates,draws;ModulePolicy policy;BigInteger[] domain;
        final List<BigInteger[]> entropy=new ArrayList<BigInteger[]>();
        Trace(String size) throws Exception
        {
            InputStream input=getClass().getResourceAsStream("ozmst286-domain-entropy-"+size+".vec");assertNotNull("Required entropy trace",input);
            try(BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII")))
            {
                String line;
                while((line=reader.readLine())!=null)
                {
                    if(line.startsWith("#")) continue;
                    String[] f=line.split("\\|",-1);
                    if(f[0].equals("C")) {
                        assertEquals(6,f.length);pBits=Integer.parseInt(f[1]);qBits=Integer.parseInt(f[2]);
                        policy=f[3].equals("special-hardware")?ModulePolicy.SPECIAL_HARDWARE:ModulePolicy.SOFTWARE_HYBRID_HARDWARE;
                        candidates=Integer.parseInt(f[4]);draws=Integer.parseInt(f[5]);
                    } else if(f[0].equals("D")) {
                        assertEquals(7,f.length);domain=new BigInteger[6];for(int i=0;i<6;++i) domain[i]=new BigInteger(f[i+1],16);
                    } else {
                        assertEquals("E",f[0]);assertEquals(3,f.length);entropy.add(new BigInteger[]{new BigInteger(f[1],16),new BigInteger(f[2],16)});
                    }
                }
            }
            assertNotNull(domain);assertEquals(draws,entropy.size());
        }
        OZMST286Algorithm1ParametersGenerator generator(SecureRandom random,GenerationLimits limits)
        { return new OZMST286Algorithm1ParametersGenerator(pBits,qBits,policy,random,limits); }
    }
    private static final class Replay extends SecureRandom
    {
        private final Trace trace;private final boolean inject;private boolean injected;private int position;
        private final List<byte[]> buffers=new ArrayList<byte[]>();
        Replay(Trace trace,boolean inject) { this.trace=trace;this.inject=inject; }
        public void nextBytes(byte[] bytes)
        {
            buffers.add(bytes);java.util.Arrays.fill(bytes,(byte)127);
            assertTrue("No extra entropy requests",position<trace.entropy.size());
            BigInteger[] row=trace.entropy.get(position);
            assertEquals(Math.max(1,(row[0].subtract(ONE).bitLength()+7)/8),bytes.length);
            BigInteger value;
            if(inject && !injected && position==2) { value=row[0];injected=true; }
            else { value=row[1];++position; }
            byte[] encoded=BigIntegers.asUnsignedByteArray(bytes.length,value);
            System.arraycopy(encoded,0,bytes,0,bytes.length);
        }
        void assertCleared() { for(byte[] bytes:buffers) for(byte b:bytes) assertEquals(0,b); }
    }
    private static void matches(Trace trace,Result result,int extraDraws)
    {
        OZMST286Algorithm1Parameters d=result.getParameters();
        assertArrayEquals(trace.domain,new BigInteger[]{d.getP(),d.getQ(),d.getR(),d.getG(),result.getH(),result.getCofactor()});
        assertEquals(trace.policy,result.getModulePolicy());assertEquals(trace.candidates,result.getCandidateCount());
        assertEquals(trace.draws+extraDraws,result.getRandomDrawCount());
    }
    @Test public void testReferenceEntropyBothPolicies() throws Exception
    {
        for(String size:new String[]{"1024-256","256-255"})
        {
            Trace trace=new Trace(size);Replay random=new Replay(trace,false);
            Result result=trace.generator(random,limits()).generateWithProvenance();matches(trace,result,0);
            assertEquals(trace.draws,random.position);random.assertCleared();
            OZMST286Algorithm1Parameters d=result.getParameters();
            assertEquals(d.getP().subtract(ONE),d.getQ().multiply(result.getCofactor()));
            assertEquals(d.getP().bitLength(),trace.pBits);assertEquals(d.getQ().bitLength(),trace.qBits);
            assertTrue(d.getP().isProbablePrime(128) && d.getQ().isProbablePrime(128));
        }
    }
    @Test public void testUniformRejectionBudgetAndCleanup() throws Exception
    {
        Trace trace=new Trace("1024-256");Replay random=new Replay(trace,true);
        matches(trace,trace.generator(random,limits()).generateWithProvenance(),1);random.assertCleared();
        Replay exhausted=new Replay(trace,true);
        assertThrows(IllegalStateException.class,()->trace.generator(exhausted,new GenerationLimits(65536,2048,trace.draws)).generateParameters());
        exhausted.assertCleared();
    }
    private static final class Zero extends SecureRandom
    {
        int calls;byte[] last;
        public void nextBytes(byte[] bytes) { ++calls;last=bytes;java.util.Arrays.fill(bytes,(byte)0); }
    }
    @Test public void testExhaustionAndEntropyFailure()
    {
        Zero zero=new Zero();
        OZMST286Algorithm1ParametersGenerator gen=new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,zero,new GenerationLimits(3,1,100));
        assertThrows(IllegalStateException.class,()->gen.generateParameters());assertEquals(3,zero.calls);
        final OZMST286Algorithm1ParametersGenerator drawLimited=new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,zero,new GenerationLimits(100,1,1));
        assertThrows(IllegalStateException.class,()->drawLimited.generateParameters());assertEquals(4,zero.calls);
        final byte[][] captured={null};final RuntimeException error=new IllegalStateException("RNG failed after writing");
        SecureRandom failure=new SecureRandom() { public void nextBytes(byte[] bytes) { captured[0]=bytes;java.util.Arrays.fill(bytes,(byte)127);throw error; } };
        OZMST286Algorithm1ParametersGenerator failed=new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,failure,limits());
        assertSame(error,assertThrows(RuntimeException.class,()->failed.generateParameters()));
        assertNotNull(captured[0]);for(byte b:captured[0]) assertEquals(0,b);
    }
    @Test public void testInvalidConfigurationAndChangedConstraints()
    {
        Zero random=new Zero();
        for(int[] size:new int[][]{{1023,256},{4097,256},{1024,254},{1024,257}})
            assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1ParametersGenerator(size[0],size[1],ModulePolicy.SOFTWARE_HYBRID_HARDWARE,random,limits()));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1ParametersGenerator(256,256,ModulePolicy.SPECIAL_HARDWARE,random,limits()));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1ParametersGenerator(255,255,ModulePolicy.SPECIAL_HARDWARE,random,limits()));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1ParametersGenerator(1024,256,null,random,limits()));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,null,limits()));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,random,null));
        for(int bad:new int[]{0,-1,65537}) {
            assertThrows(IllegalArgumentException.class,()->new GenerationLimits(bad,1,1));
            assertThrows(IllegalArgumentException.class,()->new GenerationLimits(1,bad,1));
        }
        assertThrows(IllegalArgumentException.class,()->new GenerationLimits(1,1,4194305));
        OZMST286Algorithm1ParametersGenerator gen=new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,random,limits());
        CryptoServicesConstraints original=CryptoServicesRegistrar.getServicesConstraints();
        try {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(1));
            assertThrows(CryptoServiceConstraintsException.class,()->gen.generateParameters());
            assertThrows(CryptoServiceConstraintsException.class,()->new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,random,limits()));
        } finally { CryptoServicesRegistrar.setServicesConstraints(original); }
        assertEquals(0,random.calls);
    }
    @Test public void testFreshSoftwareDomainsAndSignatures() throws Exception
    {
        OZMST286Algorithm1ParametersGenerator gen=new OZMST286Algorithm1ParametersGenerator(1024,256,ModulePolicy.SOFTWARE_HYBRID_HARDWARE,new SecureRandom(),limits());
        OZMST286Algorithm1Parameters first=gen.generateParameters(),second=gen.generateParameters();
        assertFalse(first.getQ().equals(second.getQ()) && first.getP().equals(second.getP()));
        byte[] table=null;
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(getClass().getResourceAsStream("ozmst286-alg1-be-java.vec"),"US-ASCII")))
        { String line;while((line=reader.readLine())!=null) if(line.startsWith("# Explicit S-box: ")) { table=Hex.decode(line.substring(18));break; } }
        assertNotNull(table);byte[] message="Fresh generated software domain".getBytes("UTF-8");
        for(OZMST286Algorithm1KeyGenerationParameters.GeneratorMode mode:OZMST286Algorithm1KeyGenerationParameters.GeneratorMode.values())
        {
            OZMST286Algorithm1KeyPairGenerator keygen=new OZMST286Algorithm1KeyPairGenerator();
            keygen.init(new OZMST286Algorithm1KeyGenerationParameters(new SecureRandom(),first,mode));
            AsymmetricCipherKeyPair pair=keygen.generateKeyPair();
            for(BigInteger control:new BigInteger[]{null,BigInteger.valueOf(3)})
            {
                OZMST286Algorithm1MessageSigner sign=new OZMST286Algorithm1MessageSigner(table,Encoding.BE_MINIMAL,InputMode.MESSAGE,control);
                OZMST286Algorithm1MessageSigner verify=new OZMST286Algorithm1MessageSigner(table,Encoding.BE_MINIMAL,InputMode.MESSAGE,control);
                sign.init(true,pair.getPrivate());verify.init(false,pair.getPublic());
                sign.update(message,0,message.length);byte[] signature=sign.generateSignature();
                verify.update(message,0,message.length);assertTrue(verify.verifySignature(signature));
                message[0]^=1;verify.update(message,0,message.length);assertFalse(verify.verifySignature(signature));message[0]^=1;
            }
        }
    }
}
