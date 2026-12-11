package org.bouncycastle.jce.provider.test;
import java.io.*;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.generators.OZMST286Algorithm1KeyPairGenerator;
import org.bouncycastle.crypto.params.OZMST286Algorithm1KeyGenerationParameters.GeneratorMode;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner.Encoding;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner.InputMode;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.junit.*;
import static org.junit.Assert.*;

public class OZMST286Algorithm1MessageTest
{
    private static OZMST286Algorithm1Parameters domain;
    private static byte[] table;
    private static final List<String[]> rows=new ArrayList<String[]>();
    private static BigInteger h(String s) { return new BigInteger(s,16); }
    @BeforeClass public static void load() throws Exception
    {
        InputStream input=OZMST286Algorithm1MessageTest.class.getResourceAsStream("ozmst286-alg1-be-java.vec");
        assertNotNull("Required profile oracle",input);
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII")))
        {
            String line;
            while((line=reader.readLine())!=null)
            {
                if(line.startsWith("# Explicit S-box: ")) { table=Hex.decode(line.substring(18));continue; }
                if(line.startsWith("#")) continue;
                String[] f=line.split("\\|",-1);
                if(f[0].equals("D")) { domain=new OZMST286Algorithm1Parameters(h(f[1]),h(f[2]),h(f[3]),h(f[4]));continue; }
                assertEquals("V",f[0]);assertEquals(11,f.length);rows.add(f);
            }
        }
        assertEquals(40,rows.size());assertEquals(128,table.length);
    }
    private static OZMST286Algorithm1PrivateKeyParameters key(String[] row)
    { return new OZMST286Algorithm1PrivateKeyParameters(h(row[2]),h(row[3]),domain); }
    private static OZMST286Algorithm1MessageSigner signer(InputMode mode,BigInteger control)
    { return new OZMST286Algorithm1MessageSigner(table,Encoding.BE_MINIMAL,mode,control); }
    private static byte[] finish(OZMST286Algorithm1MessageSigner signer,byte[] input) throws Exception
    { signer.update(input,0,input.length);return signer.generateSignature(); }
    private static boolean verify(OZMST286Algorithm1MessageSigner signer,byte[] input,byte[] sig)
    { signer.update(input,0,input.length);return signer.verifySignature(sig); }
    private static byte[] expected(String[] row)
    {
        int p=(domain.getP().bitLength()+7)/8,q=(domain.getQ().bitLength()+7)/8;
        byte[] result=new byte[p+q+(row[5].equals("-")?0:p)];
        System.arraycopy(BigIntegers.asUnsignedByteArray(p,h(row[8])),0,result,0,p);
        System.arraycopy(BigIntegers.asUnsignedByteArray(q,h(row[9])),0,result,p,q);
        if(!row[5].equals("-")) System.arraycopy(BigIntegers.asUnsignedByteArray(p,h(row[10])),0,result,p+q,p);
        return result;
    }
    @Test public void testSharedProfileAndMessages() throws Exception
    {
        for(String[] row:rows)
        {
            BigInteger control=row[5].equals("-")?null:h(row[5]);
            OZMST286Algorithm1PrivateKeyParameters key=key(row);
            OZMST286Algorithm1MessageSigner raw=signer(InputMode.PREHASH,control),check=signer(InputMode.PREHASH,control);
            raw.init(true,key);check.init(false,key.getPublicKey());
            byte[] digest=BigIntegers.asUnsignedByteArray(32,h(row[1])),expected=expected(row);
            assertEquals(expected.length,raw.getMaxSignatureSize());
            raw.update(digest,0,7);for(int i=7;i<32;++i) raw.update(digest[i]);
            assertArrayEquals(expected,raw.generateSignature());assertTrue(verify(check,digest,expected));
            byte[] changed=expected.clone();changed[changed.length-1]^=1;
            assertFalse(verify(check,digest,changed));assertFalse(verify(check,digest,Arrays.copyOf(expected,expected.length-1)));
            assertFalse(verify(check,digest,null));assertTrue(verify(check,digest,expected));
            OZMST286Algorithm1MessageSigner messages=signer(InputMode.MESSAGE,control),messageCheck=signer(InputMode.MESSAGE,control);
            messages.init(true,key);messageCheck.init(false,key.getPublicKey());
            byte[] message={1,0,2,3,4,5,6,7};messages.update(message,0,2);
            for(int i=2;i<message.length;++i) messages.update(message[i]);
            byte[] signature=messages.generateSignature();assertTrue(verify(messageCheck,message,signature));
            OZMST285Algorithm2Digest hash=new OZMST285Algorithm2Digest(table);byte[] prehash=new byte[32];
            hash.update(message,0,message.length);hash.doFinal(prehash,0);
            assertArrayEquals(signature,finish(raw,prehash));assertArrayEquals(signature,finish(messages,message));
            assertTrue(verify(messageCheck,new byte[0],messages.generateSignature()));
        }
    }
    @Test public void testStateAndOwnership() throws Exception
    {
        String[] row=rows.get(0);OZMST286Algorithm1PrivateKeyParameters key=key(row);
        byte[] digest=BigIntegers.asUnsignedByteArray(32,h(row[1]));
        byte[] mutable=table.clone();
        OZMST286Algorithm1MessageSigner signer=new OZMST286Algorithm1MessageSigner(mutable,Encoding.BE_MINIMAL,InputMode.PREHASH,null);
        mutable[0]=16;
        assertThrows(IllegalStateException.class,()->signer.update((byte)0));
        SecureRandom fail=new SecureRandom() { public void nextBytes(byte[] bytes) { throw new IllegalStateException("Randomness requested"); } };
        signer.init(true,new ParametersWithRandom(key,fail));assertArrayEquals(expected(row),finish(signer,digest));
        signer.update((byte)1);signer.reset();assertArrayEquals(expected(row),finish(signer,digest));
        assertThrows(IllegalArgumentException.class,()->signer.init(true,key.getPublicKey()));
        assertThrows(IllegalStateException.class,()->signer.generateSignature());
        signer.init(true,key);signer.clear();assertThrows(IllegalStateException.class,()->signer.getMaxSignatureSize());
        signer.init(false,key.getPublicKey());assertThrows(IllegalStateException.class,()->signer.generateSignature());
        assertTrue(verify(signer,digest,expected(row)));
    }
    @Test public void testPrehashRecovery() throws Exception
    {
        String[] row=rows.get(0);OZMST286Algorithm1PrivateKeyParameters key=key(row);
        byte[] digest=BigIntegers.asUnsignedByteArray(32,h(row[1]));
        OZMST286Algorithm1MessageSigner signer=signer(InputMode.PREHASH,null);signer.init(true,key);
        signer.update(digest,0,31);assertThrows(DataLengthException.class,()->signer.generateSignature());
        assertArrayEquals(expected(row),finish(signer,digest));
        assertThrows(DataLengthException.class,()->signer.update(new byte[33],0,33));
        assertArrayEquals(expected(row),finish(signer,digest));
        signer.update(digest,0,32);assertThrows(DataLengthException.class,()->signer.update((byte)0));
        assertArrayEquals(expected(row),finish(signer,digest));
        assertThrows(DataLengthException.class,()->signer.update(digest,-1,1));
        assertThrows(DataLengthException.class,()->signer.update(digest,0,-1));
        assertThrows(DataLengthException.class,()->signer.update(digest,33,0));
        assertArrayEquals(expected(row),finish(signer,digest));
        signer.init(false,key.getPublicKey());signer.update(digest,0,31);
        assertThrows(DataLengthException.class,()->signer.verifySignature(expected(row)));
        assertTrue(verify(signer,digest,expected(row)));
    }
    @Test public void testInvalidProfileAndKeys()
    {
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1MessageSigner(table,null,InputMode.MESSAGE,null));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1MessageSigner(table,Encoding.BE_MINIMAL,null,null));
        assertThrows(IllegalArgumentException.class,()->signer(InputMode.MESSAGE,BigInteger.ZERO));
        byte[] bad=table.clone();bad[0]=16;
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1MessageSigner(bad,Encoding.BE_MINIMAL,InputMode.MESSAGE,null));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1PrivateKeyParameters(BigInteger.ONE,BigInteger.ONE,domain));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1PublicKeyParameters(BigInteger.ZERO,BigInteger.ONE,domain));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1Parameters(domain.getP().shiftLeft(4096),domain.getQ(),domain.getR(),domain.getG()));
        OZMST286Algorithm1MessageSigner signer=signer(InputMode.MESSAGE,domain.getQ());
        assertThrows(IllegalArgumentException.class,()->signer.init(true,key(rows.get(0))));
        assertThrows(IllegalStateException.class,()->signer.update((byte)0));
    }
    @Test public void testPolicyInvalidatesOldKey() throws Exception
    {
        OZMST286Algorithm1MessageSigner signer=signer(InputMode.MESSAGE,null);
        OZMST286Algorithm1PrivateKeyParameters key=key(rows.get(0));signer.init(true,key);
        CryptoServicesConstraints original=CryptoServicesRegistrar.getServicesConstraints();
        try
        {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(1));
            assertThrows(CryptoServiceConstraintsException.class,()->signer.init(true,key));
        }
        finally { CryptoServicesRegistrar.setServicesConstraints(original); }
        assertThrows(IllegalStateException.class,()->signer.generateSignature());
    }

    private static final class SequenceRandom extends SecureRandom
    {
        private final BigInteger[] values;private int calls;private byte[] last;
        SequenceRandom(BigInteger... values) { this.values=values; }
        public void nextBytes(byte[] bytes)
        {
            last=bytes;
            if(calls>=values.length) { java.util.Arrays.fill(bytes,(byte)127);throw new IllegalStateException("Unexpected random request"); }
            byte[] value=BigIntegers.asUnsignedByteArray(bytes.length,values[calls++]);
            System.arraycopy(value,0,bytes,0,bytes.length);
        }
        void assertWiped() { assertNotNull(last);for(byte b:last) assertEquals(0,b); }
    }
    private static OZMST286Algorithm1KeyGenerationParameters generation(SecureRandom random,GeneratorMode mode)
    { return new OZMST286Algorithm1KeyGenerationParameters(random,domain,mode); }
    @Test public void testKeyGenerationOracleAndModes() throws Exception
    {
        OZMST286Algorithm1KeyPairGenerator generator=new OZMST286Algorithm1KeyPairGenerator();
        assertThrows(IllegalStateException.class,()->generator.generateKeyPair());
        for(String[] row:rows)
        {
            BigInteger x=h(row[2]),u=h(row[3]);boolean publicGenerator=u.equals(BigInteger.ONE);
            SequenceRandom random=publicGenerator?new SequenceRandom(x):new SequenceRandom(x,u);
            generator.init(generation(random,publicGenerator?GeneratorMode.PUBLIC_GENERATOR:GeneratorMode.PRIVATE_GENERATOR));
            AsymmetricCipherKeyPair pair=generator.generateKeyPair();
            OZMST286Algorithm1PrivateKeyParameters key=(OZMST286Algorithm1PrivateKeyParameters)pair.getPrivate();
            OZMST286Algorithm1PublicKeyParameters pub=(OZMST286Algorithm1PublicKeyParameters)pair.getPublic();
            assertEquals(x,key.getX());assertEquals(u,key.getU());assertSame(key.getPublicKey(),pub);
            assertEquals(h(row[6]),pub.getY());assertEquals(h(row[7]),pub.getZ());
            assertEquals(publicGenerator?1:2,random.calls);random.assertWiped();
            OZMST286Algorithm1MessageSigner signer=signer(InputMode.PREHASH,row[5].equals("-")?null:h(row[5]));
            signer.init(true,key);assertArrayEquals(expected(row),finish(signer,BigIntegers.asUnsignedByteArray(32,h(row[1]))));
        }
        SecureRandom random=new SecureRandom();
        for(GeneratorMode mode:GeneratorMode.values())
        {
            generator.init(generation(random,mode));
            OZMST286Algorithm1PrivateKeyParameters a=(OZMST286Algorithm1PrivateKeyParameters)generator.generateKeyPair().getPrivate();
            OZMST286Algorithm1PrivateKeyParameters b=(OZMST286Algorithm1PrivateKeyParameters)generator.generateKeyPair().getPrivate();
            assertTrue(a.getX().compareTo(BigInteger.ONE)>0 && a.getX().compareTo(domain.getQ())<0);
            assertTrue(b.getX().compareTo(BigInteger.ONE)>0 && b.getX().compareTo(domain.getQ())<0);
            assertFalse(a.getX().equals(b.getX()));
            if(mode==GeneratorMode.PUBLIC_GENERATOR) { assertEquals(BigInteger.ONE,a.getU());assertEquals(domain.getG(),a.getPublicKey().getZ()); }
            else { assertTrue(a.getU().compareTo(BigInteger.ONE)>0 && a.getU().compareTo(domain.getQ())<0); }
        }
    }
    @Test public void testKeyGenerationBoundsAndFailureState()
    {
        BigInteger q=domain.getQ();
        SequenceRandom random=new SequenceRandom(BigInteger.ZERO,BigInteger.ONE,q,q.add(BigInteger.ONE),BigInteger.valueOf(2),q.subtract(BigInteger.ONE));
        OZMST286Algorithm1KeyPairGenerator generator=new OZMST286Algorithm1KeyPairGenerator();
        generator.init(generation(random,GeneratorMode.PRIVATE_GENERATOR));
        OZMST286Algorithm1PrivateKeyParameters key=(OZMST286Algorithm1PrivateKeyParameters)generator.generateKeyPair().getPrivate();
        assertEquals(BigInteger.valueOf(2),key.getX());assertEquals(q.subtract(BigInteger.ONE),key.getU());
        assertEquals(6,random.calls);random.assertWiped();
        assertThrows(IllegalArgumentException.class,()->generator.init(new KeyGenerationParameters(new SecureRandom(),0)));
        assertThrows(IllegalStateException.class,()->generator.generateKeyPair());
        assertThrows(IllegalArgumentException.class,()->generator.init(null));
        assertThrows(IllegalArgumentException.class,()->generation(null,GeneratorMode.PUBLIC_GENERATOR));
        assertThrows(IllegalArgumentException.class,()->generation(new SecureRandom(),null));
        assertThrows(IllegalArgumentException.class,()->new OZMST286Algorithm1KeyGenerationParameters(new SecureRandom(),null,GeneratorMode.PRIVATE_GENERATOR));
        BigInteger[] zeros=new BigInteger[128];java.util.Arrays.fill(zeros,BigInteger.ZERO);
        SequenceRandom exhausted=new SequenceRandom(zeros);generator.init(generation(exhausted,GeneratorMode.PUBLIC_GENERATOR));
        assertThrows(IllegalStateException.class,()->generator.generateKeyPair());assertEquals(128,exhausted.calls);exhausted.assertWiped();
        SequenceRandom failure=new SequenceRandom();generator.init(generation(failure,GeneratorMode.PUBLIC_GENERATOR));
        assertThrows(IllegalStateException.class,()->generator.generateKeyPair());failure.assertWiped();
        generator.init(generation(new SequenceRandom(BigInteger.valueOf(2)),GeneratorMode.PUBLIC_GENERATOR));
        assertNotNull(generator.generateKeyPair());
    }
    @Test public void testKeyGenerationConstraintChanges()
    {
        OZMST286Algorithm1KeyPairGenerator generator=new OZMST286Algorithm1KeyPairGenerator();
        OZMST286Algorithm1KeyGenerationParameters options=generation(new SequenceRandom(BigInteger.valueOf(2)),GeneratorMode.PUBLIC_GENERATOR);
        generator.init(options);CryptoServicesConstraints original=CryptoServicesRegistrar.getServicesConstraints();
        try
        {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(1));
            assertThrows(CryptoServiceConstraintsException.class,()->generator.generateKeyPair());
            assertThrows(CryptoServiceConstraintsException.class,()->generator.init(options));
        }
        finally { CryptoServicesRegistrar.setServicesConstraints(original); }
        assertThrows(IllegalStateException.class,()->generator.generateKeyPair());
        generator.init(options);assertNotNull(generator.generateKeyPair());
    }
}
