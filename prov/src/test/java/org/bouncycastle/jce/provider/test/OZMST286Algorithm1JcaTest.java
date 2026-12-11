package org.bouncycastle.jce.provider.test;

import java.io.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner.Encoding;
import org.bouncycastle.jcajce.provider.asymmetric.ozmst.*;
import org.bouncycastle.jcajce.spec.OZMST286Algorithm1SignatureSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.junit.*;
import static org.junit.Assert.*;

public class OZMST286Algorithm1JcaTest
{
    private static final String RAW="NONEwithOZMST286-ALG1-BE-MINIMAL";
    private static final String MESSAGE="OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL";
    private static final Provider PROVIDER=new BouncyCastleProvider();
    private static OZMST286Algorithm1Parameters domain;
    private static byte[] table;
    private static final List<String[]> rows=new ArrayList<String[]>();
    private static BigInteger h(String s) { return new BigInteger(s,16); }
    @BeforeClass public static void load() throws Exception
    {
        InputStream input=OZMST286Algorithm1JcaTest.class.getResourceAsStream("ozmst286-alg1-be-java.vec");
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
    private static byte[] expected(String[] row)
    {
        int p=(domain.getP().bitLength()+7)/8,q=(domain.getQ().bitLength()+7)/8;
        byte[] result=new byte[p+q+(row[5].equals("-")?0:p)];
        System.arraycopy(BigIntegers.asUnsignedByteArray(p,h(row[8])),0,result,0,p);
        System.arraycopy(BigIntegers.asUnsignedByteArray(q,h(row[9])),0,result,p,q);
        if(!row[5].equals("-")) System.arraycopy(BigIntegers.asUnsignedByteArray(p,h(row[10])),0,result,p+q,p);
        return result;
    }

    private static OZMST286Algorithm1SignatureSpec profile(String[] row)
    {
        return new OZMST286Algorithm1SignatureSpec(table,Encoding.BE_MINIMAL,row[5].equals("-")?null:h(row[5]));
    }
    private static Signature signature(String name,String[] row) throws Exception
    {
        Signature result=Signature.getInstance(name,PROVIDER);
        result.setParameter(profile(row));
        return result;
    }
    private static byte[] sign(Signature signer,byte[] message) throws Exception
    { signer.update(message);return signer.sign(); }
    private static boolean verify(Signature signer,byte[] message,byte[] value) throws Exception
    { signer.update(message);return signer.verify(value); }
    private interface Operation { void run() throws Exception; }
    private static void rejects(Class<?> type,Operation operation) throws Exception
    {
        try { operation.run(); }
        catch(Exception e) { if(type.isInstance(e))return;throw e; }
        fail("Expected "+type.getName());
    }
    @Test public void testAllSharedOracleRecords() throws Exception
    {
        for(String[] row:rows)
        {
            OZMST286Algorithm1PrivateKeyParameters key=key(row);
            BCOZMST286Algorithm1PrivateKey privateKey=new BCOZMST286Algorithm1PrivateKey(key);
            BCOZMST286Algorithm1PublicKey publicKey=new BCOZMST286Algorithm1PublicKey(key.getPublicKey());
            Signature raw=signature(RAW.toLowerCase(Locale.ROOT),row),check=signature(RAW,row);
            raw.initSign(privateKey,new SecureRandom());check.initVerify(publicKey);
            byte[] digest=BigIntegers.asUnsignedByteArray(32,h(row[1])),expected=expected(row);
            raw.update(digest,0,7);for(int i=7;i<32;++i)raw.update(digest[i]);
            assertArrayEquals(expected,raw.sign());assertTrue(verify(check,digest,expected));
            byte[] changed=expected.clone();changed[changed.length-1]^=1;
            assertFalse(verify(check,digest,changed));assertFalse(verify(check,digest,Arrays.copyOf(expected,expected.length-1)));
            assertTrue(verify(check,digest,expected));
            ByteBuffer direct=ByteBuffer.allocateDirect(32);direct.put(digest).flip();raw.update(direct);
            byte[] output=new byte[expected.length+6];assertEquals(expected.length,raw.sign(output,3,expected.length));
            assertArrayEquals(expected,Arrays.copyOfRange(output,3,3+expected.length));assertEquals(0,output[2]);assertEquals(0,output[output.length-1]);
            Signature messages=signature(MESSAGE,row),verifyMessage=signature(MESSAGE.toLowerCase(Locale.ROOT),row);
            messages.initSign(privateKey);verifyMessage.initVerify(publicKey);
            byte[] message={1,0,2,3,4,5,6,7};byte[] value=sign(messages,message);
            assertTrue(verify(verifyMessage,message,value));
            OZMST285Algorithm2Digest hash=new OZMST285Algorithm2Digest(table);byte[] hashed=new byte[32];hash.update(message,0,message.length);hash.doFinal(hashed,0);
            assertArrayEquals(value,sign(raw,hashed));assertArrayEquals(value,sign(messages,message));
            assertTrue(verify(verifyMessage,new byte[0],messages.sign()));
        }
    }
    @Test public void testProfileAndEncodingBoundaries() throws Exception
    {
        byte[] owned=table.clone();OZMST286Algorithm1SignatureSpec spec=new OZMST286Algorithm1SignatureSpec(owned,Encoding.BE_MINIMAL,null);
        owned[0]^=1;assertArrayEquals(table,spec.getSBox());owned=spec.getSBox();owned[0]^=1;assertArrayEquals(table,spec.getSBox());
        rejects(IllegalArgumentException.class,()->new OZMST286Algorithm1SignatureSpec(new byte[127],Encoding.BE_MINIMAL,null));
        byte[] bad=table.clone();bad[0]=(byte)255;rejects(IllegalArgumentException.class,()->new OZMST286Algorithm1SignatureSpec(bad,Encoding.BE_MINIMAL,null));
        rejects(IllegalArgumentException.class,()->new OZMST286Algorithm1SignatureSpec(table,null,null));
        rejects(IllegalArgumentException.class,()->new OZMST286Algorithm1SignatureSpec(table,Encoding.BE_MINIMAL,BigInteger.ZERO));
        Signature raw=Signature.getInstance(RAW,PROVIDER);assertNull(raw.getParameters());
        rejects(InvalidAlgorithmParameterException.class,()->raw.setParameter(new PSSParameterSpec(32)));
        rejects(NoSuchAlgorithmException.class,()->Signature.getInstance("OZMST286-ALG1",PROVIDER));
        assertNull(PROVIDER.getService("KeyFactory","OZMST286-ALG1-EXPLICIT"));
        assertNull(PROVIDER.getService("AlgorithmParameters",RAW));
        assertNull(PROVIDER.getService("Signature","1.2.860.3.15.2.1.1"));
        OZMST286Algorithm1PrivateKeyParameters key=key(rows.get(0));
        Key[] keys={new BCOZMST286Algorithm1PrivateKey(key),new BCOZMST286Algorithm1PublicKey(key.getPublicKey())};
        for(Key k:keys)
        {
            assertNull(k.getEncoded());assertNull(k.getFormat());assertEquals("OZMST286-ALG1-EXPLICIT",k.getAlgorithm());
            rejects(NotSerializableException.class,()->{
                try(ObjectOutputStream out=new ObjectOutputStream(new ByteArrayOutputStream())) { out.writeObject(k); }
            });
        }
    }
    @Test public void testRecoveryAndRequiredParameters() throws Exception
    {
        String[] row=rows.get(0);OZMST286Algorithm1PrivateKeyParameters key=key(row);
        BCOZMST286Algorithm1PrivateKey privateKey=new BCOZMST286Algorithm1PrivateKey(key);
        BCOZMST286Algorithm1PublicKey publicKey=new BCOZMST286Algorithm1PublicKey(key.getPublicKey());
        Signature signer=Signature.getInstance(RAW,PROVIDER);
        rejects(InvalidKeyException.class,()->signer.initSign(privateKey));
        signer.setParameter(profile(row));signer.initSign(privateKey);
        rejects(InvalidAlgorithmParameterException.class,()->signer.setParameter(profile(row)));
        byte[] digest=BigIntegers.asUnsignedByteArray(32,h(row[1]));
        signer.update(digest,0,31);rejects(SignatureException.class,()->signer.sign());assertArrayEquals(expected(row),sign(signer,digest));
        rejects(SignatureException.class,()->signer.update(new byte[33]));assertArrayEquals(expected(row),sign(signer,digest));
        signer.update(digest,0,15);signer.initSign(privateKey);assertArrayEquals(expected(row),sign(signer,digest));
        rejects(InvalidKeyException.class,()->signer.initSign((PrivateKey)null));rejects(SignatureException.class,()->signer.update((byte)0));
        signer.initVerify(publicKey);assertTrue(verify(signer,digest,expected(row)));
        Signature outOfRange=Signature.getInstance(RAW,PROVIDER);
        outOfRange.setParameter(new OZMST286Algorithm1SignatureSpec(table,Encoding.BE_MINIMAL,domain.getQ()));
        rejects(InvalidKeyException.class,()->outOfRange.initSign(privateKey));
        signer.initSign(privateKey);signer.update(digest);
        rejects(SignatureException.class,()->signer.sign(new byte[1],0,1));assertArrayEquals(expected(row),sign(signer,digest));
    }
    @Test public void testConstraintsAndExistingService() throws Exception
    {
        String[] row=rows.get(0);BCOZMST286Algorithm1PrivateKey key=new BCOZMST286Algorithm1PrivateKey(key(row));
        Signature signer=signature(RAW,row);
        CryptoServicesConstraints old=CryptoServicesRegistrar.getServicesConstraints();
        try
        {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(1));
            rejects(InvalidKeyException.class,()->signer.initSign(key));
        }
        finally { CryptoServicesRegistrar.setServicesConstraints(old); }
        signer.initSign(key);assertArrayEquals(expected(row),sign(signer,BigIntegers.asUnsignedByteArray(32,h(row[1]))));
        KeyPairGenerator generator=KeyPairGenerator.getInstance("Ed25519",PROVIDER);KeyPair pair=generator.generateKeyPair();
        Signature ed=Signature.getInstance("Ed25519",PROVIDER);ed.initSign(pair.getPrivate());byte[] value=sign(ed,new byte[]{1,2,3});ed.initVerify(pair.getPublic());assertTrue(verify(ed,new byte[]{1,2,3},value));
    }
}
