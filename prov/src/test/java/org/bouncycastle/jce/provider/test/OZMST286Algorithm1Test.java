package org.bouncycastle.jce.provider.test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.CryptoServicesConstraints;
import org.bouncycastle.crypto.CryptoServiceConstraintsException;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1Signer;
import org.junit.Test;
import static org.junit.Assert.*;

public class OZMST286Algorithm1Test
{
    private static final BigInteger P = h("1f84f3905b873c8b305375882f2ef26b346efd236f20c76070ae1fb02ef773cd37df3aa46463a97fadfe7672d53c6c53897c6d7a2c4255b5aa470aa3d0cd50fa5392d064bbfb6d7cefb765b3266d264e3df1811c651a0e344957c154037048e5b24d9b9b67d684573ea08a242699c47a49df55fd77b0da4b449b37806cedbf23");
    private static final BigInteger Q = h("a071c130a16485b29f52b17b952d1f590d758e62365494053bd0c1e71ee73011");
    private static final BigInteger PARAMETER = h("4868cd715a93c7494d08cc52815319d803c020064556d158dd7847984fcad551");
    private static final BigInteger G = h("17b2927e70164ca06026c34c6a93db2b6dfa0c90c981867dae4f88e058d8ddd5e03fa615f1c667ccdb79641b0e4177499cfbe4393cb0efc15994dd50b70a67ddc8cfa6dd2c9ad3cc844e90a9be39679dc86efaaa21bf149f48916c4dbc3c8e7334b01c2636617e30a299ba8c4544b6c7db895042cd7a04f7e8d6d20289c83958");
    private static final BigInteger X = h("3bb7bdf9acfbeccbbf5ade1249b0b5a36f59e88c146c14fe1fd4b6919d81e31");
    private static final BigInteger U = h("1f4cecd0426ead56109d0ff23a68211c8c241fb18d860c0169dde217060fce0");
    private static final BigInteger Y = h("109a0b84c75440b94869dccf7958068037378457cdd61f27b637a6c88d23beca20fc8a2045e689392e1f89c2e419c29b8d8c4d7f8d3b69395d8cc3dd991f1fcb4d902b16660287b8f73cbbccb7394e10c2bd81e1e4a232d980f071158a38fe9336e88e56e74e2c67bfb7d139aaa9a5be3e4f4841468e4c1b546696a879e52de3");
    private static final BigInteger Z = h("5d0a9b8c8343f0c2e157587aa51b1227b840250d0defafb250f5c7fc9be4cf2b46c82ab008cadaa87e2c39f833301cfa74a5110be0e643baca593dab0f0db1ca1d0d5b9d3b536a304d158dc4d48f5aa5a1b2b6e79d896fd3a918762d103243d6f5dce88c75e91902f45505d4dbe2085302d23df3ce2169324228ab395549496");
    private static final BigInteger M = h("a246751d42fb22cb23f260bb77100c48e664c7438ee13b35b1496057a3d5de3e");
    private static final BigInteger K = h("f498d14ede9281e0db9f367955b720eb57853ddc6de5c4f7adbe1486be6cc1dd");
    private static final BigInteger R = h("2b78afe53bb1acf3be4b8834441aec56e4f94d03c529b5b1bdd43a7dde7bcb836cd530bd97f2a86f1ae93524a5046f908b131987e8afffb7e655cb72c6eaf4fce5086c698a38a3334ef919801ef81f7c1ae82248774374e34a96253b8902318715cd4810a8e863040241e3a831d9f8a9f527ee184f8367b35f1e251961c8d12");
    private static final BigInteger S = h("521d61e03f67f32aec5909f53c789b3e334dd12eb258d5945b5267f0fd0f1c71");
    private static BigInteger h(String s) { return new BigInteger(s,16); }
    private static BigInteger b(long n) { return BigInteger.valueOf(n); }
    private static OZMST286Algorithm1Signer signer()
    { return new OZMST286Algorithm1Signer(P,Q,PARAMETER,G); }

    @Test public void testAnnexA()
    {
        OZMST286Algorithm1Signer signer=signer();
        assertArrayEquals(new BigInteger[]{Y,Z},signer.generatePublicKey(X,U));
        assertArrayEquals(new BigInteger[]{R,S},signer.generateSignatureWithNonce(M,X,U,K,null));
        assertTrue(signer.verifySignature(M,new BigInteger[]{Y,Z},new BigInteger[]{R,S},null));
    }

    @Test public void testIndependentReferenceCorpus() throws Exception
    {
        InputStream stream=getClass().getResourceAsStream("ozmst286-alg1.vec");
        assertNotNull("Missing required reference corpus",stream);
        int count=0;
        OZMST286Algorithm1Signer signer=null;
        try (BufferedReader reader=new BufferedReader(new InputStreamReader(stream,"US-ASCII")))
        {
            String line;
            while ((line=reader.readLine())!=null)
            {
                if (line.startsWith("#")) continue;
                String[] f=line.split("\\|",-1);
                if (f[0].equals("D"))
                {
                    assertEquals(5,f.length);
                    assertNull(signer);
                    signer=new OZMST286Algorithm1Signer(h(f[1]),h(f[2]),h(f[3]),h(f[4]));
                    continue;
                }
                assertEquals("V",f[0]);assertEquals(11,f.length);assertNotNull(signer);
                BigInteger m=h(f[1]),x=h(f[2]),u=h(f[3]),k=h(f[4]);
                BigInteger control=f[5].equals("-")?null:h(f[5]);
                BigInteger[] pub={h(f[6]),h(f[7])};
                BigInteger[] expected=control==null?new BigInteger[]{h(f[8]),h(f[9])}:
                    new BigInteger[]{h(f[8]),h(f[9]),h(f[10])};
                assertArrayEquals(pub,signer.generatePublicKey(x,u));
                assertArrayEquals(expected,signer.generateSignatureWithNonce(m,x,u,k,control));
                assertTrue(signer.verifySignature(m,pub,expected,control));
                assertFalse(signer.verifySignature(m.xor(BigInteger.ONE),pub,expected,control));
                BigInteger[] altered=expected.clone();altered[1]=altered[1].add(BigInteger.ONE).mod(Q);
                assertFalse(signer.verifySignature(m,pub,altered,control));
                if (control!=null)
                {
                    altered=expected.clone();altered[2]=altered[2].add(BigInteger.ONE).mod(P);
                    assertFalse(signer.verifySignature(m,pub,altered,control));
                }
                ++count;
            }
        }
        assertEquals(40,count);
    }

    @Test public void testHashZeroAndExactIntegerInput()
    {
        final int[] calls={0};
        BigInteger[] signature=signer().generateSignature(M,X,U,new OZMST286Algorithm1Signer.IntegerHash()
        {
            public BigInteger calculate(BigInteger integer)
            {
                BigInteger c=X.add(b(calls[0]*2));
                assertEquals(M.add(BigInteger.ONE.add(M.multiply(PARAMETER)).multiply(c)),integer);
                return calls[0]++==0?BigInteger.ZERO:K;
            }
        },null,2);
        assertArrayEquals(new BigInteger[]{R,S},signature);assertEquals(2,calls[0]);
    }

    @Test public void testEveryRetryAndWrap()
    {
        OZMST286Algorithm1Signer signer=new OZMST286Algorithm1Signer(b(23),b(11),b(2),b(4));
        int[][] cases={{0,2,1,3,3},{0,2,1,9,3},{0,5,1,1,2},{4,2,1,1,2},{0,2,22,1,1}};
        for (int[] row:cases)
        {
            final BigInteger initial=b(row[2]); final int[] calls={0};
            BigInteger[] sig=signer.generateSignature(b(row[0]),b(row[1]),BigInteger.ONE,
                new OZMST286Algorithm1Signer.IntegerHash() {
                    public BigInteger calculate(BigInteger integer) { ++calls[0];return initial; }
                },b(row[3]),10);
            assertArrayEquals(signer.generateSignatureWithNonce(b(row[0]),b(row[1]),BigInteger.ONE,b(row[4]),b(row[3])),sig);
            assertTrue(signer.verifySignature(b(row[0]),signer.generatePublicKey(b(row[1]),BigInteger.ONE),sig,b(row[3])));
            assertEquals(1,calls[0]);
        }
    }

    @Test public void testMalformedAndBounds()
    {
        OZMST286Algorithm1Signer signer=signer();BigInteger[] pub={Y,Z};
        BigInteger[][] invalid={null,{}, {R}, {BigInteger.ZERO,S}, {R,BigInteger.ZERO},
            {P,S},{R,Q},{R.add(P),S},{R,S.add(Q)},{null,S},{R,null}};
        for (BigInteger[] sig:invalid) assertFalse(signer.verifySignature(M,pub,sig,null));
        for (BigInteger[] key:new BigInteger[][]{null,{}, {Y}, {BigInteger.ZERO,Z},{Y,P},{null,Z}})
            assertFalse(signer.verifySignature(M,key,new BigInteger[]{R,S},null));
        for (BigInteger bad:new BigInteger[]{BigInteger.valueOf(-1),BigInteger.ONE.shiftLeft(256)})
            assertFalse(signer.verifySignature(bad,pub,new BigInteger[]{R,S},null));
        for (final BigInteger bad:new BigInteger[]{null,BigInteger.valueOf(-1),BigInteger.ONE.shiftLeft(256)})
        {
            try { signer.generateSignature(M,X,U,new OZMST286Algorithm1Signer.IntegerHash() {
                public BigInteger calculate(BigInteger integer) { return bad; }
            },null,2);fail("Bad hash accepted"); } catch(IllegalArgumentException expected) {}
        }
        try { signer.generateSignature(M,X,U,new OZMST286Algorithm1Signer.IntegerHash() {
            public BigInteger calculate(BigInteger integer) { return BigInteger.ZERO; }
        },null,2);fail("Unbounded zero hash"); } catch(IllegalStateException expected) {}
        for (BigInteger nonce:new BigInteger[]{null,BigInteger.ZERO,P})
        {
            try { signer.generateSignatureWithNonce(M,X,U,nonce,null);fail("Bad nonce accepted"); }
            catch(IllegalArgumentException expected) {}
        }
    }

    @Test public void testConstraints()
    {
        OZMST286Algorithm1Signer signer=signer();
        CryptoServicesConstraints original=CryptoServicesRegistrar.getServicesConstraints();
        try
        {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(1));
            try { signer();fail("Constructor ignored policy"); } catch(CryptoServiceConstraintsException expected) {}
            try { signer.generateSignatureWithNonce(M,X,U,K,null);fail("Sign ignored policy"); } catch(CryptoServiceConstraintsException expected) {}
            try { signer.verifySignature(M,new BigInteger[]{Y,Z},new BigInteger[]{R,S},null);fail("Verify ignored policy"); } catch(CryptoServiceConstraintsException expected) {}
        }
        finally { CryptoServicesRegistrar.setServicesConstraints(original); }
    }
}
