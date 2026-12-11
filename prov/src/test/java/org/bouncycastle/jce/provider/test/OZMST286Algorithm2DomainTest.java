// SPDX-License-Identifier: MIT
package org.bouncycastle.jce.provider.test;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SecureRandom;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.*;
import org.bouncycastle.math.ec.*;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;

public class OZMST286Algorithm2DomainTest
{
    // Derived mathematical fixtures, not official vectors or Ozmst OID assignments.
    // Common LF corpus SHA-256: ffd78ec2e08976dee73f6ae55da00b9cb05349b926cdc2f4b29da14742862a49
    private static final String[][] DOMAINS = {
        { "ANNEX-B", "1", "8000000000000000000000000000000000000000000000000000000000000431", "0000000000000000000000000000000000000000000000000000000000000007", "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e", "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8" },
        { "COFACTOR4-TEST", "1", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97", "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335", "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513", "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67", "0000000000000000000000000000000000000000000000000000000000000004", "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28", "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c" },
        { "FIELD255-TEST", "0", "63000000000000000000000000014fb23000000000000000000000011c934985", "1e1f58d0fac687d6343eb1a1f58d75d09397829cbc14e5e0a72f0539cec00cdc", "3514e5e0a72f05397829cbc14e5ebe711d0fac687d6343eb1a1f58d1935bcbbf", "63000000000000000000000000014fb23000000000000000000000011c93497f", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000004", "0ce0ae9a7c1f59c445a5241dc67a815be0993eb61e0950e9816f709c4c8cddae" },
        { "ANOMALOUS-TEST", "0", "b0000000000000000000000000000b5ac00000000000000000000000002ee1b3", "0cbc14e5e0a72f05397829cbc14e5edcc5397829cbc14e5e0a72f0539786011f", "087d6343eb1a1f58d0fac687d6343f3dd8d0fac687d6343eb1a1f58d0faeab6a", "b0000000000000000000000000000b5ac00000000000000000000000002ee1b3", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000003", "30a85def3dc4614f1f05beb2d35a89932b9032f2c288d3b4d3f75bbbd32a9472" },
        { "EMBEDDING2-TEST", "0", "c0000000000000000000000000000000000000000000000000000000000272e9", "c0000000000000000000000000000000000000000000000000000000000272c6", "c000000000000000000000000000000000000000000000000000000000027287", "6000000000000000000000000000000000000000000000000000000000013975", "0000000000000000000000000000000000000000000000000000000000000002", "92b333333333333333333333333333333333333333333333333333333335122e", "7322051614d6c338412500f2dba46d95c17a6e7ef477397ea4f0f5431b17e1ee" },
        { "J1728-TEST", "0", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffde7d", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000000", "7fffffffffffffffffffffffffffffffd475630c91f77dee07dc1f8a02048a8d", "0000000000000000000000000000000000000000000000000000000000000002", "df07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c01d6", "3cc0e52200481ffc0269a50d49e5f6b523a21ba0ee0c3b15d25d976c45f2c2b9" },
        { "J0-SECP256K1-TEST", "0", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000007", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", "0000000000000000000000000000000000000000000000000000000000000001", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8" },
    };
    private static final byte[] MESSAGE = { 1, 2, 3 };

    private static ECDomainParameters domain(int index, boolean curveOrder, BigInteger cofactor)
    {
        String[] row = DOMAINS[index];
        BigInteger[] v = new BigInteger[7];
        for (int i = 0; i < 7; ++i) v[i] = new BigInteger(row[i + 2], 16);
        ECCurve curve = curveOrder ? new ECCurve.Fp(v[0],v[1],v[2],v[3],v[4]) : new ECCurve.Fp(v[0],v[1],v[2]);
        return new ECDomainParameters(curve,curve.createPoint(v[5],v[6]),v[3],cofactor);
    }
    private static ECDomainParameters domain(int index)
    {
        return domain(index,true,new BigInteger(DOMAINS[index][6],16));
    }
    private static ECPrivateKeyParameters privateKey(ECDomainParameters domain)
    {
        return new ECPrivateKeyParameters(BigInteger.ONE,domain);
    }
    private static ECPublicKeyParameters publicKey(ECDomainParameters domain)
    {
        return new ECPublicKeyParameters(domain.getG(),domain);
    }
    private static void reject(OZMST286Algorithm2Signer signer, boolean signing, CipherParameters parameters)
    {
        try { signer.init(signing,parameters); fail("accepted forbidden key/domain"); }
        catch (IllegalArgumentException expected) { }
    }
    private static void inactive(final OZMST286Algorithm2Signer signer)
    {
        try { signer.getOrder(); fail("retained order after failed init"); }
        catch (IllegalStateException expected) { }
        try { signer.generateSignature(new byte[0]); fail("retained signing key"); }
        catch (IllegalStateException expected) { }
        try { signer.verifySignature(new byte[0],BigInteger.ONE,BigInteger.ONE); fail("retained verification key"); }
        catch (IllegalStateException expected) { }
    }
    private static void roundTrip(ECDomainParameters domain)
    {
        OZMST286Algorithm2Signer signer = new OZMST286Algorithm2Signer();
        signer.init(true,new ParametersWithRandom(privateKey(domain)));
        BigInteger[] signature=signer.generateSignature(MESSAGE);
        signer.init(false,new ParametersWithRandom(publicKey(domain)));
        assertTrue(signer.verifySignature(MESSAGE,signature[0],signature[1]));
        assertFalse(signer.verifySignature(new byte[]{4},signature[0],signature[1]));
    }

    // Controlled public scalars, never production key material.
    private static final class NonceSequence extends SecureRandom
    {
        private static final long serialVersionUID = 1L;
        private final BigInteger[] values;
        private int calls;
        NonceSequence(BigInteger... values) { this.values=values; }
        public void nextBytes(byte[] bytes)
        {
            if(calls>=values.length) throw new IllegalStateException("test entropy exhausted");
            byte[] value=org.bouncycastle.util.BigIntegers.asUnsignedByteArray(values[calls++]);
            java.util.Arrays.fill(bytes,(byte)0);
            System.arraycopy(value,0,bytes,bytes.length-value.length,value.length);
        }
    }

    @Test public void test286Algorithm2NonceRange()
    {
        for(int i=0;i<2;++i)
        {
            ECDomainParameters d=domain(i);
            NonceSequence source=new NonceSequence(BigInteger.ZERO,d.getN(),d.getN().add(BigInteger.ONE),BigInteger.ONE);
            OZMST286Algorithm2Signer signer=new OZMST286Algorithm2Signer();
            signer.init(true,new ParametersWithRandom(privateKey(d),source));
            BigInteger[] result=signer.generateSignature(new byte[]{1});
            BigInteger r=d.getG().normalize().getAffineXCoord().toBigInteger().mod(d.getN());
            assertEquals(r,result[0]);assertEquals(r.add(BigInteger.ONE).mod(d.getN()),result[1]);
            assertEquals(4,source.calls);
            signer.init(false,publicKey(d));assertTrue(signer.verifySignature(new byte[]{1},result[0],result[1]));
        }
    }

    @Test public void test286Algorithm2NonceFailureRecovery() throws Exception
    {
        ECDomainParameters d=domain(0);
        OZMST286Algorithm2Signer signer=new OZMST286Algorithm2Signer();
        BigInteger[] zeros=new BigInteger[129];java.util.Arrays.fill(zeros,BigInteger.ZERO);zeros[128]=BigInteger.ONE;
        NonceSequence source=new NonceSequence(zeros);
        signer.init(true,new ParametersWithRandom(privateKey(d),source));
        try {signer.generateSignature(new byte[]{1});fail("unbounded rejected nonce draws");}
        catch(IllegalStateException expected) {assertEquals("OZMST nonce sampling retries exhausted",expected.getMessage());}
        assertEquals(128,source.calls);inactive(signer);

        BigInteger r=d.getG().normalize().getAffineXCoord().toBigInteger().mod(d.getN());
        byte[] digest=org.bouncycastle.util.Arrays.reverse(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(d.getN().subtract(r)));
        BigInteger[] ones=new BigInteger[129];java.util.Arrays.fill(ones,BigInteger.ONE);
        source=new NonceSequence(ones);signer.init(true,new ParametersWithRandom(privateKey(d),source));
        try {signer.generateSignature(digest);fail("unbounded s=0 retries");}
        catch(IllegalStateException expected) {assertEquals("OZMST nonce sampling retries exhausted",expected.getMessage());}
        assertEquals(128,source.calls);inactive(signer);

        signer.init(true,new ParametersWithRandom(privateKey(d),new NonceSequence()));
        try {signer.generateSignature(new byte[]{1});fail("ignored source exception");}
        catch(IllegalStateException expected) {assertEquals("test entropy exhausted",expected.getMessage());}
        inactive(signer);
        signer.init(true,new ParametersWithRandom(privateKey(d),new NonceSequence(BigInteger.ONE,BigInteger.ONE)));
        for(int i=0;i<2;++i)
        {
            BigInteger[] result=signer.generateSignature(new byte[]{1});
            OZMST286Algorithm2Signer verifier=new OZMST286Algorithm2Signer();verifier.init(false,publicKey(d));
            assertTrue(verifier.verifySignature(new byte[]{1},result[0],result[1]));
        }

        Signer message=OZMST286Algorithm2Signer.createMessageSigner(GOST28147Engine.getSBox("D-TEST"));
        source=new NonceSequence(zeros);message.init(true,new ParametersWithRandom(privateKey(d),source));
        message.update(MESSAGE,0,MESSAGE.length);
        try {message.generateSignature();fail("message factory ignored nonce exhaustion");} catch(IllegalStateException expected) { }
        assertEquals(128,source.calls);
        try {message.generateSignature();fail("message factory retained key after signing failure");} catch(IllegalStateException expected) { }
        message.init(true,new ParametersWithRandom(privateKey(d),new NonceSequence(BigInteger.ONE)));
        message.update(MESSAGE,0,MESSAGE.length);byte[] saved=message.generateSignature();
        message.init(false,publicKey(d));message.update(MESSAGE,0,MESSAGE.length);assertTrue(message.verifySignature(saved));

        BouncyCastleProvider provider=new BouncyCastleProvider();
        KeyFactory keys=KeyFactory.getInstance("EC",provider);
        ECParameterSpec spec=new ECParameterSpec(d.getCurve(),d.getG(),d.getN(),d.getH());
        PrivateKey privateKey=keys.generatePrivate(new ECPrivateKeySpec(BigInteger.ONE,spec));
        PublicKey publicKey=keys.generatePublic(new ECPublicKeySpec(d.getG(),spec));
        Signature jca=Signature.getInstance("OZMST286WITH285-ALG2-TEST",provider);
        source=new NonceSequence(zeros);jca.initSign(privateKey,source);jca.update(MESSAGE);
        try {jca.sign();fail("JCA ignored nonce exhaustion");} catch(SignatureException expected) { }
        assertEquals(128,source.calls);
        try {jca.sign();fail("JCA retained signing key");} catch(SignatureException expected) { }
        jca.initSign(privateKey,new NonceSequence(BigInteger.ONE));jca.update(MESSAGE);saved=jca.sign();
        jca.initVerify(publicKey);jca.update(MESSAGE);assertTrue(jca.verify(saved));
    }

    @Test public void test286Algorithm2DomainMatrix()
    {
        for (int i=0;i<DOMAINS.length;++i)
        {
            ECDomainParameters d=domain(i);
            // These are genuine mathematical points, not malformed negative inputs.
            assertTrue(d.getG().isValid());
            assertTrue(d.getG().multiply(d.getN()).isInfinity());
            if (i<2) roundTrip(d);
            else
            {
                OZMST286Algorithm2Signer signer=new OZMST286Algorithm2Signer();
                reject(signer,true,privateKey(d));inactive(signer);
                reject(signer,false,publicKey(d));inactive(signer);
            }
            // Preserve the existing generic signer initialization behavior.
            new ECGOST3410Signer().init(true,privateKey(d));
        }
    }

    @Test public void test286Algorithm2FailedInitRecovery()
    {
        ECDomainParameters good=domain(0);
        CipherParameters[] bad={null,new KeyParameter(new byte[32]),privateKey(domain(2)),publicKey(good)};
        OZMST286Algorithm2Signer signer=new OZMST286Algorithm2Signer();inactive(signer);
        for (int i=0;i<bad.length;++i)
        {
            signer.init(true,privateKey(good));
            reject(signer,true,bad[i]);inactive(signer);
            signer.init(true,privateKey(good));
            BigInteger[] signature=signer.generateSignature(new byte[0]);
            signer.init(false,publicKey(good));
            assertTrue(signer.verifySignature(new byte[0],signature[0],signature[1]));
            reject(signer,false,privateKey(good));inactive(signer);
        }
        roundTrip(good);
    }

    @Test public void test286Algorithm2SubgroupAndOptionalCofactor()
    {
        roundTrip(domain(0,true,null));roundTrip(domain(1,true,null));
        reject(new OZMST286Algorithm2Signer(),true,privateKey(domain(1,true,BigInteger.ONE)));
        ECDomainParameters d=domain(1,false,BigInteger.valueOf(4));
        ECPoint outside=d.getCurve().createPoint(BigInteger.valueOf(8),new BigInteger(
            "ed3581bec3a800b4e42f823268b76d5802ff206853353b55a2b91452f2adfd07",16));
        assertTrue(outside.isValid());assertFalse(outside.multiply(d.getN()).isInfinity());
        reject(new OZMST286Algorithm2Signer(),false,new ECPublicKeyParameters(outside,d));
        ECDomainParameters badGenerator=new ECDomainParameters(d.getCurve(),outside,d.getN(),d.getH());
        reject(new OZMST286Algorithm2Signer(),true,privateKey(badGenerator));
    }

    @Test public void test286Algorithm2MessageFactoryState() throws Exception
    {
        ECDomainParameters good=domain(1);
        Signer signer=OZMST286Algorithm2Signer.createMessageSigner(GOST28147Engine.getSBox("D-TEST"));
        signer.init(true,privateKey(good));signer.update(MESSAGE,0,MESSAGE.length);
        byte[] signature=signer.generateSignature();
        BigInteger[] rs=PlainDSAEncoding.INSTANCE.decode(good.getN(),signature);
        OZMST285Algorithm2Digest digest=new OZMST285Algorithm2Digest(GOST28147Engine.getSBox("D-TEST"));
        digest.update(MESSAGE,0,MESSAGE.length);byte[] hash=new byte[32];digest.doFinal(hash,0);
        OZMST286Algorithm2Signer raw=new OZMST286Algorithm2Signer();raw.init(false,publicKey(good));
        assertTrue(raw.verifySignature(hash,rs[0],rs[1]));
        CipherParameters[] bad={null,new KeyParameter(new byte[32]),privateKey(domain(2)),publicKey(good)};
        for (int i=0;i<bad.length;++i)
        {
            signer.init(true,privateKey(good));signer.update(MESSAGE,0,MESSAGE.length);
            try {signer.init(true,bad[i]);fail("accepted bad message key");} catch (IllegalArgumentException expected) { }
            try {signer.generateSignature();fail("message factory retained key");} catch (IllegalStateException expected) { }
            signer.init(false,publicKey(good));signer.update(MESSAGE,0,MESSAGE.length);
            assertTrue(signer.verifySignature(signature));
        }
        for (int i=2;i<DOMAINS.length;++i)
        {
            try {signer.init(true,privateKey(domain(i)));fail("factory accepted forbidden domain");}
            catch (IllegalArgumentException expected) { }
        }
    }

    @Test public void test286Algorithm2JcaDomainAndState() throws Exception
    {
        BouncyCastleProvider provider=new BouncyCastleProvider();
        KeyFactory keys=KeyFactory.getInstance("EC",provider);
        Signature signature=Signature.getInstance("OZMST286WITH285-ALG2-TEST",provider);
        PrivateKey goodPrivate=null;PublicKey goodPublic=null;byte[] saved=null;
        for (int i=0;i<DOMAINS.length;++i)
        {
            ECDomainParameters d=domain(i);
            ECParameterSpec spec=new ECParameterSpec(d.getCurve(),d.getG(),d.getN(),d.getH());
            PrivateKey privateKey=keys.generatePrivate(new ECPrivateKeySpec(BigInteger.ONE,spec));
            PublicKey publicKey=keys.generatePublic(new ECPublicKeySpec(d.getG(),spec));
            if(i<2)
            {
                signature.initSign(privateKey);signature.update(MESSAGE);byte[] result=signature.sign();
                signature.initVerify(publicKey);signature.update(MESSAGE);assertTrue(signature.verify(result));
                goodPrivate=privateKey;goodPublic=publicKey;saved=result;
            }
            else
            {
                try {signature.initSign(privateKey);fail("JCA accepted forbidden private domain");}
                catch(InvalidKeyException expected) { }
                try {signature.initVerify(publicKey);fail("JCA accepted forbidden public domain");}
                catch(InvalidKeyException expected) { }
            }
        }
        signature.initSign(goodPrivate);signature.update(MESSAGE);
        PrivateKey unrecognized=new PrivateKey() {
            public String getAlgorithm(){return "Unrecognized";}
            public String getFormat(){return null;}
            public byte[] getEncoded(){return null;}
        };
        try {signature.initSign(unrecognized);fail("accepted non-EC key");} catch(InvalidKeyException expected) { }
        try {signature.update(MESSAGE);signature.sign();fail("JCA retained signing key");} catch(SignatureException expected) { }
        signature.initVerify(goodPublic);signature.update(MESSAGE);assertTrue(signature.verify(saved));
        PublicKey unrecognizedPublic=new PublicKey() {
            public String getAlgorithm(){return "Unrecognized";}
            public String getFormat(){return null;}
            public byte[] getEncoded(){return null;}
        };
        signature.initVerify(goodPublic);
        try {signature.initVerify(unrecognizedPublic);fail("accepted non-EC public key");} catch(InvalidKeyException expected) { }
        try {signature.update(MESSAGE);signature.verify(saved);fail("JCA retained verification key");} catch(SignatureException expected) { }
        signature.initSign(goodPrivate);signature.update(MESSAGE);byte[] result=signature.sign();
        signature.initVerify(goodPublic);signature.update(MESSAGE);assertTrue(signature.verify(result));
    }
}
