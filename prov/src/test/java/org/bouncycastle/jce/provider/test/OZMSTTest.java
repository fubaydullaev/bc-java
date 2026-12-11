package org.bouncycastle.jce.provider.test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.Signature;

import org.bouncycastle.asn1.uz.UZObjectIdentifiers;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECGOST3410Signer;
import org.bouncycastle.crypto.signers.OZMST286Algorithm2Signer;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.math.ec.ECCurve;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

public class OZMSTTest
{
    @Test
    public void test285Algorithm2EmptyInputAndCopies() throws Exception
    {
        // Derived fixture checked against ozmstprov and Botan, not an official vector.
        String expected = "891d358a84c6033cf17bac82d77bb5d6791695a08ffce3768d39fbcacf8b29bd";
        OZMST285Algorithm2Digest digest = new OZMST285Algorithm2Digest(GOST28147Engine.getSBox("D-TEST"));
        OZMST285Algorithm2Digest copy = (OZMST285Algorithm2Digest)digest.copy();
        byte[] result = new byte[32];
        copy.doFinal(result, 0);
        assertEquals(expected, Hex.toHexString(result));
        digest.doFinal(result, 0);
        assertEquals(expected, Hex.toHexString(result));
        digest.update((byte)1);
        digest.reset(copy);
        digest.doFinal(result, 0);
        assertEquals(expected, Hex.toHexString(result));
        // Existing GOST behavior is preserved.
        new org.bouncycastle.crypto.digests.GOST3411Digest(GOST28147Engine.getSBox("D-TEST")).doFinal(result, 0);
        assertEquals("ce85b99cc46752fffee35cab9a7b0278abb4c2d2055cff685af4912c49490f8d", Hex.toHexString(result));
        Security.addProvider(new BouncyCastleProvider());
        MessageDigest md = MessageDigest.getInstance(UZObjectIdentifiers.ozmst285Algorithm2ParamTest.getId(), "BC");
        MessageDigest cloned = (MessageDigest)md.clone();
        assertEquals(expected, Hex.toHexString(md.digest()));
        assertEquals(expected, Hex.toHexString(cloned.digest()));
    }

    @Test
    public void test285Algorithm2ExplicitTable()
    {
        byte[] sBox = GOST28147Engine.getSBox("D-TEST");
        byte[] message = "This is message, length=32 bytes".getBytes(StandardCharsets.US_ASCII);
        OZMST285Algorithm2Digest digest = new OZMST285Algorithm2Digest(sBox);
        byte[] actual = new byte[digest.getDigestSize()];
        digest.update(message, 0, 17);
        digest.update(message, 17, message.length - 17);
        digest.doFinal(actual, 0);
        assertEquals("b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa",
            Hex.toHexString(actual));

        sBox[0] = 16;
        try
        {
            new OZMST285Algorithm2Digest(sBox);
            org.junit.Assert.fail("invalid substitution value accepted");
        }
        catch (IllegalArgumentException expected)
        {
            // Expected.
        }
        try
        {
            new OZMST285Algorithm2Digest(new byte[127]);
            org.junit.Assert.fail("short table accepted");
        }
        catch (IllegalArgumentException expected)
        {
            // Expected.
        }
    }

    @Test
    public void test285Algorithm2PublishedVector()
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        byte[] message = "This is message, length=32 bytes".getBytes(StandardCharsets.US_ASCII);
        byte[] digest = MessageDigest.getInstance(
            UZObjectIdentifiers.ozmst285Algorithm2ParamTest.getId(), "BC").digest(message);
        StringBuilder hex = new StringBuilder();
        for (int i = 0; i < digest.length; ++i)
        {
            hex.append(String.format("%02x", digest[i] & 0xff));
        }
        // Annex C prints the message and hash octets in reverse order.
        assertEquals("b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa",
            hex.toString());
    }

    @Test
    public void test285Algorithm2PublishedUnalignedVector()
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        byte[] message = "Suppose the original message has length = 50 bytes".getBytes(StandardCharsets.US_ASCII);
        MessageDigest digest = MessageDigest.getInstance(
            UZObjectIdentifiers.ozmst285Algorithm2ParamTest.getId(), "BC");
        digest.update(message, 0, 17);
        digest.update(message, 17, message.length - 17);
        byte[] result = digest.digest();
        StringBuilder hex = new StringBuilder();
        for (int i = 0; i < result.length; ++i)
        {
            hex.append(String.format("%02x", result[i] & 0xff));
        }
        assertEquals("471aba57a60a770d3a76130635c1fbea4ef14de51f78b4ae57dd893b62f55208",
            hex.toString());
    }

    @Test
    public void test286Algorithm2SignAndVerify()
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        // O'zMSt 286 algorithm 2, Annex B explicit test curve.
        BigInteger p = new BigInteger("8000000000000000000000000000000000000000000000000000000000000431", 16);
        BigInteger q = new BigInteger("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16);
        ECCurve curve = new ECCurve.Fp(p, BigInteger.valueOf(7),
            new BigInteger("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
            q, BigInteger.ONE);
        ECParameterSpec spec = new ECParameterSpec(curve,
            curve.createPoint(BigInteger.valueOf(2),
                new BigInteger("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16)),
            q, BigInteger.ONE);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ECGOST3410", "BC");
        generator.initialize(spec);
        KeyPair keyPair = generator.generateKeyPair();
        byte[] message = "O'zMSt 286 algorithm 2 signature route".getBytes(StandardCharsets.US_ASCII);

        Signature signer = Signature.getInstance(
            UZObjectIdentifiers.ozmst286With285ParamTest.getId(), "BC");
        signer.initSign(keyPair.getPrivate());
        signer.update(message);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance(
            UZObjectIdentifiers.ozmst286With285ParamTest.getId(), "BC");
        verifier.initVerify(keyPair.getPublic());
        verifier.update(message);
        org.junit.Assert.assertTrue(verifier.verify(signature));
    }

    @Test
    public void test286Algorithm2SignatureOidLookup()
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        Signature signature = Signature.getInstance(
            UZObjectIdentifiers.ozmst286With285ParamTest.getId(), "BC");
        assertNotNull(signature);
    }

    @Test
    public void test286Algorithm2PublishedSignature()
    {
        // Annex B of the supplied 286-named standard document.
        BigInteger p = new BigInteger("8000000000000000000000000000000000000000000000000000000000000431", 16);
        BigInteger q = new BigInteger("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16);
        ECCurve curve = new ECCurve.Fp(p, BigInteger.valueOf(7),
            new BigInteger("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
            q, BigInteger.ONE);
        ECDomainParameters domain = new ECDomainParameters(curve,
            curve.createPoint(BigInteger.valueOf(2),
                new BigInteger("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16)),
            q, BigInteger.ONE);
        ECPublicKeyParameters publicKey = new ECPublicKeyParameters(
            curve.createPoint(
                new BigInteger("7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B", 16),
                new BigInteger("26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA", 16)),
            domain);
        byte[] hashLittleEndian = Arrays.reverse(Hex.decode(
            "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5"));
        BigInteger r = new BigInteger(
            "41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493", 16);
        BigInteger s = new BigInteger(
            "1456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40", 16);

        ECGOST3410Signer verifier = new ECGOST3410Signer();
        verifier.init(false, publicKey);
        org.junit.Assert.assertTrue(verifier.verifySignature(hashLittleEndian, r, s));
        org.junit.Assert.assertFalse(verifier.verifySignature(hashLittleEndian, r, s.add(BigInteger.ONE)));
    }
    private static ECDomainParameters annexBDomain()
    {
        BigInteger p = new BigInteger("8000000000000000000000000000000000000000000000000000000000000431", 16);
        BigInteger q = new BigInteger("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", 16);
        ECCurve curve = new ECCurve.Fp(p, BigInteger.valueOf(7),
            new BigInteger("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", 16),
            q, BigInteger.ONE);
        return new ECDomainParameters(curve,
            curve.createPoint(BigInteger.valueOf(2),
                new BigInteger("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", 16)),
            q, BigInteger.ONE);
    }

    @Test
    public void test286Algorithm2ZeroDigestScalar()
    {
        ECDomainParameters domain = annexBDomain();
        BigInteger d = new BigInteger("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28", 16);
        ECPrivateKeyParameters privateKey = new ECPrivateKeyParameters(d, domain);
        ECPublicKeyParameters publicKey = new ECPublicKeyParameters(domain.getG().multiply(d), domain);
        byte[] zeroDigest = new byte[32];

        OZMST286Algorithm2Signer signer = new OZMST286Algorithm2Signer();
        signer.init(true, privateKey);
        BigInteger[] signature = signer.generateSignature(zeroDigest);
        signer.init(false, publicKey);
        org.junit.Assert.assertTrue(signer.verifySignature(zeroDigest, signature[0], signature[1]));
    }

    @Test
    public void test286ExplicitMessageSignature() throws Exception
    {
        ECDomainParameters domain = annexBDomain();
        BigInteger d = new BigInteger("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28", 16);
        ECPublicKeyParameters publicKey = new ECPublicKeyParameters(domain.getG().multiply(d), domain);
        byte[] message = "This is message, length=32 bytes".getBytes(StandardCharsets.US_ASCII);
        byte[] sBox = GOST28147Engine.getSBox("D-TEST");
        // Generated by OpenSSL with an explicit Annex C table and Annex B key.
        byte[] fixture = Hex.decode("48072871f707b932375954267daa8a29f7f5c8eb42027380dac8268968e5cfc1"
            + "73cbe25f64b3e5692309eeae40a90a2c30f9e88f37ffabadb3f89c6e9a49637a");

        Signer signer = OZMST286Algorithm2Signer.createMessageSigner(sBox);
        signer.init(false, publicKey);
        signer.update(message, 0, message.length);
        org.junit.Assert.assertTrue(signer.verifySignature(fixture));

        signer.init(true, new ECPrivateKeyParameters(d, domain));
        signer.update(message, 0, 17);
        signer.update(message, 17, message.length - 17);
        byte[] signature = signer.generateSignature();
        assertEquals(64, signature.length);
        signer.init(false, publicKey);
        signer.update(message, 0, message.length);
        org.junit.Assert.assertTrue(signer.verifySignature(signature));

        byte first = sBox[0];
        sBox[0] = sBox[1];
        sBox[1] = first;
        Signer differentTable = OZMST286Algorithm2Signer.createMessageSigner(sBox);
        differentTable.init(false, publicKey);
        differentTable.update(message, 0, message.length);
        org.junit.Assert.assertFalse(differentTable.verifySignature(fixture));
    }
}
