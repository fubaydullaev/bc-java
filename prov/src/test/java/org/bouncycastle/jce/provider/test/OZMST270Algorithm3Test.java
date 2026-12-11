package org.bouncycastle.jce.provider.test;

import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.OZMST270Algorithm3Engine;
import org.bouncycastle.crypto.DataLengthException;
import org.bouncycastle.crypto.macs.OZMST270Algorithm3Mac;
import org.bouncycastle.crypto.modes.CFBBlockCipher;
import org.bouncycastle.crypto.modes.GOFBBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.params.ParametersWithSBox;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

public class OZMST270Algorithm3Test
{
    @Test
    public void testMacWidths()
    {
        int[] bits = {1,7,8,9,16,24,31,32};
        String[] tags = {"01","6b","d7","ae01","25d7","3025d7","0d98926b","1a3025d7"};
        byte[] key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] message = Hex.decode("1032547698badcfe112233445566778899");
        for (int i = 0; i < bits.length; ++i)
        {
            OZMST270Algorithm3Mac mac = new OZMST270Algorithm3Mac(bits[i]);
            mac.init(new ParametersWithSBox(new KeyParameter(key), GOST28147Engine.getSBox("E-TEST")));
            mac.update(message, 0, message.length);
            byte[] tag = new byte[mac.getMacSize()];
            try { mac.doFinal(new byte[tag.length - 1], 0); fail("Short output accepted"); }
            catch (org.bouncycastle.crypto.OutputLengthException expected) {}
            mac.doFinal(tag, 0);
            assertEquals(tags[i], Hex.toHexString(tag));
        }
        for (int n : new int[]{0,33})
        {
            try { new OZMST270Algorithm3Mac(n); fail("Invalid width accepted"); }
            catch (IllegalArgumentException expected) {}
        }
    }

    @Test
    public void testGammaExactEndAroundCarry()
    {
        byte[] key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] table = GOST28147Engine.getSBox("E-TEST");
        ParametersWithSBox p = new ParametersWithSBox(new KeyParameter(key), table);
        OZMST270Algorithm3Engine block = new OZMST270Algorithm3Engine();
        byte[] iv = new byte[8], expected = new byte[8], actual = new byte[8];
        block.init(false, p);
        block.processBlock(Hex.decode("fffefefefcfefefe"), 0, iv, 0);
        block.init(true, p);
        // N3 wraps to zero; N4 + C1 equals 2^32, and must become one.
        block.processBlock(Hex.decode("0000000001000000"), 0, expected, 0);
        GOFBBlockCipher gamma = new GOFBBlockCipher(new OZMST270Algorithm3Engine());
        gamma.init(true, new ParametersWithIV(p, iv));
        gamma.processBytes(new byte[8], 0, 8, actual, 0);
        assertArrayEquals(expected, actual);
    }

    @Test
    public void testAlgorithm2AesVariants()
    {
        // O'zMSt 270 section 6. NIST SP 800-38A F.1 known-answer vectors.
        String[] keys = { "2b7e151628aed2a6abf7158809cf4f3c", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4" };
        String[] expected = { "3ad77bb40d7a3660a89ecaf32466ef97", "bd334f1d6e45f25ff712a214571fa5cc", "f3eed1bdb5d2a03c064b5a7e3db181f8" };
        byte[] plain = Hex.decode("6bc1bee22e409f96e93d7e117393172a");
        for (int i = 0; i < keys.length; ++i)
        {
            AESEngine cipher = new AESEngine();
            KeyParameter key = new KeyParameter(Hex.decode(keys[i]));
            byte[] encrypted = new byte[16], recovered = new byte[16];
            cipher.init(true, key);
            cipher.processBlock(plain, 0, encrypted, 0);
            assertArrayEquals(Hex.decode(expected[i]), encrypted);
            cipher.init(false, key);
            cipher.processBlock(encrypted, 0, recovered, 0);
            assertArrayEquals(plain, recovered);
        }
    }

    @Test
    public void testExplicitSBoxBlockCipher()
    {
        byte[] key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] plain = Hex.decode("1032547698badcfe");
        byte[] sBox = GOST28147Engine.getSBox("E-TEST");
        ParametersWithSBox params = new ParametersWithSBox(new KeyParameter(key), sBox);

        OZMST270Algorithm3Engine cipher = new OZMST270Algorithm3Engine();
        assertEquals("OZMST270-ALG3", cipher.getAlgorithmName());
        byte[] encrypted = new byte[8];
        cipher.init(true, params);
        cipher.processBlock(plain, 0, encrypted, 0);
        // Independently calculated from the 32-round 270:2024 schedule.
        // E-TEST is only an explicit sample table, not the O'zMSt test OID.
        assertArrayEquals(Hex.decode("51613f881b9c196f"), encrypted);

        byte[] decrypted = new byte[8];
        cipher.init(false, params);
        cipher.processBlock(encrypted, 0, decrypted, 0);
        assertArrayEquals(plain, decrypted);
    }

    @Test
    public void testMissingAndInvalidSBoxRejected()
    {
        byte[] key = new byte[32];
        OZMST270Algorithm3Engine cipher = new OZMST270Algorithm3Engine();
        try
        {
            cipher.init(true, new KeyParameter(key));
            fail("implicit default S-box was accepted");
        }
        catch (IllegalArgumentException expected)
        {
        }

        byte[] sBox = GOST28147Engine.getSBox("E-TEST");
        sBox[0] = 16;
        try
        {
            cipher.init(true, new ParametersWithSBox(new KeyParameter(key), sBox));
            fail("five-bit substitution entry was accepted");
        }
        catch (IllegalArgumentException expected)
        {
        }
    }

    @Test
    public void testGammaAndFeedbackModes()
    {
        byte[] key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] iv = Hex.decode("0123456789abcdef");
        byte[] plain = Hex.decode("1032547698badcfe112233445566778899");
        ParametersWithIV params = new ParametersWithIV(
            new ParametersWithSBox(new KeyParameter(key), GOST28147Engine.getSBox("E-TEST")), iv);

        GOFBBlockCipher gamma = new GOFBBlockCipher(new OZMST270Algorithm3Engine());
        byte[] encrypted = new byte[plain.length];
        gamma.init(true, params);
        gamma.processBytes(plain, 0, plain.length, encrypted, 0);
        assertArrayEquals(Hex.decode("c00b2a42706d520390cd9699087c320b5c"), encrypted);
        gamma.init(false, params);
        byte[] recovered = new byte[plain.length];
        gamma.processBytes(encrypted, 0, encrypted.length, recovered, 0);
        assertArrayEquals(plain, recovered);

        CFBBlockCipher feedback = new CFBBlockCipher(new OZMST270Algorithm3Engine(), 64);
        feedback.init(true, params);
        feedback.processBytes(plain, 0, plain.length, encrypted, 0);
        assertArrayEquals(Hex.decode("caf70a43ddace16023eb246fe3b7c82e46"), encrypted);
        feedback.init(false, params);
        feedback.processBytes(encrypted, 0, encrypted.length, recovered, 0);
        assertArrayEquals(plain, recovered);
    }
    @Test
    public void testImitationTag()
    {
        byte[] key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] message = Hex.decode("1032547698badcfe112233445566778899");
        OZMST270Algorithm3Mac mac = new OZMST270Algorithm3Mac();
        mac.init(new ParametersWithSBox(new KeyParameter(key),
            GOST28147Engine.getSBox("E-TEST")));
        mac.update(message, 0, 5);
        mac.update(message, 5, message.length - 5);
        byte[] tag = new byte[mac.getMacSize()];
        mac.doFinal(tag, 0);
        assertArrayEquals(Hex.decode("1a3025d7"), tag);
        mac.update(message, 0, 8);
        try
        {
            mac.doFinal(tag, 0);
            fail("single-block message accepted");
        }
        catch (DataLengthException expected)
        {
        }
        mac.update(message[8]);
        assertEquals(4, mac.doFinal(tag, 0));
    }}
