package org.bouncycastle.jce.provider.test;
import java.util.Arrays;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.engines.OZMST270Algorithm1Engine;
import org.bouncycastle.crypto.engines.OZMST270Algorithm1Engine.Schedule;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;

public class OZMST270Algorithm1Test
{
    private static final byte[] KEY=Hex.decode("37b60bba0ab160cfdc18f50cdee8e04530b3f8af1432fe511fbb2029112f214347e7694669c546b6fe163a89b0d896d6238b231532c404349cb0c7aa813df96d");
    private static final byte[] IV=Hex.decode("2654bb5fa375d89854ea489f9aa88416fd4debbd9b3b40334829f9ee5234c37a");
    private static final byte[] PLAIN=Hex.decode("3031323334353637383941424344454630313233343536373839414243444546");
    private static final byte[] CIPHER=Hex.decode("39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8");
    @Test public void testAnnexCbc()
    {
        BlockCipher cbc=new CBCBlockCipher(new OZMST270Algorithm1Engine(Schedule.ANNEX_A_LEFT83));
        byte[] output=new byte[32];cbc.init(true,new ParametersWithIV(new KeyParameter(KEY),IV));
        assertEquals(32,cbc.processBlock(PLAIN,0,output,0));assertArrayEquals(CIPHER,output);
        cbc.init(false,new ParametersWithIV(new KeyParameter(KEY),IV));cbc.processBlock(output,0,output,0);assertArrayEquals(PLAIN,output);
    }
    @Test public void testExplicitInterpretations()
    {
        try { new OZMST270Algorithm1Engine(null);fail("Default interpretation accepted"); } catch(IllegalArgumentException expected) {}
        OZMST270Algorithm1Engine left=new OZMST270Algorithm1Engine(Schedule.ANNEX_A_LEFT83),right=new OZMST270Algorithm1Engine(Schedule.CLAUSE_RIGHT83);
        byte[] a=new byte[32],b=new byte[32];left.init(true,new KeyParameter(KEY));right.init(true,new KeyParameter(KEY));
        left.processBlock(PLAIN,0,a,0);right.processBlock(PLAIN,0,b,0);assertFalse(Arrays.equals(a,b));
        right.init(false,new KeyParameter(KEY));right.processBlock(b,0,b,0);assertArrayEquals(PLAIN,b);
    }
    @Test public void testLifecycleAndOwnedKey()
    {
        OZMST270Algorithm1Engine engine=new OZMST270Algorithm1Engine(Schedule.ANNEX_A_LEFT83);
        byte[] input=PLAIN.clone(),output=new byte[32];
        try { engine.processBlock(input,0,output,0);fail("Unkeyed operation accepted"); } catch(IllegalStateException expected) {}
        KeyParameter parameter=new KeyParameter(KEY);engine.init(true,parameter);Arrays.fill(parameter.getKey(),(byte)0);
        for(int i=0;i<32;++i) input[i]^=IV[i];engine.processBlock(input,0,output,0);assertArrayEquals(CIPHER,output);
        engine.reset();engine.processBlock(input,0,output,0);assertArrayEquals(CIPHER,output);
        engine.clear();
        try { engine.processBlock(input,0,output,0);fail("Cleared operation accepted"); } catch(IllegalStateException expected) {}
        for(CipherParameters p:new CipherParameters[]{null,new KeyParameter(new byte[32]),new KeyParameter(new byte[64])})
        {
            engine.init(true,new KeyParameter(KEY));
            try { engine.init(true,p);fail("Invalid rekey accepted"); } catch(IllegalArgumentException expected) {}
            try { engine.processBlock(input,0,output,0);fail("Old key survived failed rekey"); } catch(IllegalStateException expected) {}
        }
    }
    @Test public void testOffsetsAndBuffers()
    {
        OZMST270Algorithm1Engine engine=new OZMST270Algorithm1Engine(Schedule.ANNEX_A_LEFT83);engine.init(true,new KeyParameter(KEY));
        byte[] source=new byte[40],output=new byte[40];System.arraycopy(PLAIN,0,source,4,32);
        engine.processBlock(source,4,output,7);byte[] expected=new byte[32];engine.processBlock(PLAIN,0,expected,0);
        assertArrayEquals(expected,Arrays.copyOfRange(output,7,39));
        for(int off:new int[]{-1,9,Integer.MAX_VALUE})
        {
            try { engine.processBlock(source,off,output,0);fail("Bad input offset accepted"); } catch(DataLengthException ex) {}
            try { engine.processBlock(source,0,output,off);fail("Bad output offset accepted"); } catch(OutputLengthException ex) {}
        }
        engine.processBlock(source,4,source,4);assertArrayEquals(expected,Arrays.copyOfRange(source,4,36));
    }
    @Test public void testBufferedCbcAndEmpty() throws Exception
    {
        for(boolean encrypt:new boolean[]{true,false})
        {
            BufferedBlockCipher buffered=new BufferedBlockCipher(new CBCBlockCipher(new OZMST270Algorithm1Engine(Schedule.ANNEX_A_LEFT83)));
            buffered.init(encrypt,new ParametersWithIV(new KeyParameter(KEY),IV));
            byte[] input=encrypt ? PLAIN : CIPHER,output=new byte[64];int n=buffered.processBytes(input,0,7,output,0);
            n+=buffered.processBytes(input,7,25,output,n);n+=buffered.doFinal(output,n);
            assertEquals(32,n);assertArrayEquals(encrypt ? CIPHER : PLAIN,Arrays.copyOf(output,n));
            assertEquals(0,buffered.doFinal(output,0));
            buffered.processBytes(input,0,31,output,0);
            try { buffered.doFinal(output,0);fail("Partial final accepted"); } catch(DataLengthException expected) {}
        }
    }
    @Test public void testConstraintPolicy()
    {
        CryptoServicesConstraints previous=CryptoServicesRegistrar.getServicesConstraints();
        try
        {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(128));
            try { new OZMST270Algorithm1Engine(Schedule.ANNEX_A_LEFT83);fail("Prototype bypassed minimum-strength policy"); }
            catch(CryptoServiceConstraintsException expected) {}
        }
        finally { CryptoServicesRegistrar.setServicesConstraints(previous); }
    }
}
