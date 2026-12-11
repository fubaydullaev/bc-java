package org.bouncycastle.jce.provider.test;
import java.io.*;
import java.util.*;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.engines.OZMST270Algorithm1Engine;
import org.bouncycastle.crypto.engines.OZMST270Algorithm1Engine.Schedule;
import org.bouncycastle.crypto.generators.OZMST270Algorithm1KeyMaterial;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;

public class OZMST270Algorithm1KeyMaterialTest
{
    // Actual SHA/HMAC here are TEST bindings, not a national-standard assignment.
    private static int initial(byte[] in, byte[] out) {
        SHA256Digest hash=new SHA256Digest();hash.update(in,0,in.length);return hash.doFinal(out,0);
    }
    private static int refresh(byte[] key,byte[] in,byte[] out) {
        HMac hash=new HMac(new SHA256Digest());hash.init(new KeyParameter(key));
        hash.update(in,0,in.length);return hash.doFinal(out,0);
    }
    private static void cleared(List<byte[]> arrays) {
        for(byte[] a:arrays) for(byte b:a) assertEquals(0,b);
    }
    @Test public void testIndependentHashCipherTranscript() throws Exception {
        InputStream input=getClass().getResourceAsStream("ozmst270-key-preparation.vec");
        assertNotNull("Required key preparation transcript",input);int count=0;Set<String> keys=new HashSet<String>();
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII"))) {
            String line;while((line=reader.readLine())!=null) {
                if(line.startsWith("#"))continue;
                String[] fields=line.split("\\|",-1);assertEquals(11,fields.length);assertEquals("P",fields[0]);
                byte[][] values=new byte[10][];
                for(int i=0;i<10;++i) { values[i]=Hex.decode(fields[i+1]);assertEquals(32,values[i].length); }
                assertTrue(keys.add(fields[1]));
                byte[] material=OZMST270Algorithm1KeyMaterial.prepare(values[0],OZMST270Algorithm1KeyMaterialTest::initial);
                for(int stage=0;stage<3;++stage) {
                    assertArrayEquals(values[0],Arrays.copyOfRange(material,0,32));
                    assertArrayEquals(values[stage+1],Arrays.copyOfRange(material,32,64));
                    for(int mode=0;mode<2;++mode) {
                        OZMST270Algorithm1Engine engine=new OZMST270Algorithm1Engine(mode==0?Schedule.ANNEX_A_LEFT83:Schedule.CLAUSE_RIGHT83);
                        engine.init(true,new KeyParameter(material));byte[] block=new byte[32];for(int i=0;i<32;++i)block[i]=(byte)i;
                        engine.processBlock(block,0,block,0);assertArrayEquals(values[4+2*stage+mode],block);
                        engine.init(false,new KeyParameter(material));engine.processBlock(block,0,block,0);
                        for(int i=0;i<32;++i)assertEquals(i,block[i]);engine.clear();
                    }
                    if(stage<2)material=OZMST270Algorithm1KeyMaterial.refresh(material,OZMST270Algorithm1KeyMaterialTest::refresh);
                }
                ++count;
            }
        }
        assertEquals(4,count);
    }
    @Test public void testExplicitCopyDoesNotHash() {
        byte[] key=new byte[64];Arrays.fill(key,(byte)0x6b);
        byte[] copy=OZMST270Algorithm1KeyMaterial.prepare(key,(in,out)->{fail("Must not hash");return 0;});
        assertArrayEquals(key,copy);assertNotSame(key,copy);key[0]=0;assertEquals(0x6b,copy[0]);
    }
    @Test public void testCallbackArgumentsSnapshotsAndErasure() {
        List<byte[]> retained=new ArrayList<byte[]>();byte[] key=new byte[32];Arrays.fill(key,(byte)9);
        byte[] prepared=OZMST270Algorithm1KeyMaterial.prepare(key,(in,out)->{
            assertArrayEquals(key,in);retained.add(in);retained.add(out);
            Arrays.fill(in,(byte)3);Arrays.fill(key,(byte)7);Arrays.fill(out,(byte)5);return 32;
        });
        cleared(retained);for(int i=0;i<32;++i)assertEquals(9,prepared[i]);
        byte[] before=prepared.clone();retained.clear();
        byte[] next=OZMST270Algorithm1KeyMaterial.refresh(prepared,(k,in,out)->{
            assertArrayEquals(Arrays.copyOfRange(before,0,32),k);assertArrayEquals(Arrays.copyOfRange(before,32,64),in);
            retained.add(k);retained.add(in);retained.add(out);Arrays.fill(k,(byte)1);Arrays.fill(in,(byte)2);
            Arrays.fill(prepared,(byte)0);Arrays.fill(out,(byte)6);return 32;
        });
        cleared(retained);for(int i=0;i<32;++i){assertEquals(9,next[i]);assertEquals(6,next[i+32]);}
    }
    @Test public void testBadHashLengthsAndExceptionsClearBuffers() {
        for(int len:new int[]{-1,0,16,31,33,64}) {
            List<byte[]> retained=new ArrayList<byte[]>();
            try { OZMST270Algorithm1KeyMaterial.prepare(new byte[32],(in,out)->{retained.add(in);retained.add(out);Arrays.fill(out,(byte)7);return len;});fail(); }
            catch(IllegalArgumentException expected){} cleared(retained);retained.clear();
            try { OZMST270Algorithm1KeyMaterial.refresh(new byte[64],(k,in,out)->{retained.add(k);retained.add(in);retained.add(out);Arrays.fill(out,(byte)7);return len;});fail(); }
            catch(IllegalArgumentException expected){} cleared(retained);
        }
        RuntimeException error=new RuntimeException("Test callback error");List<byte[]> retained=new ArrayList<byte[]>();
        try { OZMST270Algorithm1KeyMaterial.prepare(new byte[32],(in,out)->{retained.add(in);retained.add(out);Arrays.fill(out,(byte)7);throw error;});fail(); }
        catch(RuntimeException got){assertSame(error,got);}cleared(retained);retained.clear();
        try { OZMST270Algorithm1KeyMaterial.refresh(new byte[64],(k,in,out)->{retained.add(k);retained.add(in);retained.add(out);Arrays.fill(out,(byte)7);throw error;});fail(); }
        catch(RuntimeException got){assertSame(error,got);}cleared(retained);
    }
    @Test public void testInvalidInputsBeforeCallbacks() {
        for(byte[] in:new byte[][]{null,new byte[0],new byte[31],new byte[33],new byte[63],new byte[65]}) {
            try { OZMST270Algorithm1KeyMaterial.prepare(in,(a,b)->{fail("Invalid input hashed");return 32;});fail(); }
            catch(IllegalArgumentException expected){}
        }
        for(byte[] in:new byte[][]{null,new byte[0],new byte[32],new byte[63],new byte[65]}) {
            try { OZMST270Algorithm1KeyMaterial.refresh(in,(a,b,c)->{fail("Invalid input hashed");return 32;});fail(); }
            catch(IllegalArgumentException expected){}
        }
        try { OZMST270Algorithm1KeyMaterial.prepare(new byte[32],null);fail(); }catch(IllegalArgumentException expected){}
        try { OZMST270Algorithm1KeyMaterial.refresh(new byte[64],null);fail(); }catch(IllegalArgumentException expected){}
    }
}
