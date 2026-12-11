package org.bouncycastle.jce.provider.test;

import java.io.*;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.generators.OZMST285Algorithm1KeyGeneration;
import org.bouncycastle.crypto.generators.OZMST285Algorithm1KeyGeneration.*;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;

public class OZMST285FunctionalKeyTest
{
    private static ElementWidth width(int bits) { assertTrue(bits==4||bits==8);return bits==4?ElementWidth.NIBBLES_128:ElementWidth.BYTES_256; }
    private static final class Entropy extends SecureRandom {
        final byte[][] values;
        byte[] retained;
        int calls;
        boolean fail;
        Entropy(byte[]... values) { this.values=values; }
        public void nextBytes(byte[] out) {
            assertArrayEquals("Candidate precleared",new byte[out.length],out);
            retained=out;++calls;
            if(fail) { out[0]=99;throw new IllegalStateException("entropy failed"); }
            assertTrue("Unexpected entropy request",calls<=values.length);
            assertEquals(values[calls-1].length,out.length);
            System.arraycopy(values[calls-1],0,out,0,out.length);
        }
        void assertCleared() { assertNotNull(retained);assertArrayEquals(new byte[retained.length],retained); }
    }
    @Test public void testMandatoryIndependentReportsAndTraces() throws Exception {
        InputStream input=getClass().getResourceAsStream("ozmst285-functional-keys.vec");
        assertNotNull("Required functional-key corpus",input);int reports=0,traces=0;
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII"))) {
            String line;while((line=reader.readLine())!=null) {
                if(line.startsWith("#"))continue;
                String[] f=line.split("\\|",-1);assertEquals(7,f.length);ElementWidth w=width(Integer.parseInt(f[1]));
                if(f[0].equals("V")) {
                    byte[] key=Hex.decode(f[2]),before=key.clone();Report r=OZMST285Algorithm1KeyGeneration.inspect(key,w);
                    assertEquals(f[3].equals("1"),r.isRInRange());assertEquals(Integer.parseInt(f[4]),r.getLeftMixingRank());
                    assertEquals(Integer.parseInt(f[5]),r.getRightMixingRank());assertEquals(f[6].equals("1"),r.isFunctionalValid());
                    assertArrayEquals(before,key);++reports;
                } else {
                    assertEquals("G",f[0]);Entropy rng=new Entropy(Hex.decode(f[2]),Hex.decode(f[3]),Hex.decode(f[4]));
                    try(Result result=OZMST285Algorithm1KeyGeneration.generate(w,rng,3)) {
                        assertArrayEquals(Hex.decode(f[5]),result.getKey());assertEquals(Integer.parseInt(f[6]),result.getAttempts());
                        byte[] copy=result.getKey();copy[0]^=1;assertArrayEquals(Hex.decode(f[5]),result.getKey());
                    }
                    assertEquals(3,rng.calls);rng.assertCleared();++traces;
                }
            }
        }
        assertEquals(145,reports);assertEquals(2,traces);
    }
    private static byte[] identity(ElementWidth w) {
        return Hex.decode(w==ElementWidth.NIBBLES_128?"10001000010001000010001000010001":
            "0100000001000000000100000001000000000100000001000000000100000001");
    }
    @Test public void testAllRPreimagesAndOwnedResults() {
        for(ElementWidth w:ElementWidth.values()) {
            boolean nibble=w==ElementWidth.NIBBLES_128;int[] counts=new int[nibble?16:256];int rejected=0;
            for(int raw=0;raw<(nibble?16:256);++raw) {
                byte[] candidate=identity(w);if(nibble)candidate[0]=(byte)(0x10|raw);else candidate[1]=(byte)raw;
                byte[] expected=candidate.clone();if(nibble)expected[0]=(byte)(0x10|4+2*(raw&3));else expected[1]=(byte)(10+2*(raw%56));
                Entropy rng=new Entropy(candidate);boolean range=nibble||raw<224;
                if(range)++counts[nibble?expected[0]&15:expected[1]&255];else ++rejected;
                boolean valid=range&&OZMST285Algorithm1KeyGeneration.inspect(expected,w).isFunctionalValid();
                Result result=null;
                try { result=OZMST285Algorithm1KeyGeneration.generate(w,rng,1);assertTrue(valid);assertArrayEquals(expected,result.getKey()); }
                catch(GenerationLimitException e) { assertFalse(valid);assertEquals(1,e.getAttempts()); }
                finally { if(result!=null) { result.close();result.close();try { result.getKey();fail(); }catch(IllegalStateException closed){} } }
                rng.assertCleared();assertEquals(1,rng.calls);
            }
            for(int r=0;r<counts.length;++r)assertEquals((r&1)==0 && (nibble?r>=4&&r<=10:r>=10&&r<=120)?4:0,counts[r]);
            assertEquals(nibble?0:32,rejected);
        }
    }
    @Test public void testLimitsEntropyFailureAndValidation() {
        for(ElementWidth w:ElementWidth.values()) {
            int size=w==ElementWidth.NIBBLES_128?16:32;
            Entropy zeros=new Entropy(new byte[size],new byte[size]);
            try{OZMST285Algorithm1KeyGeneration.generate(w,zeros,2);fail();}catch(GenerationLimitException e){assertEquals(2,e.getAttempts());}
            zeros.assertCleared();assertEquals(2,zeros.calls);
            Entropy broken=new Entropy();broken.fail=true;
            try{OZMST285Algorithm1KeyGeneration.generate(w,broken,2);fail();}catch(IllegalStateException e){assertEquals("entropy failed",e.getMessage());}
            broken.assertCleared();assertEquals(1,broken.calls);
            for(byte[] bad:new byte[][]{null,new byte[0],new byte[size-1],new byte[size+1]})
                try{OZMST285Algorithm1KeyGeneration.inspect(bad,w);fail();}catch(IllegalArgumentException expected){}
            Entropy unused=new Entropy();
            for(int limit:new int[]{-1,0,65537})try{OZMST285Algorithm1KeyGeneration.generate(w,unused,limit);fail();}catch(IllegalArgumentException expected){}
            assertEquals(0,unused.calls);
            try{OZMST285Algorithm1KeyGeneration.generate(w,null,1);fail();}catch(IllegalArgumentException expected){}
        }
        try{OZMST285Algorithm1KeyGeneration.inspect(new byte[16],null);fail();}catch(IllegalArgumentException expected){}
        try{OZMST285Algorithm1KeyGeneration.generate(null,new Entropy(),1);fail();}catch(IllegalArgumentException expected){}
    }
    @Test public void testConstraintsBeforeEntropy() {
        CryptoServicesConstraints old=CryptoServicesRegistrar.getServicesConstraints();Entropy rng=new Entropy();
        try {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(112));
            try {OZMST285Algorithm1KeyGeneration.generate(ElementWidth.BYTES_256,rng,1);fail();}catch(CryptoServiceConstraintsException expected){}
            assertEquals(0,rng.calls);
        }finally{CryptoServicesRegistrar.setServicesConstraints(old);}
    }
    @Test public void testFreshEntropyBothWidths() {
        for(ElementWidth w:ElementWidth.values())try(Result key=OZMST285Algorithm1KeyGeneration.generate(w,new SecureRandom(),65536)) {
            assertTrue(OZMST285Algorithm1KeyGeneration.inspect(key.getKey(),w).isFunctionalValid());assertTrue(key.getAttempts()>0);
        }
    }
}
