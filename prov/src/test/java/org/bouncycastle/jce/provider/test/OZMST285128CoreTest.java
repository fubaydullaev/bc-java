package org.bouncycastle.jce.provider.test;
import java.io.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.digests.OZMST285Algorithm1_128Core;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;
public class OZMST285128CoreTest {
    private static byte[] call(byte[][] in) {return OZMST285Algorithm1_128Core.transform(in[0],in[1],in[2],in[3]);}
    @Test public void testIndependentChainedCorpusAndOwnership() throws Exception {
        InputStream input=getClass().getResourceAsStream("ozmst285-128-kernel.vec");assertNotNull("Required independent nibble corpus",input);int count=0;
        byte[] previous=null;String previousKey=null;
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII"))) {
            String line;while((line=reader.readLine())!=null) {
                if(line.startsWith("#"))continue;String[] f=line.split("\\|",-1);assertEquals(6,f.length);assertEquals("T",f[0]);
                byte[][] values=new byte[4][],before=new byte[4][];
                for(int i=0;i<4;++i){values[i]=Hex.decode(f[i+1]);assertEquals(16,values[i].length);before[i]=values[i].clone();}
                byte[] expected=Hex.decode(f[5]);assertEquals(32,expected.length);
                if(count%3!=0){assertEquals(previousKey,f[4]);assertArrayEquals(Arrays.copyOfRange(previous,0,16),values[0]);assertArrayEquals(Arrays.copyOfRange(previous,16,32),values[2]);}
                byte[] actual=call(values);assertArrayEquals(expected,actual);
                for(int i=0;i<4;++i)assertArrayEquals(before[i],values[i]);
                previous=actual.clone();previousKey=f[4];actual[0]^=1;assertArrayEquals(expected,call(values));++count;
            }
        }
        assertEquals(96,count);
    }
    @Test public void testAliasedInputsAndOwnedResult() {
        byte[] in=Hex.decode("140102030405060708090a0b0c0d0e0f"),before=in.clone();
        byte[] out=OZMST285Algorithm1_128Core.transform(in,in,in,in);
        assertArrayEquals(Hex.decode("6cc8ae4a381a6838ab828ce825e2a66116edec6de28dc2ed6ae7626b68af84c1"),out);assertArrayEquals(before,in);
        out[16]^=1;assertArrayEquals(Hex.decode("6cc8ae4a381a6838ab828ce825e2a66116edec6de28dc2ed6ae7626b68af84c1"),OZMST285Algorithm1_128Core.transform(in,in,in,in));
    }
    @Test public void testInvalidSizesAndSelectedNibble() {
        byte[] key=Hex.decode("140102030405060708090a0b0c0d0e0f");
        for(int position=0;position<4;++position)for(byte[] bad:new byte[][]{null,new byte[0],new byte[15],new byte[17]}) {
            byte[][] inputs={key,key,key,key};inputs[position]=bad;
            try{call(inputs);fail();}catch(IllegalArgumentException expected){}
        }
        for(int r=0;r<16;++r) {
            byte[] candidate=key.clone();candidate[0]=(byte)(0x10|r);byte[] before=candidate.clone();
            if(r==4||r==6||r==8||r==10)assertEquals(32,OZMST285Algorithm1_128Core.transform(key,key,key,candidate).length);
            else try{OZMST285Algorithm1_128Core.transform(key,key,key,candidate);fail();}catch(IllegalArgumentException expected){}
            assertArrayEquals(before,candidate);
        }
    }
    @Test public void testConstraintsAreHonored() {
        CryptoServicesConstraints previous=CryptoServicesRegistrar.getServicesConstraints();
        try {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(112));
            byte[] in=Hex.decode("140102030405060708090a0b0c0d0e0f");
            try{OZMST285Algorithm1_128Core.transform(in,in,in,in);fail("Unknown-strength kernel accepted");}
            catch(CryptoServiceConstraintsException expected){}
        } finally {CryptoServicesRegistrar.setServicesConstraints(previous);}
    }

    @Test public void testExplicitTrailerFraming() throws Exception
    {
        int count = 0;
        InputStream input=getClass().getResourceAsStream("ozmst285-128-framed.vec");
        assertNotNull(input);
        try (BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII")))
        {
            String line;
            while ((line=reader.readLine()) != null)
            {
                if (line.startsWith("#")) continue;
                String[] f=line.split("\\|",-1);
                assertEquals(5,f.length);
                assertEquals("F",f[0]);
                byte[] key=Hex.decode(f[1]), message=Hex.decode(f[2]), trailers=Hex.decode(f[3]);
                byte[] before=trailers.clone();
                assertArrayEquals(Hex.decode(f[4]),OZMST285Algorithm1_128Core.digestFramed(message,trailers,key));
                assertArrayEquals(before,trailers);
                count++;
            }
        }
        assertEquals(96,count);
        byte[] key=Hex.decode("140102030405060708090a0b0c0d0e0f");
        for (int length : new int[]{0,16,31,33,63,65})
        {
            try { OZMST285Algorithm1_128Core.digestFramed(new byte[0],new byte[length],key); fail(); }
            catch (IllegalArgumentException expected) {}
        }
    }

}
