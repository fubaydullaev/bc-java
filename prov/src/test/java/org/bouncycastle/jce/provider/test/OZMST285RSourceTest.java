package org.bouncycastle.jce.provider.test;
import java.io.*;
import java.util.*;
import org.bouncycastle.crypto.digests.OZMST285Algorithm1Digest;
import org.bouncycastle.crypto.digests.OZMST285Algorithm1Digest.RSource;
import org.bouncycastle.crypto.OutputLengthException;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;
public class OZMST285RSourceTest {
    private List<String[]> rows() throws Exception {
        InputStream in=getClass().getResourceAsStream("ozmst285-r-source.vec");assertNotNull("Required independent R-source corpus",in);
        List<String[]> rows=new ArrayList<String[]>();Set<String> unique=new HashSet<String>();
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(in,"US-ASCII"))) {
            String line;while((line=reader.readLine())!=null) {
                if(line.startsWith("#"))continue;String[] f=line.split("\\|",-1);assertEquals(5,f.length);
                assertTrue(f[0].equals("ANNEX-FIRST")||f[0].equals("CLAUSE-SECOND"));assertTrue(unique.add(line));rows.add(f);
            }
        }
        assertEquals(80,rows.size());return rows;
    }
    private static byte[] finish(OZMST285Algorithm1Digest hash) {byte[] out=new byte[32];assertEquals(32,hash.doFinal(out,0));return out;}
    @Test public void testIndependentCorpusStreamingCopyReset() throws Exception {
        for(String[] f:rows()) {
            byte[] key=Hex.decode(f[1]),table=Hex.decode(f[2]),message=Hex.decode(f[3]),expected=Hex.decode(f[4]);
            assertEquals(32,key.length);assertEquals(256,table.length);assertEquals(32,expected.length);assertTrue(message.length<=1024);
            RSource source=f[0].equals("ANNEX-FIRST")?RSource.ANNEX_FIRST_R:RSource.CLAUSE_SECOND_R;
            OZMST285Algorithm1Digest hash=new OZMST285Algorithm1Digest(key,table,source);assertEquals(source,hash.getRSource());
            int prefix=Math.min(17,message.length);hash.update(message,0,prefix);
            OZMST285Algorithm1Digest copy=(OZMST285Algorithm1Digest)hash.copy();
            OZMST285Algorithm1Digest reset=new OZMST285Algorithm1Digest(key,table);reset.reset(hash);
            assertEquals(source,copy.getRSource());assertEquals(source,reset.getRSource());
            key[0]^=2;table[0]^=1;
            hash.update(message,prefix,message.length-prefix);assertArrayEquals(expected,finish(hash));
            for(int i=prefix;i<message.length;++i)copy.update(message[i]);assertArrayEquals(expected,finish(copy));
            reset.update(message,prefix,message.length-prefix);assertArrayEquals(expected,finish(reset));
            hash.update(message,0,message.length);assertArrayEquals(expected,finish(hash));
            assertEquals(source,hash.getRSource());
        }
    }
    @Test public void testAnnexAliasAndLiteralResultDiffer() throws Exception {
        String[] f=rows().get(7);byte[] key=Hex.decode(f[1]),table=Hex.decode(f[2]),message=Hex.decode(f[3]);
        OZMST285Algorithm1Digest annex=new OZMST285Algorithm1Digest(key,table);
        OZMST285Algorithm1Digest clause=new OZMST285Algorithm1Digest(key,table,RSource.CLAUSE_SECOND_R);
        annex.update(message,0,message.length);clause.update(message,0,message.length);
        assertEquals(RSource.ANNEX_FIRST_R,annex.getRSource());
        assertEquals("55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6",Hex.toHexString(finish(annex)));
        assertEquals("e89afe3194f916252a6f5c1be1a620fc0feb03ff2f1a091cfca9e4f7fcc5714a",Hex.toHexString(finish(clause)));
        assertTrue(clause.getAlgorithmName().contains("CLAUSE-SECOND-R"));
    }
    @Test public void testSelectedByteAndRangeValidation() throws Exception {
        String[] f=rows().get(0);byte[] key=Hex.decode(f[1]),table=Hex.decode(f[2]);key[0]|=1;
        for(int r:new int[]{10,120}) {key[1]=(byte)r;assertEquals(RSource.CLAUSE_SECOND_R,new OZMST285Algorithm1Digest(key,table,RSource.CLAUSE_SECOND_R).getRSource());}
        try{new OZMST285Algorithm1Digest(key,table);fail();}catch(IllegalArgumentException expected){}
        for(int r:new int[]{0,8,9,11,121,122,255}) {key[1]=(byte)r;try{new OZMST285Algorithm1Digest(key,table,RSource.CLAUSE_SECOND_R);fail();}catch(IllegalArgumentException expected){}}
        try{new OZMST285Algorithm1Digest(key,table,null);fail();}catch(IllegalArgumentException expected){}
    }
    @Test public void testFailedFinalRetainsSourceAndStream() throws Exception {
        String[] f=rows().get(17);byte[] message=Hex.decode(f[3]),expected=Hex.decode(f[4]);
        OZMST285Algorithm1Digest hash=new OZMST285Algorithm1Digest(Hex.decode(f[1]),Hex.decode(f[2]),RSource.CLAUSE_SECOND_R);
        hash.update(message,0,message.length);
        try{hash.doFinal(new byte[31],0);fail();}catch(OutputLengthException failure){}
        assertEquals(RSource.CLAUSE_SECOND_R,hash.getRSource());assertArrayEquals(expected,finish(hash));
        hash.update((byte)1);hash.reset();hash.update(message,0,message.length);assertArrayEquals(expected,finish(hash));
    }
}
