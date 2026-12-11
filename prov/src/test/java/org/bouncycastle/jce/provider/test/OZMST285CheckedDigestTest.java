package org.bouncycastle.jce.provider.test;
import java.io.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.constraints.BitsOfSecurityConstraint;
import org.bouncycastle.crypto.digests.OZMST285Algorithm1Digest;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import static org.junit.Assert.*;
public class OZMST285CheckedDigestTest {
    @Test public void testIndependentCorpusOwnershipCopyAndReset() throws Exception {
        InputStream input=getClass().getResourceAsStream("ozmst285-checked-digest.vec");assertNotNull("Required checked digest corpus",input);int count=0;
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(input,"US-ASCII"))) {
            String line;while((line=reader.readLine())!=null) {
                if(line.startsWith("#"))continue;String[] f=line.split("\\|",-1);assertEquals(5,f.length);assertEquals("F",f[0]);
                byte[] key=Hex.decode(f[1]),table=Hex.decode(f[2]),message=Hex.decode(f[3]),expected=Hex.decode(f[4]);assertEquals(32,expected.length);
                OZMST285Algorithm1Digest digest=OZMST285Algorithm1Digest.createFunctionalChecked(key,table);
                assertArrayEquals(Hex.decode(f[1]),key);assertArrayEquals(Hex.decode(f[2]),table);key[1]^=1;table[0]^=1;
                assertEquals(OZMST285Algorithm1Digest.RSource.CLAUSE_SECOND_R,digest.getRSource());
                int prefix=Math.min(17,message.length);digest.update(message,0,prefix);
                OZMST285Algorithm1Digest copy=new OZMST285Algorithm1Digest(digest);
                digest.update(message,prefix,message.length-prefix);byte[] out=new byte[32];digest.doFinal(out,0);assertArrayEquals(expected,out);
                copy.update(message,prefix,message.length-prefix);copy.doFinal(out,0);assertArrayEquals(expected,out);
                digest.update(message,0,message.length);digest.doFinal(out,0);assertArrayEquals(expected,out);++count;
            }
        }
        assertEquals(48,count);
    }
    @Test public void testRejectFunctionalAndCompressionFailures() {
        byte[] key=Hex.decode("010a000001000000000100000001000000000100000001000000000100000001"),table=new byte[256];
        for(byte[] bad:new byte[][]{null,new byte[0],new byte[16],new byte[31],new byte[33]})
            try{OZMST285Algorithm1Digest.createFunctionalChecked(bad,table);fail();}catch(IllegalArgumentException expected){}
        byte[] singular=new byte[32];singular[1]=10;
        new OZMST285Algorithm1Digest(singular,table,OZMST285Algorithm1Digest.RSource.CLAUSE_SECOND_R);
        byte[] annex=Hex.decode("c86ed4b2756df1cd6b6eca81d441809221ab81bba0c7c15044be8feb934f95a2");
        new OZMST285Algorithm1Digest(annex,table);
        for(byte[] bad:new byte[][]{singular,annex})try{OZMST285Algorithm1Digest.createFunctionalChecked(bad,table);fail();}catch(IllegalArgumentException expected){}
        for(byte[] bad:new byte[][]{null,new byte[255],new byte[257]})try{OZMST285Algorithm1Digest.createFunctionalChecked(key,bad);fail();}catch(IllegalArgumentException expected){}
        table[17]=16;try{OZMST285Algorithm1Digest.createFunctionalChecked(key,table);fail();}catch(IllegalArgumentException expected){}
        table[17]=0;key[1]=11;try{OZMST285Algorithm1Digest.createFunctionalChecked(key,table);fail();}catch(IllegalArgumentException expected){}
    }
    @Test public void testConstraints() {
        CryptoServicesConstraints previous=CryptoServicesRegistrar.getServicesConstraints();
        try {
            CryptoServicesRegistrar.setServicesConstraints(new BitsOfSecurityConstraint(112));
            byte[] key=Hex.decode("010a000001000000000100000001000000000100000001000000000100000001");
            try{OZMST285Algorithm1Digest.createFunctionalChecked(key,new byte[256]);fail();}catch(CryptoServiceConstraintsException expected){}
        }finally{CryptoServicesRegistrar.setServicesConstraints(previous);}
    }
}
