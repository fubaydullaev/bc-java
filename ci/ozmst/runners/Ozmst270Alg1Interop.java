// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.engines.OZMST270Algorithm1Engine;
import org.bouncycastle.crypto.engines.OZMST270Algorithm1Engine.Schedule;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.encoders.Hex;
public class Ozmst270Alg1Interop {
    static byte[] process(String variant,String mode,byte[] key,byte[] iv,byte[] input,boolean encrypt) throws Exception {
        BlockCipher block=new OZMST270Algorithm1Engine(variant.equals("ANNEX-A") ? Schedule.ANNEX_A_LEFT83 : Schedule.CLAUSE_RIGHT83);
        CipherParameters params=new KeyParameter(key);
        if(mode.equals("CBC")) { block=new CBCBlockCipher(block);params=new ParametersWithIV(params,iv); }
        BufferedBlockCipher cipher=new BufferedBlockCipher(block);cipher.init(encrypt,params);
        byte[] out=new byte[input.length+32];int written=0;
        for(int offset=0;offset<input.length;) {
            int n=Math.min(encrypt ? 13 : 3,input.length-offset);written+=cipher.processBytes(input,offset,n,out,written);offset+=n;
        }
        written+=cipher.doFinal(out,written);
        if(written!=input.length) throw new IllegalStateException("Wrong output length");
        return Arrays.copyOf(out,written);
    }
    public static void main(String[] args) throws Exception {
        if(args.length!=1) throw new IllegalArgumentException("Expected reference corpus");
        int count=0;int[] sizes={0,32,64,96,128,1024};
        for(String line:Files.readAllLines(Paths.get(args[0]))) {
            if(line.startsWith("#") || line.trim().isEmpty()) continue;
            String[] p=line.split("\\|",-1);
            if(p.length!=7 || count>=192 || !p[0].equals(count<96 ? "ANNEX-A" : "CLAUSE") || !p[1].equals(count%96<48 ? "ECB" : "CBC")) throw new IllegalArgumentException("Unexpected corpus row");
            byte[] k=Hex.decode(p[2]),f=Hex.decode(p[3]),iv=Hex.decode(p[4]),plain=Hex.decode(p[5]),encrypted=Hex.decode(p[6]);
            if(k.length!=32 || f.length!=32 || iv.length!=(p[1].equals("CBC") ? 32 : 0) || plain.length!=sizes[count%6] || encrypted.length!=plain.length) throw new IllegalArgumentException("Invalid fixture size");
            byte[] key=new byte[64];System.arraycopy(k,0,key,0,32);System.arraycopy(f,0,key,32,32);
            if(!Arrays.equals(process(p[0],p[1],key,iv,plain,true),encrypted) || !Arrays.equals(process(p[0],p[1],key,iv,encrypted,false),plain)) throw new IllegalStateException("Mismatch at case "+count);
            ++count;
        }
        if(count!=192) throw new IllegalStateException("Incomplete corpus");
        System.out.println("192 Java/reference algorithm 1 cases passed in both directions");
    }
}
