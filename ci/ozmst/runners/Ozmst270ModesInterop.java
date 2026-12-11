// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.engines.OZMST270Algorithm3Engine;
import org.bouncycastle.crypto.modes.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.encoders.Hex;
public class Ozmst270ModesInterop {
    static byte[] process(String mode, byte[] key, byte[] table, byte[] iv, byte[] input, boolean encrypt) throws Exception {
        if (iv.length != 8) throw new IllegalArgumentException("Expected eight-byte IV");
        BlockCipher cipher;
        if (mode.equals("GAMMA")) cipher = new GOFBBlockCipher(new OZMST270Algorithm3Engine());
        else if (mode.equals("CFB64")) cipher = new CFBBlockCipher(new OZMST270Algorithm3Engine(),64);
        else throw new IllegalArgumentException("Unknown mode");
        BufferedBlockCipher buffered = new BufferedBlockCipher(cipher);
        buffered.init(encrypt,new ParametersWithIV(new ParametersWithSBox(new KeyParameter(key),table),iv));
        byte[] out = new byte[input.length+8]; int written=0;
        for (int offset=0;offset<input.length;) {
            int n=Math.min(encrypt ? 11 : 3,input.length-offset);
            written += buffered.processBytes(input,offset,n,out,written); offset+=n;
        }
        written += buffered.doFinal(out,written);
        if (written != input.length) throw new IllegalStateException("Wrong output length");
        return Arrays.copyOf(out,written);
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected vector file");
        int count=0,gamma=0,cfb=0;
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            if (line.startsWith("#") || line.trim().isEmpty()) continue;
            String[] p=line.split("\\|",-1);
            if (p.length != 6) throw new IllegalArgumentException("Malformed fixture");
            byte[] key=Hex.decode(p[1]),table=Hex.decode(p[2]),iv=Hex.decode(p[3]);
            byte[] plain=Hex.decode(p[4]),encrypted=Hex.decode(p[5]);
            if (!Arrays.equals(process(p[0],key,table,iv,plain,true),encrypted) ||
                !Arrays.equals(process(p[0],key,table,iv,encrypted,false),plain))
                throw new IllegalStateException("Mismatch at case " + count);
            if (p[0].equals("GAMMA")) ++gamma; else if (p[0].equals("CFB64")) ++cfb;
            ++count;
        }
        if (count != 152 || gamma != 84 || cfb != 68) throw new IllegalStateException("Incomplete corpus");
        System.out.println(count + " Java mode cases passed in both directions");
    }
}
