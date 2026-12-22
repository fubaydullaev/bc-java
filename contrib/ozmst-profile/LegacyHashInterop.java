import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.util.encoders.Hex;

public class LegacyHashInterop {
    public static void main(String[] args) throws Exception {
        byte[] table = GOST28147Engine.getSBox("D-A");
        byte[] previous = Hex.decode("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8");
        int count = 0;
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            if (line.startsWith("#")) continue;
            String[] parts = line.split("\\|", -1);
            byte[] data;
            if ("pattern:100000".equals(parts[0])) {
                data = new byte[100000];
                for (int i = 0; i < data.length; i++) data[i] = (byte)(31*i + 7);
            } else {
                data = Hex.decode(parts[0]);
            }
            byte[] expected = Hex.decode(parts[1]);
            for (boolean mode : new boolean[] {false, true}) {
                OZMST285Algorithm2Digest digest = new OZMST285Algorithm2Digest(table, mode);
                for (int i = 0; i < data.length; i += 97)
                    digest.update(data, i, Math.min(97, data.length-i));
                byte[] out = new byte[32];
                digest.doFinal(out, 0);
                if (!Arrays.equals(out, mode && data.length == 0 ? previous : expected))
                    throw new IllegalStateException("Mismatch at case " + count);
            }
            count++;
        }
        if (count != (args.length == 2 ? Integer.parseInt(args[1]) : 11)) throw new IllegalStateException("Unexpected fixture count");
        System.out.println("Java: " + count + " legacy and " + count + " original-policy cases passed");
    }
}
