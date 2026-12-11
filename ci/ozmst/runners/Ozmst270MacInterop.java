// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.macs.OZMST270Algorithm3Mac;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.util.encoders.Hex;

/** Derived regression fixtures; no named production parameter set is assumed. */
public class Ozmst270MacInterop {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected vector file");
        int count = 0, fields = 0;
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            if (line.startsWith("#") || line.trim().isEmpty()) continue;
            String[] parts = line.split("\\|", -1);
            if (parts.length != 4 && parts.length != 5) throw new IllegalArgumentException("Malformed fixture");
            if (fields != 0 && fields != parts.length) throw new IllegalArgumentException("Mixed fixture formats");
            fields = parts.length;
            byte[] key = Hex.decode(parts[0]), table = Hex.decode(parts[1]);
            int bits = parts.length == 5 ? Integer.parseInt(parts[2]) : 32;
            byte[] message = Hex.decode(parts[parts.length-2]), expected = Hex.decode(parts[parts.length-1]);
            if (expected.length != (bits + 7) / 8) throw new IllegalArgumentException("Wrong tag length");
            OZMST270Algorithm3Mac mac = new OZMST270Algorithm3Mac(bits);
            mac.init(new ParametersWithSBox(new KeyParameter(key), table));
            for (int offset = 0; offset < message.length;) {
                int n = Math.min(11, message.length - offset); mac.update(message, offset, n); offset += n;
            }
            byte[] actual = new byte[mac.getMacSize()]; mac.doFinal(actual, 0);
            if (!Arrays.equals(actual, expected)) throw new IllegalStateException("Mismatch at case " + count);
            ++count;
        }
        int wanted = fields == 5 ? 1792 : 56;
        if (count != wanted) throw new IllegalStateException("Wrong fixture count: " + count);
        System.out.println(count + " Java MAC comparisons passed");
    }
}
