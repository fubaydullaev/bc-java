// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.digests.OZMST285Algorithm1Digest;
import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.util.encoders.Hex;

/** Reads derived regression fixtures; accepts no production parameter identifiers. */
public class Ozmst285Interop {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected vector file");
        int count = 0;
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            if (line.startsWith("#") || line.trim().isEmpty()) continue;
            String[] parts = line.split("\\|", -1);
            if (parts.length != 3 && parts.length != 4) throw new IllegalArgumentException("Malformed fixture");
            byte[] message = Hex.decode(parts[parts.length - 2]), expected = Hex.decode(parts[parts.length - 1]);
            if (expected.length != 32) throw new IllegalArgumentException("Wrong output length");
            ExtendedDigest digest = parts.length == 3
                ? new OZMST285Algorithm2Digest(Hex.decode(parts[0]))
                : new OZMST285Algorithm1Digest(Hex.decode(parts[0]), Hex.decode(parts[1]));
            for (int offset = 0; offset < message.length;) {
                int size = Math.min(11, message.length - offset);
                digest.update(message, offset, size); offset += size;
            }
            byte[] actual = new byte[32]; digest.doFinal(actual, 0);
            if (!Arrays.equals(actual, expected)) throw new IllegalStateException("Mismatch at case " + count);
            ++count;
        }
        if (count != 68) throw new IllegalStateException("Expected 68 fixtures, got " + count);
        System.out.println(count + " Java explicit-parameter comparisons passed");
    }
}
