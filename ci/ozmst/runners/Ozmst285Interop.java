// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.digests.OZMST285Algorithm1Digest;
import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.util.encoders.Hex;

/** Reads derived regression fixtures; accepts no production parameter identifiers. */
public class Ozmst285Interop {
    private static void checkEmpty(ExtendedDigest digest, byte[] expected) {
        byte[] out = new byte[32];
        digest.doFinal(out, 0);
        if (!Arrays.equals(out, expected)) throw new IllegalStateException("Digest policy mismatch");
    }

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
        byte[] table = org.bouncycastle.crypto.engines.GOST28147Engine.getSBox("D-A");
        byte[] oldEmpty = Hex.decode("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8");
        byte[] legacyEmpty = Hex.decode("981e5f3ca30c841487830f84fb433e13ac1101569b9c13584ac483234cd656c0");
        byte[] abc = Hex.decode("b285056dbf18d7392d7677369524dd14747459ed8143997e163b2986f92fd42c");
        OZMST285Algorithm2Digest legacy = new OZMST285Algorithm2Digest(table, false);
        OZMST285Algorithm2Digest copied = (OZMST285Algorithm2Digest)legacy.copy();
        checkEmpty(new OZMST285Algorithm2Digest(table), oldEmpty);
        checkEmpty(legacy, legacyEmpty);
        checkEmpty(copied, legacyEmpty);
        legacy.update((byte)'a');
        legacy.reset();
        checkEmpty(legacy, legacyEmpty);
        legacy.update(new byte[] { 'a', 'b', 'c' }, 0, 3);
        checkEmpty(legacy, abc);
        checkEmpty(legacy, legacyEmpty);
        System.out.println(count + " Java explicit-parameter comparisons plus six empty-policy checks passed");
    }
}
