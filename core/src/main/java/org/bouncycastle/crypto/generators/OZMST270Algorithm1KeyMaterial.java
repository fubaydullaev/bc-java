package org.bouncycastle.crypto.generators;

import org.bouncycastle.util.Arrays;

/** Explicit 270 algorithm 1 K/Kf preparation; no hash binding or refresh schedule.
 * Outputs are 64-byte K || Kf for the explicit block engine. Cipher expansion
 * validation is separate. This experimental helper does not assert a security
 * strength, production profile or complete secret erasure by the managed runtime.
 */
public final class OZMST270Algorithm1KeyMaterial
{
    /** Callback arguments are temporary owned arrays cleared after the call.
     * Write exactly 32 output bytes and return 32. Exceptions propagate.
     * The caller is responsible for the hash/profile and any retained copies.
     */
    public interface InitialHash { int hash(byte[] input, byte[] output); }
    public interface RefreshHash { int hash(byte[] key, byte[] input, byte[] output); }

    private OZMST270Algorithm1KeyMaterial() {}

    /** 32 bytes: K || H(K). 64 bytes: owned copy without invoking hash. */
    public static byte[] prepare(byte[] input, InitialHash hash)
    {
        if (input == null || (input.length != 32 && input.length != 64))
            throw new IllegalArgumentException("Expected 32 or 64 key bytes");
        if (input.length == 64) return Arrays.clone(input);
        if (hash == null) throw new IllegalArgumentException("Explicit initial hash required");
        byte[] snapshot = null, message = null, output = null;
        try
        {
            snapshot = Arrays.clone(input); message = Arrays.clone(snapshot); output = new byte[32];
            if (hash.hash(message, output) != 32)
                throw new IllegalArgumentException("Hash must return exactly 32 bytes");
            byte[] result = new byte[64];
            System.arraycopy(snapshot,0,result,0,32); System.arraycopy(output,0,result,32,32);
            return result;
        }
        finally { if (snapshot != null) Arrays.fill(snapshot,(byte)0); if (message != null) Arrays.fill(message,(byte)0); if (output != null) Arrays.fill(output,(byte)0); }
    }

    /** Keep K and replace Kf with the explicit keyed hash of the previous Kf.
     * This is a caller-triggered operation; no counters, IVs or peer sync added.
     */
    public static byte[] refresh(byte[] input, RefreshHash hash)
    {
        if (input == null || input.length != 64)
            throw new IllegalArgumentException("Expected 64 key bytes");
        if (hash == null) throw new IllegalArgumentException("Explicit refresh hash required");
        byte[] snapshot = null, key = null, message = null, output = null;
        try
        {
            snapshot = Arrays.clone(input); key = Arrays.copyOfRange(snapshot,0,32);
            message = Arrays.copyOfRange(snapshot,32,64); output = new byte[32];
            if (hash.hash(key,message,output) != 32)
                throw new IllegalArgumentException("Hash must return exactly 32 bytes");
            byte[] result = new byte[64];
            System.arraycopy(snapshot,0,result,0,32); System.arraycopy(output,0,result,32,32);
            return result;
        }
        finally
        {
            if (snapshot != null) Arrays.fill(snapshot,(byte)0); if (key != null) Arrays.fill(key,(byte)0);
            if (message != null) Arrays.fill(message,(byte)0); if (output != null) Arrays.fill(output,(byte)0);
        }
    }
}
