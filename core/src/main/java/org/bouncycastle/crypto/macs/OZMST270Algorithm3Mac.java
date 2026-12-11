package org.bouncycastle.crypto.macs;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.DataLengthException;
import org.bouncycastle.crypto.Mac;
import org.bouncycastle.crypto.OutputLengthException;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithSBox;

/** O'zMSt 270 algorithm 3 imitation tag, with an explicit 1..32-bit output. */
public final class OZMST270Algorithm3Mac implements Mac
{
    // Section 7.6 requires two blocks. The second may be zero-padded.
    private static final int MIN_BYTES = 9;

    private final int tagBits;

    public OZMST270Algorithm3Mac() { this(32); }

    public OZMST270Algorithm3Mac(int tagBits)
    {
        if (tagBits < 1 || tagBits > 32)
            throw new IllegalArgumentException("MAC width must be 1..32 bits");
        this.tagBits = tagBits;
    }

    private GOST28147Mac delegate;
    private int bytesSeen;

    public void init(CipherParameters params)
    {
        if (!(params instanceof ParametersWithSBox))
        {
            throw new IllegalArgumentException("O'zMSt 270 MAC requires an explicit S-box");
        }
        ParametersWithSBox withSBox = (ParametersWithSBox)params;
        CipherParameters key = withSBox.getParameters();
        byte[] table = withSBox.getSBox();
        if (!(key instanceof KeyParameter) || ((KeyParameter)key).getKeyLength() != 32
            || table == null || table.length != 128)
        {
            throw new IllegalArgumentException("O'zMSt 270 MAC requires a 256-bit key and 128 S-box entries");
        }
        for (int i = 0; i < table.length; ++i)
        {
            if ((table[i] & 0xff) > 15)
            {
                throw new IllegalArgumentException("S-box entries must be four-bit values");
            }
        }
        GOST28147Mac mac = new GOST28147Mac();
        mac.init(params);
        delegate = mac;
        bytesSeen = 0;
    }

    public String getAlgorithmName()
    {
        return "OZMST270-ALG3-MAC";
    }

    public int getMacSize()
    {
        return (tagBits + 7) / 8;
    }

    public void update(byte in)
    {
        requireMac().update(in);
        bytesSeen = Math.min(MIN_BYTES, bytesSeen + 1);
    }

    public void update(byte[] in, int inOff, int len)
    {
        if (inOff < 0 || len < 0 || inOff > in.length - len)
        {
            throw new DataLengthException("input buffer too short");
        }
        requireMac().update(in, inOff, len);
        bytesSeen += Math.min(len, MIN_BYTES - bytesSeen);
    }

    public int doFinal(byte[] out, int outOff)
    {
        GOST28147Mac mac = requireMac();
        if (bytesSeen < MIN_BYTES)
        {
            throw new DataLengthException("O'zMSt 270 MAC requires at least two blocks");
        }
        if (outOff < 0 || outOff > out.length - getMacSize())
        {
            throw new OutputLengthException("output buffer too short");
        }
        // Select high bits of N1, right-align and encode little-endian.
        // This explicit API packing is not a production protocol profile.
        byte[] full = new byte[4];
        mac.doFinal(full, 0);
        int value = org.bouncycastle.util.Pack.littleEndianToInt(full, 0) >>> (32 - tagBits);
        int written = getMacSize();
        for (int i = 0; i < written; ++i)
            out[outOff + i] = (byte)(value >>> (8 * i));
        org.bouncycastle.util.Arrays.fill(full, (byte)0);
        bytesSeen = 0;
        return written;
    }

    public void reset()
    {
        if (delegate != null)
        {
            delegate.reset();
        }
        bytesSeen = 0;
    }

    private GOST28147Mac requireMac()
    {
        if (delegate == null)
        {
            throw new IllegalStateException("O'zMSt 270 MAC not initialized");
        }
        return delegate;
    }
}
