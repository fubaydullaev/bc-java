package org.bouncycastle.crypto.digests;

/**
 * O'zMSt 285 algorithm 2 digest with an explicit K1..K8 substitution table.
 * The table is supplied as 128 four-bit values, 16 for each row.
 */
public class OZMST285Algorithm2Digest extends GOST3411Digest
{
    private final boolean emptyMessageBlock;

    public OZMST285Algorithm2Digest(byte[] sBox)
    {
        this(sBox, true);
    }

    /**
     * Set emptyMessageBlock to false for the legacy E-IMZO two-trailer rule.
     */
    public OZMST285Algorithm2Digest(byte[] sBox, boolean emptyMessageBlock)
    {
        super(checkSBox(sBox));
        this.emptyMessageBlock = emptyMessageBlock;
    }

    public OZMST285Algorithm2Digest(OZMST285Algorithm2Digest other)
    {
        super(other);
        this.emptyMessageBlock = other.emptyMessageBlock;
    }

    protected boolean processEmptyMessageBlock()
    {
        return emptyMessageBlock;
    }

    public org.bouncycastle.util.Memoable copy()
    {
        return new OZMST285Algorithm2Digest(this);
    }

    private static byte[] checkSBox(byte[] sBox)
    {
        if (sBox == null || sBox.length != 128)
        {
            throw new IllegalArgumentException("O'zMSt 285 requires a 128-byte substitution table");
        }
        for (int i = 0; i < sBox.length; ++i)
        {
            if ((sBox[i] & 0xff) > 15)
            {
                throw new IllegalArgumentException("substitution values must be between 0 and 15");
            }
        }
        return sBox;
    }

    public String getAlgorithmName()
    {
        return "OZMST285-ALG2-EXPLICIT";
    }
}
