package org.bouncycastle.crypto.engines;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithSBox;

/**
 * O'zMSt 270:2024 algorithm 3 block cipher with an explicitly supplied K substitution block.
 * The standard does not assign a universal substitution table; callers must supply all
 * eight 16-entry rows. Each entry is a four-bit output value.
 */
public class OZMST270Algorithm3Engine
    extends GOST28147Engine
{
    public void init(boolean forEncryption, CipherParameters params)
    {
        if (!(params instanceof ParametersWithSBox))
        {
            throw new IllegalArgumentException("O'zMSt 270 algorithm 3 requires an explicit S-box");
        }

        ParametersWithSBox withSBox = (ParametersWithSBox)params;
        if (!(withSBox.getParameters() instanceof KeyParameter))
        {
            throw new IllegalArgumentException("O'zMSt 270 algorithm 3 requires a 256-bit key");
        }

        byte[] sBox = withSBox.getSBox();
        if (sBox == null || sBox.length != 128)
        {
            throw new IllegalArgumentException("O'zMSt 270 algorithm 3 requires 128 S-box entries");
        }
        for (int i = 0; i < sBox.length; ++i)
        {
            if ((sBox[i] & 0xff) > 15)
            {
                throw new IllegalArgumentException("O'zMSt 270 S-box entries must be four-bit values");
            }
        }

        super.init(forEncryption, params);
    }

    public String getAlgorithmName()
    {
        return "OZMST270-ALG3";
    }
}
