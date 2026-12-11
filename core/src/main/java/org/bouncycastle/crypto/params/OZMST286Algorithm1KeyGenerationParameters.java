package org.bouncycastle.crypto.params;

import java.security.SecureRandom;
import org.bouncycastle.crypto.KeyGenerationParameters;

/** Explicit-domain key generation. No production domain or security strength is asserted. */
public final class OZMST286Algorithm1KeyGenerationParameters extends KeyGenerationParameters
{
    public enum GeneratorMode { PUBLIC_GENERATOR, PRIVATE_GENERATOR }
    private final OZMST286Algorithm1Parameters parameters;
    private final GeneratorMode mode;

    public OZMST286Algorithm1KeyGenerationParameters(SecureRandom random,
        OZMST286Algorithm1Parameters parameters, GeneratorMode mode)
    {
        super(requireRandom(random), 0);
        if(parameters==null || mode==null)
            throw new IllegalArgumentException("Explicit domain and generator mode required");
        this.parameters=parameters;this.mode=mode;
    }
    private static SecureRandom requireRandom(SecureRandom random)
    {
        if(random==null) throw new IllegalArgumentException("Explicit random source required");
        return random;
    }
    public OZMST286Algorithm1Parameters getParameters() { return parameters; }
    public GeneratorMode getGeneratorMode() { return mode; }
}
