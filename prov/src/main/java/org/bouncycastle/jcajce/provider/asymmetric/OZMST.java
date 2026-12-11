package org.bouncycastle.jcajce.provider.asymmetric;

import org.bouncycastle.jcajce.provider.config.ConfigurableProvider;
import org.bouncycastle.jcajce.provider.util.AsymmetricAlgorithmProvider;

/** Explicit in-memory algorithm 1 services, with no production OID aliases. */
public final class OZMST
{
    public static class Mappings extends AsymmetricAlgorithmProvider
    {
        public void configure(ConfigurableProvider provider)
        {
            String prefix = "org.bouncycastle.jcajce.provider.asymmetric.ozmst.SignatureSpi$";
            provider.addAlgorithm("Signature.NONEWITHOZMST286-ALG1-BE-MINIMAL", prefix + "Prehash");
            provider.addAlgorithm("Signature.OZMST285-ALG2-EXPLICITWITHOZMST286-ALG1-BE-MINIMAL", prefix + "Message");
        }
    }
}
