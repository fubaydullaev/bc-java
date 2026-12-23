package org.bouncycastle.jcajce.interfaces;

import java.security.Key;
import org.bouncycastle.jcajce.spec.OZMSTAlgorithm2Profile;

/** Key with a configured explicit OZMST algorithm 2 profile. */
public interface OZMSTAlgorithm2Key extends Key
{
    OZMSTAlgorithm2Profile getProfile();
}
