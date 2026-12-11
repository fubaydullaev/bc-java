package org.bouncycastle.jcajce.spec;

import java.math.BigInteger;
import java.security.spec.AlgorithmParameterSpec;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner;
import org.bouncycastle.util.Arrays;

/** Explicit in-memory profile. No ASN.1, production parameters or OID mapping is implied. */
public final class OZMST286Algorithm1SignatureSpec implements AlgorithmParameterSpec
{
    private final byte[] table;
    private final BigInteger control;
    private final OZMST286Algorithm1MessageSigner.Encoding encoding;

    public OZMST286Algorithm1SignatureSpec(byte[] table,
        OZMST286Algorithm1MessageSigner.Encoding encoding, BigInteger control)
    {
        if (table == null || table.length != 128)
            throw new IllegalArgumentException("Explicit 128-nibble S-box required");
        this.table = Arrays.clone(table);
        for (int i = 0; i < this.table.length; ++i)
            if ((this.table[i] & 255) > 15)
                throw new IllegalArgumentException("S-box entries must be in 0..15");
        if (encoding != OZMST286Algorithm1MessageSigner.Encoding.BE_MINIMAL)
            throw new IllegalArgumentException("Explicit BE-MINIMAL nonce encoding required");
        if (control != null && (control.signum() <= 0 || control.bitLength() > 256))
            throw new IllegalArgumentException("Control outside supported range");
        this.encoding = encoding;
        this.control = control;
    }

    public byte[] getSBox() { return Arrays.clone(table); }
    public BigInteger getControl() { return control; }
    public OZMST286Algorithm1MessageSigner.Encoding getNonceEncoding() { return encoding; }
}
