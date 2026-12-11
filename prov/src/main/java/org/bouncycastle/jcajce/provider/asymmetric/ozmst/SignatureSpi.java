package org.bouncycastle.jcajce.provider.asymmetric.ozmst;

import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;
import org.bouncycastle.crypto.params.OZMST286Algorithm1KeyParameters;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner;
import org.bouncycastle.jcajce.spec.OZMST286Algorithm1SignatureSpec;
import org.bouncycastle.util.Arrays;

/** Explicit profile adapter; deliberately provides no PKI/OID encoding. */
public abstract class SignatureSpi extends java.security.SignatureSpi
{
    private final OZMST286Algorithm1MessageSigner.InputMode mode;
    private OZMST286Algorithm1SignatureSpec profile;
    private OZMST286Algorithm1MessageSigner signer;

    protected SignatureSpi(OZMST286Algorithm1MessageSigner.InputMode mode) { this.mode = mode; }

    private void clear()
    {
        if (signer != null) signer.clear();
        signer = null;
    }

    protected void engineInitSign(PrivateKey key) throws InvalidKeyException
    {
        clear();
        if (!(key instanceof BCOZMST286Algorithm1PrivateKey))
            throw new InvalidKeyException("Explicit OZMST algorithm 1 private key required");
        init(true, ((BCOZMST286Algorithm1PrivateKey)key).getKeyParameters());
    }

    protected void engineInitVerify(PublicKey key) throws InvalidKeyException
    {
        clear();
        if (!(key instanceof BCOZMST286Algorithm1PublicKey))
            throw new InvalidKeyException("Explicit OZMST algorithm 1 public key required");
        init(false, ((BCOZMST286Algorithm1PublicKey)key).getKeyParameters());
    }

    private void init(boolean signing, OZMST286Algorithm1KeyParameters key) throws InvalidKeyException
    {
        if (profile == null) throw new InvalidKeyException("Set explicit OZMST signature parameters before initialization");
        byte[] table = profile.getSBox();
        OZMST286Algorithm1MessageSigner candidate = null;
        try
        {
            candidate = new OZMST286Algorithm1MessageSigner(table, profile.getNonceEncoding(), mode, profile.getControl());
            candidate.init(signing, key);
            signer = candidate;
            candidate = null;
        }
        catch (RuntimeException e) { throw new InvalidKeyException("Invalid OZMST key/profile", e); }
        finally
        {
            Arrays.fill(table, (byte)0);
            if (candidate != null) candidate.clear();
        }
    }

    private OZMST286Algorithm1MessageSigner ready() throws SignatureException
    {
        if (signer == null) throw new SignatureException("OZMST signature not initialized");
        return signer;
    }

    protected void engineUpdate(byte input) throws SignatureException
    {
        try { ready().update(input); }
        catch (RuntimeException e) { throw new SignatureException("Invalid OZMST input", e); }
    }
    protected void engineUpdate(byte[] input, int offset, int length) throws SignatureException
    {
        try { ready().update(input, offset, length); }
        catch (RuntimeException e) { throw new SignatureException("Invalid OZMST input", e); }
    }
    protected byte[] engineSign() throws SignatureException
    {
        try { return ready().generateSignature(); }
        catch (RuntimeException e) { throw new SignatureException("OZMST signing failed", e); }
    }
    protected boolean engineVerify(byte[] signature) throws SignatureException
    {
        try { return ready().verifySignature(signature); }
        catch (RuntimeException e) { throw new SignatureException("OZMST verification failed", e); }
    }
    protected void engineSetParameter(AlgorithmParameterSpec parameters) throws InvalidAlgorithmParameterException
    {
        if (signer != null)
            throw new InvalidAlgorithmParameterException("Create a new signature instance to change the explicit profile");
        if (!(parameters instanceof OZMST286Algorithm1SignatureSpec))
            throw new InvalidAlgorithmParameterException("Explicit OZMST signature parameters required");
        profile = (OZMST286Algorithm1SignatureSpec)parameters;
    }
    protected AlgorithmParameters engineGetParameters() { return null; }
    protected void engineSetParameter(String name, Object value) { throw new InvalidParameterException("Use explicit parameter spec"); }
    protected Object engineGetParameter(String name) { throw new InvalidParameterException("No encoded OZMST parameters"); }

    public static final class Prehash extends SignatureSpi
    {
        public Prehash() { super(OZMST286Algorithm1MessageSigner.InputMode.PREHASH); }
    }
    public static final class Message extends SignatureSpi
    {
        public Message() { super(OZMST286Algorithm1MessageSigner.InputMode.MESSAGE); }
    }
}
