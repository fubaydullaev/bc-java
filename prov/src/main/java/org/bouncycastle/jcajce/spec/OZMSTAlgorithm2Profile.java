package org.bouncycastle.jcajce.spec;

import java.security.spec.AlgorithmParameterSpec;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Properties;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.uz.UZObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.OZMST286Algorithm2Signer;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.math.ec.ECCurve;

/**
 * Caller-supplied algorithm 2 domain, substitution table and PKI encoding.
 * No table, curve or encoding is assigned to any national parameter OID here.
 */
public final class OZMSTAlgorithm2Profile implements AlgorithmParameterSpec
{
    public static final ASN1ObjectIdentifier KEY_OID = UZObjectIdentifiers.ozmst286KeyAlgorithm2;
    public static final ASN1ObjectIdentifier DIGEST_OID = UZObjectIdentifiers.ozmst285Algorithm2;

    public enum KeyEncoding
    {
        LITTLE_ENDIAN_OCTET_STRING
    }

    public enum SignatureEncoding
    {
        BIG_ENDIAN_R_S, BIG_ENDIAN_S_R
    }

    private final ASN1ObjectIdentifier curve;
    private final ASN1ObjectIdentifier hash;
    private final ASN1ObjectIdentifier signature;
    private final ECDomainParameters domain;
    private final byte[] table;
    private final KeyEncoding keyEncoding;
    private final SignatureEncoding signatureEncoding;

    public OZMSTAlgorithm2Profile(ASN1ObjectIdentifier curve, ASN1ObjectIdentifier hash,
        ASN1ObjectIdentifier signature, ECDomainParameters domain, byte[] table,
        KeyEncoding keyEncoding, SignatureEncoding signatureEncoding)
    {
        if (curve == null || !curve.on(KEY_OID) || hash == null || !hash.on(UZObjectIdentifiers.ozmst285Algorithm2Params)
            || signature == null || !signature.on(UZObjectIdentifiers.ozmst286SignatureAlgorithm2.branch("2"))
            || domain == null || keyEncoding == null || signatureEncoding == null
            || table == null || table.length != 128)
        {
            throw new IllegalArgumentException("Explicit OZMST algorithm 2 profile required");
        }
        this.table = Arrays.clone(table);
        for (int row = 0; row < 8; row++)
        {
            int seen = 0;
            for (int column = 0; column < 16; column++)
            {
                int value = this.table[row * 16 + column] & 255;
                if (value > 15 || (seen & (1 << value)) != 0)
                {
                    throw new IllegalArgumentException("Each substitution row must be a permutation");
                }
                seen |= 1 << value;
            }
        }
        // The native signer enforces the standard's domain and subgroup checks.
        new OZMST286Algorithm2Signer().init(false, new ECPublicKeyParameters(domain.getG(), domain));
        this.curve = curve;
        this.hash = hash;
        this.signature = signature;
        this.domain = domain;
        this.keyEncoding = keyEncoding;
        this.signatureEncoding = signatureEncoding;
    }

    public ASN1ObjectIdentifier getCurveOID() { return curve; }
    public ASN1ObjectIdentifier getHashParameterOID() { return hash; }
    public ASN1ObjectIdentifier getSignatureOID() { return signature; }
    public ECDomainParameters getDomain() { return domain; }
    public byte[] getSBox() { return Arrays.clone(table); }
    public KeyEncoding getKeyEncoding() { return keyEncoding; }
    public SignatureEncoding getSignatureEncoding() { return signatureEncoding; }

    public AlgorithmIdentifier getKeyIdentifier()
    {
        return new AlgorithmIdentifier(KEY_OID, new DERSequence(new ASN1ObjectIdentifier[]{curve, hash}));
    }

    public AlgorithmIdentifier getSignatureIdentifier()
    {
        return new AlgorithmIdentifier(signature);
    }

    public AlgorithmIdentifier getDigestIdentifier()
    {
        return new AlgorithmIdentifier(DIGEST_OID, hash);
    }

    public boolean equals(Object other)
    {
        if (!(other instanceof OZMSTAlgorithm2Profile)) { return false; }
        OZMSTAlgorithm2Profile that = (OZMSTAlgorithm2Profile)other;
        return curve.equals(that.curve) && hash.equals(that.hash) && signature.equals(that.signature)
            && domain.equals(that.domain) && java.util.Objects.equals(domain.getH(), that.domain.getH())
            && Arrays.areEqual(table, that.table) && keyEncoding == that.keyEncoding
            && signatureEncoding == that.signatureEncoding;
    }

    public int hashCode()
    {
        return getKeyIdentifier().hashCode() ^ signature.hashCode();
    }

    /**
     * Read an explicit set of profiles from a Java properties stream.
     * All curve integers and substitution values use unsigned hexadecimal.
     * The caller closes the stream. Every field is required.
     */
    public static OZMSTAlgorithm2Profile[] read(InputStream input) throws IOException
    {
        Properties properties = new Properties();
        properties.load(input);
        int count = Integer.parseInt(required(properties, "profiles"));
        if (count < 1 || count > 32 || properties.size() != 1 + 13 * count)
        {
            throw new IllegalArgumentException("Invalid explicit OZMST profile file inventory");
        }
        OZMSTAlgorithm2Profile[] profiles = new OZMSTAlgorithm2Profile[count];
        for (int i = 0; i < count; i++)
        {
            String prefix = "profile." + i + ".";
            BigInteger p = number(properties, prefix + "p");
            BigInteger a = number(properties, prefix + "a");
            BigInteger b = number(properties, prefix + "b");
            BigInteger n = number(properties, prefix + "n");
            BigInteger h = number(properties, prefix + "h");
            ECCurve curve = new ECCurve.Fp(p, a, b, n, h);
            ECDomainParameters domain = new ECDomainParameters(curve,
                curve.validatePoint(number(properties, prefix + "gx"), number(properties, prefix + "gy")), n, h);
            String substitutions = required(properties, prefix + "sBox");
            if (substitutions.length() != 256)
            {
                throw new IllegalArgumentException("Invalid OZMST substitution table length");
            }
            profiles[i] = new OZMSTAlgorithm2Profile(
                new ASN1ObjectIdentifier(required(properties, prefix + "curveOID")),
                new ASN1ObjectIdentifier(required(properties, prefix + "hashOID")),
                new ASN1ObjectIdentifier(required(properties, prefix + "signatureOID")),
                domain, Hex.decodeStrict(substitutions),
                KeyEncoding.valueOf(required(properties, prefix + "keyEncoding")),
                SignatureEncoding.valueOf(required(properties, prefix + "signatureEncoding")));
        }
        return profiles;
    }

    private static String required(Properties properties, String name)
    {
        String value = properties.getProperty(name);
        if (value == null || value.length() == 0)
        {
            throw new IllegalArgumentException("Missing explicit OZMST value: " + name);
        }
        return value;
    }

    private static BigInteger number(Properties properties, String name)
    {
        String value = required(properties, name);
        if (value.length() > 64 || !value.matches("[0-9a-fA-F]+"))
        {
            throw new IllegalArgumentException("Invalid unsigned 256-bit hexadecimal value: " + name);
        }
        return new BigInteger(value, 16);
    }
}
