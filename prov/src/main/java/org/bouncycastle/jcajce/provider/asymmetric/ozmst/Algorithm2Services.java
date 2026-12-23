package org.bouncycastle.jcajce.provider.asymmetric.ozmst;

import java.io.IOException;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyRep;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.OZMST286Algorithm2Signer;
import org.bouncycastle.jcajce.provider.asymmetric.util.BaseKeyFactorySpi;
import org.bouncycastle.jcajce.spec.OZMSTAlgorithm2Profile;
import org.bouncycastle.jcajce.interfaces.OZMSTAlgorithm2Key;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;

/** Runtime services bound to explicit profiles. Installed by BouncyCastleProvider. */
public final class Algorithm2Services
{
    private static volatile Algorithm2Services active;
    private final Map<AlgorithmIdentifier, OZMSTAlgorithm2Profile> keys = new LinkedHashMap<AlgorithmIdentifier, OZMSTAlgorithm2Profile>();
    private final Map<ASN1ObjectIdentifier, OZMSTAlgorithm2Profile> signatures = new LinkedHashMap<ASN1ObjectIdentifier, OZMSTAlgorithm2Profile>();
    private final Map<ASN1ObjectIdentifier, OZMSTAlgorithm2Profile> digests = new LinkedHashMap<ASN1ObjectIdentifier, OZMSTAlgorithm2Profile>();

    public Algorithm2Services(OZMSTAlgorithm2Profile[] profiles)
    {
        if (profiles == null || profiles.length == 0)
        {
            throw new IllegalArgumentException("No explicit OZMST profiles supplied");
        }
        for (OZMSTAlgorithm2Profile profile : profiles)
        {
            if (profile == null || keys.put(profile.getKeyIdentifier(), profile) != null)
            {
                throw new IllegalArgumentException("Duplicate or missing OZMST key profile");
            }
            OZMSTAlgorithm2Profile previous = signatures.get(profile.getSignatureOID());
            if (previous != null && (!previous.getDigestIdentifier().equals(profile.getDigestIdentifier())
                || previous.getSignatureEncoding() != profile.getSignatureEncoding()))
            {
                throw new IllegalArgumentException("Ambiguous OZMST signature OID");
            }
            signatures.put(profile.getSignatureOID(), profile);
            previous = digests.get(profile.getHashParameterOID());
            if (previous != null && !Arrays.areEqual(previous.getSBox(), profile.getSBox()))
            {
                throw new IllegalArgumentException("Ambiguous OZMST hash parameter OID");
            }
            digests.put(profile.getHashParameterOID(), profile);
        }
    }

    // BC's X.509 key converters are process-wide; do not allow silent changes
    // to the interpretation of a previously registered OID in this JVM.
    public static synchronized Algorithm2Services canonical(Algorithm2Services services)
    {
        if (active != null)
        {
            if (!active.keys.equals(services.keys))
            {
                throw new IllegalStateException("Different explicit OZMST profiles are already installed");
            }
            return active;
        }
        return services;
    }

    public static synchronized void activate(Algorithm2Services services)
    {
        active = canonical(services);
    }

    public boolean ownsConverter(Object converter)
    {
        return converter instanceof KeyFactory && ((KeyFactory)converter).owner() == this;
    }

    public static AlgorithmIdentifier signatureIdentifier(String name)
    {
        Algorithm2Services services = active;
        if (services == null)
        {
            return null;
        }
        for (OZMSTAlgorithm2Profile profile : services.signatures.values())
        {
            if (profile.getSignatureOID().getId().equals(name))
            {
                return profile.getSignatureIdentifier();
            }
        }
        return null;
    }

    public static AlgorithmIdentifier digestIdentifier(AlgorithmIdentifier signature)
    {
        Algorithm2Services services = active;
        OZMSTAlgorithm2Profile profile = services == null ? null : services.signatures.get(signature.getAlgorithm());
        if (profile == null)
        {
            return null;
        }
        if (signature.getParameters() != null)
        {
            throw new IllegalArgumentException("Unexpected OZMST signature parameters");
        }
        return profile.getDigestIdentifier();
    }

    public static String digestServiceName(AlgorithmIdentifier digest)
    {
        Algorithm2Services services = active;
        if (services == null || !OZMSTAlgorithm2Profile.DIGEST_OID.equals(digest.getAlgorithm()))
        {
            return null;
        }
        for (OZMSTAlgorithm2Profile profile : services.digests.values())
        {
            if (profile.getDigestIdentifier().equals(digest))
            {
                return profile.getHashParameterOID().getId();
            }
        }
        throw new IllegalArgumentException("Unknown explicit OZMST digest parameters");
    }

    public List<Provider.Service> services(Provider provider)
    {
        List<Provider.Service> result = new ArrayList<Provider.Service>();
        result.add(new BoundService(provider, "KeyFactory", OZMSTAlgorithm2Profile.KEY_OID.getId(), KeyFactory.class, null));
        result.add(new BoundService(provider, "KeyPairGenerator", OZMSTAlgorithm2Profile.KEY_OID.getId(), Generator.class, null));
        for (OZMSTAlgorithm2Profile profile : signatures.values())
        {
            result.add(new BoundService(provider, "Signature", profile.getSignatureOID().getId(), Signature.class, profile));
        }
        for (OZMSTAlgorithm2Profile profile : digests.values())
        {
            result.add(new BoundService(provider, "MessageDigest", profile.getHashParameterOID().getId(), Digest.class, profile));
        }
        // A bare digest OID is unambiguous only when exactly one hash table
        // is configured. PKI callers should use the parameter-specific service.
        if (digests.size() == 1)
        {
            result.add(new BoundService(provider, "MessageDigest", OZMSTAlgorithm2Profile.DIGEST_OID.getId(),
                Digest.class, digests.values().iterator().next()));
        }
        return result;
    }

    private final class BoundService extends Provider.Service
    {
        private final OZMSTAlgorithm2Profile profile;

        BoundService(Provider provider, String type, String oid, Class implementation, OZMSTAlgorithm2Profile profile)
        {
            super(provider, type, oid, implementation.getName(), Collections.singletonList("OID." + oid), null);
            this.profile = profile;
        }

        public Object newInstance(Object parameter) throws NoSuchAlgorithmException
        {
            if (parameter != null)
            {
                throw new NoSuchAlgorithmException("Unexpected OZMST service constructor parameter");
            }
            if ("KeyFactory".equals(getType())) { return new KeyFactory(); }
            if ("KeyPairGenerator".equals(getType())) { return new Generator(); }
            if ("Signature".equals(getType())) { return new Signature(profile.getSignatureOID()); }
            if ("MessageDigest".equals(getType())) { return new Digest(profile); }
            throw new NoSuchAlgorithmException("Unknown OZMST service type");
        }
    }

    private OZMSTAlgorithm2Profile keyProfile(AlgorithmIdentifier identifier) throws IOException
    {
        OZMSTAlgorithm2Profile profile = keys.get(identifier);
        if (profile == null)
        {
            throw new IOException("Unknown explicit OZMST key parameters");
        }
        return profile;
    }

    public final class KeyFactory extends BaseKeyFactorySpi
    {
        private Algorithm2Services owner() { return Algorithm2Services.this; }
        public PublicKey generatePublic(SubjectPublicKeyInfo info) throws IOException
        {
            try
            {
                OZMSTAlgorithm2Profile profile = keyProfile(info.getAlgorithm());
                byte[] encoded = info.getPublicKeyData().getOctets();
                byte[] point = ASN1OctetString.getInstance(info.parsePublicKey()).getOctets();
                if (point.length != 64 || !Arrays.areEqual(encoded, new DEROctetString(point).getEncoded("DER")))
                {
                    throw new IOException("Invalid wrapped OZMST public key");
                }
                ECPoint q = profile.getDomain().getCurve().validatePoint(little(point, 0), little(point, 32));
                ECPublicKeyParameters key = new ECPublicKeyParameters(q, profile.getDomain());
                new OZMST286Algorithm2Signer().init(false, key);
                return new Public(profile, key);
            }
            catch (RuntimeException e)
            {
                throw new IOException("Invalid OZMST public key", e);
            }
        }

        public PrivateKey generatePrivate(PrivateKeyInfo info) throws IOException
        {
            try
            {
                OZMSTAlgorithm2Profile profile = keyProfile(info.getPrivateKeyAlgorithm());
                byte[] scalar = Arrays.clone(ASN1OctetString.getInstance(info.parsePrivateKey()).getOctets());
                if (scalar.length != 32 || !Arrays.areEqual(info.getPrivateKey().getOctets(),
                    new DEROctetString(scalar).getEncoded("DER")))
                {
                    throw new IOException("Invalid wrapped OZMST private key");
                }
                ECPrivateKeyParameters key;
                try { key = new ECPrivateKeyParameters(little(scalar, 0), profile.getDomain()); }
                finally { Arrays.fill(scalar, (byte)0); }
                if (info.hasPublicKey())
                {
                    byte[] point = ASN1OctetString.getInstance(info.parsePublicKey()).getOctets();
                    if (!Arrays.areEqual(point, publicBytes(profile.getDomain().getG().multiply(key.getD()))))
                    {
                        throw new IOException("OZMST private/public key mismatch");
                    }
                }
                return new Private(profile, key);
            }
            catch (RuntimeException e)
            {
                throw new IOException("Invalid OZMST private key", e);
            }
        }

        protected Key engineTranslateKey(Key key) throws InvalidKeyException
        {
            if (key instanceof Public || key instanceof Private)
            {
                return key;
            }
            throw new InvalidKeyException("Expected explicit OZMST key");
        }
    }

    private final class Generator extends KeyPairGeneratorSpi
    {
        private ECKeyPairGenerator generator;
        private OZMSTAlgorithm2Profile selected;

        public void initialize(int ignored, SecureRandom random)
        {
            throw new IllegalArgumentException("Select an explicit OZMST curve and hash profile");
        }

        public void initialize(AlgorithmParameterSpec parameters, SecureRandom random)
            throws InvalidAlgorithmParameterException
        {
            generator = null;
            selected = null;
            if (parameters instanceof OZMSTAlgorithm2Profile)
            {
                OZMSTAlgorithm2Profile supplied = (OZMSTAlgorithm2Profile)parameters;
                if (supplied.equals(keys.get(supplied.getKeyIdentifier())))
                {
                    selected = supplied;
                }
            }
            else if (parameters instanceof ECGenParameterSpec)
            {
                String name = ((ECGenParameterSpec)parameters).getName();
                for (OZMSTAlgorithm2Profile profile : keys.values())
                {
                    if (profile.getCurveOID().getId().equals(name))
                    {
                        if (selected != null)
                        {
                            throw new InvalidAlgorithmParameterException("Ambiguous OZMST curve; select a full profile");
                        }
                        selected = profile;
                    }
                }
            }
            if (selected == null)
            {
                throw new InvalidAlgorithmParameterException("Unknown explicit OZMST generation profile");
            }
            generator = new ECKeyPairGenerator();
            generator.init(new ECKeyGenerationParameters(selected.getDomain(), CryptoServicesRegistrar.getSecureRandom(random)));
        }

        public KeyPair generateKeyPair()
        {
            if (generator == null)
            {
                throw new IllegalStateException("Initialize the explicit OZMST key profile first");
            }
            AsymmetricCipherKeyPair pair = generator.generateKeyPair();
            return new KeyPair(new Public(selected, (ECPublicKeyParameters)pair.getPublic()),
                new Private(selected, (ECPrivateKeyParameters)pair.getPrivate()));
        }
    }

    private static BigInteger little(byte[] input, int off)
    {
        byte[] value = Arrays.copyOfRange(input, off, off + 32);
        Arrays.reverseInPlace(value);
        try { return new BigInteger(1, value); }
        finally { Arrays.fill(value, (byte)0); }
    }

    private static byte[] little(BigInteger value)
    {
        byte[] encoded = BigIntegers.asUnsignedByteArray(32, value);
        Arrays.reverseInPlace(encoded);
        return encoded;
    }

    private static byte[] publicBytes(ECPoint point)
    {
        ECPoint q = point.normalize();
        return Arrays.concatenate(little(q.getAffineXCoord().toBigInteger()), little(q.getAffineYCoord().toBigInteger()));
    }

    private static final class Public implements PublicKey, OZMSTAlgorithm2Key
    {
        private final OZMSTAlgorithm2Profile profile;
        private final ECPublicKeyParameters key;

        Public(OZMSTAlgorithm2Profile profile, ECPublicKeyParameters key)
        {
            this.profile = profile;
            this.key = key;
        }

        public OZMSTAlgorithm2Profile getProfile() { return profile; }
        public String getAlgorithm() { return OZMSTAlgorithm2Profile.KEY_OID.getId(); }
        public String getFormat() { return "X.509"; }
        public int hashCode() { return profile.getKeyIdentifier().hashCode() ^ key.getQ().hashCode(); }
        public boolean equals(Object other)
        {
            if (!(other instanceof Public)) { return false; }
            Public that = (Public)other;
            return profile.getKeyIdentifier().equals(that.profile.getKeyIdentifier()) && key.getQ().equals(that.key.getQ());
        }
        private Object writeReplace() { return new KeyRep(KeyRep.Type.PUBLIC, getAlgorithm(), getFormat(), getEncoded()); }
        public byte[] getEncoded()
        {
            try
            {
                return new SubjectPublicKeyInfo(profile.getKeyIdentifier(), new DEROctetString(publicBytes(key.getQ()))).getEncoded("DER");
            }
            catch (IOException e) { throw new IllegalStateException("OZMST public key encoding failed", e); }
        }
    }

    private static final class Private implements PrivateKey, OZMSTAlgorithm2Key
    {
        private final OZMSTAlgorithm2Profile profile;
        private final ECPrivateKeyParameters key;

        Private(OZMSTAlgorithm2Profile profile, ECPrivateKeyParameters key)
        {
            this.profile = profile;
            this.key = key;
        }

        public OZMSTAlgorithm2Profile getProfile() { return profile; }
        public String getAlgorithm() { return OZMSTAlgorithm2Profile.KEY_OID.getId(); }
        public String getFormat() { return "PKCS#8"; }
        public int hashCode() { return profile.getKeyIdentifier().hashCode() ^ key.getD().hashCode(); }
        public boolean equals(Object other)
        {
            if (!(other instanceof Private)) { return false; }
            Private that = (Private)other;
            return profile.getKeyIdentifier().equals(that.profile.getKeyIdentifier()) && key.getD().equals(that.key.getD());
        }
        private Object writeReplace() { return new KeyRep(KeyRep.Type.PRIVATE, getAlgorithm(), getFormat(), getEncoded()); }
        public byte[] getEncoded()
        {
            try
            {
                return new PrivateKeyInfo(profile.getKeyIdentifier(), new DEROctetString(little(key.getD()))).getEncoded("DER");
            }
            catch (IOException e) { throw new IllegalStateException("OZMST private key encoding failed", e); }
        }
    }

    private static final class Signature extends java.security.SignatureSpi
    {
        private final ASN1ObjectIdentifier oid;
        private OZMSTAlgorithm2Profile profile;
        private OZMST285Algorithm2Digest digest;
        private OZMST286Algorithm2Signer signer;
        private boolean signing;

        Signature(ASN1ObjectIdentifier oid) { this.oid = oid; }

        protected void engineInitSign(PrivateKey key) throws InvalidKeyException
        {
            engineInitSign(key, CryptoServicesRegistrar.getSecureRandom());
        }

        protected void engineInitSign(PrivateKey key, SecureRandom random) throws InvalidKeyException
        {
            signer = null;
            digest = null;
            if (!(key instanceof Private) || !oid.equals(((Private)key).profile.getSignatureOID()))
            {
                throw new InvalidKeyException("OZMST signing key does not match the configured signature OID");
            }
            Private privateKey = (Private)key;
            profile = privateKey.profile;
            OZMST286Algorithm2Signer candidate = new OZMST286Algorithm2Signer();
            try
            {
                candidate.init(true, new ParametersWithRandom(privateKey.key, CryptoServicesRegistrar.getSecureRandom(random)));
                digest = new OZMST285Algorithm2Digest(profile.getSBox());
                signer = candidate;
                signing = true;
            }
            catch (RuntimeException e) { throw new InvalidKeyException("Invalid OZMST signing key", e); }
        }

        protected void engineInitVerify(PublicKey key) throws InvalidKeyException
        {
            signer = null;
            digest = null;
            if (!(key instanceof Public) || !oid.equals(((Public)key).profile.getSignatureOID()))
            {
                throw new InvalidKeyException("OZMST verification key does not match the configured signature OID");
            }
            Public publicKey = (Public)key;
            profile = publicKey.profile;
            OZMST286Algorithm2Signer candidate = new OZMST286Algorithm2Signer();
            try
            {
                candidate.init(false, publicKey.key);
                digest = new OZMST285Algorithm2Digest(profile.getSBox());
                signer = candidate;
                signing = false;
            }
            catch (RuntimeException e) { throw new InvalidKeyException("Invalid OZMST verification key", e); }
        }

        private OZMST285Algorithm2Digest ready() throws SignatureException
        {
            if (signer == null) { throw new SignatureException("OZMST signature not initialized"); }
            return digest;
        }

        protected void engineUpdate(byte input) throws SignatureException { ready().update(input); }
        protected void engineUpdate(byte[] input, int off, int len) throws SignatureException { ready().update(input, off, len); }

        private byte[] hash() throws SignatureException
        {
            byte[] output = new byte[32];
            ready().doFinal(output, 0);
            return output;
        }

        protected byte[] engineSign() throws SignatureException
        {
            if (!signing) { throw new SignatureException("OZMST signer is not initialized for signing"); }
            byte[] hash = hash();
            try
            {
                BigInteger[] rs = signer.generateSignature(hash);
                byte[] r = BigIntegers.asUnsignedByteArray(32, rs[0]);
                byte[] s = BigIntegers.asUnsignedByteArray(32, rs[1]);
                return profile.getSignatureEncoding() == OZMSTAlgorithm2Profile.SignatureEncoding.BIG_ENDIAN_S_R
                    ? Arrays.concatenate(s, r) : Arrays.concatenate(r, s);
            }
            catch (RuntimeException e)
            {
                signer = null;
                throw new SignatureException("OZMST signing failed", e);
            }
            finally { Arrays.fill(hash, (byte)0); }
        }

        protected boolean engineVerify(byte[] signature) throws SignatureException
        {
            if (signing) { throw new SignatureException("OZMST signer is not initialized for verification"); }
            byte[] hash = hash();
            try
            {
                if (signature.length != 64) { return false; }
                BigInteger first = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
                BigInteger second = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
                return profile.getSignatureEncoding() == OZMSTAlgorithm2Profile.SignatureEncoding.BIG_ENDIAN_S_R
                    ? signer.verifySignature(hash, second, first) : signer.verifySignature(hash, first, second);
            }
            finally { Arrays.fill(hash, (byte)0); }
        }

        protected void engineSetParameter(String name, Object value) { throw new UnsupportedOperationException(); }
        protected Object engineGetParameter(String name) { throw new UnsupportedOperationException(); }
    }

    private static final class Digest extends MessageDigest
    {
        private final OZMST285Algorithm2Digest digest;
        Digest(OZMSTAlgorithm2Profile profile)
        {
            super(profile.getHashParameterOID().getId());
            digest = new OZMST285Algorithm2Digest(profile.getSBox());
        }
        protected void engineUpdate(byte b) { digest.update(b); }
        protected void engineUpdate(byte[] data, int off, int len) { digest.update(data, off, len); }
        protected byte[] engineDigest()
        {
            byte[] result = new byte[32];
            digest.doFinal(result, 0);
            return result;
        }
        protected void engineReset() { digest.reset(); }
        protected int engineGetDigestLength() { return 32; }
    }
}
