/** Public synthetic profiles exercising standard JCA, PKCS#10, CMS and PKCS#12 APIs. */
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.jcajce.spec.OZMSTAlgorithm2Profile;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.pkcs.*;
import org.bouncycastle.pkcs.jcajce.*;
import org.bouncycastle.util.encoders.Hex;

public final class ExplicitProviderInterop {
    private static final String KEY = OZMSTAlgorithm2Profile.KEY_OID.getId();
    private static final String HASH = OZMSTAlgorithm2Profile.DIGEST_OID.getId();
    private static final String SIG = "1.2.860.3.15.2.1.2.2.2.";
    private static final byte[] DATA = "public synthetic explicit provider message".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static void require(boolean ok, String label) {
        if (!ok) throw new IllegalStateException(label);
    }
    private static OZMSTAlgorithm2Profile[] profiles(String input) throws Exception {
        Map<Integer,OZMSTAlgorithm2Profile> result = new TreeMap<>();
        for (String line : Files.readAllLines(Paths.get(input))) {
            String[] f = line.split("[|]");
            int index = Integer.parseInt(f[0])/9+1;
            if (result.containsKey(index)) continue;
            BigInteger[] values = new BigInteger[7];
            for (int i=0;i<7;i++) values[i]=new BigInteger(f[i+2],16);
            ECCurve curve = new ECCurve.Fp(values[0],values[1],values[2],values[3],values[4]);
            ECDomainParameters domain = new ECDomainParameters(curve,curve.createPoint(values[5],values[6]),values[3],values[4]);
            result.put(index,new OZMSTAlgorithm2Profile(new ASN1ObjectIdentifier(KEY+"."+index),
                new ASN1ObjectIdentifier(HASH+".1.1"),new ASN1ObjectIdentifier(SIG+(index+1)),domain,
                GOST28147Engine.getSBox("D-A"),
                OZMSTAlgorithm2Profile.KeyEncoding.LITTLE_ENDIAN_OCTET_STRING,
                OZMSTAlgorithm2Profile.SignatureEncoding.BIG_ENDIAN_S_R));
        }
        require(result.size()==4,"Wrong public domain inventory");
        return result.values().toArray(new OZMSTAlgorithm2Profile[0]);
    }
    private static X509Certificate cert(CertificateFactory cf,String hex) throws Exception {
        return (X509Certificate)cf.generateCertificate(new ByteArrayInputStream(Hex.decode(hex)));
    }
    private static Path writeProfiles(OZMSTAlgorithm2Profile[] profiles) throws Exception {
        Properties properties=new Properties();
        properties.setProperty("profiles",Integer.toString(profiles.length));
        for(int i=0;i<profiles.length;i++) {
            String prefix="profile."+i+".";
            OZMSTAlgorithm2Profile profile=profiles[i];
            ECDomainParameters domain=profile.getDomain();
            properties.setProperty(prefix+"curveOID",profile.getCurveOID().getId());
            properties.setProperty(prefix+"hashOID",profile.getHashParameterOID().getId());
            properties.setProperty(prefix+"signatureOID",profile.getSignatureOID().getId());
            properties.setProperty(prefix+"p",domain.getCurve().getField().getCharacteristic().toString(16));
            properties.setProperty(prefix+"a",domain.getCurve().getA().toBigInteger().toString(16));
            properties.setProperty(prefix+"b",domain.getCurve().getB().toBigInteger().toString(16));
            properties.setProperty(prefix+"n",domain.getN().toString(16));
            properties.setProperty(prefix+"h",domain.getH().toString(16));
            properties.setProperty(prefix+"gx",domain.getG().normalize().getAffineXCoord().toBigInteger().toString(16));
            properties.setProperty(prefix+"gy",domain.getG().normalize().getAffineYCoord().toBigInteger().toString(16));
            properties.setProperty(prefix+"sBox",Hex.toHexString(profile.getSBox()));
            properties.setProperty(prefix+"keyEncoding",profile.getKeyEncoding().name());
            properties.setProperty(prefix+"signatureEncoding",profile.getSignatureEncoding().name());
        }
        Path path=Files.createTempFile("ozmst-synthetic-profile-",".properties");
        try(OutputStream out=Files.newOutputStream(path)) { properties.store(out,"Synthetic test parameters; no national assignment"); }
        return path;
    }
    public static void main(String[] args) throws Exception {
        OZMSTAlgorithm2Profile[] profiles = profiles(args[0]);
        OZMSTAlgorithm2Profile alternate=new OZMSTAlgorithm2Profile(profiles[0].getCurveOID(),
            new ASN1ObjectIdentifier(HASH+".1.0"),new ASN1ObjectIdentifier(SIG+"1"),profiles[0].getDomain(),
            GOST28147Engine.getSBox("D-TEST"),OZMSTAlgorithm2Profile.KeyEncoding.LITTLE_ENDIAN_OCTET_STRING,
            OZMSTAlgorithm2Profile.SignatureEncoding.BIG_ENDIAN_R_S);
        OZMSTAlgorithm2Profile[] configured=java.util.Arrays.copyOf(profiles,5);
        configured[4]=alternate;
        BouncyCastleProvider provider;
        Path config=writeProfiles(configured);
        try {
            if(args.length>3) {
                System.setProperty("org.bouncycastle.ozmst.algorithm2.config",config.toString());
                provider=new BouncyCastleProvider();
            } else {
                provider=new BouncyCastleProvider();
                require(provider.getService("KeyFactory",KEY)==null,"Unconfigured key OID available");
                require(!new DefaultSignatureAlgorithmIdentifierFinder().hasAlgorithm(SIG+"2"),"Unconfigured signature OID available");
                provider.configureOzmstAlgorithm2(configured);
                System.setProperty("org.bouncycastle.ozmst.algorithm2.config",config.toString());
            }
            BouncyCastleProvider second=new BouncyCastleProvider();
            require(second.getService("KeyFactory",KEY)!=null,"Repeated provider startup lost key registration");
            second.configureOzmstAlgorithm2(configured);
            try { second.configureOzmstAlgorithm2(profiles); throw new IllegalStateException("Configuration was replaced"); }
            catch(IllegalStateException expected) { if(expected.getMessage().equals("Configuration was replaced")) throw expected; }
        } finally {
            System.clearProperty("org.bouncycastle.ozmst.algorithm2.config");
            Files.deleteIfExists(config);
        }
        require(provider.getService("MessageDigest",HASH)==null,"Ambiguous base digest registered");
        require(provider.getService("Signature","OZMST286WITH285-ALG2-TEST")!=null &&
            provider.getService("MessageDigest","OZMST285-ALG2-TEST")!=null,"Legacy named services removed");
        Security.addProvider(provider);
        KeyFactory factory=KeyFactory.getInstance(KEY,provider);
        int generated=0,negative=0,certificates=0,requests=0,cmsCount=0,bags=0,paths=0,revoked=0,externalCms=0;
        for(OZMSTAlgorithm2Profile profile:configured) {
            String name=profile.getSignatureOID().getId();
            KeyPairGenerator generator=KeyPairGenerator.getInstance(KEY,provider);
            try { generator.generateKeyPair(); throw new IllegalStateException("Uninitialized generator used"); }
            catch(IllegalStateException ex) { if(ex.getMessage().equals("Uninitialized generator used")) throw ex; negative++; }
            if(profile.getCurveOID().equals(profiles[0].getCurveOID())) {
                try {
                    generator.initialize(new ECGenParameterSpec(profile.getCurveOID().getId()));
                    throw new IllegalStateException("Ambiguous named curve accepted");
                } catch(InvalidAlgorithmParameterException expected) { negative++; }
                generator.initialize(profile);
            } else {
                generator.initialize(new ECGenParameterSpec(profile.getCurveOID().getId()));
            }
            KeyPair pair=generator.generateKeyPair();
            PrivateKey privateKey=factory.generatePrivate(new PKCS8EncodedKeySpec(pair.getPrivate().getEncoded()));
            PublicKey publicKey=factory.generatePublic(new X509EncodedKeySpec(pair.getPublic().getEncoded()));
            require(pair.getPrivate().equals(privateKey) && pair.getPublic().equals(publicKey),"Encoded key equality failed");
            Signature signature=Signature.getInstance(name,provider);
            signature.initSign(privateKey); signature.update(DATA); byte[] value=signature.sign();
            signature.initVerify(publicKey); signature.update(DATA);
            require(signature.verify(value),"Generated-key sign/verify failed");
            signature.update(DATA); value[0]^=1;
            require(!signature.verify(value),"Tampered generated signature accepted"); negative++;
            int other=(profile==profiles[0]?1:0);
            try {
                Signature.getInstance(profiles[other].getSignatureOID().getId(),provider).initSign(privateKey);
                throw new IllegalStateException("Mismatched signature OID accepted");
            } catch(InvalidKeyException expected) { negative++; }
            try {
                generator.initialize(new ECGenParameterSpec(KEY+".999"));
                throw new IllegalStateException("Unknown curve accepted");
            } catch(InvalidAlgorithmParameterException expected) { negative++; }
            try {
                factory.generatePrivate(new PKCS8EncodedKeySpec(new PrivateKeyInfo(profile.getKeyIdentifier(),
                    new DEROctetString(new byte[32])).getEncoded()));
                throw new IllegalStateException("Zero private key accepted");
            } catch(InvalidKeySpecException expected) { negative++; }
            MessageDigest digest=MessageDigest.getInstance(profile.getHashParameterOID().getId(),provider);
            org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest reference=new org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest(profile.getSBox());
            reference.update(DATA,0,DATA.length); byte[] expected=new byte[32]; reference.doFinal(expected,0);
            require(java.util.Arrays.equals(digest.digest(DATA),expected),"Parameter-specific digest mismatch");
            generated++;
        }
        CertificateFactory cf=CertificateFactory.getInstance("X.509",provider);
        for(String line:Files.readAllLines(Paths.get(args[1]))) {
            String[] f=line.split("[|]");
            X509Certificate root=cert(cf,f[0]),ca=cert(cf,f[1]),leaf=cert(cf,f[2]);
            root.verify(root.getPublicKey(),provider); ca.verify(root.getPublicKey(),provider);
            leaf.verify(ca.getPublicKey(),provider); certificates+=3;
            X509Certificate secondLeaf=cert(cf,f[3]);
            X509CRL rootCRL=(X509CRL)cf.generateCRL(new ByteArrayInputStream(Hex.decode(f[4])));
            X509CRL valid=(X509CRL)cf.generateCRL(new ByteArrayInputStream(Hex.decode(f[5])));
            X509CRL bad=(X509CRL)cf.generateCRL(new ByteArrayInputStream(Hex.decode(f[6])));
            for (X509Certificate subject : java.util.Arrays.asList(leaf,secondLeaf)) {
                PKIXParameters params=new PKIXParameters(Collections.singleton(new TrustAnchor(root,null)));
                params.setDate(Date.from(java.time.Instant.parse("2026-12-22T00:00:00Z")));
                params.setRevocationEnabled(true);
                params.addCertStore(CertStore.getInstance("Collection",new CollectionCertStoreParameters(
                    java.util.Arrays.asList(ca,subject,rootCRL,valid))));
                CertPathValidator.getInstance("PKIX",provider).validate(cf.generateCertPath(java.util.Arrays.asList(subject,ca)),params);
                paths++;
            }
            PKIXParameters params=new PKIXParameters(Collections.singleton(new TrustAnchor(root,null)));
            params.setDate(Date.from(java.time.Instant.parse("2026-12-22T00:00:00Z")));
            params.setRevocationEnabled(true);
            params.addCertStore(CertStore.getInstance("Collection",new CollectionCertStoreParameters(
                java.util.Arrays.asList(ca,secondLeaf,rootCRL,bad))));
            try {
                CertPathValidator.getInstance("PKIX",provider).validate(cf.generateCertPath(java.util.Arrays.asList(secondLeaf,ca)),params);
                throw new IllegalStateException("Revoked certificate accepted");
            } catch(CertPathValidatorException expected) { revoked++; }
            SubjectPublicKeyInfo spki=SubjectPublicKeyInfo.getInstance(leaf.getPublicKey().getEncoded());
            byte[] scalar=new byte[32]; scalar[0]=3;
            PrivateKey key=factory.generatePrivate(new PKCS8EncodedKeySpec(new PrivateKeyInfo(spki.getAlgorithm(),
                new DEROctetString(scalar)).getEncoded()));
            String name=leaf.getSigAlgOID();
            ContentSigner signer=new JcaContentSignerBuilder(name).setProvider(provider).build(key);
            PKCS10CertificationRequest request=new PKCS10CertificationRequestBuilder(
                new X500Name("CN=Explicit synthetic enrollment"),spki).build(signer);
            PublicKey publicKey=new JcaPKCS10CertificationRequest(request).setProvider(provider).getPublicKey();
            try {
                new JcaContentVerifierProviderBuilder().setProvider(provider).build(publicKey).get(
                    new AlgorithmIdentifier(new ASN1ObjectIdentifier(name),DERNull.INSTANCE));
                throw new IllegalStateException("Unexpected signature parameters accepted");
            } catch(OperatorCreationException expected) { negative++; }
            require(request.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(provider).build(publicKey)),
                "Standard CSR verify failed"); requests++;
            byte[] modified=request.getEncoded(); modified[modified.length-1]^=1;
            require(!new PKCS10CertificationRequest(modified).isSignatureValid(
                new JcaContentVerifierProviderBuilder().setProvider(provider).build(publicKey)),
                "Tampered CSR verified"); negative++;

            for(boolean attached:new boolean[]{true,false}) {
                CMSSignedDataGenerator gen=new CMSSignedDataGenerator();
                gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                    new JcaDigestCalculatorProviderBuilder().setProvider(provider).build()).build(
                        new JcaContentSignerBuilder(name).setProvider(provider).build(key),leaf));
                gen.addCertificates(new JcaCertStore(java.util.Arrays.asList(leaf,ca,root)));
                CMSSignedData signed=gen.generate(new CMSProcessableByteArray(DATA),attached);
                CMSSignedData read=attached?new CMSSignedData(signed.getEncoded()):
                    new CMSSignedData(new CMSProcessableByteArray(DATA),signed.getEncoded());
                SignerInformation info=read.getSignerInfos().getSigners().iterator().next();
                require(info.getSignedAttributes()!=null,"CMS signed attributes missing");
                require(info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(provider).build(leaf)),
                    "Default CMS verifier rejected explicit profile"); cmsCount++;
            }
            KeyStore store=KeyStore.getInstance("PKCS12",provider);
            char[] secret="synthetic-only".toCharArray();
            store.load(null,null);
            store.setKeyEntry("explicit",key,secret,new java.security.cert.Certificate[]{leaf,ca,root});
            ByteArrayOutputStream output=new ByteArrayOutputStream(); store.store(output,secret);
            store.load(new ByteArrayInputStream(output.toByteArray()),secret);
            PrivateKey loaded=(PrivateKey)store.getKey("explicit",secret);
            Signature signature=Signature.getInstance(name,provider);
            signature.initSign(loaded); signature.update(DATA); byte[] signed=signature.sign();
            signature.initVerify(store.getCertificate("explicit").getPublicKey()); signature.update(DATA);
            require(signature.verify(signed),"PKCS12 private key roundtrip failed"); bags++;
        }
        for(String line:Files.readAllLines(Paths.get(args[2]))) {
            String[] f=line.split("[|]");
            byte[] attached=Hex.decode(f[0]),detached=Hex.decode(f[1]),content=Hex.decode(f[2]);
            for(CMSSignedData signed:java.util.Arrays.asList(new CMSSignedData(attached),
                new CMSSignedData(new CMSProcessableByteArray(content),detached))) {
                require(signed.getSignerInfos().size()==2,"External multi-signer inventory");
                for(SignerInformation signer:signed.getSignerInfos().getSigners()) {
                    Collection<X509CertificateHolder> found=signed.getCertificates().getMatches(signer.getSID());
                    require(found.size()==1,"External signer certificate missing");
                    require(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(provider).build(found.iterator().next())),
                        "Independent synthetic CMS signature rejected");
                    externalCms++;
                }
            }
            content[0]^=1;
            CMSSignedData changed=new CMSSignedData(new CMSProcessableByteArray(content),detached);
            SignerInformation signer=changed.getSignerInfos().getSigners().iterator().next();
            X509CertificateHolder holder=(X509CertificateHolder)changed.getCertificates().getMatches(signer.getSID()).iterator().next();
            try {
                require(!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(provider).build(holder)),
                    "Tampered independent CMS accepted");
                negative++;
            } catch(CMSException expected) { negative++; }
        }
        try {
            new JcaDigestCalculatorProviderBuilder().setProvider(provider).build().get(
                new AlgorithmIdentifier(OZMSTAlgorithm2Profile.DIGEST_OID,new ASN1ObjectIdentifier(HASH+".1.999")));
            throw new IllegalStateException("Unknown hash parameter accepted");
        } catch(OperatorCreationException expected) { negative++; }
        require(generated==5 && certificates==60 && requests==20 && cmsCount==40 && bags==20 && paths==40 && revoked==20 && externalCms==80,
            "Incorrect interoperability fixture inventory");
        System.out.println("Explicit BC JCA: "+generated+" key generation profiles; "+certificates+" certificate signatures; "+
            requests+" CSRs; "+cmsCount+" CMS signatures; "+bags+" PKCS12 roundtrips; "+paths+" accepted and "+revoked+" revoked PKIX paths; "+externalCms+" independent CMS signers; "+negative+" rejected boundary cases");
    }
}
