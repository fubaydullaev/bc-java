import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.PKCS8EncodedKeySpec;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.asn1.x500.X500Name;
public final class DeploymentFixture {
    public static void main(String[] args) throws Exception {
        BouncyCastleProvider provider=new BouncyCastleProvider();
        Security.addProvider(provider);
        String[] f=Files.readAllLines(Paths.get(args[0])).get(0).split("[|]");
        CertificateFactory cf=CertificateFactory.getInstance("X.509",provider);
        java.security.cert.Certificate[] chain=new java.security.cert.Certificate[3];
        for(int i=0;i<3;i++)chain[i]=cf.generateCertificate(new ByteArrayInputStream(Hex.decode(f[2-i])));
        X509Certificate leaf=(X509Certificate)chain[0];
        SubjectPublicKeyInfo spki=SubjectPublicKeyInfo.getInstance(leaf.getPublicKey().getEncoded());
        byte[] scalar=new byte[32];scalar[0]=3;
        PrivateKey key=KeyFactory.getInstance("1.2.860.3.15.2.1.2.1",provider).generatePrivate(new PKCS8EncodedKeySpec(
            new PrivateKeyInfo(spki.getAlgorithm(),new DEROctetString(scalar)).getEncoded()));
        char[] password="ephemeral-test-only".toCharArray();
        KeyStore store=KeyStore.getInstance("PKCS12",provider);store.load(null,null);
        store.setKeyEntry("synthetic",key,password,chain);
        try(OutputStream out=Files.newOutputStream(Paths.get(args[1]))){store.store(out,password);}
        byte[] csr=new PKCS10CertificationRequestBuilder(new X500Name("CN=OzmstSynthetic"),spki).build(
            new JcaContentSignerBuilder(leaf.getSigAlgOID()).setProvider(provider).build(key)).getEncoded();
        String pem="-----BEGIN CERTIFICATE REQUEST-----\n"+java.util.Base64.getMimeEncoder(64,new byte[]{10}).encodeToString(csr)+"\n-----END CERTIFICATE REQUEST-----\n";
        Files.write(Paths.get(args[2]),pem.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        System.out.println("Generated synthetic OZmSt PKCS12 and enrollment CSR, signature "+leaf.getSigAlgOID());
    }
}