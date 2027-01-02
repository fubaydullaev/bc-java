/* Public synthetic named-list controls, no production alias registration. */
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.util.encoders.Hex;

public final class SignedParameters {
    public static void main(String[] args) throws Exception {
        PkixExplicitInterop.install(args[0]);
        CertificateFactory cf=CertificateFactory.getInstance("X.509","BC");
        java.util.List<String> rows=Files.readAllLines(Paths.get(args[1]));
        if(rows.size()!=120) throw new IllegalArgumentException("Fixture count");
        int[] counts=new int[4];
        for(int base=0;base<rows.size();base+=6) {
            byte[] anchor=Hex.decode(rows.get(base+1).split("\\|",-1)[3]);
            ByteArrayInputStream input=new ByteArrayInputStream(anchor);
            PublicKey key=((X509Certificate)cf.generateCertificate(input)).getPublicKey();
            if(input.available()!=0) throw new IllegalArgumentException("Trailing DER data");
            int profile=Integer.parseInt(rows.get(base).split("\\|",-1)[0]);
            counts[profile]++;
            for(int i=0;i<6;i++) {
                String[] fields=rows.get(base+i).split("\\|",-1);
                if(fields.length!=4 || Integer.parseInt(fields[0])!=profile ||
                   Integer.parseInt(fields[1])!=i/2 || Integer.parseInt(fields[2])!=i%2)
                    throw new IllegalArgumentException("Fixture layout");
                verify(Hex.decode(fields[3]),key,profile,i/2,i%2);
            }
        }
        for(int count:counts) if(count!=5) throw new IllegalStateException("Incomplete profile");
        System.out.println("120 signed controls: 40 accepted, 40 NULL and 40 other-profile identifiers rejected");
    }

    private static void verify(byte[] der,PublicKey key,int profile,int kind,int target) throws Exception {
        ASN1Sequence record=ASN1Sequence.getInstance(der);
        if(record.size()!=3 || !Arrays.equals(record.getEncoded(ASN1Encoding.DER),der))
            throw new IllegalArgumentException("Noncanonical fixture");
        ASN1Sequence tbs=ASN1Sequence.getInstance(record.getObjectAt(0));
        AlgorithmIdentifier outer=AlgorithmIdentifier.getInstance(record.getObjectAt(1));
        AlgorithmIdentifier inner=AlgorithmIdentifier.getInstance(tbs.getObjectAt(target==1?2:1));
        Signature sig=Signature.getInstance("OZMST-SYNTHETIC-EXPLICIT","BC");
        sig.initVerify(key);
        sig.update(tbs.getEncoded(ASN1Encoding.DER));
        if(!sig.verify(org.bouncycastle.asn1.ASN1BitString.getInstance(record.getObjectAt(2)).getOctets()))
            throw new IllegalStateException("Signed body failed authentication");
        if(!outer.equals(inner) || PkixExplicitInterop.acceptsSignature(outer,inner,key)!=(kind==0))
            throw new IllegalStateException("Profile "+profile+" case "+kind+" target "+target);
    }
}
