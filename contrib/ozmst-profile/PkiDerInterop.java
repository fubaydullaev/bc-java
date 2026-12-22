import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.util.encoders.Hex;

public class PkiDerInterop {
    public static void main(String[] args) throws Exception {
        int count=0;
        for(String row:Files.readAllLines(Paths.get(args[0]))) {
            String[] f=row.split("\\|",-1);
            byte[] data=Hex.decode(f[1]);
            ASN1Primitive value=ASN1Primitive.fromByteArray(data);
            byte[] encoded;
            switch(f[0]) {
            case "csr": encoded=CertificationRequest.getInstance(value).getEncoded("DER");break;
            case "certificate": encoded=Certificate.getInstance(value).getEncoded("DER");break;
            case "cms": encoded=ContentInfo.getInstance(value).getEncoded("DER");break;
            default: throw new IllegalArgumentException("Unknown kind");
            }
            if(!Arrays.equals(data,encoded)) throw new IllegalStateException("DER round trip differs");
            count++;
        }
        if(count!=180)throw new IllegalStateException("Unexpected specimen count");
        System.out.println("Java DER structural round trips: "+count);
    }
}
