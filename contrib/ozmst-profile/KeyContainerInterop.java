import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.pkcs.*;
import org.bouncycastle.crypto.PBEParametersGenerator;
import org.bouncycastle.crypto.generators.PKCS12ParametersGenerator;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.util.encoders.Hex;

public class KeyContainerInterop {
    private static final String PASSWORD="Ozmst-fixture-2026";

    private static byte[] decrypt(EncryptedPrivateKeyInfo info) throws Exception {
        PBES2Parameters params=PBES2Parameters.getInstance(info.getEncryptionAlgorithm().getParameters());
        PBKDF2Params kdf=PBKDF2Params.getInstance(params.getKeyDerivationFunc().getParameters());
        byte[] iv=ASN1OctetString.getInstance(params.getEncryptionScheme().getParameters()).getOctets();
        PBEKeySpec spec=new PBEKeySpec(PASSWORD.toCharArray(),kdf.getSalt(),kdf.getIterationCount().intValueExact(),256);
        byte[] key=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        Cipher cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(iv));
        return cipher.doFinal(info.getEncryptedData());
    }

    private static boolean mac(Pfx pfx,String password) {
        MacData data=pfx.getMacData();
        byte[] safe=ASN1OctetString.getInstance(pfx.getAuthSafe().getContent()).getOctets();
        PKCS12ParametersGenerator generator=new PKCS12ParametersGenerator(new SHA256Digest());
        generator.init(PBEParametersGenerator.PKCS12PasswordToBytes(password.toCharArray()),
                       data.getSalt(),data.getIterationCount().intValueExact());
        HMac mac=new HMac(new SHA256Digest());
        mac.init(generator.generateDerivedMacParameters(256));
        mac.update(safe,0,safe.length);
        byte[] result=new byte[32];mac.doFinal(result,0);
        return Arrays.equals(result,data.getMac().getDigest());
    }

    public static void main(String[] args) throws Exception {
        int count=0;
        for(String line:Files.readAllLines(Paths.get(args[0]))) {
            String[] f=line.split("\\|",-1);
            byte[] root=Hex.decode(f[0]),enc=Hex.decode(f[1]),pfxData=Hex.decode(f[2]);
            if(!Arrays.equals(root,PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(root)).getEncoded("DER")) ||
               !Arrays.equals(root,decrypt(EncryptedPrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(enc)))))
                throw new IllegalStateException("PKCS8 differs");
            Pfx pfx=Pfx.getInstance(ASN1Primitive.fromByteArray(pfxData));
            if(!mac(pfx,PASSWORD)||mac(pfx,"wrong")) throw new IllegalStateException("PFX MAC differs");
            byte[] safe=ASN1OctetString.getInstance(pfx.getAuthSafe().getContent()).getOctets();
            ContentInfo[] infos=AuthenticatedSafe.getInstance(ASN1Primitive.fromByteArray(safe)).getContentInfo();
            if(infos.length!=1) throw new IllegalStateException("Unexpected safe count");
            ASN1Sequence bags=ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(
               ASN1OctetString.getInstance(infos[0].getContent()).getOctets()));
            int keys=0,certs=0;
            for(int i=0;i<bags.size();i++) {
                SafeBag bag=SafeBag.getInstance(bags.getObjectAt(i));
                if(bag.getBagId().equals(PKCSObjectIdentifiers.pkcs8ShroudedKeyBag)) {
                    if(!Arrays.equals(root,decrypt(EncryptedPrivateKeyInfo.getInstance(bag.getBagValue()))))
                        throw new IllegalStateException("Shrouded key differs");
                    keys++;
                } else if(bag.getBagId().equals(PKCSObjectIdentifiers.certBag)) {
                    CertBag cert=CertBag.getInstance(bag.getBagValue());
                    org.bouncycastle.asn1.x509.Certificate.getInstance(ASN1Primitive.fromByteArray(
                        ASN1OctetString.getInstance(cert.getCertValue()).getOctets()));
                    certs++;
                } else throw new IllegalStateException("Unexpected bag");
            }
            if(keys!=1||certs!=3)throw new IllegalStateException("Bag count differs");
            count++;
        }
        if(count!=20)throw new IllegalStateException("Unexpected fixture count");
        System.out.println("Java PKCS8/PFX decrypt, MAC, cert-bag checks: "+count);
    }
}
