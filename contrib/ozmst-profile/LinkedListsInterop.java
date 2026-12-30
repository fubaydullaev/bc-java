import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.*;
import java.time.Instant;
import java.util.*;
import org.bouncycastle.util.encoders.Hex;

/** Direct synthetic rollover check. Never add the replacement to the anchor set. */
public final class LinkedListsInterop {
    private static final String REVOKED = "0:Certificate revocation after ";
    private static int tested, accepted, signerRevocations, leafRevocations;
    static final Date AT=Date.from(Instant.parse("2026-12-22T00:00:00Z"));
    private final X509Certificate anchor, link, leaf;
    private final List<X509CRL> lists=new ArrayList<>();

    private static X509Certificate certificate(CertificateFactory cf,String text) throws Exception {
        return (X509Certificate)cf.generateCertificate(new ByteArrayInputStream(Hex.decode(text)));
    }
    LinkedListsInterop(CertificateFactory cf,String line) throws Exception {
        String[] fields=line.split("\\|",-1);
        if(fields.length!=37) throw new IllegalArgumentException("Wrong linked evidence inventory");
        anchor=certificate(cf,fields[0]);
        link=certificate(cf,fields[1]);
        leaf=certificate(cf,fields[2]);
        for(int i=3;i<fields.length;i++) lists.add((X509CRL)cf.generateCRL(new ByteArrayInputStream(Hex.decode(fields[i]))));
    }
    private String status(X509Certificate target,List<Object> store) throws Exception {
        try {
            PkixPolicyValidator.validate(Collections.singletonList(target),
                Collections.singleton(new TrustAnchor(anchor,null)),AT,Collections.emptySet(),
                false,false,false,true,true,store,null);
            return "ok";
        } catch(CertPathValidatorException failure) {
            if(failure.getIndex()!=0) throw failure;
            for(Throwable cause=failure;cause!=null;cause=cause.getCause()){
                if("Conflicting signed CRLs.".equals(cause.getMessage())) return "0:Conflicting signed CRLs.";
            }
            return failure.getIndex()+":"+failure.getMessage();
        }
    }
    private static boolean reverse;

    private void test(String label,String wanted,boolean linked,int... ids) throws Exception {
        // Native path processing can stop after the first complete group.
        // Evaluate the status reported under each authority key independently.
        if(reverse){
            for(int i=0;i<ids.length/2;i++){
                int other=ids.length-1-i;
                int temp=ids[i];
                ids[i]=ids[other];
                ids[other]=temp;
            }
        }
        Map<String,List<Object>> groups=new LinkedHashMap<>();
        List<Object> supplied=new ArrayList<>();
        for(int id:ids){
            X509CRL list=lists.get(id-3);
            supplied.add(list);
            String key=Hex.toHexString(list.getExtensionValue("2.5.29.35"));
            groups.computeIfAbsent(key,k->new ArrayList<>()).add(list);
        }
        boolean valid=true;
        boolean revokedSigner=false, revokedLeaf=false;
        StringBuilder detail=new StringBuilder();
        for(List<Object> group:groups.values()){
            if(group.stream().allMatch(o->((X509CRL)o).getExtensionValue("2.5.29.27")!=null)){
                valid=false;
                continue;
            }
            group.add(anchor);
            group.add(leaf);
            if(linked) group.add(link);
            String signer=linked ? status(link,group) : "ok";
            String end=status(leaf,group);
            valid &= signer.equals("ok") && end.equals("ok");
            revokedSigner |= signer.startsWith(REVOKED);
            revokedLeaf |= end.startsWith(REVOKED);
            if(!signer.equals("ok") || !end.equals("ok")){
                detail.append(" signer=").append(signer).append(" leaf=").append(end);
            }
        }
        // Check candidate selection with a mixed store, independent of the
        // issuer grouping above. An old authority must not lift the new hold.
        if(ids.length==2 && ids[0]+ids[1]==32 && (ids[0]==7 || ids[1]==7)){
            Collections.addAll(supplied,anchor,link,leaf);
            String hold=status(leaf,supplied);
            if(!hold.startsWith(REVOKED) || !hold.contains("reason: certificateHold")){
                throw new IllegalStateException("Unexpected mixed-authority status: "+hold);
            }
        }
        if(valid!=wanted.equals("VERIFIED") || revokedSigner!=wanted.equals("CRL_SIGNER_REVOKED")
                || detail.toString().contains("Conflicting signed CRLs.")!=wanted.equals("CONFLICT")
                || revokedLeaf!=wanted.equals("CERT_IS_REVOKED") || (!valid && detail.length()==0)){
            throw new IllegalStateException(label+" expected "+wanted+detail);
        }
        tested++;
        if(valid) accepted++;
        if(revokedSigner) signerRevocations++;
        if(revokedLeaf) leafRevocations++;
    }
    private void run() throws Exception {
        test("Complete conflict","CONFLICT",true,9,10,11);
        test("Delta conflict","CONFLICT",true,3,4,5);
        test("Partition conflict","CONFLICT",true,9,10,14,15);
        test("Duplicate complete","VERIFIED",true,9,9,10);
        test("Duplicate release","VERIFIED",true,35,36,36);
        test("Original issuer", "VERIFIED", false, 18);
        test("Missing rollover certificate", "CRL_BAD_SIGNATURE", false, 3);
        test("Replacement complete list", "VERIFIED", true, 3);
        test("Replacement delta revocation", "CERT_IS_REVOKED", true, 3,4);
        test("Replacement delta revokes signer", "CRL_SIGNER_REVOKED", true, 3,5);
        test("Complete list revokes signer", "CRL_SIGNER_REVOKED", true, 6);
        test("Replacement hold release", "VERIFIED", true, 7,8);
        test("Replacement hold", "CERT_IS_REVOKED", true, 7);
        test("Wrong signing key", "CRL_INVALID_DELTA", true, 3,16);
        test("Old-key delta cannot clear hold", "CERT_IS_REVOKED", true, 7,17);
        test("Complementary replacement lists", "VERIFIED", true, 9,10);
        test("Incomplete reasons", "NO_REVOCATION_DATA", true, 9);
        test("Partitioned leaf revocation", "CERT_IS_REVOKED", true, 11,10);
        test("Partitioned signer revocation", "CRL_SIGNER_REVOKED", true, 12,10);
        test("Partitioned delta leaf", "CERT_IS_REVOKED", true, 9,10,14);
        test("Partitioned delta signer", "CRL_SIGNER_REVOKED", true, 9,10,15);
        test("No stale fallback for revoked link", "CRL_SIGNER_REVOKED", true, 18,6);
        test("No stale fallback for delta-revoked link", "CRL_SIGNER_REVOKED", true, 18,3,5);
        test("Older complete list plus new delta", "CERT_IS_REVOKED", true, 18,3,4);
        test("Other partition delta", "CERT_IS_REVOKED", true, 9,10,13);
        test("Original CA revokes signer", "CRL_SIGNER_REVOKED", true, 3,19);
        test("Original delta revokes signer", "CRL_SIGNER_REVOKED", true, 3,18,20);
        test("User-only scope lacks signer coverage", "CRL_BAD_SIGNATURE", true, 21);
        test("CA-only scope excludes leaf", "NO_REVOCATION_DATA", true, 22);
        test("Wrong key release", "CRL_INVALID_DELTA", true, 7,23);
        test("Other partition cannot clear hold", "CERT_IS_REVOKED", true, 7,24);
        test("Wrong authority cannot release hold", "CERT_IS_REVOKED", true, 7,25);
        test("Permanent revocation cannot be removed", "CRL_SIGNER_REVOKED", true, 6,26);
        test("Partitioned delta alone", "NO_REVOCATION_DATA", true, 9,27);
        test("Earlier original signer revocation", "CRL_SIGNER_REVOKED", true, 3,28);
        test("Permanent leaf revocation cannot be cleared", "CERT_IS_REVOKED", true, 29,26);
        test("Partitioned hold release", "VERIFIED", true, 9,31,30);
        test("Cross-key partitioned hold release", "CRL_INVALID_DELTA", true, 9,31,32);
        test("Second partition signer on hold", "CRL_SIGNER_REVOKED", true, 9,10,34);
        test("Complete signer hold", "CRL_SIGNER_REVOKED", true, 35);
        test("Signer hold release", "VERIFIED", true, 35,36);
        test("Original list cannot mask failed delta", "CRL_INVALID_DELTA", true, 18,3,16);
        test("Second partition CA revocation", "CRL_SIGNER_REVOKED", true, 9,10,33);
    }
    public static void main(String[] args) throws Exception {
        if(args.length!=2 && (args.length!=3 || !"--reverse".equals(args[2])))
            throw new IllegalArgumentException("Expected multi-cases.vec linked-lists.vec [--reverse]");
        PkixExplicitInterop.install(args[0]);
        CertificateFactory cf=CertificateFactory.getInstance("X.509","BC");
        reverse=args.length==3;
        int count=0;
        for(String row:Files.readAllLines(Path.of(args[1]))){
            new LinkedListsInterop(cf,row).run();
            count++;
        }
        if(count!=20 || tested!=860 || accepted!=160 || signerRevocations!=260 || leafRevocations!=200)
            throw new IllegalStateException("Unexpected profile inventory");
        System.out.println(tested+" checks, "+accepted+" valid, "+signerRevocations+" revoked signers, "
            +leafRevocations+" revoked leaves");
    }
}
