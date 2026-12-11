package org.bouncycastle.crypto.generators;

import java.security.SecureRandom;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.util.Arrays;

/** Explicit functional policy for the actual section 6.2.3 mixing maps.
 * Not normative DIA approval, a production profile, or a constant-time claim.
 * Reports and attempt counts are key-derived information; do not log secrets.
 * Owned arrays are cleared; caller, RNG and runtime copies may remain.
 */
public final class OZMST285Algorithm1KeyGeneration
{
    public enum ElementWidth { NIBBLES_128, BYTES_256 }
    public static final class Report
    {
        private final boolean rInRange;
        private final int leftRank, rightRank;
        private Report(boolean r, int left, int right)
        { rInRange=r; leftRank=left; rightRank=right; }
        public boolean isRInRange() { return rInRange; }
        public int getLeftMixingRank() { return leftRank; }
        public int getRightMixingRank() { return rightRank; }
        public boolean isFunctionalValid() { return rInRange && leftRank==16 && rightRank==16; }
    }
    /** Owns key storage until close; returned copies belong to the caller. */
    public static final class Result implements AutoCloseable
    {
        private byte[] key;
        private final int attempts;
        private Result(byte[] candidate,int count) { key=Arrays.clone(candidate); attempts=count; }
        public synchronized byte[] getKey()
        {
            if(key==null)throw new IllegalStateException("Result closed");
            return Arrays.clone(key);
        }
        public int getAttempts() { return attempts; }
        public synchronized void close() { if(key!=null) { Arrays.fill(key,(byte)0); key=null; } }
    }
    public static final class GenerationLimitException extends IllegalStateException
    {
        private final int attempts;
        private GenerationLimitException(int count) { super("Functional key attempt limit"); attempts=count; }
        public int getAttempts() { return attempts; }
    }
    private OZMST285Algorithm1KeyGeneration() {}
    private static int length(ElementWidth width)
    {
        if(width==null)throw new IllegalArgumentException("Explicit element width required");
        return width==ElementWidth.NIBBLES_128?16:32;
    }
    public static Report inspect(byte[] key,ElementWidth width)
    {
        int size=length(width);
        if(key==null || key.length!=size)throw new IllegalArgumentException("Incorrect packed key length");
        int[] values=new int[32];
        try {
            for(int i=0;i<32;++i)values[i]=size==32?key[i]&255:((key[i/2]&255) >>> ((i&1)==0?4:0))&15;
            int r=values[1];
            return new Report((r&1)==0 && (size==16?r>=4 && r<=10:r>=10 && r<=120),rank(values,0),rank(values,4));
        } finally { Arrays.fill(values,0); }
    }
    /** Every full-key entropy request counts, including range rejection.
     * RNG must be a trusted CSPRNG. No implicit RNG, width or attempt bound.
     * Failed entropy exceptions propagate; no partially generated key escapes.
     */
    public static Result generate(ElementWidth width,SecureRandom random,int maxAttempts)
    {
        int size=length(width);
        if(random==null || maxAttempts<1 || maxAttempts>65536)throw new IllegalArgumentException("Invalid generation configuration");
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(
            "OZMST285-ALG1-FUNCTIONAL-KEY",0,null,CryptoServicePurpose.KEYGEN));
        byte[] candidate=new byte[size];
        try {
            for(int attempt=1;attempt<=maxAttempts;++attempt) {
                Arrays.fill(candidate,(byte)0); random.nextBytes(candidate);
                if(size==16)candidate[0]=(byte)((candidate[0]&240)|(4+2*(candidate[0]&3)));
                else {
                    int raw=candidate[1]&255;
                    if(raw>=224)continue;
                    candidate[1]=(byte)(10+2*(raw%56));
                }
                if(inspect(candidate,width).isFunctionalValid())return new Result(candidate,attempt);
            }
            throw new GenerationLimitException(maxAttempts);
        } finally { Arrays.fill(candidate,(byte)0); }
    }
    private static int rank(int[] key,int half)
    {
        int[] rows=new int[16],h=new int[16],k=new int[16];
        try {
            for(int r=0;r<4;++r)for(int c=0;c<4;++c)k[4*r+c]=key[8*r+half+c]&1;
            for(int basis=0;basis<16;++basis) {
                Arrays.fill(h,0);h[basis]=1;
                for(int r=0;r<4;++r)for(int c=0;c<4;++c) {
                    int keySum=0,stateSum=0;
                    for(int i=0;i<4;++i){ keySum+=k[4*i+c];stateSum+=h[4*i+c]; }
                    int value=h[4*r+c]*keySum;
                    if(r==c) { for(int i=0;i<4;++i)if(i!=c)value-=h[4*i+i]*k[4*i+c]; }
                    else {
                        value+=k[4*r+c]*stateSum;
                        for(int i=0;i<4;++i)if(i!=r && i!=c)value-=h[4*r+i]*k[4*i+c];
                    }
                    rows[4*r+c]|=(value&1)<<basis;
                }
            }
            int rank=0;
            for(int column=0;column<16;++column) {
                int pivot=rank;
                while(pivot<16 && (rows[pivot]&(1<<column))==0)++pivot;
                if(pivot==16)continue;
                int swap=rows[rank];rows[rank]=rows[pivot];rows[pivot]=swap;
                for(int i=rank+1;i<16;++i)if((rows[i]&(1<<column))!=0)rows[i]^=rows[rank];
                ++rank;
            }
            return rank;
        } finally { Arrays.fill(rows,0);Arrays.fill(h,0);Arrays.fill(k,0); }
    }
}
