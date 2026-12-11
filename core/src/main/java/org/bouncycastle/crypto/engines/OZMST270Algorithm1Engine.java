package org.bouncycastle.crypto.engines;

import java.math.BigInteger;
import java.util.Arrays;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.DataLengthException;
import org.bouncycastle.crypto.OutputLengthException;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.BigIntegers;

/**
 * Experimental variable-time O‘zMSt 270 algorithm 1 explicit-session engine.
 * Key is 64-byte K||Kf. The schedule interpretation must be selected explicitly:
 * section 5.4.5 and Annex A disagree on rotation direction. No production OID or
 * security strength is asserted. Managed BigInteger temporaries cannot be wiped.
 */
public final class OZMST270Algorithm1Engine implements BlockCipher
{
    public enum Schedule { ANNEX_A_LEFT83, CLAUSE_RIGHT83 }
    private static final int SBOX=288, INVERSE=800, ENCRYPT_MATRIX=1312, DECRYPT_MATRIX=1344, STATE_SIZE=1376;
    private final Schedule schedule;
    private int[] state;
    private boolean encrypting;

    public OZMST270Algorithm1Engine(Schedule schedule)
    {
        if (schedule == null) throw new IllegalArgumentException("Explicit schedule interpretation required");
        this.schedule=schedule;
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(),0));
    }
    public String getAlgorithmName()
    {
        return schedule == Schedule.ANNEX_A_LEFT83 ? "OZMST270-ALG1-ANNEX-A" : "OZMST270-ALG1-CLAUSE";
    }
    public int getBlockSize() { return 32; }
    public void init(boolean forEncryption, CipherParameters parameters)
    {
        clear();
        if (!(parameters instanceof KeyParameter)) throw new IllegalArgumentException("Explicit 64-byte K||Kf required");
        byte[] key=((KeyParameter)parameters).getKey().clone();
        try
        {
            if (key.length != 64) throw new IllegalArgumentException("Explicit 64-byte K||Kf required");
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(),0,parameters,
                forEncryption ? CryptoServicePurpose.ENCRYPTION : CryptoServicePurpose.DECRYPTION));
            int[] candidate=expand(key);
            state=candidate;encrypting=forEncryption;
        }
        finally { Arrays.fill(key,(byte)0); }
    }
    /** Reset preserves the key, following the BlockCipher contract. */
    public void reset() { }
    /** Explicit best-effort erasure of the owned expanded-key array. */
    public void clear()
    {
        if (state != null) { Arrays.fill(state,0);state=null; }
    }
    public int processBlock(byte[] in, int inOff, byte[] out, int outOff)
    {
        if (state == null) throw new IllegalStateException("OZMST algorithm 1 not initialized");
        if (in == null || inOff < 0 || inOff > in.length-32) throw new DataLengthException("Input buffer too short");
        if (out == null || outOff < 0 || outOff > out.length-32) throw new OutputLengthException("Output buffer too short");
        int[] h=new int[32];
        try
        {
            for (int i=0;i<32;++i) h[i]=in[inOff+i]&255;
            if (encrypting)
            {
                for (int round=0;round<8;++round)
                {
                    addKey(h,round);mix(h,ENCRYPT_MATRIX);shift(h,false);
                    for (int i=0;i<32;++i) h[i]=state[SBOX+256*(round%2)+h[i]];
                }
                addKey(h,8);mix(h,ENCRYPT_MATRIX);
            }
            else
            {
                mix(h,DECRYPT_MATRIX);addKey(h,8);
                for (int round=7;round>=0;--round)
                {
                    for (int i=0;i<32;++i) h[i]=state[INVERSE+256*(round%2)+h[i]];
                    shift(h,true);mix(h,DECRYPT_MATRIX);addKey(h,round);
                }
            }
            for (int i=0;i<32;++i) out[outOff+i]=(byte)h[i];
            return 32;
        }
        finally { Arrays.fill(h,0); }
    }
    private void addKey(int[] h, int round)
    { for (int i=0;i<32;++i) h[i]^=state[32*round+i]; }
    private int[] expand(byte[] key)
    {
        byte[] kb=Arrays.copyOfRange(key,0,32),fb=Arrays.copyOfRange(key,32,64),tb=Arrays.copyOfRange(key,40,64);
        byte[] bytes=null,rotated=new byte[84];int[] result=new int[STATE_SIZE],k1=null,k2=null,inverse=null;
        boolean success=false;
        try
        {
            BigInteger k=new BigInteger(1,kb),f=new BigInteger(1,fb),tail=new BigInteger(1,tb);
            BigInteger expanded=k.add(tail.multiply(BigInteger.ONE.add(f.multiply(k))));
            if (expanded.bitLength()<672) throw new IllegalArgumentException("Session expansion shorter than 672 significant bits");
            expanded=expanded.shiftRight(expanded.bitLength()-672);bytes=BigIntegers.asUnsignedByteArray(84,expanded);
            substitution(bytes,76,result,SBOX,INVERSE);substitution(bytes,80,result,SBOX+256,INVERSE+256);
            k1=sessionMatrix(bytes,44);k2=sessionMatrix(bytes,54);
            inverse=invertDia(k1);System.arraycopy(inverse,0,result,ENCRYPT_MATRIX,16);Arrays.fill(inverse,0);
            inverse=invertDia(k2);System.arraycopy(inverse,0,result,DECRYPT_MATRIX+16,16);
            System.arraycopy(k2,0,result,ENCRYPT_MATRIX+16,16);System.arraycopy(k1,0,result,DECRYPT_MATRIX,16);
            int amount=schedule==Schedule.ANNEX_A_LEFT83 ? 83 : 672-83;
            for (int round=0;round<9;++round)
            {
                for(int i=0;i<32;++i) result[32*round+i]=bytes[i]&255;
                for(int i=0;i<84;++i) rotated[i]=(byte)(((bytes[(i+amount/8)%84]&255)<<(amount%8))|
                    ((bytes[(i+amount/8+1)%84]&255)>>>(8-amount%8)));
                byte[] swap=bytes;bytes=rotated;rotated=swap;
            }
            success=true;return result;
        }
        finally
        {
            Arrays.fill(kb,(byte)0);Arrays.fill(fb,(byte)0);Arrays.fill(tb,(byte)0);
            if(bytes!=null) Arrays.fill(bytes,(byte)0);Arrays.fill(rotated,(byte)0);
            if(k1!=null) Arrays.fill(k1,0);if(k2!=null) Arrays.fill(k2,0);if(inverse!=null) Arrays.fill(inverse,0);
            if(!success) Arrays.fill(result,0);
        }
    }
    private static int multiply(int x,int y,int r) { return (x+y+r*x*y)%257; }
    private static void substitution(byte[] b,int offset,int[] output,int forward,int backward)
    {
        int d=Math.max(3,b[offset]&255),r=Math.max(1,b[offset+1]&255),l=Math.max(1,b[offset+2]&255),distance=Math.max(1,b[offset+3]&255);
        if((d&1)==0) d=d%4==0 ? d-1 : d+1;
        if((d-1)%4==0) d-=2;
        for(int i=0;i<256;++i)
        {
            int x=(i+l)%256+1,value=0;
            for(int bit=7;bit>=0;--bit) { value=multiply(value,value,r);if(((d>>>bit)&1)!=0) value=multiply(value,x,r); }
            output[forward+i]=value%256;
        }
        for(int i=1;i<256;++i)
        {
            if(output[forward+i]==i || Math.abs(output[forward+i]-output[forward+i-1])<8)
            {
                int j=(i+256-distance)%256,temp=output[forward+i];output[forward+i]=output[forward+j];output[forward+j]=temp;
                distance=(distance+256-5)%256;
            }
        }
        for(int i=0;i<256;++i) output[backward+output[forward+i]]=i;
    }
    private static int[] sessionMatrix(byte[] source,int offset)
    {
        int[] d=new int[10];
        for(int i=0;i<10;++i) { d[i]=source[offset+i]&255;if(d[i]==0) d[i]=255; }
        if((d[6]&1)==0) --d[6];
        if(((d[6]+d[0]+d[8]+d[3]+d[5])&1)==0) d[8]=(d[8]-1)&255;
        if(((d[6]+d[1]+d[3]+d[9]+d[4])&1)==0) d[9]=(d[9]-1)&255;
        if(((d[6]+d[2]+d[3]+d[4]+d[7])&1)==0) d[7]=(d[7]-1)&255;
        int[] result={d[6],d[0],d[1],d[2],d[3],d[6],d[3],d[3],d[4],d[5],d[6],d[4],d[7],d[8],d[9],d[6]};
        Arrays.fill(d,0);return result;
    }
    private static int[] phi(int[] a)
    {
        int[] out=new int[16];
        for(int r=0;r<4;++r) for(int c=0;c<4;++c)
        {
            int value=-a[4*r+c];if(r==c) { value=0;for(int i=0;i<4;++i) value+=a[4*i+c]; }
            out[4*r+c]=value&255;
        }
        return out;
    }
    private static int[] invertDia(int[] a)
    {
        int[] transformed=phi(a),work=new int[32],inverse=new int[16];
        try
        {
            for(int r=0;r<4;++r) for(int c=0;c<8;++c) work[8*r+c]=c<4 ? transformed[4*r+c] : (r==c-4 ? 1 : 0);
            for(int c=0;c<4;++c)
            {
                int pivot=c;while(pivot<4 && (work[8*pivot+c]&1)==0) ++pivot;
                if(pivot==4) throw new IllegalArgumentException("Noninvertible session matrix");
                for(int j=0;j<8;++j) { int temp=work[8*c+j];work[8*c+j]=work[8*pivot+j];work[8*pivot+j]=temp; }
                int inv=1;for(int i=0;i<7;++i) inv=(inv*inv*work[8*c+c])&255;
                for(int j=0;j<8;++j) work[8*c+j]=work[8*c+j]*inv&255;
                for(int r=0;r<4;++r) if(r!=c)
                {
                    int factor=work[8*r+c];for(int j=0;j<8;++j) work[8*r+j]=(work[8*r+j]-factor*work[8*c+j])&255;
                }
            }
            for(int r=0;r<4;++r) for(int c=0;c<4;++c) inverse[4*r+c]=work[8*r+c+4];
            return phi(inverse);
        }
        finally { Arrays.fill(transformed,0);Arrays.fill(work,0);Arrays.fill(inverse,0); }
    }
    private void mix(int[] h,int matrixOffset)
    {
        int[] out=new int[32];
        for(int half=0;half<2;++half) for(int r=0;r<4;++r) for(int c=0;c<4;++c)
        {
            int ho=16*half,ko=matrixOffset+16*half,sum=0;for(int i=0;i<4;++i) sum+=state[ko+4*i+c];
            int value=h[ho+4*r+c]*sum;
            if(r==c) { for(int i=0;i<4;++i) if(i!=r) value-=h[ho+4*i+i]*state[ko+4*i+c]; }
            else
            {
                sum=0;for(int i=0;i<4;++i) sum+=h[ho+4*i+r];value+=state[ko+4*r+c]*sum;
                for(int i=0;i<4;++i) if(i!=r && i!=c) value-=h[ho+4*r+i]*state[ko+4*i+c];
            }
            out[ho+4*r+c]=value&255;
        }
        System.arraycopy(out,0,h,0,32);Arrays.fill(out,0);
    }
    private static void shift(int[] h,boolean inverse)
    {
        int[] temp=new int[32],out=new int[32];
        for(int r=0;r<8;++r) for(int c=0;c<4;++c) temp[4*r+c]=inverse ? h[4*r+(c+r+1)%4] : h[4*((r+8-c-1)%8)+c];
        for(int r=0;r<8;++r) for(int c=0;c<4;++c) out[4*r+c]=inverse ? temp[4*((r+c+1)%8)+c] : temp[4*r+(c+4-(r+1)%4)%4];
        System.arraycopy(out,0,h,0,32);Arrays.fill(temp,0);Arrays.fill(out,0);
    }
}
