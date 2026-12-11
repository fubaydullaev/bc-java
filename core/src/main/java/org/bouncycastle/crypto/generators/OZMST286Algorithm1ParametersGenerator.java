package org.bouncycastle.crypto.generators;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.constraints.DefaultServiceProperties;
import org.bouncycastle.crypto.params.OZMST286Algorithm1Parameters;
import org.bouncycastle.math.Primes;
import org.bouncycastle.util.Arrays;

/**
 * Bounded numerical construction satisfying source 1092:2009 sections 5.2.1-2.
 * Sampling is an implementation choice, not a prescribed standard algorithm.
 * Variable-time prototype; no hardware, hash profile or production approval.
 */
public final class OZMST286Algorithm1ParametersGenerator
{
    public enum ModulePolicy { SOFTWARE_HYBRID_HARDWARE, SPECIAL_HARDWARE }
    private static final BigInteger ONE=BigInteger.ONE,TWO=BigInteger.valueOf(2);
    private static final int[] SMALL_PRIMES={2,3,5,7,11,13,17,19,23,29,31,37,41,43,47};

    public static final class GenerationLimits
    {
        private final int candidates,perOrder,draws;
        public GenerationLimits(int maxCandidates,int maxModulusCandidatesPerOrder,int maxRandomDraws)
        {
            if(maxCandidates<=0 || maxCandidates>65536 || maxModulusCandidatesPerOrder<=0
                || maxModulusCandidatesPerOrder>65536 || maxRandomDraws<=0 || maxRandomDraws>4194304)
                throw new IllegalArgumentException("Unsupported domain generation limits");
            candidates=maxCandidates;perOrder=maxModulusCandidatesPerOrder;draws=maxRandomDraws;
        }
        public int getMaxCandidates() { return candidates; }
        public int getMaxModulusCandidatesPerOrder() { return perOrder; }
        public int getMaxRandomDraws() { return draws; }
    }
    /** Provenance may be sensitive; immutable integers cannot be reliably wiped. */
    public static final class Result
    {
        private final OZMST286Algorithm1Parameters parameters;
        private final BigInteger h,cofactor;
        private final int candidates,draws;
        private final ModulePolicy policy;
        private Result(OZMST286Algorithm1Parameters parameters,BigInteger h,BigInteger cofactor,
            int candidates,int draws,ModulePolicy policy)
        {
            this.parameters=parameters;this.h=h;this.cofactor=cofactor;
            this.candidates=candidates;this.draws=draws;this.policy=policy;
        }
        public OZMST286Algorithm1Parameters getParameters() { return parameters; }
        public BigInteger getH() { return h; }
        public BigInteger getCofactor() { return cofactor; }
        public int getCandidateCount() { return candidates; }
        public int getRandomDrawCount() { return draws; }
        public ModulePolicy getModulePolicy() { return policy; }
    }
    private final int pBits,qBits;
    private final ModulePolicy policy;
    private final SecureRandom random;
    private final GenerationLimits limits;

    public OZMST286Algorithm1ParametersGenerator(int pBits,int qBits,ModulePolicy policy,
        SecureRandom random,GenerationLimits limits)
    {
        if(policy==null || random==null || limits==null || (qBits!=255 && qBits!=256)
            || pBits<(policy==ModulePolicy.SPECIAL_HARDWARE?256:1024) || pBits>4096 || pBits<=qBits)
            throw new IllegalArgumentException("Explicit domain sizes, module policy, RNG and limits required");
        this.pBits=pBits;this.qBits=qBits;this.policy=policy;this.random=random;this.limits=limits;
        constraints();
    }
    private void constraints()
    {
        CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("OZMST286-ALG1-DOMAIN-GEN",0,
            policy,CryptoServicePurpose.KEYGEN));
    }
    public OZMST286Algorithm1Parameters generateParameters()
    {
        return generateWithProvenance().getParameters();
    }
    public Result generateWithProvenance()
    {
        constraints();
        Budget budget=new Budget();
        BigInteger p=null,q=null,cofactor=null;
        for(;;)
        {
            budget.candidate();
            q=ONE.shiftLeft(qBits-1).add(budget.sample(ONE.shiftLeft(qBits-2)).shiftLeft(1)).add(ONE);
            if(!probablyPrime(q,budget)) continue;
            BigInteger denominator=q.shiftLeft(1);
            BigInteger low=ONE.shiftLeft(pBits-1).subtract(ONE).add(denominator).subtract(ONE).divide(denominator);
            BigInteger high=ONE.shiftLeft(pBits).subtract(TWO).divide(denominator);
            if(low.compareTo(high)>0) continue;
            BigInteger size=high.subtract(low).add(ONE);
            int trials=size.min(BigInteger.valueOf(limits.perOrder)).intValue();
            ArrayList<BigInteger> available=null;
            if(size.compareTo(BigInteger.valueOf(128))<=0)
            {
                available=new ArrayList<BigInteger>();
                for(int i=0;i<size.intValue();++i) available.add(low.add(BigInteger.valueOf(i)));
            }
            boolean found=false;
            for(int i=0;i<trials;++i)
            {
                budget.candidate();
                BigInteger t=available==null?low.add(budget.sample(size))
                    :available.remove(budget.sample(BigInteger.valueOf(available.size())).intValue());
                cofactor=t.shiftLeft(1);p=cofactor.multiply(q).add(ONE);
                if(probablyPrime(p,budget)) { found=true;break; }
            }
            if(found) break;
        }
        BigInteger r=budget.sample(q.subtract(ONE)).add(ONE);
        BigInteger inverse=r.modInverse(p);
        for(;;)
        {
            budget.candidate();
            BigInteger h=budget.sample(p.subtract(ONE)).add(ONE);
            BigInteger image=ONE.add(r.multiply(h)).mod(p);
            if(image.signum()==0) continue;
            // f_R(a)=1+Ra identifies parametric powers with ordinary powers.
            BigInteger g=image.modPow(cofactor,p).subtract(ONE).multiply(inverse).mod(p);
            if(g.signum()==0 || !ONE.add(r.multiply(g)).mod(p).modPow(q,p).equals(ONE)) continue;
            OZMST286Algorithm1Parameters parameters=new OZMST286Algorithm1Parameters(p,q,r,g);
            return new Result(parameters,h,cofactor,budget.candidates,budget.draws,policy);
        }
    }
    private static boolean probablyPrime(BigInteger n,Budget budget)
    {
        for(int prime:SMALL_PRIMES) if(n.mod(BigInteger.valueOf(prime)).signum()==0) return false;
        for(int i=0;i<64;++i)
            if(!Primes.isMRProbablePrimeToBase(n,budget.sample(n.subtract(BigInteger.valueOf(3))).add(TWO))) return false;
        return true;
    }
    private final class Budget
    {
        private int candidates,draws;
        private void candidate()
        {
            if(candidates>=limits.candidates) throw new IllegalStateException("Domain candidate bound exhausted");
            ++candidates;
        }
        private BigInteger sample(BigInteger upper)
        {
            int bits=upper.subtract(ONE).bitLength();
            byte[] bytes=new byte[Math.max(1,(bits+7)/8)];
            int unused=bytes.length*8-bits;
            try
            {
                for(;;)
                {
                    if(draws>=limits.draws) throw new IllegalStateException("Domain random draw bound exhausted");
                    ++draws;random.nextBytes(bytes);bytes[0]&=(byte)(255>>>unused);
                    BigInteger value=new BigInteger(1,bytes);
                    if(value.compareTo(upper)<0) return value;
                }
            }
            finally { Arrays.fill(bytes,(byte)0); }
        }
    }
}
