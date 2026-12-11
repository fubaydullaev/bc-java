package org.bouncycastle.asn1.uz;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Object identifiers for Uzbekistan O'zMSt 270:2024, 285:2024, and 286:2024 algorithms.
 * These declarations do not imply that a provider implements every named parameter set.
 */
public interface UZObjectIdentifiers
{
    ASN1ObjectIdentifier uzbekistan = new ASN1ObjectIdentifier("1.2.860");
    ASN1ObjectIdentifier ozmstAlgorithms = uzbekistan.branch("3.15.2");

    ASN1ObjectIdentifier ozmstSignatureAlgorithms = ozmstAlgorithms.branch("1");
    ASN1ObjectIdentifier ozmst286Algorithm2 = ozmstSignatureAlgorithms.branch("2");
    ASN1ObjectIdentifier ozmst286KeyAlgorithm2 = ozmst286Algorithm2.branch("1");
    ASN1ObjectIdentifier ozmst286KeyParamA = ozmst286KeyAlgorithm2.branch("1");
    ASN1ObjectIdentifier ozmst286KeyParamB = ozmst286KeyAlgorithm2.branch("2");
    ASN1ObjectIdentifier ozmst286KeyParamC = ozmst286KeyAlgorithm2.branch("3");
    ASN1ObjectIdentifier ozmst286KeyParamD = ozmst286KeyAlgorithm2.branch("4");
    ASN1ObjectIdentifier ozmst286KeyParamXchA = ozmst286KeyAlgorithm2.branch("5");
    ASN1ObjectIdentifier ozmst286KeyParamXchB = ozmst286KeyAlgorithm2.branch("6");
    ASN1ObjectIdentifier ozmst286KeyParamXchC = ozmst286KeyAlgorithm2.branch("7");
    ASN1ObjectIdentifier ozmst286SignatureAlgorithm2 = ozmst286Algorithm2.branch("2");
    ASN1ObjectIdentifier ozmst286With285Algorithm2 = ozmst286SignatureAlgorithm2.branch("2");
    ASN1ObjectIdentifier ozmst286With285ParamTest = ozmst286With285Algorithm2.branch("1");
    ASN1ObjectIdentifier ozmst286With285ParamA = ozmst286With285Algorithm2.branch("2");
    ASN1ObjectIdentifier ozmst286With285ParamB = ozmst286With285Algorithm2.branch("3");
    ASN1ObjectIdentifier ozmst286With285ParamC = ozmst286With285Algorithm2.branch("4");
    ASN1ObjectIdentifier ozmst286With285ParamD = ozmst286With285Algorithm2.branch("5");

    ASN1ObjectIdentifier ozmstCipherAlgorithms = ozmstAlgorithms.branch("2");
    ASN1ObjectIdentifier ozmst270Algorithm3 = ozmstCipherAlgorithms.branch("3");
    ASN1ObjectIdentifier ozmst270Algorithm3Params = ozmst270Algorithm3.branch("1");
    ASN1ObjectIdentifier ozmst270Algorithm3ParamTest = ozmst270Algorithm3Params.branch("0");
    ASN1ObjectIdentifier ozmst270Algorithm3ParamA = ozmst270Algorithm3Params.branch("1");

    ASN1ObjectIdentifier ozmstDigestAlgorithms = ozmstAlgorithms.branch("3");
    ASN1ObjectIdentifier ozmst285Algorithm2 = ozmstDigestAlgorithms.branch("2");
    ASN1ObjectIdentifier ozmst285Algorithm2Params = ozmst285Algorithm2.branch("1");
    ASN1ObjectIdentifier ozmst285Algorithm2ParamTest = ozmst285Algorithm2Params.branch("0");
    ASN1ObjectIdentifier ozmst285Algorithm2ParamA = ozmst285Algorithm2Params.branch("1");
}
