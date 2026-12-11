// SPDX-License-Identifier: MIT
package org.bouncycastle.jce.provider.test;

import junit.extensions.TestSetup;
import junit.framework.JUnit4TestAdapter;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;

/** Ozmst tests exposed through the upstream JUnit 3 suite convention. */
public class AllTestsOZMST
    extends TestCase
{
    public static Test suite()
    {
        TestSuite suite = new TestSuite("Ozmst Tests");

        suite.addTest(new JUnit4TestAdapter(OZMST270Algorithm1KeyMaterialTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST270Algorithm1Test.class));
        suite.addTest(new JUnit4TestAdapter(OZMST270Algorithm3Test.class));
        suite.addTest(new JUnit4TestAdapter(OZMST285128CoreTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST285Algorithm1Test.class));
        suite.addTest(new JUnit4TestAdapter(OZMST285CheckedDigestTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST285FunctionalKeyTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST285RSourceTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST286Algorithm1JcaTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST286Algorithm1MessageTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST286Algorithm1ParametersGeneratorTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMST286Algorithm1Test.class));
        suite.addTest(new JUnit4TestAdapter(OZMST286Algorithm2DomainTest.class));
        suite.addTest(new JUnit4TestAdapter(OZMSTTest.class));

        // Preserve suite selection when Gradle also excludes nested class names.
        return new TestSetup(suite);
    }
}
