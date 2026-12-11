/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * The OpenSSL (FFM) implementation must refuse to start if the configured CRL(s) cannot be loaded. Otherwise
 * revocation checking is silently disabled (a missing CRL is ignored during verification) and revoked client
 * certificates are accepted.
 */
public class TestCrlSupportLoadFailure extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION_NAME =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";


    @Test
    public void testUnloadableCrlFileOpenSSLTrust() throws Exception {
        doTestUnloadableCrlFile(true);
    }


    @Test
    public void testUnloadableCrlFileJSSETrust() throws Exception {
        doTestUnloadableCrlFile(false);
    }


    @Test
    public void testUnloadableCrlPath() throws Exception {
        Tomcat tomcat = configure(true);

        // An empty path is passed through to OpenSSL which rejects it as an invalid directory
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListPath("");

        doTestStartFails(tomcat);
    }


    private void doTestUnloadableCrlFile(boolean useOpenSSLTrust) throws Exception {
        Tomcat tomcat = configure(useOpenSSLTrust);

        // A valid, populated CRL in DER form. The file exists and is a valid CRL (so JSSE can read it) but OpenSSL
        // expects PEM and is unable to load it.
        X509CRL crl;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream is = new FileInputStream(TesterSupport.POPULATED_CRL)) {
            crl = (X509CRL) cf.generateCRL(is);
        }
        File derCrl = new File(getTemporaryDirectory(), "populated-crl.der");
        Files.write(derCrl.toPath(), crl.getEncoded());

        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(derCrl.getAbsolutePath());

        doTestStartFails(tomcat);
    }


    private Tomcat configure(boolean useOpenSSLTrust) {
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, FFM_IMPLEMENTATION_NAME, true);
        TesterSupport.configureClientCertContext(tomcat, useOpenSSLTrust, TesterSupport.CLIENT_JKS,
                TesterSupport.CLIENT_CRL_JKS);
        return tomcat;
    }


    private void doTestStartFails(Tomcat tomcat) throws Exception {
        try {
            tomcat.start();
        } catch (LifecycleException e) {
            // Expected - the CRL could not be loaded
            return;
        }

        // The connector started without the CRL. Report whether a revoked client certificate is accepted.
        TesterSupport.configureClientSsl(false, TesterSupport.CLIENT_CRL_JKS);
        String body;
        try {
            ByteChunk res = getUrl("https://localhost:" + getPort() + "/protected");
            body = res.toString();
        } catch (IOException e) {
            body = "FAILED";
        }
        Assert.fail("Connector started despite a CRL load failure. Response with revoked client certificate [" +
                body + "]");
    }
}
