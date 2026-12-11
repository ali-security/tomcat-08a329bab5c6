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
package org.apache.tomcat.util.net.ocsp;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.TimeUnit;

import jakarta.servlet.http.HttpServletResponse;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.TesterSupport;
import org.apache.tomcat.util.net.TesterSupport.SimpleServlet;
import org.apache.tomcat.util.net.ocsp.TesterOcspResponder.OcspResponse;
import org.apache.tomcat.util.net.openssl.OpenSSLStatus;

/*
 * The test certificates used by the other OCSP tests list two OCSP URLs in their Authority Information Access extension
 * and the OpenSSL FFM implementation in this version is only able to use an extension that lists a single OCSP URL.
 * These tests generate a dedicated PKI, using the OpenSSL command line tool, where each client certificate lists (at
 * most) a single OCSP URL so the handling of the various OCSP responses by the OpenSSL FFM implementation can be tested.
 */
@RunWith(Parameterized.class)
public class TestOcspFfmResponseHandling extends TomcatBaseTest {

    private static final String SSL_IMPLEMENTATION_NAME =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    // Listed in the index used by the OpenSSL OCSP responder as valid
    private static final String CLIENT_GOOD = "user-good";
    // Listed in the index used by the OpenSSL OCSP responder as revoked
    private static final String CLIENT_REVOKED = "user-revoked";
    // Not listed in the index used by the OpenSSL OCSP responder
    private static final String CLIENT_UNKNOWN = "user-unknown";
    // OCSP URL is for the responder that returns a fixed response
    private static final String CLIENT_FIXED = "user-fixed";
    // No Authority Information Access extension
    private static final String CLIENT_NO_AIA = "user-no-aia";

    private static boolean openSSLAvailable = false;
    private static File pkiDir;
    private static File caCertFile;
    private static TesterOcspResponder openSSLResponder;
    private static TesterOcspResponder fixedResponder;


    @BeforeClass
    public static void createPkiAndStartResponders() throws Exception {
        try {
            runOpenSSL("version");
        } catch (IOException ioe) {
            // OpenSSL command line tool is not available
            ioe.printStackTrace();
            return;
        }
        openSSLAvailable = true;

        File tempBase = new File(System.getProperty("tomcat.test.temp", "output/tmp"));
        if (!tempBase.isDirectory()) {
            Assert.assertTrue(tempBase.mkdirs());
        }
        pkiDir = Files.createTempDirectory(tempBase.toPath(), "ocsp-ffm-").toFile();

        int openSSLResponderPort = getFreePort();
        int fixedResponderPort = getFreePort();

        // CA
        caCertFile = new File(pkiDir, "ca-cert.pem");
        File caKeyFile = new File(pkiDir, "ca-key.pem");
        File caConfig = writeFile("ca.cnf", "[ req ]\n" + "distinguished_name = req_dn\n" + "prompt = no\n" + "\n" +
                "[ req_dn ]\n" + "CN = Apache Tomcat OCSP FFM Test CA\n" + "\n" + "[ v3_ca ]\n" +
                "basicConstraints = critical, CA:TRUE\n" +
                "keyUsage = critical, digitalSignature, keyCertSign, cRLSign\n" +
                "subjectKeyIdentifier = hash\n");
        runOpenSSL("req", "-config", caConfig.getAbsolutePath(), "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                caKeyFile.getAbsolutePath(), "-out", caCertFile.getAbsolutePath(), "-days", "7", "-extensions",
                "v3_ca");

        // Clients
        String openSSLResponderUrl = "http://127.0.0.1:" + openSSLResponderPort;
        createClientCertificate(CLIENT_GOOD, 0x1000, openSSLResponderUrl, caCertFile, caKeyFile);
        createClientCertificate(CLIENT_REVOKED, 0x2000, openSSLResponderUrl, caCertFile, caKeyFile);
        createClientCertificate(CLIENT_UNKNOWN, 0x3000, openSSLResponderUrl, caCertFile, caKeyFile);
        createClientCertificate(CLIENT_FIXED, 0x4000, "http://127.0.0.1:" + fixedResponderPort, caCertFile,
                caKeyFile);
        createClientCertificate(CLIENT_NO_AIA, 0x5000, null, caCertFile, caKeyFile);

        // Index for the OpenSSL OCSP responder
        File index = writeFile("index.txt",
                "V\t391231235959Z\t\t1000\tunknown\t/CN=" + CLIENT_GOOD + "\n" +
                "R\t391231235959Z\t260101000000Z\t2000\tunknown\t/CN=" + CLIENT_REVOKED + "\n");
        writeFile("index.txt.attr", "unique_subject = no\n");

        // A valid OCSP request used to check when the OpenSSL OCSP responder is ready
        File probeRequest = new File(pkiDir, "probe-request.der");
        runOpenSSL("ocsp", "-issuer", caCertFile.getAbsolutePath(), "-cert",
                new File(pkiDir, CLIENT_GOOD + "-cert.pem").getAbsolutePath(), "-no_nonce", "-reqout",
                probeRequest.getAbsolutePath());

        openSSLResponder = new TesterOcspResponder(openSSLResponderPort, index.getAbsolutePath(),
                caCertFile.getAbsolutePath(), caKeyFile.getAbsolutePath(), caCertFile.getAbsolutePath());
        openSSLResponder.start();
        waitForResponder(openSSLResponderPort, Files.readAllBytes(probeRequest.toPath()));

        fixedResponder = new TesterOcspResponder(fixedResponderPort);
        fixedResponder.setFixedResponse(OcspResponse.TRY_LATER);
        fixedResponder.start();
    }


    @AfterClass
    public static void stopRespondersAndDeletePki() {
        if (openSSLResponder != null) {
            openSSLResponder.stop();
            openSSLResponder = null;
        }
        if (fixedResponder != null) {
            fixedResponder.stop();
            fixedResponder = null;
        }
        if (pkiDir != null) {
            ExpandWar.delete(pkiDir);
            pkiDir = null;
        }
    }


    @Parameters(name = "{0}: softFail {3}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (Boolean softFail : booleans) {
            // A good response is never a failure
            parameterSets.add(new Object[] { "GOOD", CLIENT_GOOD, null, softFail, Boolean.FALSE });
            // Revoked and unknown responses are never soft-failable
            parameterSets.add(new Object[] { "REVOKED", CLIENT_REVOKED, null, softFail, Boolean.TRUE });
            parameterSets.add(new Object[] { "UNKNOWN", CLIENT_UNKNOWN, null, softFail, Boolean.TRUE });
            // Unable to make an OCSP request is soft-failable
            parameterSets.add(new Object[] { "NO_AIA", CLIENT_NO_AIA, null, softFail,
                    Boolean.valueOf(!softFail.booleanValue()) });
            for (OcspResponse response : OcspResponse.values()) {
                // Consistent with JSSE, only responder unavailable / internal error responses are soft-failable
                boolean softFailable = response == OcspResponse.INTERNAL_ERROR ||
                        response == OcspResponse.INTERNAL_ERROR_STATUS || response == OcspResponse.TRY_LATER;
                parameterSets.add(new Object[] { response.name(), CLIENT_FIXED, response, softFail,
                        Boolean.valueOf(!softFailable || !softFail.booleanValue()) });
            }
        }
        return parameterSets;
    }

    @Parameter(0)
    public String responseName;

    @Parameter(1)
    public String clientName;

    @Parameter(2)
    public OcspResponse fixedResponse;

    @Parameter(3)
    public boolean softFail;

    @Parameter(4)
    public boolean handshakeFailureExpected;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, SSL_IMPLEMENTATION_NAME, true);
    }


    @Test
    public void test() throws Exception {
        Assume.assumeTrue("OpenSSL command line tool not available", openSSLAvailable);
        Assume.assumeFalse(OpenSSLStatus.isBoringSSL() || OpenSSLStatus.isLibreSSLPre35());

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        Tomcat.addServlet(ctx, "simple", new SimpleServlet());
        ctx.addServletMappingDecoded("/simple", "simple");

        TesterSupport.initSsl(tomcat, true);
        SSLHostConfig sslHostConfig = tomcat.getConnector().findSslHostConfigs()[0];
        // Trust the generated CA for client certificates
        sslHostConfig.setCaCertificateFile(caCertFile.getAbsolutePath());
        sslHostConfig.setCertificateVerification("required");
        sslHostConfig.setOcspEnabled(true);
        sslHostConfig.setOcspSoftFail(softFail);
        sslHostConfig.setOcspTimeout(5000);

        if (fixedResponse != null) {
            fixedResponder.setFixedResponse(fixedResponse);
        }

        TesterSupport.configureClientSsl(false, new File(pkiDir, clientName + ".p12").getAbsolutePath());

        tomcat.start();

        try {
            int rc = getUrl("https://localhost:" + getPort() + "/simple", new ByteChunk(), false);
            // If the TLS handshake fails, the test won't get this far.
            Assert.assertEquals(HttpServletResponse.SC_OK, rc);
            if (handshakeFailureExpected) {
                Assert.fail("Handshake did not fail when expected to do so.");
            }
        } catch (IOException ioe) {
            /*
             * Depending on timing, a rejected client certificate may be reported as an SSLHandshakeException, an
             * SSLException, a SocketException or a plain IOException.
             */
            if (!handshakeFailureExpected) {
                throw new AssertionError("Handshake failed when not expected to do so.", ioe);
            }
        }
    }


    private static void createClientCertificate(String name, int serial, String ocspUrl, File caCert, File caKey)
            throws Exception {
        StringBuilder config = new StringBuilder();
        config.append("[ req ]\n");
        config.append("distinguished_name = req_dn\n");
        config.append("prompt = no\n");
        config.append('\n');
        config.append("[ req_dn ]\n");
        config.append("CN = ").append(name).append('\n');
        config.append('\n');
        config.append("[ v3_client ]\n");
        config.append("basicConstraints = CA:FALSE\n");
        config.append("keyUsage = critical, digitalSignature, keyEncipherment\n");
        config.append("extendedKeyUsage = clientAuth\n");
        if (ocspUrl != null) {
            config.append("authorityInfoAccess = OCSP;URI:").append(ocspUrl).append('\n');
        }
        File configFile = writeFile(name + ".cnf", config.toString());

        File keyFile = new File(pkiDir, name + "-key.pem");
        File csrFile = new File(pkiDir, name + ".csr");
        File certFile = new File(pkiDir, name + "-cert.pem");
        File keystoreFile = new File(pkiDir, name + ".p12");

        runOpenSSL("req", "-config", configFile.getAbsolutePath(), "-new", "-newkey", "rsa:2048", "-nodes", "-keyout",
                keyFile.getAbsolutePath(), "-out", csrFile.getAbsolutePath());
        runOpenSSL("x509", "-req", "-in", csrFile.getAbsolutePath(), "-CA", caCert.getAbsolutePath(), "-CAkey",
                caKey.getAbsolutePath(), "-set_serial", Integer.toString(serial), "-days", "7", "-sha256", "-extfile",
                configFile.getAbsolutePath(), "-extensions", "v3_client", "-out", certFile.getAbsolutePath());
        runOpenSSL("pkcs12", "-export", "-in", certFile.getAbsolutePath(), "-inkey", keyFile.getAbsolutePath(),
                "-name", name, "-out", keystoreFile.getAbsolutePath(), "-passout", "pass:" + TesterSupport.JKS_PASS);
    }


    private static File writeFile(String name, String content) throws IOException {
        File f = new File(pkiDir, name);
        Files.writeString(f.toPath(), content, StandardCharsets.US_ASCII);
        return f;
    }


    private static void runOpenSSL(String... args) throws IOException, InterruptedException {
        ProcessBuilder pb = TesterOcspResponder.createOpenSSLProcessBuilder(Arrays.asList(args));
        pb.redirectErrorStream(true);
        Process p = pb.start();
        // Ensure any unexpected prompt fails rather than blocks
        p.getOutputStream().close();
        String output;
        try (InputStream is = p.getInputStream()) {
            output = new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
        String cmd = "openssl " + String.join(" ", args);
        Assert.assertTrue("Timeout running [" + cmd + "]", p.waitFor(60, TimeUnit.SECONDS));
        Assert.assertEquals("Failed to run [" + cmd + "] with output:\n" + output, 0, p.exitValue());
    }


    private static int getFreePort() throws IOException {
        try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return serverSocket.getLocalPort();
        }
    }


    /*
     * The OpenSSL OCSP responder runs in a separate process. Wait until it is accepting requests by sending it a valid
     * OCSP request. The request needs to be valid else the responder may block waiting for more data.
     */
    private static void waitForResponder(int port, byte[] request) throws Exception {
        IOException lastException = null;
        for (int i = 0; i < 100; i++) {
            try {
                HttpURLConnection connection =
                        (HttpURLConnection) new URI("http://127.0.0.1:" + port + "/").toURL().openConnection();
                connection.setConnectTimeout(1000);
                connection.setReadTimeout(5000);
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                connection.setFixedLengthStreamingMode(request.length);
                connection.setRequestProperty("Content-Type", "application/ocsp-request");
                try (OutputStream os = connection.getOutputStream()) {
                    os.write(request);
                }
                Assert.assertEquals(HttpURLConnection.HTTP_OK, connection.getResponseCode());
                try (InputStream is = connection.getInputStream()) {
                    is.readAllBytes();
                }
                connection.disconnect();
                return;
            } catch (IOException ioe) {
                lastException = ioe;
                Thread.sleep(100);
            }
        }
        throw new AssertionError("OCSP responder did not start on port " + port, lastException);
    }
}
