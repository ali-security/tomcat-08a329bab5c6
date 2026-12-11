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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.Reader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;

import org.apache.tomcat.util.net.TesterSupport;

/*
 * The OpenSSL ocsp tool is great, but it does generate a lot of output. That output needs to be swallowed, else the
 * process will freeze when the output buffers (stdout and stderr) are full.
 *
 * There is a command line option to redirect stdout (which could be redirected to /dev/null), but there is no option to
 * redirect stderr. Therefore, this class uses a couple of dedicated threads to read stdout and stderr. By default, the
 * output is ignored, but it can be dumped to Java's stdout/stderr if required for debugging purposes.
 *
 * The OpenSSL ocsp tool can only return signed responses based on the provided index. To test the handling of error
 * responses, a fixed response may be configured. In that case a simple Java based responder is used that returns the
 * configured response to every request.
 */
public class TesterOcspResponder {

    private final int port;
    private final List<String> ocspArgs;

    private Process p;
    private FixedResponseServer fixedResponseServer;
    private volatile OcspResponse fixedResponse;


    public TesterOcspResponder() {
        this(8888);
    }


    public TesterOcspResponder(int port) {
        this(port, TesterSupport.DB_INDEX, TesterSupport.CA_CERT_PEM, TesterSupport.OCSP_RESPONDER_RSA_KEY,
                TesterSupport.OCSP_RESPONDER_RSA_CERT);
    }


    public TesterOcspResponder(int port, String index, String caCert, String responderKey, String responderCert) {
        this.port = port;
        ocspArgs = Arrays.asList("ocsp", "-port", Integer.toString(port), "-text", "-index", index, "-CA", caCert,
                "-rkey", responderKey, "-rsigner", responderCert, "-nmin", "60");
    }


    /**
     * Configure a fixed response to return to every request rather than using the OpenSSL ocsp tool. May be changed
     * while the responder is running if the responder was started with a fixed response.
     *
     * @param fixedResponse The response to return
     */
    public void setFixedResponse(OcspResponse fixedResponse) {
        this.fixedResponse = fixedResponse;
    }


    public void start() throws IOException {
        if (p != null || fixedResponseServer != null) {
            throw new IllegalStateException("Already started");
        }

        if (fixedResponse != null) {
            fixedResponseServer = new FixedResponseServer(port);
            Thread t = new Thread(fixedResponseServer, "TesterOcspResponder-" + port);
            t.setDaemon(true);
            t.start();
            return;
        }

        p = createOpenSSLProcessBuilder(ocspArgs).start();

        redirect(p.inputReader(), System.out, true);
        redirect(p.errorReader(), System.err, true);

        Assert.assertTrue(p.isAlive());
    }


    static ProcessBuilder createOpenSSLProcessBuilder(List<String> args) {
        String openSSLPath = System.getProperty("tomcat.test.openssl.path");
        String openSSLLibPath = null;
        if (openSSLPath == null || openSSLPath.length() == 0) {
            openSSLPath = "openssl";
        } else {
            // Explicit OpenSSL path may also need explicit lib path
            // (e.g. Gump needs this)
            openSSLLibPath = openSSLPath.substring(0, openSSLPath.lastIndexOf('/'));
            openSSLLibPath = openSSLLibPath + "/../:" + openSSLLibPath + "/../lib:" + openSSLLibPath + "/../lib64";
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(openSSLPath);
        cmd.addAll(args);

        ProcessBuilder pb = new ProcessBuilder(cmd.toArray(new String[0]));

        if (openSSLLibPath != null) {
            Map<String,String> env = pb.environment();
            String libraryPath = env.get("LD_LIBRARY_PATH");
            if (libraryPath == null) {
                libraryPath = openSSLLibPath;
            } else {
                libraryPath = libraryPath + ":" + openSSLLibPath;
            }
            env.put("LD_LIBRARY_PATH", libraryPath);
        }

        return pb;
    }


    public void stop() {
        if (fixedResponseServer != null) {
            fixedResponseServer.stop();
            fixedResponseServer = null;
            return;
        }
        if (p == null) {
            throw new IllegalStateException("Not started");
        }
        p.destroy();

        try {
            if (!p.waitFor(30, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Failed to stop");
            }
        } catch (InterruptedException e) {
            throw new IllegalStateException("Interrupted while waiting to stop", e);
        }
    }


    private void redirect(final Reader r, final PrintStream os, final boolean swallow) {
        /*
         * InputStream will close when process ends. Thread will exit once stream closes.
         */
        new Thread( () -> {
            char[] cbuf = new char[1024];
            try {
                int read;
                while ((read = r.read(cbuf)) > 0) {
                    if (!swallow) {
                        os.print(new String(cbuf, 0, read));
                    }
                }
            } catch (IOException ignore) {
                // Ignore
            }

        }).start();
    }


    private class FixedResponseServer implements Runnable {

        private final ServerSocket serverSocket;

        FixedResponseServer(int port) throws IOException {
            serverSocket = new ServerSocket();
            serverSocket.setReuseAddress(true);
            try {
                serverSocket.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), port));
            } catch (IOException ioe) {
                serverSocket.close();
                throw ioe;
            }
        }

        @Override
        public void run() {
            while (!serverSocket.isClosed()) {
                try (Socket socket = serverSocket.accept()) {
                    socket.setSoTimeout(10000);
                    readRequest(socket.getInputStream());
                    writeResponse(socket.getOutputStream(), fixedResponse);
                } catch (IOException ioe) {
                    if (!serverSocket.isClosed()) {
                        ioe.printStackTrace();
                    }
                }
            }
        }

        void stop() {
            try {
                serverSocket.close();
            } catch (IOException ioe) {
                ioe.printStackTrace();
            }
        }

        private void readRequest(InputStream is) throws IOException {
            // Read the request headers
            StringBuilder headers = new StringBuilder();
            int b;
            while ((b = is.read()) != -1) {
                headers.append((char) b);
                if (headers.length() > 3 && headers.lastIndexOf("\r\n\r\n") == headers.length() - 4) {
                    break;
                }
            }
            // Swallow the request body (if any)
            int contentLength = 0;
            for (String header : headers.toString().split("\r\n")) {
                if (header.toLowerCase(Locale.ENGLISH).startsWith("content-length:")) {
                    contentLength = Integer.parseInt(header.substring(15).trim());
                }
            }
            for (int i = 0; i < contentLength; i++) {
                if (is.read() == -1) {
                    break;
                }
            }
        }

        private void writeResponse(OutputStream os, OcspResponse response) throws IOException {
            if (response.getResponseStatus() < 0) {
                os.write(("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.ISO_8859_1));
            } else {
                // DER encoded OCSPResponse containing only the (unsuccessful) response status
                byte[] body = new byte[] { 0x30, 0x03, 0x0A, 0x01, (byte) response.getResponseStatus() };
                os.write(("HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: " +
                        body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                os.write(body);
            }
            os.flush();
        }
    }


    /*
     * Fixed responses. The response status values are defined by RFC 6960. INTERNAL_ERROR is a failure of the OCSP
     * responder that results in an HTTP 500 response rather than an OCSP response.
     */
    public enum OcspResponse {
        MALFORMED_REQUEST(1),
        INTERNAL_ERROR_STATUS(2),
        TRY_LATER(3),
        SIG_REQUIRED(5),
        UNAUTHORIZED(6),
        INTERNAL_ERROR(-1);

        private final int responseStatus;

        OcspResponse(int responseStatus) {
            this.responseStatus = responseStatus;
        }

        int getResponseStatus() {
            return responseStatus;
        }
    }
}
