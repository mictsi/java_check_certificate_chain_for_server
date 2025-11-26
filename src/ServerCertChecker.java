import javax.net.ssl.*;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.InvalidAlgorithmParameterException;
import java.security.cert.*;
import java.security.cert.Certificate;
import java.util.*;

public class ServerCertChecker {

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: ServerCertChecker <host> [port] [-verbose]");
            System.exit(2);
        }

        String host = args[0];
        int port = 443;
        boolean verbose = false;

        if (args.length >= 2) {
            try {
                port = Integer.parseInt(args[1]);
            } catch (NumberFormatException e) {
                if ("-verbose".equalsIgnoreCase(args[1])) {
                    verbose = true;
                } else {
                    System.err.println("Invalid port: " + args[1]);
                    System.exit(2);
                }
            }
        }

        if (args.length >= 3) {
            if ("-verbose".equalsIgnoreCase(args[2])) {
                verbose = true;
            }
        }

        try {
            X509Certificate[] chain = fetchServerCertificates(host, port);
            System.out.printf("Retrieved %d certificates from %s:%d\n", chain.length, host, port);
            if (verbose) {
                for (int i = 0; i < chain.length; i++) {
                    printInfo(chain[i], i);
                }
            }

            CertificateValidationReport report = validateCertificateChain(chain);
            if (report.isValid()) {
                System.out.println("Certificate chain is valid and trusted.");
            } else {
                System.out.println("Certificate chain validation failed.");
                for (String err : report.getErrors()) {
                    System.out.println(" - " + err);
                }
            }
        } catch (IOException e) {
            System.err.println("IO error: " + e.getMessage());
            e.printStackTrace();
        } catch (GeneralSecurityException e) {
            System.err.println("Security error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static X509Certificate[] fetchServerCertificates(String host, int port) throws Exception {
        // Create SSLContext with an all-trusting TrustManager so handshake doesn't fail.
        final List<X509Certificate> certs = new ArrayList<>();

        TrustManager allTrusting = new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) { }
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
                // store server chain
                if (chain != null) {
                    certs.addAll(Arrays.asList(chain));
                }
            }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] { allTrusting }, null);

        SSLSocketFactory factory = ctx.getSocketFactory();

        try (SSLSocket socket = (SSLSocket) factory.createSocket()) {
            // TLS 1.2 and 1.3 are common; setting enabled protocols is optional.
            socket.setEnabledProtocols(new String[] { "TLSv1.3", "TLSv1.2" });
            socket.connect(new InetSocketAddress(host, port), 5000);

            SSLParameters sslp = socket.getSSLParameters();
            // set SNI
            sslp.setServerNames(Collections.singletonList(new SNIHostName(host)));
            socket.setSSLParameters(sslp);

            // start handshake; our all-trusting manager will populate certs list
            socket.startHandshake();

            SSLSession session = socket.getSession();
            Certificate[] peerCerts = session.getPeerCertificates();
            List<X509Certificate> result = new ArrayList<>();
            for (Certificate c : peerCerts) {
                if (c instanceof X509Certificate) {
                    result.add((X509Certificate) c);
                }
            }
            return result.toArray(new X509Certificate[0]);
        }
    }

    private static void printInfo(X509Certificate cert, int index) throws Exception {
        System.out.printf("Certificate %d:\n", index);
        System.out.printf("  Subject: %s\n", cert.getSubjectX500Principal());
        System.out.printf("  Issuer:  %s\n", cert.getIssuerX500Principal());
        System.out.printf("  Valid from: %s\n", cert.getNotBefore());
        System.out.printf("  Valid to:   %s\n", cert.getNotAfter());
        System.out.printf("  SHA-256 Fingerprint: %s\n", hash(cert));
    }

    private static String hash(X509Certificate cert) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(cert.getEncoded());
        return toHex(digest);
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02X", bytes[i]));
        }
        return sb.toString();
    }

    private static CertificateValidationReport validateCertificateChain(X509Certificate[] chain) throws GeneralSecurityException {
        CertificateValidationReport report = new CertificateValidationReport();

        if (chain == null || chain.length == 0) {
            report.addError("No certificates received from server.");
            return report;
        }

        // First, basic validity checks (dates)
        Date now = new Date();
        for (int i = 0; i < chain.length; i++) {
            X509Certificate cert = chain[i];
            try {
                cert.checkValidity(now);
            } catch (CertificateExpiredException e) {
                report.addError(String.format("Certificate %d (%s) is expired: %s", i, shortName(cert), e.getMessage()));
            } catch (CertificateNotYetValidException e) {
                report.addError(String.format("Certificate %d (%s) is not yet valid: %s", i, shortName(cert), e.getMessage()));
            }
        }

        // Next, signature checks (if we have issuer cert in chain or trust anchors)
        // Prepare trust anchors (default truststore)
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((java.security.KeyStore) null); // load default truststore
        X509TrustManager systemTm = null;
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509TrustManager) {
                systemTm = (X509TrustManager) tm;
                break;
            }
        }
        if (systemTm == null) {
            report.addError("No default X509TrustManager found to verify trust anchors.");
            return report;
        }

        X509Certificate[] acceptedIssuers = systemTm.getAcceptedIssuers();
        Set<TrustAnchor> trustAnchors = new HashSet<>();
        for (X509Certificate root : acceptedIssuers) {
            trustAnchors.add(new TrustAnchor(root, null));
        }

        // Check if chain ends in a trusted root
        X509Certificate last = chain[chain.length - 1];
        boolean lastIsTrusted = false;
        for (X509Certificate root : acceptedIssuers) {
            if (last.equals(root)) {
                lastIsTrusted = true;
                break;
            }
        }

        // Build cert path and validate
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            CertPath cp = cf.generateCertPath(Arrays.asList(chain));
            PKIXParameters params = new PKIXParameters(trustAnchors);
            params.setRevocationEnabled(false);
            CertPathValidator cpv = CertPathValidator.getInstance("PKIX");
            cpv.validate(cp, params);
            // If here, path validated
            if (!lastIsTrusted) {
                // Maybe it still chained to a trust anchor even if last isn't equal to accepted issuers (rare), but validator would succeed.
            }
        } catch (CertPathValidatorException e) {
            int index = e.getIndex();
            String idxInfo = (index >= 0) ? (" at certificate index " + index) : "";
            report.addError("PKIX validation error: " + e.getMessage() + idxInfo);

            // Additional checks to reason about missing or invalid chain elements
            // Check signature chaining between certs
            for (int i = 0; i < chain.length - 1; i++) {
                X509Certificate cert = chain[i];
                X509Certificate issuer = chain[i + 1];
                if (!cert.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                    report.addError(String.format("Certificate %d issuer (subject=%s) does not match next certificate's subject (%s). Maybe an intermediate is missing.", i, cert.getIssuerX500Principal(), issuer.getSubjectX500Principal()));
                } else {
                    // verify signature
                    try {
                        cert.verify(issuer.getPublicKey());
                    } catch (Exception ex) {
                        report.addError(String.format("Signature verification failed for certificate %d: %s", i, ex.getMessage()));
                    }
                }
            }

            // Check if chain is anchored in system trust anchors
            boolean anchored = false;
            for (X509Certificate root : acceptedIssuers) {
                if (chain[chain.length - 1].equals(root)) {
                    anchored = true; break;
                }
            }
            if (!anchored) {
                report.addError("Chain does not end in a system-trusted root certificate (the last cert is not a system trust anchor). Intermediates or root may be missing, or the server uses a non-trusted CA.");
            }
        } catch (InvalidAlgorithmParameterException e) {
            report.addError("Invalid PKIX parameters: " + e.getMessage());
        }

        // Also attempt more granular issuer search (if a cert's issuer is neither the next cert nor a trust anchor)
        for (int i = 0; i < chain.length; i++) {
            X509Certificate cert = chain[i];
            boolean hasIssuerInChain = false;
            for (int j = 0; j < chain.length; j++) {
                if (i == j) continue;
                if (cert.getIssuerX500Principal().equals(chain[j].getSubjectX500Principal())) {
                    hasIssuerInChain = true; break;
                }
            }
            if (!hasIssuerInChain) {
                // check if issuer is trusted root
                boolean issuerIsTrustedRoot = false;
                for (X509Certificate root : acceptedIssuers) {
                    if (cert.getIssuerX500Principal().equals(root.getSubjectX500Principal())) { issuerIsTrustedRoot = true; break; }
                }
                if (!issuerIsTrustedRoot) {
                    report.addError(String.format("Certificate %d issuer (%s) not found in chain nor in system trust anchors.", i, cert.getIssuerX500Principal()));
                }
            }
        }

        return report;
    }

    private static String shortName(X509Certificate cert) {
        String dn = cert.getSubjectX500Principal().getName();
        // try to extract CN
        String[] parts = dn.split(",");
        for (String p : parts) {
            p = p.trim();
            if (p.startsWith("CN=")) return p;
        }
        return cert.getSubjectX500Principal().getName();
    }

    private static class CertificateValidationReport {
        private final List<String> errors = new ArrayList<>();
        void addError(String s) { errors.add(s); }
        List<String> getErrors() { return errors; }
        boolean isValid() { return errors.isEmpty(); }
    }
}
