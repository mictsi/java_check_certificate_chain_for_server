# Server Certificate Chain Checker

A simple Java application to connect to a TLS server, retrieve the certificate chain and validate it against the system trust store. The app reports detailed information about certificate validity, issuer mismatches, missing intermediate certificates, signature verification errors, and expiration.

## Requirements
- JDK 11+ (tested on JDK 11/17/21)

## Files
- `src/ServerCertChecker.java` — main Java program.

## Build & Run
From the repository root run:

```pwsh
# compile (add -encoding UTF-8 if your source contains non-ASCII characters)
javac -encoding UTF-8 -d out src/ServerCertChecker.java

# run (host and optional port, add -verbose to print cert details)
java -cp out ServerCertChecker example.com 443 -verbose
```

Output will show retrieved certificates and a validation summary indicating whether the chain is trusted or reporting issues if not.

## Behavior & Checks
- Connects to the server using an SSLContext with an all-trusting TrustManager (so handshake won't fail due to trust errors). This allows collecting all server-provided certificates.
- Performs the following checks:
  - Validity date checks (expired / not yet valid)
  - Signature verification for certificates where the issuer certificate is included in the chain
  - Checks whether the chain ends in a system trust anchor
  - Attempts to identify missing issuers (missing intermediates) and issuer/subject mismatches
  - Performs PKIX validation against default system trust anchors

## Notes
- The app disables revocation checking for simplicity.
- If you want a more complete solution (e.g., CRL/OCSP checking or a custom truststore), it can be extended as needed.

## Example
```pwsh
# Check Google's certificate
java -cp out ServerCertChecker google.com 443 -verbose
```

This reports whether the certificate chain is valid and, if not, exactly which part has an issue.

Note: The Java source file uses ASCII-only console messages; if you add emoji to the source you can compile using `-encoding UTF-8` as shown above.
