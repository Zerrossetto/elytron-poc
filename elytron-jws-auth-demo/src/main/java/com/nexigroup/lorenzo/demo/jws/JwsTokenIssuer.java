package com.nexigroup.lorenzo.demo.jws;

import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.UUID;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;

/**
 * Signs JWTs (JWS compact, ES256/ES384/ES512 depending on the EC key curve) with the issuer's private key.
 * <p>
 * The key material is NOT packaged in the application: it is read from the server configuration
 * directory, as configured by the system properties created by {@code wildfly/configure-jws.cli}:
 * <pre>
 *   jws.signer.key-store           PKCS12 with the EC private key (relative to jboss.server.config.dir)
 *   jws.signer.key-store-password  store / key password
 *   jws.signer.alias               key alias
 *   jws.issuer, jws.audience       "iss" / "aud" claims (must match the custom-realm configuration)
 *   jws.token.ttl                  token lifetime in seconds (default 300)
 * </pre>
 */
@ApplicationScoped
public class JwsTokenIssuer {

    public record IssuedToken(String token, long expiresIn) {
    }

    private PrivateKey privateKey;
    private String algorithm;
    private String jcaAlgorithm;
    private String issuer;
    private String audience;
    private long ttlSeconds;
    private String configurationError;

    @PostConstruct
    void init() {
        try {
            String path = required("jws.signer.key-store");
            char[] password = required("jws.signer.key-store-password").toCharArray();
            String alias = required("jws.signer.alias");
            issuer = required("jws.issuer");
            audience = required("jws.audience");
            ttlSeconds = Long.parseLong(System.getProperty("jws.token.ttl", "300"));

            Path keyStorePath = Paths.get(path).isAbsolute()
                    ? Paths.get(path)
                    : Paths.get(System.getProperty("jboss.server.config.dir", "."), path);
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (InputStream in = new FileInputStream(keyStorePath.toFile())) {
                keyStore.load(in, password);
            }
            if (!(keyStore.getKey(alias, password) instanceof ECPrivateKey ecKey)) {
                throw new IllegalStateException("alias '" + alias + "' in " + keyStorePath + " is not an EC private key");
            }
            privateKey = ecKey;
            int bits = ecKey.getParams().getCurve().getField().getFieldSize();
            switch (bits) {
                case 256 -> { algorithm = "ES256"; jcaAlgorithm = "SHA256withECDSAinP1363Format"; }
                case 384 -> { algorithm = "ES384"; jcaAlgorithm = "SHA384withECDSAinP1363Format"; }
                case 521 -> { algorithm = "ES512"; jcaAlgorithm = "SHA512withECDSAinP1363Format"; }
                default -> throw new IllegalStateException("unsupported EC curve size " + bits);
            }
        } catch (Exception e) {
            configurationError = "JWS issuer not configured: " + e.getMessage();
        }
    }

    public IssuedToken issue(String subject, Collection<String> groups) throws Exception {
        if (configurationError != null) {
            throw new IllegalStateException(configurationError);
        }
        long now = Instant.now().getEpochSecond();
        JsonArrayBuilder groupsJson = Json.createArrayBuilder();
        groups.forEach(groupsJson::add);

        String header = Json.createObjectBuilder()
                .add("alg", algorithm)
                .add("typ", "JWT")
                .build().toString();
        String payload = Json.createObjectBuilder()
                .add("iss", issuer)
                .add("aud", audience)
                .add("sub", subject)
                .add("groups", groupsJson)
                .add("iat", now)
                .add("nbf", now)
                .add("exp", now + ttlSeconds)
                .add("jti", UUID.randomUUID().toString())
                .build().toString();

        Base64.Encoder b64url = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64url.encodeToString(header.getBytes(StandardCharsets.UTF_8))
                + "." + b64url.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance(jcaAlgorithm); // raw R||S, as required by JWS (RFC 7518 §3.4)
        signer.initSign(privateKey);
        signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return new IssuedToken(signingInput + "." + b64url.encodeToString(signer.sign()), ttlSeconds);
    }

    private static String required(String property) {
        String value = System.getProperty(property);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("system property '" + property + "' is not set");
        }
        return value;
    }
}
