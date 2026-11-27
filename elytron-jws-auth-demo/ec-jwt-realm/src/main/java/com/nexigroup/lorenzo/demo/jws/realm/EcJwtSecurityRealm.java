package com.nexigroup.lorenzo.demo.jws.realm;

import java.io.FileInputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonNumber;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;

import org.wildfly.security.auth.SupportLevel;
import org.wildfly.security.auth.principal.NamePrincipal;
import org.wildfly.security.auth.server.RealmIdentity;
import org.wildfly.security.auth.server.RealmUnavailableException;
import org.wildfly.security.auth.server.SecurityRealm;
import org.wildfly.security.authz.AuthorizationIdentity;
import org.wildfly.security.authz.MapAttributes;
import org.wildfly.security.credential.Credential;
import org.wildfly.security.evidence.BearerTokenEvidence;
import org.wildfly.security.evidence.Evidence;

/**
 * Elytron {@code custom-realm} verifying JWS compact tokens signed with an Elliptic Curve key
 * (ES256 / ES384 / ES512, RFC 7518 §3.4), received through the {@code BEARER_TOKEN} mechanism.
 * <p>
 * Checks: algorithm allow-list (never "none"/HS*), alg vs. key curve, signature, {@code iss}, {@code aud},
 * {@code exp} (mandatory), {@code nbf} (if present). All claims become identity attributes, so a
 * {@code simple-role-decoder} (e.g. attribute=groups) can map roles exactly like with the built-in token-realm.
 * <p>
 * Configuration ({@code configuration={...}} of the custom-realm resource):
 * <ul>
 *   <li>{@code key-store-path} (required) PKCS12 with the signer certificate; relative paths are resolved
 *       against {@code jboss.server.config.dir}</li>
 *   <li>{@code key-store-password} (required), {@code certificate-alias} (required)</li>
 *   <li>{@code issuer}, {@code audience} (recommended; comma separated lists allowed)</li>
 *   <li>{@code principal-claim} (default {@code sub}), {@code clock-skew-seconds} (default 30)</li>
 * </ul>
 */
public class EcJwtSecurityRealm implements SecurityRealm {

    private static final Logger LOG = Logger.getLogger(EcJwtSecurityRealm.class.getName());

    /** JWS alg -> JCA algorithm (P1363 = raw R||S as mandated by JWS) and expected curve size in bits. */
    private static final Map<String, String> JCA_ALGORITHMS = Map.of(
            "ES256", "SHA256withECDSAinP1363Format",
            "ES384", "SHA384withECDSAinP1363Format",
            "ES512", "SHA512withECDSAinP1363Format");
    private static final Map<String, Integer> CURVE_BITS = Map.of("ES256", 256, "ES384", 384, "ES512", 521);

    private PublicKey publicKey;
    private Set<String> issuers = Set.of();
    private Set<String> audiences = Set.of();
    private String principalClaim = "sub";
    private long clockSkewSeconds = 30;

    /** Called by the Elytron subsystem with the custom-realm "configuration" map. */
    public void initialize(Map<String, String> configuration) {
        try {
            String path = required(configuration, "key-store-path");
            char[] password = required(configuration, "key-store-password").toCharArray();
            String alias = required(configuration, "certificate-alias");

            Path keyStorePath = Paths.get(path).isAbsolute()
                    ? Paths.get(path)
                    : Paths.get(System.getProperty("jboss.server.config.dir", "."), path);
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (InputStream in = new FileInputStream(keyStorePath.toFile())) {
                keyStore.load(in, password);
            }
            if (keyStore.getCertificate(alias) == null) {
                throw new IllegalArgumentException("No certificate with alias '" + alias + "' in " + keyStorePath);
            }
            publicKey = keyStore.getCertificate(alias).getPublicKey();
            if (!(publicKey instanceof ECPublicKey)) {
                throw new IllegalArgumentException("Certificate '" + alias + "' does not hold an EC public key");
            }
            issuers = csv(configuration.get("issuer"));
            audiences = csv(configuration.get("audience"));
            principalClaim = configuration.getOrDefault("principal-claim", "sub");
            clockSkewSeconds = Long.parseLong(configuration.getOrDefault("clock-skew-seconds", "30"));

            LOG.info(() -> "EcJwtSecurityRealm initialized: key=" + keyStorePath + "#" + alias
                    + " (EC " + ((ECPublicKey) publicKey).getParams().getCurve().getField().getFieldSize() + " bit)"
                    + ", issuer=" + issuers + ", audience=" + audiences + ", principal-claim=" + principalClaim);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Cannot initialize EcJwtSecurityRealm: " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------ SecurityRealm

    @Override
    public RealmIdentity getRealmIdentity(Evidence evidence) throws RealmUnavailableException {
        if (!(evidence instanceof BearerTokenEvidence bearer)) {
            return RealmIdentity.NON_EXISTENT;
        }
        try {
            JsonObject claims = validate(bearer.getToken());
            return new JwtIdentity(bearer.getToken(), claims.getString(principalClaim), toAttributes(claims));
        } catch (InvalidTokenException e) {
            LOG.log(Level.FINE, "JWT rejected: {0}", e.getMessage());
            return RealmIdentity.NON_EXISTENT;
        } catch (Exception e) {
            LOG.log(Level.FINE, "JWT rejected (malformed)", e);
            return RealmIdentity.NON_EXISTENT;
        }
    }

    @Override
    public RealmIdentity getRealmIdentity(Principal principal) {
        return RealmIdentity.NON_EXISTENT; // identities only exist through a token
    }

    @Override
    public SupportLevel getCredentialAcquireSupport(Class<? extends Credential> credentialType, String algorithmName,
                                                    AlgorithmParameterSpec parameterSpec) {
        return SupportLevel.UNSUPPORTED;
    }

    @Override
    public SupportLevel getEvidenceVerifySupport(Class<? extends Evidence> evidenceType, String algorithmName) {
        return BearerTokenEvidence.class.isAssignableFrom(evidenceType) ? SupportLevel.POSSIBLY_SUPPORTED : SupportLevel.UNSUPPORTED;
    }

    // ------------------------------------------------------------------ validation

    private JsonObject validate(String token) throws Exception {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw new InvalidTokenException("not a JWS compact token");
        }
        Base64.Decoder b64 = Base64.getUrlDecoder();
        JsonObject header = parse(b64.decode(parts[0]));
        String alg = header.containsKey("alg") ? header.getString("alg") : null;
        String jcaAlgorithm = alg == null ? null : JCA_ALGORITHMS.get(alg);
        if (jcaAlgorithm == null) {
            throw new InvalidTokenException("unsupported alg " + alg);
        }
        int keyBits = ((ECPublicKey) publicKey).getParams().getCurve().getField().getFieldSize();
        if (CURVE_BITS.get(alg) != keyBits) {
            throw new InvalidTokenException("alg " + alg + " does not match the " + keyBits + " bit EC key");
        }

        Signature verifier = Signature.getInstance(jcaAlgorithm);
        verifier.initVerify(publicKey);
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        if (!verifier.verify(b64.decode(parts[2]))) {
            throw new InvalidTokenException("invalid signature");
        }

        JsonObject claims = parse(b64.decode(parts[1]));
        long now = Instant.now().getEpochSecond();
        if (!(claims.get("exp") instanceof JsonNumber exp)) {
            throw new InvalidTokenException("missing exp");
        }
        if (now > exp.longValue() + clockSkewSeconds) {
            throw new InvalidTokenException("token expired at " + Instant.ofEpochSecond(exp.longValue()));
        }
        if (claims.get("nbf") instanceof JsonNumber nbf && now + clockSkewSeconds < nbf.longValue()) {
            throw new InvalidTokenException("token not valid before " + Instant.ofEpochSecond(nbf.longValue()));
        }
        if (!issuers.isEmpty() && !(claims.get("iss") instanceof JsonString iss && issuers.contains(iss.getString()))) {
            throw new InvalidTokenException("invalid iss " + claims.get("iss"));
        }
        if (!audiences.isEmpty() && toStrings(claims.get("aud")).stream().noneMatch(audiences::contains)) {
            throw new InvalidTokenException("invalid aud " + claims.get("aud"));
        }
        if (!(claims.get(principalClaim) instanceof JsonString)) {
            throw new InvalidTokenException("missing principal claim " + principalClaim);
        }
        return claims;
    }

    private static JsonObject parse(byte[] json) {
        try (JsonReader reader = Json.createReader(new StringReader(new String(json, StandardCharsets.UTF_8)))) {
            return reader.readObject();
        }
    }

    private static MapAttributes toAttributes(JsonObject claims) {
        Map<String, List<String>> map = new HashMap<>();
        claims.forEach((name, value) -> map.put(name, toStrings(value)));
        return new MapAttributes(map);
    }

    private static List<String> toStrings(JsonValue value) {
        List<String> result = new ArrayList<>();
        if (value == null || value.getValueType() == JsonValue.ValueType.NULL) {
            return result;
        }
        if (value instanceof JsonArray array) {
            array.forEach(item -> result.addAll(toStrings(item)));
        } else if (value instanceof JsonString string) {
            result.add(string.getString());
        } else {
            result.add(value.toString()); // numbers, booleans, nested objects (as JSON)
        }
        return result;
    }

    private static String required(Map<String, String> configuration, String key) {
        String value = configuration.get(key);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("custom-realm configuration '" + key + "' is required");
        }
        return value;
    }

    private static Set<String> csv(String value) {
        if (value == null || value.isBlank()) {
            return Set.of();
        }
        return Set.of(value.trim().split("\\s*,\\s*"));
    }

    // ------------------------------------------------------------------ identity

    private static final class JwtIdentity implements RealmIdentity {
        private final String token;
        private final Principal principal;
        private final MapAttributes attributes;

        JwtIdentity(String token, String name, MapAttributes attributes) {
            this.token = token;
            this.principal = new NamePrincipal(name);
            this.attributes = attributes;
        }

        @Override
        public Principal getRealmIdentityPrincipal() {
            return principal;
        }

        @Override
        public SupportLevel getCredentialAcquireSupport(Class<? extends Credential> credentialType, String algorithmName,
                                                        AlgorithmParameterSpec parameterSpec) {
            return SupportLevel.UNSUPPORTED;
        }

        @Override
        public <C extends Credential> C getCredential(Class<C> credentialType) {
            return null;
        }

        @Override
        public SupportLevel getEvidenceVerifySupport(Class<? extends Evidence> evidenceType, String algorithmName) {
            return BearerTokenEvidence.class.isAssignableFrom(evidenceType) ? SupportLevel.SUPPORTED : SupportLevel.UNSUPPORTED;
        }

        @Override
        public boolean verifyEvidence(Evidence evidence) {
            // the token was already fully validated when this identity was created
            return evidence instanceof BearerTokenEvidence bearer && token.equals(bearer.getToken());
        }

        @Override
        public boolean exists() {
            return true;
        }

        @Override
        public AuthorizationIdentity getAuthorizationIdentity() {
            return AuthorizationIdentity.basicIdentity(attributes);
        }

        @Override
        public MapAttributes getAttributes() {
            return attributes;
        }
    }

    private static final class InvalidTokenException extends Exception {
        private static final long serialVersionUID = 1L;

        InvalidTokenException(String message) {
            super(message);
        }
    }
}
