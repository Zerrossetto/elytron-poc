import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Minimal JWT issuer (JDK only, no external library) playing the role of the Authorization Server.
 * Signs the token with the EC P-256 private key => JWS "ES256" (ECDSA + SHA-256, signature in the
 * JOSE raw R||S format, RFC 7518 §3.4, produced by the JDK "SHA256withECDSAinP1363Format" algorithm).
 *
 * Run with the Java single-file launcher (Java 11+):
 *
 *   java tools\JwtIssuer.java --sub=carol --groups=Admin,User
 *   java tools\JwtIssuer.java --sub=alice --groups=Admin --ttl=60
 *   java tools\JwtIssuer.java --sub=bob --groups=User --aud=another-app      (rejected: wrong audience)
 *   java tools\JwtIssuer.java --sub=bob --groups=User --ttl=-10               (rejected: expired)
 *   java tools\JwtIssuer.java --sub=bob --groups=User --kid=key-2025          (adds a "kid" header; ignored by EcJwtSecurityRealm)
 *   java tools\JwtIssuer.java --print-public-key                              (PEM public key)
 *
 * Options (defaults): --keystore=tools/keys/jws-signer.p12 --password=changeit --alias=jws-signer
 *                     --iss=elytron-jws-demo-issuer --aud=elytron-jws-auth-demo --ttl=300 (seconds)
 */
public class JwtIssuer {

    public static void main(String[] args) throws Exception {
        Map<String, String> opt = new LinkedHashMap<>();
        opt.put("keystore", "tools/keys/jws-signer.p12");
        opt.put("password", "changeit");
        opt.put("alias", "jws-signer");
        opt.put("iss", "elytron-jws-demo-issuer");
        opt.put("aud", "elytron-jws-auth-demo");
        opt.put("ttl", "300");
        opt.put("groups", "");
        boolean printPublicKey = false;
        for (String arg : args) {
            if (arg.equals("--print-public-key")) {
                printPublicKey = true;
            } else if (arg.startsWith("--") && arg.contains("=")) {
                int eq = arg.indexOf('=');
                opt.put(arg.substring(2, eq), arg.substring(eq + 1));
            } else {
                throw new IllegalArgumentException("Unknown argument: " + arg);
            }
        }

        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] password = opt.get("password").toCharArray();
        try (InputStream in = new FileInputStream(opt.get("keystore"))) {
            ks.load(in, password);
        }
        String alias = opt.get("alias");

        if (printPublicKey) {
            PublicKey publicKey = ks.getCertificate(alias).getPublicKey();
            String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                    .encodeToString(publicKey.getEncoded());
            System.out.println("-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----");
            return;
        }

        PrivateKey privateKey = (PrivateKey) ks.getKey(alias, password);
        if (!(privateKey instanceof ECPrivateKey)) {
            throw new IllegalStateException("Alias " + alias + " is not an EC private key");
        }
        String sub = opt.get("sub");
        if (sub == null || sub.isBlank()) {
            throw new IllegalArgumentException("--sub=<username> is required");
        }

        // ---- header
        StringBuilder header = new StringBuilder("{\"alg\":\"ES256\",\"typ\":\"JWT\"");
        if (opt.containsKey("kid")) {
            header.append(",\"kid\":").append(json(opt.get("kid")));
        }
        header.append('}');

        // ---- claims
        long now = Instant.now().getEpochSecond();
        String groups = Stream.of(opt.get("groups").split(","))
                .map(String::trim).filter(s -> !s.isEmpty())
                .map(JwtIssuer::json).collect(Collectors.joining(",", "[", "]"));
        String payload = "{"
                + "\"iss\":" + json(opt.get("iss"))
                + ",\"aud\":" + json(opt.get("aud"))
                + ",\"sub\":" + json(sub)
                + ",\"groups\":" + groups
                + ",\"iat\":" + now
                + ",\"nbf\":" + now
                + ",\"exp\":" + (now + Long.parseLong(opt.get("ttl")))
                + ",\"jti\":" + json(UUID.randomUUID().toString())
                + "}";

        // ---- JWS compact serialization: b64url(header).b64url(payload).b64url(signature)
        Base64.Encoder b64url = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64url.encodeToString(header.toString().getBytes(StandardCharsets.UTF_8))
                + "." + b64url.encodeToString(payload.getBytes(StandardCharsets.UTF_8));

        Signature signer = Signature.getInstance("SHA256withECDSAinP1363Format"); // 64 bytes R||S, as required by JWS
        signer.initSign(privateKey);
        signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String jwt = signingInput + "." + b64url.encodeToString(signer.sign());

        System.out.println(jwt);
    }

    private static String json(String value) {
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }
}
