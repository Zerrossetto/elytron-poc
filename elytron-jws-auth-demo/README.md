# Elytron JAX-RS + signed JWT (ES256) demo – WildFly 35

Shows how to protect **JAX-RS endpoints** with a **signed JWT** (JWS) whose verification and authorization are
fully **delegated to the Elytron subsystem**: the application contains no token parsing / crypto code at all.

- **Signature**: asymmetric **Elliptic Curve** key pair, curve **P-256 (secp256r1)**, JWS algorithm **`ES256`**
  (ECDSA + SHA-256). Tokens are signed with the *private* key (token endpoint / `JwtIssuer`) and verified by Elytron with the *public* key (certificate).
- **Authentication**: Elytron `BEARER_TOKEN` HTTP mechanism (`Authorization: Bearer <jwt>`).
- **Validation**: Elytron **`custom-realm`** (`ec-jwt-realm/`, installed as a JBoss module) → signature, `iss`, `aud`, `exp` / `nbf`.

> **Why not the built-in `token-realm`?** In WildFly 35 (`wildfly-elytron-realm-token-2.6.0.Final`) the JWT validator
> (`JwtValidator.resolveAlgorithm`) accepts **only `RS256/RS384/RS512`**. An `ES256` token is always rejected with 401,
> even when it is perfectly valid. To keep EC signatures *and* keep validation inside Elytron, this demo plugs
> a small `SecurityRealm` implementation into the subsystem via `/subsystem=elytron/custom-realm=...`.
> The rest of the chain (BEARER_TOKEN mechanism, security domain, role decoder, Undertow mapping) is standard Elytron.
- **Identity**: Principal = claim `sub`; roles = claim `groups` (via `simple-role-decoder`); all claims are identity attributes.
- **Authorization**: web.xml constraint (authenticated, `**`) + `@RolesAllowed` on resources, both evaluated against the Elytron identity.
- **Token endpoint**: `POST /api/auth/token` with **HTTP Basic** credentials, verified by Elytron against
  `form-auth-fs-realm` (the filesystem realm of `elytron-form-auth-demo`). It returns an ES256 JWT whose `groups`
  claim holds the user's `Roles` from that realm. `tools/JwtIssuer.java` is still there for offline and negative tests.

### One security domain, two mechanisms, two realms
```
jws-auth-domain (default-realm = form-auth-fs-realm)
 ├─ jws-ec-jwt-realm    role-decoder jws-groups-decoder          (claim "groups")
 └─ form-auth-fs-realm  role-decoder jws-basic-no-roles-decoder  (=> no roles)

BEARER_TOKEN: BearerTokenEvidence has no user name -> Elytron offers it to every realm in order -> jws-ec-jwt-realm
BASIC       : user name + password                 -> default realm                          -> form-auth-fs-realm
```
Basic-authenticated identities have **no roles** in this domain. They pass the `/api/*` "authenticated" constraint,
but `/api/user` and `/api/admin` answer 403. The only useful thing a password can do here is to be exchanged for a token.
The token endpoint also refuses callers authenticated with a bearer token, so a token can't be used to mint a new one.
The FORM demo is unaffected: its `form-auth-domain` still decodes `Roles` as roles (role decoders are per domain).

## Structure
| Path | Purpose |
|------|---------|
| `src/main/java/.../JaxRsApplication.java` | `@ApplicationPath("/api")` |
| `src/main/java/.../PublicResource.java` | `GET /api/public/ping` – public |
| `src/main/java/.../MeResource.java` | `GET /api/me` – any valid token; returns principal, roles and claims from the Elytron `SecurityIdentity` |
| `src/main/java/.../UserResource.java` | `GET /api/user` – `@RolesAllowed("User")` |
| `src/main/java/.../AdminResource.java` | `GET /api/admin` – `@RolesAllowed("Admin")`; `DELETE /api/admin/items/{id}` – Admin or User (method-level override) |
| `src/main/java/.../TokenResource.java` | `POST /api/auth/token` – Basic credentials (form-auth-fs-realm) → `{"access_token","token_type","expires_in"}` |
| `src/main/java/.../JwsTokenIssuer.java` | Signs the JWT with the EC private key read from the server config dir (system properties `jws.*`) |
| `WEB-INF/web.xml` | `BEARER_TOKEN,BASIC` auth-method, `/api/*` constraint, `/api/public/*` excluded, `resteasy.role.based.security=true` |
| `WEB-INF/jboss-web.xml` | `<security-domain>jws-auth-domain</security-domain>` + context root |
| `WEB-INF/jboss-deployment-structure.xml` | Exposes `org.wildfly.security.elytron` (SecurityIdentity API) to the app |
| `ec-jwt-realm/` | Separate Maven jar: `EcJwtSecurityRealm`, an Elytron `SecurityRealm` verifying ES256/ES384/ES512 JWTs (JDK crypto + Jakarta JSON) |
| `wildfly/configure-jws.cli` | `module add` + custom-realm, role decoders, security-domain (2 realms), http-authentication-factory (BEARER_TOKEN + BASIC), Undertow mapping, `jws.*` system properties |
| `wildfly/remove-jws.cli` | Removes the configuration |
| `wildfly/standalone-jws-snippet.xml` | Resulting `standalone.xml` fragment |
| `tools/generate-keys.ps1` | Creates the EC P-256 key pair (keytool) – signer keystore + trust store + PEM public key |
| `tools/JwtIssuer.java` | JDK-only token issuer (plays the Authorization Server), run with `java tools\JwtIssuer.java` |

## Flow
```
Client --GET /elytron-jws-auth-demo/api/admin, Authorization: Bearer eyJhbGciOiJFUzI1NiJ9...
  -> web.xml constraint /api/* (role **) requires authentication
  -> Undertow application-security-domain jws-auth-domain -> http-authentication-factory jws-http-auth
  -> BEARER_TOKEN mechanism extracts the token
  -> custom-realm jws-ec-jwt-realm: verifies ES256 signature with the cert in jws-trust.p12, checks iss/aud/exp/nbf
     (failure => 401 + WWW-Authenticate: Bearer realm="jws-ec-jwt-realm")
  -> security-domain jws-auth-domain: Principal = sub, roles = groups (jws-groups-decoder)
  -> RESTEasy @RolesAllowed("Admin") -> isUserInRole("Admin") on the Elytron identity (missing role => 403)

Client --POST /elytron-jws-auth-demo/api/auth/token, Authorization: Basic YWxpY2U6YWxpY2UxMjMh
  -> BASIC mechanism -> default realm form-auth-fs-realm verifies the password (failure => 401)
  -> TokenResource: Principal + attribute "Roles" of the Elytron identity -> JwsTokenIssuer signs (ES256)
  <- {"access_token":"eyJhbGciOiJFUzI1NiIs...","token_type":"Bearer","expires_in":300}
```

## Key material
| File | Contains | Where |
|------|----------|-------|
| `tools/keys/jws-signer.p12` | EC private key + self-signed cert (alias `jws-signer`) | `JwtIssuer` **and** `%JBOSS_HOME%\standalone\configuration\` (token endpoint) |
| `tools/keys/jws-trust.p12` | Certificate only (alias `jws-signer`) | `%JBOSS_HOME%\standalone\configuration\` |
| `tools/keys/jws-signer-public.pem` | Public key (PEM) | Informational (e.g. to verify tokens with jwt.io) |

`tools/keys/` is git-ignored. Store passwords are `changeit` (demo only).
With the token endpoint, WildFly becomes the token issuer, so it needs the **private** key. The key is kept in the
server config dir (never in the WAR) and is read only by `JwsTokenIssuer`. In a real system the issuer would be a separate
service (or an Authorization Server such as Keycloak), and the API server would hold only the public certificate.

## Run
```powershell
# 1. Generate the EC key pair and install trust store (verify) + signer keystore (token endpoint)
powershell -ExecutionPolicy Bypass -File tools\generate-keys.ps1
Copy-Item tools\keys\jws-trust.p12, tools\keys\jws-signer.p12 "$env:JBOSS_HOME\standalone\configuration\"

# 2. Build the Elytron custom realm (jar installed as a module by the CLI script)
mvn -f ec-jwt-realm\pom.xml clean package

# 3. Start WildFly 35 and configure Elytron (in another terminal, from THIS folder).
#    form-auth-fs-realm (users alice/bob/carol/dave) comes from the FORM demo: configure it first.
& "$env:JBOSS_HOME\bin\standalone.bat"
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=..\elytron-form-auth-demo\wildfly\configure-elytron.cli   # if not done yet
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=wildfly\remove-jws.cli      # only if a previous version was configured
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=wildfly\configure-jws.cli

# 4. Build and deploy the application
mvn clean package
Copy-Item target\elytron-jws-auth-demo.war "$env:JBOSS_HOME\standalone\deployments\"
```

## Try it
```powershell
$base = "http://localhost:8080/elytron-jws-auth-demo/api"

# Get tokens from the token endpoint (Basic credentials of form-auth-fs-realm)
curl.exe -i -X POST -u "alice:alice123!" "$base/auth/token"            # 200 {"access_token":...}
curl.exe -i -X POST -u "alice:wrong" "$base/auth/token"                 # 401
$carol = (curl.exe -s -X POST -u "carol:carol123!" "$base/auth/token" | ConvertFrom-Json).access_token
$bob   = (curl.exe -s -X POST -u "bob:bob123!"     "$base/auth/token" | ConvertFrom-Json).access_token
# (offline alternative: $carol = java tools\JwtIssuer.java --sub=carol --groups=Admin,User)

curl.exe -i -u "carol:carol123!" "$base/admin"                          # 403: Basic identities have no roles here
curl.exe -i -X POST -H "Authorization: Bearer $carol" "$base/auth/token"   # 403: a token cannot mint a token

curl.exe -i "$base/public/ping"                                         # 200, no token
curl.exe -i "$base/me"                                                  # 401 WWW-Authenticate: Bearer / Basic
curl.exe -i -H "Authorization: Bearer $carol" "$base/me"                # 200, claims + roles
curl.exe -i -H "Authorization: Bearer $carol" "$base/admin"             # 200
curl.exe -i -H "Authorization: Bearer $bob"   "$base/admin"             # 403
curl.exe -i -H "Authorization: Bearer $bob"   "$base/user"              # 200
curl.exe -i -X DELETE -H "Authorization: Bearer $bob" "$base/admin/items/42"   # 200 (method-level override)
```

Negative tests (all **401**, verified by Elytron):
```powershell
$expired  = java tools\JwtIssuer.java --sub=bob --groups=User --ttl=-60
$wrongAud = java tools\JwtIssuer.java --sub=bob --groups=User --aud=another-app
$wrongIss = java tools\JwtIssuer.java --sub=bob --groups=User --iss=evil-issuer
$tampered = $bob.Substring(0, $bob.Length - 4) + "AAAA"                 # broken signature
foreach ($t in $expired, $wrongAud, $wrongIss, $tampered) { curl.exe -s -o NUL -w "%{http_code}`n" -H "Authorization: Bearer $t" "$base/me" }
```
A token signed with a *different* EC key (e.g. regenerate the keys without updating the server trust store) is rejected as well.

## Demo identities (users of form-auth-fs-realm, same as the other demos)
| user / password | `groups` in the token | /api/me | /api/user | /api/admin |
|-----------------|-----------------------|---------|-----------|------------|
| alice / alice123! | Admin | 200 | 403 | 200 |
| bob / bob123! | User | 200 | 200 | 403 |
| carol / carol123! | Admin,User | 200 | 200 | 200 |
| dave / dave123! | – | 200 | 403 | 403 |

## Notes
- **Why EC?** Same security as RSA-3072 with a 256-bit key; signatures are 64 bytes (vs 384) → shorter tokens, faster signing.
- **JWS ECDSA format**: JWS requires the raw `R||S` signature (RFC 7518 §3.4), not DER. `JwtIssuer` uses the JDK
  `SHA256withECDSAinP1363Format` algorithm and `EcJwtSecurityRealm` verifies with the same format.
  The JWT header `alg` must match the key curve (`ES256` ↔ P-256, `ES384` ↔ P-384, `ES512` ↔ P-521); `none`/`HS*`/`RS*` are refused.
- **Token lifetime**: `JwtIssuer` issues tokens valid for **5 minutes** (`--ttl=300`): an older token gets a 401
  (`exp` is checked with a 30 s clock skew). Generate a fresh one, or use e.g. `--ttl=3600`.
- **Troubleshooting a 401**: enable the commented DEBUG logger at the end of `configure-jws.cli`; the realm logs
  the exact reason (`invalid signature`, `token expired at ...`, `invalid aud ...`, `unsupported alg ...`).
- **Stateless**: `BEARER_TOKEN` does not create an HTTP session; the token is verified on every request.
- The realm does not check revocation; keep `exp` short. For opaque/revocable tokens use the built-in
  `token-realm` with the `oauth2-introspection` validator and a real Authorization Server.
- If RSA were acceptable, the built-in `token-realm` (`jwt={key-store=..., certificate=...}`) would be enough:
  see the commented reference block in `configure-jws.cli`.
- In production serve the API over HTTPS only: a bearer token is a password-equivalent while valid
  (and the token endpoint receives clear passwords with Basic).
- `form-auth-fs-realm` is now referenced by two security domains: the FORM demo's `remove-elytron.cli` will fail to
  remove it until `remove-jws.cli` has been run.
- Roles are copied into the token at issuance: changing a user's roles in the realm takes effect on the next token.
