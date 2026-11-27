# Elytron proof of concept – WildFly 35

Three small web applications showing different ways to secure Jakarta EE apps on **WildFly 35**
with the **Elytron** security framework. They all use the same demo users and roles (`Admin`, `User`),
so you can compare the approaches side by side.

| Application | Authentication | Identity store | Token | Context root |
|-------------|----------------|----------------|-------|--------------|
| [`elytron-form-auth-demo`](elytron-form-auth-demo/README.md) | FORM login (`j_security_check`), HTTP session | Elytron filesystem realm (`form-auth-fs-realm`) | – | `/elytron-form-auth-demo` |
| [`elytron-jws-auth-demo`](elytron-jws-auth-demo/README.md) | `BEARER_TOKEN` (+ `BASIC` for the token endpoint), stateless | Elytron custom realm (ES256 JWT) + filesystem realm | Signed JWT (JWS, ES256), issued by the app | `/elytron-jws-auth-demo` |
| [`elytron-oidc-auth-demo`](elytron-oidc-auth-demo/README.md) | `OIDC` (authorization code flow), HTTP session | External provider: Keycloak | ID / access tokens issued by Keycloak | `/elytron-oidc-auth-demo` |

## 1. `elytron-form-auth-demo` – FORM login + filesystem realm
Classic server-side login form backed by an Elytron **filesystem realm** that stores users, passwords and
roles (`Roles` attribute) as XML files under `standalone/configuration/demo-fs-realm/`.

- Elytron chain: `filesystem-realm form-auth-fs-realm` → `simple-role-decoder form-auth-roles-decoder`
  → `security-domain form-auth-domain` → Undertow `application-security-domain form-auth-domain` (referenced by `jboss-web.xml`).
- JSP pages: public home, `admin/` (role `Admin`), `user/` (role `User`), 403 page, logout.
- Setup: `wildfly/configure-elytron.cli` creates the realm, the domain and the demo users.

## 2. `elytron-jws-auth-demo` – JAX-RS + signed JWT (ES256)
REST API (`/api/*`) protected by **bearer tokens** whose verification is fully delegated to Elytron;
the application contains no token-parsing code.

- `ec-jwt-realm/`: an Elytron `SecurityRealm` (installed as a JBoss module and registered as `custom-realm`)
  that verifies **ES256** signatures (EC P-256) plus `iss`, `aud`, `exp`, `nbf`. Needed because the built-in
  `token-realm` of WildFly 35 only supports RSA algorithms.
- Principal = claim `sub`, roles = claim `groups`; authorization via `web.xml` constraints and `@RolesAllowed`.
- Token endpoint `POST /api/auth/token`: HTTP Basic credentials checked against `form-auth-fs-realm`
  (from the FORM demo), returns an ES256 JWT carrying the user's roles.
- `tools/generate-keys.ps1` creates the key pair; `tools/JwtIssuer.java` issues tokens offline (useful for negative tests).
- **Depends on the FORM demo**: run `elytron-form-auth-demo/wildfly/configure-elytron.cli` first.

## 3. `elytron-oidc-auth-demo` – OpenID Connect with Keycloak
Browser login delegated to **Keycloak** using WildFly's native **`elytron-oidc-client`** subsystem
(the replacement for the old Keycloak adapter).

- `web.xml` uses `<auth-method>OIDC</auth-method>`; the subsystem creates an Elytron **virtual security domain**,
  so no realm / security domain / Undertow mapping has to be configured.
- Principal = `preferred_username`, roles = `realm_access.roles`.
- `profile.jsp` shows the ID / access token claims; `logout.jsp` also ends the Keycloak SSO session.
- Requires Keycloak on `http://localhost:9080` with realm `kc-oidc-demo-realm` and client `kc-oidc-demo-client`
  (see the app README for the client settings).

## Demo users
Defined in `form-auth-fs-realm` (FORM and JWS demos) and in Keycloak (OIDC demo).

| User | Password | Roles | Admin resources | User resources |
|------|----------|-------|-----------------|----------------|
| alice | alice123! | Admin | yes | 403 |
| bob | bob123! | User | 403 | yes |
| carol | carol123! | Admin, User | yes | yes |
| dave | dave123! | – | 403 | 403 |

Passwords are in clear text for demo purposes only.

## Prerequisites
- JDK 21 and Maven (the JWS demo compiles with `maven.compiler.release=21`)
- WildFly 35, with `JBOSS_HOME` set
- Keycloak (OIDC demo only), listening on port 9080

## Quick start
```powershell
# Start WildFly (keep it running)
& "$env:JBOSS_HOME\bin\standalone.bat"

# In another terminal, for each application: configure the server, then build and deploy
cd elytron-form-auth-demo
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=wildfly\configure-elytron.cli
mvn clean package
Copy-Item target\elytron-form-auth-demo.war "$env:JBOSS_HOME\standalone\deployments\"
```
The JWS demo needs extra steps (key generation, building `ec-jwt-realm`) and the OIDC demo needs Keycloak:
follow the README of each application. Each `wildfly/` folder also has a `remove-*.cli` script and a
`standalone-*-snippet.xml` showing the resulting server configuration.

> Remove order: run `remove-jws.cli` before the FORM demo's `remove-elytron.cli`, because
> `form-auth-fs-realm` is shared by both security domains.

## Repository layout
```
elytron-form-auth-demo/   FORM login + Elytron filesystem realm
elytron-jws-auth-demo/    JAX-RS + ES256 JWT (custom Elytron realm in ec-jwt-realm/)
elytron-oidc-auth-demo/   OIDC login with Keycloak (elytron-oidc-client subsystem)
```
