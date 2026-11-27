# Elytron OIDC client demo – WildFly 35 + Keycloak

Shows how to secure a web app with an external **OpenID Connect** provider (Keycloak) using
WildFly's native **`elytron-oidc-client`** subsystem.

### Is it still Elytron?
Yes and no:
- **`elytron-oidc-client` is a separate subsystem** (extension `org.wildfly.extension.elytron-oidc-client`,
  namespace `urn:wildfly:elytron-oidc-client:2.0` in WildFly 35). It is already present in every default
  `standalone*.xml`.
- It is **built on Elytron**: it provides the `OIDC` HTTP authentication mechanism
  (library `wildfly-elytron-http-oidc`) and automatically creates an Elytron **virtual security domain**
  for each secured deployment. That's why, unlike the FORM demo, no filesystem realm, security domain,
  role decoder or Undertow `application-security-domain` is needed, and `jboss-web.xml` has no `<security-domain>`.
- It replaces the deprecated/removed Keycloak client adapter (`keycloak` subsystem / `KEYCLOAK` auth-method).

## Structure
| Path | Purpose |
|------|---------|
| `src/main/webapp/index.jsp` | Public home page |
| `src/main/webapp/admin/index.jsp` | Private – role `Admin` |
| `src/main/webapp/user/index.jsp` | Private – role `User` |
| `src/main/webapp/profile.jsp` | Any authenticated user (`**`) – shows ID/access token claims |
| `src/main/webapp/forbidden.jsp` | 403 page (logged in but missing the role) |
| `src/main/webapp/logout.jsp` | Local logout + Keycloak RP-initiated logout |
| `WEB-INF/web.xml` | Security constraints + `<auth-method>OIDC</auth-method>` |
| `WEB-INF/jboss-web.xml` | Context root only (virtual security domain) |
| `WEB-INF/jboss-deployment-structure.xml` | Exposes the Elytron OIDC API to the JSPs |
| `wildfly/configure-oidc.cli` | Provider + secure-deployment (with commented confidential-client options) |
| `wildfly/remove-oidc.cli` | Removes the configuration |
| `wildfly/standalone-oidc-snippet.xml` | Resulting `standalone.xml` fragment (with commented `<credential>` options) |

## Flow
```
Browser -> /elytron-oidc-auth-demo/admin/index.jsp (protected)
  -> OIDC mechanism redirects to Keycloak (authorization code flow)
  -> login on http://localhost:9080/realms/kc-oidc-demo-realm
  -> back to the app with ?code=..., the mechanism exchanges it for tokens
  -> virtual security domain: Principal = preferred_username, roles = realm_access.roles
  -> web.xml constraints (Admin / User) are evaluated
```

## Keycloak setup (realm `kc-oidc-demo-realm`, client `kc-oidc-demo-client`)
- **Client authentication**: Off (public client) — see the commented sections in the CLI/XML for the confidential variant.
- **Standard flow**: On.
- **Valid redirect URIs**: `http://localhost:8080/elytron-oidc-auth-demo/*`
- **Valid post logout redirect URIs**: `http://localhost:8080/elytron-oidc-auth-demo/*`
- **Web origins**: `http://localhost:8080` (or `+`)
- **Roles**: realm roles `Admin` and `User` (names are case sensitive and must match `web.xml`), assigned as below.
  The default client scope `roles` puts them in the access token (`realm_access.roles`).
  If you defined them as *client* roles of `kc-oidc-demo-client`, set `use-resource-role-mappings=true`.

## Run
```powershell
# 1. Start Keycloak on :9080 and WildFly 35 on :8080
& "$env:JBOSS_HOME\bin\standalone.bat"

# 2. Configure the OIDC subsystem (in another terminal)
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=wildfly\configure-oidc.cli

# 3. Build and deploy (the WAR name must be elytron-oidc-auth-demo.war)
mvn clean package
Copy-Item target\elytron-oidc-auth-demo.war "$env:JBOSS_HOME\standalone\deployments\"
```
Open http://localhost:8080/elytron-oidc-auth-demo/

## Demo users (same as the FORM demo, defined in Keycloak)
| User | Password | Roles | Admin page | User page |
|------|----------|-------|-----------|-----------|
| alice | alice123! | Admin | yes | 403 |
| bob | bob123! | User | 403 | yes |
| carol | carol123! | Admin, User | yes | yes |
| dave | dave123! | – | 403 | 403 |

## Notes
- `ssl-required=EXTERNAL` lets the demo use plain HTTP on localhost; use HTTPS (`ssl-required=ALL`) in real setups.
- Without `principal-attribute=preferred_username`, `getUserPrincipal().getName()` returns the `sub` claim (a UUID).
- Logging out only locally (`request.logout()`) would leave the Keycloak SSO session alive, so the next
  protected request would log you in again silently; `logout.jsp` therefore also calls Keycloak's
  `end_session_endpoint` with `id_token_hint`.
- For a confidential client never commit the secret: use `${env.VAR}` expressions or an Elytron credential store.
