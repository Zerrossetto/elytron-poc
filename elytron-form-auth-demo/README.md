# Elytron FORM authentication demo – WildFly 35

Shows how to secure a web app with **Elytron** using a **filesystem realm** (the "file domain")
that stores both users and their roles.

## Structure
| Path | Purpose |
|------|---------|
| `src/main/webapp/index.jsp` | Public home page |
| `src/main/webapp/login.jsp` / `login-error.jsp` | Public FORM login pages (`j_security_check`) |
| `src/main/webapp/admin/index.jsp` | Private – role `Admin` |
| `src/main/webapp/user/index.jsp` | Private – role `User` |
| `src/main/webapp/forbidden.jsp` | 403 page (logged in but missing the role) |
| `src/main/webapp/logout.jsp` | Logout |
| `WEB-INF/web.xml` | Security constraints + FORM login-config |
| `WEB-INF/jboss-web.xml` | Binds the app to security domain `form-auth-domain` + context root `/elytron-form-auth-demo` |
| `wildfly/configure-elytron.cli` | Creates the filesystem realm, users, roles, security domain |
| `wildfly/remove-elytron.cli` | Removes the configuration |
| `wildfly/standalone-elytron-snippet.xml` | Resulting `standalone.xml` fragments |

## Elytron chain
```
filesystem-realm form-auth-fs-realm   (standalone/configuration/demo-fs-realm/*.xml – users, passwords, "Roles" attribute)
  -> simple-role-decoder form-auth-roles-decoder (attribute "Roles" -> roles)
  -> security-domain form-auth-domain
  -> undertow application-security-domain form-auth-domain   <- referenced by jboss-web.xml
```

## Run
```powershell
# 1. Start WildFly 35
& "$env:JBOSS_HOME\bin\standalone.bat"

# 2. Configure Elytron (in another terminal)
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=wildfly\configure-elytron.cli

# 3. Build and deploy
mvn clean package
Copy-Item target\elytron-form-auth-demo.war "$env:JBOSS_HOME\standalone\deployments\"
```
Open http://localhost:8080/elytron-form-auth-demo/

## Demo users
| User | Password | Roles | Admin page | User page |
|------|----------|-------|-----------|-----------|
| alice | alice123! | Admin | yes | 403 |
| bob | bob123! | User | 403 | yes |
| carol | carol123! | Admin, User | yes | yes |
| dave | dave123! | – | 403 | 403 |

## Managing the file domain
```
/subsystem=elytron/filesystem-realm=form-auth-fs-realm:add-identity(identity=eve)
/subsystem=elytron/filesystem-realm=form-auth-fs-realm:set-password(identity=eve, clear={password="eve123!"})
/subsystem=elytron/filesystem-realm=form-auth-fs-realm:add-identity-attribute(identity=eve, name=Roles, value=["User"])
/subsystem=elytron/filesystem-realm=form-auth-fs-realm:read-identity(identity=eve)
/subsystem=elytron/filesystem-realm=form-auth-fs-realm:remove-identity-attribute(identity=eve, name=Roles, value=["User"])
/subsystem=elytron/filesystem-realm=form-auth-fs-realm:remove-identity(identity=eve)
```
Clear passwords are for demo purposes only; for production use hashed credentials
(e.g. `set-password(identity=..., bcrypt={password=..., iteration-count=10, salt=...})`) and HTTPS.
