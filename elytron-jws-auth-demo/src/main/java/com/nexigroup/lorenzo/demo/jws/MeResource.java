package com.nexigroup.lorenzo.demo.jws;

import jakarta.annotation.security.PermitAll;
import jakarta.enterprise.context.RequestScoped;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;

import org.wildfly.security.auth.server.SecurityDomain;
import org.wildfly.security.auth.server.SecurityIdentity;

/**
 * Any authenticated caller (web.xml constraint with role "**").
 * Shows what Elytron built from the verified JWT: principal (claim "sub"), roles (claim "groups"
 * through the simple-role-decoder) and all the claims, exposed by the token-realm as identity attributes.
 */
@Path("/me")
@RequestScoped
@PermitAll
public class MeResource {

    @Context
    SecurityContext securityContext;

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public JsonObject me() {
        JsonObjectBuilder result = Json.createObjectBuilder()
                .add("principal", securityContext.getUserPrincipal().getName())
                .add("authenticationScheme", String.valueOf(securityContext.getAuthenticationScheme()))
                .add("isAdmin", securityContext.isUserInRole("Admin"))
                .add("isUser", securityContext.isUserInRole("User"));

        SecurityDomain domain = SecurityDomain.getCurrent();
        if (domain != null) {
            SecurityIdentity identity = domain.getCurrentSecurityIdentity();
            JsonArrayBuilder roles = Json.createArrayBuilder();
            identity.getRoles().forEach(roles::add);
            result.add("elytronRoles", roles);

            JsonObjectBuilder claims = Json.createObjectBuilder();
            identity.getAttributes().entries().forEach(entry -> {
                if (entry.size() == 1) {
                    claims.add(entry.getKey(), entry.get(0));
                } else {
                    JsonArrayBuilder values = Json.createArrayBuilder();
                    entry.forEach(values::add);
                    claims.add(entry.getKey(), values);
                }
            });
            result.add("claims", claims);
        }
        return result.build();
    }
}
