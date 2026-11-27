package com.nexigroup.lorenzo.demo.jws;

import java.util.List;

import jakarta.annotation.security.PermitAll;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.CacheControl;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;

import org.wildfly.security.auth.server.SecurityDomain;
import org.wildfly.security.auth.server.SecurityIdentity;

/**
 * Token endpoint: {@code POST /api/auth/token} with HTTP Basic credentials.
 * <p>
 * The credentials are verified by Elytron (BASIC mechanism -> default realm of jws-auth-domain =
 * {@code form-auth-fs-realm}, the filesystem realm of the FORM demo); the application never sees the password.
 * Identities authenticated by that realm intentionally get NO roles in jws-auth-domain
 * (see jws-basic-no-roles-decoder in configure-jws.cli): Basic credentials can only be exchanged for a
 * token, the business API requires the JWT. The user's roles, stored in the realm attribute {@code Roles},
 * are copied into the {@code groups} claim of the signed token.
 * <p>
 * Response (OAuth2-like): {@code {"access_token":"...","token_type":"Bearer","expires_in":300}}
 */
@Path("/auth/token")
@RequestScoped
@PermitAll // authentication is enforced by the web.xml constraint on /api/*
public class TokenResource {

    /** Attribute holding the roles in form-auth-fs-realm (see elytron-form-auth-demo/wildfly/configure-elytron.cli). */
    private static final String REALM_ROLES_ATTRIBUTE = "Roles";

    @Context
    SecurityContext securityContext;

    @Inject
    JwsTokenIssuer issuer;

    @POST
    @Produces(MediaType.APPLICATION_JSON)
    public Response token() throws Exception {
        // Only Basic credentials can be exchanged: a bearer token cannot be used to mint a new one.
        if (!SecurityContext.BASIC_AUTH.equalsIgnoreCase(securityContext.getAuthenticationScheme())) {
            return error(Response.Status.FORBIDDEN, "invalid_request",
                    "use HTTP Basic credentials, not " + securityContext.getAuthenticationScheme());
        }

        SecurityIdentity identity = SecurityDomain.getCurrent().getCurrentSecurityIdentity();
        List<String> groups = identity.getAttributes().containsKey(REALM_ROLES_ATTRIBUTE)
                ? List.copyOf(identity.getAttributes().get(REALM_ROLES_ATTRIBUTE))
                : List.of();

        JwsTokenIssuer.IssuedToken issued;
        try {
            issued = issuer.issue(identity.getPrincipal().getName(), groups);
        } catch (IllegalStateException e) {
            return error(Response.Status.SERVICE_UNAVAILABLE, "server_error", e.getMessage());
        }

        CacheControl noStore = new CacheControl();
        noStore.setNoStore(true);
        return Response.ok(Json.createObjectBuilder()
                        .add("access_token", issued.token())
                        .add("token_type", "Bearer")
                        .add("expires_in", issued.expiresIn())
                        .build())
                .cacheControl(noStore)
                .build();
    }

    private static Response error(Response.Status status, String error, String description) {
        return Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity(Json.createObjectBuilder().add("error", error).add("error_description", description).build())
                .build();
    }
}
