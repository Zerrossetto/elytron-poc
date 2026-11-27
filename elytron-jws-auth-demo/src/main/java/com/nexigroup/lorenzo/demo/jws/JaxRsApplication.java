package com.nexigroup.lorenzo.demo.jws;

import jakarta.ws.rs.ApplicationPath;
import jakarta.ws.rs.core.Application;

/**
 * JAX-RS activation: all resources are exposed under /elytron-jws-auth-demo/api/*.
 * <p>
 * The application does NOT parse or verify any token: authentication (BEARER_TOKEN mechanism +
 * token-realm JWT signature/claims validation) and role mapping are performed by the Elytron
 * subsystem. The resources only consume the resulting identity via {@code @RolesAllowed},
 * {@link jakarta.ws.rs.core.SecurityContext} and the Elytron {@code SecurityIdentity}.
 */
@ApplicationPath("/api")
public class JaxRsApplication extends Application {
}
