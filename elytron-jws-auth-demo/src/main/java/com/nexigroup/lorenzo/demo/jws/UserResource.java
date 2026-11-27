package com.nexigroup.lorenzo.demo.jws;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.RequestScoped;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;

/**
 * Role "User" only. {@code @RolesAllowed} is enforced by RESTEasy (resteasy.role.based.security=true
 * in web.xml) by asking the container {@code isUserInRole()}, i.e. the roles of the Elytron identity.
 */
@Path("/user")
@RequestScoped
@RolesAllowed("User")
public class UserResource {

    @Context
    SecurityContext securityContext;

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public JsonObject hello() {
        return Json.createObjectBuilder()
                .add("area", "user")
                .add("message", "Hello " + securityContext.getUserPrincipal().getName() + ", you have role User")
                .build();
    }
}
