package com.nexigroup.lorenzo.demo.jws;

import jakarta.annotation.security.PermitAll;
import jakarta.enterprise.context.RequestScoped;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;

import java.time.Instant;

/** Public endpoint: excluded from the web.xml security constraint, no token required. */
@Path("/public")
@RequestScoped
@PermitAll
public class PublicResource {

    @GET
    @Path("/ping")
    @Produces(MediaType.APPLICATION_JSON)
    public JsonObject ping() {
        return Json.createObjectBuilder()
                .add("status", "UP")
                .add("time", Instant.now().toString())
                .build();
    }
}
