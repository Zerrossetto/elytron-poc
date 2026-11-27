package com.nexigroup.lorenzo.demo.jws;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.RequestScoped;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;

/** Role "Admin" only (class level); one method additionally shows a method-level override. */
@Path("/admin")
@RequestScoped
@RolesAllowed("Admin")
public class AdminResource {

    @Context
    SecurityContext securityContext;

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public JsonObject hello() {
        return Json.createObjectBuilder()
                .add("area", "admin")
                .add("message", "Hello " + securityContext.getUserPrincipal().getName() + ", you have role Admin")
                .build();
    }

    /** Method-level annotation REPLACES the class-level one: Admin OR User may call it. */
    @DELETE
    @Path("/items/{id}")
    @RolesAllowed({"Admin", "User"})
    @Produces(MediaType.APPLICATION_JSON)
    public JsonObject delete(@PathParam("id") String id) {
        return Json.createObjectBuilder()
                .add("deleted", id)
                .add("by", securityContext.getUserPrincipal().getName())
                .add("note", "method-level @RolesAllowed({Admin, User}) overrides the class-level @RolesAllowed(Admin)")
                .build();
    }
}
