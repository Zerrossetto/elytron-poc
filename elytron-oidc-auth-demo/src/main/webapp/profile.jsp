<%@ page contentType="text/html;charset=UTF-8" %>
<%@ page import="org.wildfly.security.http.oidc.OidcSecurityContext" %>
<%@ page import="org.wildfly.security.http.oidc.IDToken" %>
<%@ page import="org.wildfly.security.http.oidc.AccessToken" %>
<%@ page import="org.wildfly.security.http.oidc.RealmAccessClaim" %>
<%@ page import="java.util.Map" %>
<%@ page import="java.util.TreeSet" %>
<%!
    private static String esc(Object o) {
        if (o == null) return "";
        return o.toString().replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
%>
<%
    // The Elytron OIDC mechanism stores the security context as a request attribute
    OidcSecurityContext ctx = (OidcSecurityContext) request.getAttribute(OidcSecurityContext.class.getName());
    IDToken idToken = ctx != null ? ctx.getIDToken() : null;
    AccessToken accessToken = ctx != null ? ctx.getToken() : null;
%>
<!DOCTYPE html>
<html>
<head><title>Elytron OIDC demo - Profile</title></head>
<body>
<h1>Profile (any authenticated user)</h1>
<p>Principal: <b><%= esc(request.getUserPrincipal().getName()) %></b>
   (Admin: <%= request.isUserInRole("Admin") %>, User: <%= request.isUserInRole("User") %>)</p>

<% if (ctx == null) { %>
    <p><i>No OidcSecurityContext found in the request.</i></p>
<% } else { %>
    <h2>ID token</h2>
    <ul>
        <li>sub: <%= esc(idToken.getSubject()) %></li>
        <li>preferred_username: <%= esc(idToken.getPreferredUsername()) %></li>
        <li>name: <%= esc(idToken.getName()) %></li>
        <li>email: <%= esc(idToken.getEmail()) %></li>
        <li>issuer: <%= esc(idToken.getIssuer()) %></li>
    </ul>

    <h2>Access token</h2>
    <ul>
        <li>realm_access.roles: <%= esc(accessToken.getRealmAccessClaim() != null ? accessToken.getRealmAccessClaim().getRoles() : null) %></li>
        <li>resource_access (client roles):
            <ul>
            <% if (accessToken.getResourceAccessClaim() != null) {
                   for (Map.Entry<String, RealmAccessClaim> e : accessToken.getResourceAccessClaim().entrySet()) { %>
                <li><%= esc(e.getKey()) %>: <%= esc(e.getValue().getRoles()) %></li>
            <%     }
               } %>
            </ul>
        </li>
    </ul>

    <h2>All access token claims</h2>
    <table border="1" cellpadding="4">
        <tr><th>Claim</th><th>Value</th></tr>
        <% for (String name : new TreeSet<>(accessToken.getClaimNames())) { %>
        <tr><td><%= esc(name) %></td><td><code><%= esc(accessToken.getClaimValue(name)) %></code></td></tr>
        <% } %>
    </table>
<% } %>

<p><a href="<%= request.getContextPath() %>/index.jsp">Home</a> |
   <a href="<%= request.getContextPath() %>/logout.jsp">Logout</a></p>
</body>
</html>
