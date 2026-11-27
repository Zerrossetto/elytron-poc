<%@ page contentType="text/html;charset=UTF-8" %>
<!DOCTYPE html>
<html>
<head><title>Elytron OIDC demo - Home</title></head>
<body>
<h1>Elytron OIDC client demo with Keycloak (public page)</h1>

<% if (request.getUserPrincipal() != null) { %>
    <p>Logged in as <b><%= request.getUserPrincipal().getName() %></b>
       (Admin: <%= request.isUserInRole("Admin") %>, User: <%= request.isUserInRole("User") %>)</p>
    <p><a href="profile.jsp">Token / claims</a> | <a href="logout.jsp">Logout</a></p>
<% } else { %>
    <p>You are not logged in. <a href="profile.jsp">Login with Keycloak</a></p>
<% } %>

<ul>
    <li><a href="admin/index.jsp">Admin page</a> (requires role <code>Admin</code>)</li>
    <li><a href="user/index.jsp">User page</a> (requires role <code>User</code>)</li>
    <li><a href="profile.jsp">Profile page</a> (any authenticated user)</li>
</ul>
</body>
</html>
