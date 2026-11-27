<%@ page contentType="text/html;charset=UTF-8" %>
<!DOCTYPE html>
<html>
<head><title>Elytron demo - Home</title></head>
<body>
<h1>Elytron FORM authentication demo (public page)</h1>

<% if (request.getUserPrincipal() != null) { %>
    <p>Logged in as <b><%= request.getUserPrincipal().getName() %></b>
       (Admin: <%= request.isUserInRole("Admin") %>, User: <%= request.isUserInRole("User") %>)</p>
    <p><a href="logout.jsp">Logout</a></p>
<% } else { %>
    <p>You are not logged in. <a href="login.jsp">Login</a></p>
<% } %>

<ul>
    <li><a href="admin/index.jsp">Admin page</a> (requires role <code>Admin</code>)</li>
    <li><a href="user/index.jsp">User page</a> (requires role <code>User</code>)</li>
</ul>
</body>
</html>
