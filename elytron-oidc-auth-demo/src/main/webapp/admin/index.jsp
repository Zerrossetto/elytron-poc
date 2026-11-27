<%@ page contentType="text/html;charset=UTF-8" %>
<!DOCTYPE html>
<html>
<head><title>Elytron OIDC demo - Admin page</title></head>
<body>
<h1>Admin page (private)</h1>
<p>Welcome <b><%= request.getUserPrincipal().getName() %></b>, you have the <code>Admin</code> role.</p>
<p><a href="<%= request.getContextPath() %>/index.jsp">Home</a> |
   <a href="<%= request.getContextPath() %>/profile.jsp">Token / claims</a> |
   <a href="<%= request.getContextPath() %>/logout.jsp">Logout</a></p>
</body>
</html>
