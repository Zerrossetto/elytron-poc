<%@ page contentType="text/html;charset=UTF-8" isErrorPage="true" %>
<!DOCTYPE html>
<html>
<head><title>Elytron OIDC demo - Forbidden</title></head>
<body>
<h1>403 - Access denied</h1>
<p>User <b><%= request.getUserPrincipal() != null ? request.getUserPrincipal().getName() : "anonymous" %></b>
   does not have the role required for this page.</p>
<p><a href="<%= request.getContextPath() %>/index.jsp">Home</a> |
   <a href="<%= request.getContextPath() %>/logout.jsp">Logout</a></p>
</body>
</html>
