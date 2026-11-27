<%@ page contentType="text/html;charset=UTF-8" %>
<!DOCTYPE html>
<html>
<head><title>Elytron demo - Login failed</title></head>
<body>
<h1>Login failed</h1>
<p>Invalid username or password.</p>
<p><a href="<%= request.getContextPath() %>/login.jsp">Try again</a> |
   <a href="<%= request.getContextPath() %>/index.jsp">Home</a></p>
</body>
</html>
