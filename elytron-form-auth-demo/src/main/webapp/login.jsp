<%@ page contentType="text/html;charset=UTF-8" %>
<!DOCTYPE html>
<html>
<head><title>Elytron demo - Login</title></head>
<body>
<h1>Login</h1>
<form method="post" action="j_security_check">
    <p><label>Username: <input type="text" name="j_username" autofocus required/></label></p>
    <p><label>Password: <input type="password" name="j_password" required/></label></p>
    <p><button type="submit">Login</button></p>
</form>
<p><a href="<%= request.getContextPath() %>/index.jsp">Back to home</a></p>
</body>
</html>
