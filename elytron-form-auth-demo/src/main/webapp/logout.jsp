<%@ page contentType="text/html;charset=UTF-8" %>
<%
    request.logout();
    if (request.getSession(false) != null) {
        request.getSession(false).invalidate();
    }
    response.sendRedirect(request.getContextPath() + "/index.jsp");
%>
