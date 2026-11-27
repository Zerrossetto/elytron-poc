<%@ page contentType="text/html;charset=UTF-8" %>
<%@ page import="org.wildfly.security.http.oidc.OidcSecurityContext" %>
<%@ page import="java.net.URLEncoder" %>
<%@ page import="java.nio.charset.StandardCharsets" %>
<%!
    // Keycloak realm (must match provider-url in the elytron-oidc-client subsystem)
    private static final String PROVIDER_URL = "http://localhost:9080/realms/kc-oidc-demo-realm";
    private static final String CLIENT_ID = "kc-oidc-demo-client";
%>
<%
    // 1) Grab the ID token BEFORE the local logout (needed as id_token_hint by Keycloak)
    OidcSecurityContext ctx = (OidcSecurityContext) request.getAttribute(OidcSecurityContext.class.getName());
    String idToken = ctx != null ? ctx.getIDTokenString() : null;

    // 2) Local logout: drop the Elytron identity and the session holding the OIDC tokens
    request.logout();
    if (request.getSession(false) != null) {
        request.getSession(false).invalidate();
    }

    // 3) RP-initiated logout on Keycloak (ends the SSO session), then come back to the home page.
    //    post_logout_redirect_uri must be listed in the client's "Valid post logout redirect URIs".
    String home = request.getScheme() + "://" + request.getServerName() + ":" + request.getServerPort()
            + request.getContextPath() + "/index.jsp";
    StringBuilder url = new StringBuilder(PROVIDER_URL)
            .append("/protocol/openid-connect/logout")
            .append("?client_id=").append(URLEncoder.encode(CLIENT_ID, StandardCharsets.UTF_8))
            .append("&post_logout_redirect_uri=").append(URLEncoder.encode(home, StandardCharsets.UTF_8));
    if (idToken != null) {
        // With id_token_hint Keycloak logs out without asking for confirmation
        url.append("&id_token_hint=").append(URLEncoder.encode(idToken, StandardCharsets.UTF_8));
    }
    response.sendRedirect(url.toString());
%>
