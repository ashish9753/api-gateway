package com.ashishdev.gateway;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

@Component
@Order(1)
public class JwtGatewayFilter extends OncePerRequestFilter {
    private final byte[] secret;
    private final ObjectMapper objectMapper;

    public JwtGatewayFilter(@Value("${JWT_SECRET:local-development-secret-change-this-before-deploying}") String secret, ObjectMapper objectMapper) {
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        if (this.secret.length < 32) throw new IllegalArgumentException("JWT_SECRET must contain at least 32 bytes");
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }
        String path = request.getRequestURI();
        return "POST".equalsIgnoreCase(request.getMethod())
                && (path.equals("/user-service/api/v1/user/register") || path.equals("/user-service/api/v1/user/login"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        Map<String, Object> claims = readClaims(request.getHeader("Authorization"));
        if (claims == null) { response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "A valid Bearer token is required"); return; }
        String path = request.getRequestURI();
        boolean adminPath = path.equals("/admin-service") || path.startsWith("/admin-service/")
                || path.equals("/user-service/api/v1/user/getusers")
                || path.startsWith("/user-service/api/v1/user/deleteuser/");
        if (adminPath && !"ADMIN".equals(claims.get("role"))) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "Administrator role required"); return;
        }
        chain.doFilter(request, response);
    }

    private Map<String, Object> readClaims(String authorization) {
        try {
            if (authorization == null || !authorization.startsWith("Bearer ")) return null;
            String[] parts = authorization.substring(7).split("\\.", -1);
            if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) return null;
            Map<String, Object> header = objectMapper.readValue(Base64.getUrlDecoder().decode(parts[0]), new TypeReference<>() {});
            if (!"HS256".equals(header.get("alg"))) return null;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            byte[] expected = mac.doFinal((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
            if (!java.security.MessageDigest.isEqual(expected, Base64.getUrlDecoder().decode(parts[2]))) return null;
            Map<String, Object> claims = objectMapper.readValue(Base64.getUrlDecoder().decode(parts[1]), new TypeReference<>() {});
            Object expiry = claims.get("exp");
            return claims.get("sub") != null && expiry instanceof Number && ((Number) expiry).longValue() > Instant.now().getEpochSecond() ? claims : null;
        } catch (Exception ex) { return null; }
    }
}
