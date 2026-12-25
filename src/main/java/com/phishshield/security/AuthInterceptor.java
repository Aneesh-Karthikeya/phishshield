package com.phishshield.security;

import com.phishshield.model.Role;
import com.phishshield.model.User;
import com.phishshield.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Protects the REST API: every /api/** request (except login/register) must
 * come from a logged-in session, and /api/admin/** requires the ADMIN role.
 */
@Component
public class AuthInterceptor implements HandlerInterceptor {

    public static final String SESSION_USER_ID = "PHISHSHIELD_USER_ID";
    public static final String REQUEST_USER = "PHISHSHIELD_CURRENT_USER";

    private final UserRepository userRepository;

    public AuthInterceptor(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }

        HttpSession session = request.getSession(false);
        Object id = session == null ? null : session.getAttribute(SESSION_USER_ID);
        Optional<User> user = id instanceof Long userId ? userRepository.findById(userId) : Optional.empty();

        if (user.isEmpty()) {
            if (session != null) {
                session.invalidate(); // the account no longer exists
            }
            writeError(response, HttpServletResponse.SC_UNAUTHORIZED, "Please log in to continue.");
            return false;
        }

        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (path.startsWith("/api/admin") && user.get().getRole() != Role.ADMIN) {
            writeError(response, HttpServletResponse.SC_FORBIDDEN, "Only administrators can open this page.");
            return false;
        }

        request.setAttribute(REQUEST_USER, AuthUser.from(user.get()));
        return true;
    }

    private static void writeError(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}
