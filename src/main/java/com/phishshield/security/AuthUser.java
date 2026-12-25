package com.phishshield.security;

import com.phishshield.model.Role;
import com.phishshield.model.User;

/**
 * The logged-in user, as seen by controllers and returned to the browser.
 * Add a parameter of this type to any controller method to receive the current user.
 */
public record AuthUser(Long id, String username, String fullName, Role role) {

    public static AuthUser from(User user) {
        return new AuthUser(user.getId(), user.getUsername(), user.getFullName(), user.getRole());
    }

    public boolean isAdmin() {
        return role == Role.ADMIN;
    }
}
