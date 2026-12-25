package com.phishshield.controller;

import com.phishshield.dto.ChangePasswordRequest;
import com.phishshield.dto.LoginRequest;
import com.phishshield.dto.RegisterRequest;
import com.phishshield.model.User;
import com.phishshield.security.AuthInterceptor;
import com.phishshield.security.AuthUser;
import com.phishshield.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Register, log in, log out, current user, change password. */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<AuthUser> register(@Valid @RequestBody RegisterRequest request, HttpServletRequest http) {
        User user = authService.register(request);
        startSession(http, user);
        return ResponseEntity.status(HttpStatus.CREATED).body(AuthUser.from(user));
    }

    @PostMapping("/login")
    public AuthUser login(@Valid @RequestBody LoginRequest request, HttpServletRequest http) {
        User user = authService.authenticate(request);
        startSession(http, user);
        return AuthUser.from(user);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest http) {
        HttpSession session = http.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    public AuthUser me(AuthUser user) {
        return user;
    }

    @PostMapping("/password")
    public ResponseEntity<Void> changePassword(AuthUser user, @Valid @RequestBody ChangePasswordRequest request) {
        authService.changePassword(user.id(), request);
        return ResponseEntity.noContent().build();
    }

    /** A brand-new session on every login prevents session-fixation attacks. */
    private static void startSession(HttpServletRequest http, User user) {
        HttpSession old = http.getSession(false);
        if (old != null) {
            old.invalidate();
        }
        http.getSession(true).setAttribute(AuthInterceptor.SESSION_USER_ID, user.getId());
    }
}
