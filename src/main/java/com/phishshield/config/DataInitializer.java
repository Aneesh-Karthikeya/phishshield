package com.phishshield.config;

import com.phishshield.model.Role;
import com.phishshield.model.User;
import com.phishshield.repository.QuizQuestionRepository;
import com.phishshield.repository.UserRepository;
import com.phishshield.service.AuthService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** On startup: creates the admin account and loads the quiz questions (only if missing). */
@Component
public class DataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final UserRepository userRepository;
    private final QuizQuestionRepository quizQuestionRepository;
    private final PasswordEncoder passwordEncoder;
    private final String adminUsername;
    private final String adminPassword;
    private final String adminFullName;
    private final String port;

    public DataInitializer(UserRepository userRepository, QuizQuestionRepository quizQuestionRepository,
                           PasswordEncoder passwordEncoder,
                           @Value("${phishshield.admin.username:admin}") String adminUsername,
                           @Value("${phishshield.admin.password:Admin@123}") String adminPassword,
                           @Value("${phishshield.admin.full-name:System Administrator}") String adminFullName,
                           @Value("${server.port:8080}") String port) {
        this.userRepository = userRepository;
        this.quizQuestionRepository = quizQuestionRepository;
        this.passwordEncoder = passwordEncoder;
        this.adminUsername = AuthService.normaliseUsername(adminUsername);
        this.adminPassword = adminPassword;
        this.adminFullName = adminFullName;
        this.port = port;
    }

    @Override
    @Transactional
    public void run(String... args) {
        if (!userRepository.existsByUsername(adminUsername)) {
            userRepository.save(new User(adminUsername, adminFullName, passwordEncoder.encode(adminPassword), Role.ADMIN));
            log.info("Created administrator account '{}'. Change its password after the first login.", adminUsername);
        }
        if (quizQuestionRepository.count() == 0) {
            quizQuestionRepository.saveAll(QuizSeedData.questions());
            log.info("Loaded {} awareness quiz questions.", quizQuestionRepository.count());
        }
        log.info("PhishShield is ready - open http://localhost:{} in your browser", port);
    }
}
