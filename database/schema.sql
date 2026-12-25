-- =====================================================================
--  PhishShield - MySQL database structure (for reference / documentation)
--
--  You do NOT need to run this file: Spring Boot (Hibernate) creates the
--  database and all tables automatically on the first start.
--  Run it only if you want to create the tables by hand.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS phishshield CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE phishshield;

-- Registered accounts (passwords are BCrypt hashes, never plain text)
CREATE TABLE IF NOT EXISTS users (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    username      VARCHAR(40)  NOT NULL,
    full_name     VARCHAR(80)  NOT NULL,
    password_hash VARCHAR(100) NOT NULL,
    role          ENUM('USER', 'ADMIN') NOT NULL,
    created_at    DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_users_username (username)
) ENGINE = InnoDB;

-- One row per analysis (link, email or QR code)
CREATE TABLE IF NOT EXISTS scans (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    user_id     BIGINT       NOT NULL,
    scan_type   ENUM('URL', 'EMAIL', 'QR') NOT NULL,
    target      VARCHAR(500) NOT NULL,
    input_text  MEDIUMTEXT   NOT NULL,
    risk_score  INT          NOT NULL,
    risk_level  ENUM('SAFE', 'SUSPICIOUS', 'HIGH_RISK') NOT NULL,
    created_at  DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_scans_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE = InnoDB;

-- The warning signs found in each scan (explainable risk score)
CREATE TABLE IF NOT EXISTS scan_findings (
    id        BIGINT        NOT NULL AUTO_INCREMENT,
    scan_id   BIGINT        NOT NULL,
    code      VARCHAR(40)   NOT NULL,
    title     VARCHAR(150)  NOT NULL,
    detail    VARCHAR(1000) NOT NULL,
    points    INT           NOT NULL,
    severity  ENUM('INFO', 'LOW', 'MEDIUM', 'HIGH') NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES scans (id)
) ENGINE = InnoDB;

-- Awareness quiz examples (filled automatically on first start)
CREATE TABLE IF NOT EXISTS quiz_questions (
    id          BIGINT        NOT NULL AUTO_INCREMENT,
    channel     ENUM('EMAIL', 'SMS', 'WEBSITE') NOT NULL,
    sender      VARCHAR(200)  NOT NULL,
    subject     VARCHAR(300),
    message     TEXT          NOT NULL,
    phishing    BIT           NOT NULL,
    explanation VARCHAR(1000) NOT NULL,
    clues       VARCHAR(1000) NOT NULL,
    PRIMARY KEY (id)
) ENGINE = InnoDB;

-- Quiz scores per user
CREATE TABLE IF NOT EXISTS quiz_attempts (
    id         BIGINT      NOT NULL AUTO_INCREMENT,
    user_id    BIGINT      NOT NULL,
    score      INT         NOT NULL,
    total      INT         NOT NULL,
    created_at DATETIME(6) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_attempts_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE = InnoDB;

-- Useful queries for the viva / report ---------------------------------
-- Most common phishing patterns:
--   SELECT code, title, COUNT(*) AS times FROM scan_findings WHERE points > 0
--   GROUP BY code, title ORDER BY times DESC;
-- Results per risk level:
--   SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level;
