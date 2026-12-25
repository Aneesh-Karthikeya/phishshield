# PhishShield – Intelligent Phishing Detection & Awareness System

PhishShield analyses suspicious **links**, **emails/SMS** and **QR codes**, gives each one a
**0–100 risk score**, explains **exactly why** it was flagged, keeps a **scan history**, shows
**weekly statistics** on a dashboard, and teaches users with a **phishing awareness quiz**.

All detection logic is written in Java. Scanning is **passive**: links are only read as text –
they are never opened, downloaded or executed, and the app never asks for real passwords.

---

## 1. Features

| Feature | What it does |
|---|---|
| URL phishing detector | HTTPS check, IP-address and disguised-IP links, `@` trick, look-alike brands (`paypa1`, `amaz0n`), homograph/punycode domains (`xn--pple-43d.com` = Cyrillic "apple.com"), fake subdomains (`paypal.com.secure-login.xyz`), risky TLDs, URL shorteners, phishing keywords, hidden redirects, dangerous downloads, long URLs |
| Email analyzer | Urgency/threat wording, requests for passwords/OTP/PIN/KYC, reward bait, money/gift-card requests, generic greetings, spoofed display names, look-alike sender domains, free-webmail "organisations", Reply-To mismatch, every link checked, link text that hides the real destination (HTML emails), risky attachments. Paste a raw email with `From:`/`Subject:` lines and they are read automatically |
| QR code scanner | Upload a QR image; ZXing (Java) decodes it, then the link is analysed. UPI payment QR codes are recognised and "refund/prize" payment scams are flagged |
| Explainable scoring | Every warning sign adds points (shown as an itemised list and a segmented score meter). 0–29 Safe, 30–59 Suspicious, 60–100 High Risk |
| Dashboard | Totals, safe/suspicious/high-risk breakdown, weekly chart (Chart.js), recent scans, your most common warning signs, quiz progress |
| Scan reports | Detailed report page for every scan, print / save as PDF, download as .txt, delete |
| Awareness quiz | 10 random real-world style emails/SMS/websites, score and explanation with clues for each |
| Accounts | Register, log in, log out, change password (BCrypt hashes), user-specific history |
| Admin dashboard | All users, all scans, most common phishing patterns, weekly detections |

## 2. Technology stack

| Component | Technology |
|---|---|
| Backend | Java 17+ |
| Framework | Spring Boot 3.5 (Web, Data JPA, Validation) |
| Frontend | HTML, CSS, JavaScript (no framework) |
| Database | MySQL 8 (H2 optional for a quick demo) |
| Database connectivity | Spring Data JPA / Hibernate over JDBC |
| Charts | Chart.js 4 (bundled locally, works offline) |
| QR decoding | ZXing |
| Password hashing | BCrypt (spring-security-crypto) |
| Build tool | Maven |
| IDE | IntelliJ IDEA / Eclipse |

---

## 3. How to run (Windows)

### What you need
1. **JDK 17 or newer** – check with `java -version`.
2. **MySQL 8** (MySQL Installer for Windows; remember the root password you choose).
3. **IntelliJ IDEA** (Community is fine) or **Eclipse IDE for Enterprise Java**.
   Both include Maven, so you do not need to install Maven separately.

### Step 1 – Set your MySQL password
Open `src/main/resources/application.properties` and change these two lines to your MySQL login:

```properties
spring.datasource.username=${DB_USERNAME:root}
spring.datasource.password=${DB_PASSWORD:root}
```

For example, if your root password is `mysql123`, change the second line to
`spring.datasource.password=${DB_PASSWORD:mysql123}`.

The database **`phishshield` and all tables are created automatically** on the first start.
(Optional: create it yourself with `CREATE DATABASE phishshield CHARACTER SET utf8mb4;` –
see `database/schema.sql` for the table structure.)

### Step 2 – Open and run the project

**IntelliJ IDEA**
1. `File → Open…` and select the `phishshield` folder (the one containing `pom.xml`). Choose *Trust Project*.
2. Wait until the Maven import finishes (progress bar at the bottom right).
3. Open `src/main/java/com/phishshield/PhishShieldApplication.java` and click the green ▶ next to `main`.

**Eclipse**
1. `File → Import… → Maven → Existing Maven Projects`, select the `phishshield` folder.
2. Right-click `PhishShieldApplication.java` → `Run As → Java Application`.

**Command line** (if Maven is installed): `mvn spring-boot:run`

When the console shows `PhishShield is ready - open http://localhost:8080`, open
**http://localhost:8080** in your browser.

### Step 3 – Log in
* Create your own account with **Create an account**, or
* log in as the administrator: username **`admin`**, password **`Admin@123`**
  (demo login for your own PC: set `ADMIN_PASSWORD` before the first start, or change it in the sidebar).

### No MySQL yet? Run the demo database
Run with the `h2` profile, which stores data in a local file instead of MySQL:
* IntelliJ: `Run → Edit Configurations… → Active profiles: h2`
* Command line: `mvn spring-boot:run -Dspring-boot.run.profiles=h2`

### Run the automated tests
`mvn test` (or right-click `src/test/java → Run 'All Tests'` in IntelliJ).
Tests use an in-memory database, so MySQL does not need to be running.

### Common problems
| Problem | Fix |
|---|---|
| `Access denied for user 'root'@'localhost'` | Wrong MySQL password in `application.properties` |
| `Communications link failure` | MySQL service is not running – start "MySQL80" in Windows Services |
| `Port 8080 was already in use` | Close the other program, or set `server.port=8081` in `application.properties` |
| `Incorrect string value` when saving | Your database is not UTF-8: `ALTER DATABASE phishshield CHARACTER SET utf8mb4;` |

---

## 4. How the detection works

Each rule that matches adds points and a plain-language explanation. The total is capped at 100.

```
http://paypa1-security-login.example.com

 +40  Look-alike of a well-known brand   "paypa1" swaps characters to look like "paypal"
 +15  Insecure HTTP connection           http:// instead of https://
 +12  Phishing-style keywords            login, security
 +10  Several hyphens in domain          2 hyphens
 ----
  77 / 100  →  High Risk
```

Main techniques (package `com.phishshield.detection`):

* **`UrlParser`** – splits a URL into scheme, user-info, host, port, path, query without opening it.
* **`DomainSimilarity`** – brand impersonation detection using character substitution
  (0→o, 1→l, rn→m), Levenshtein edit distance (typo-squatting), brand-name-on-foreign-domain
  checks and homograph "skeletons" for Cyrillic/Greek look-alike letters.
* **`UrlAnalyzer`** – ~25 URL rules (see the table in section 1).
* **`EmailAnalyzer`** – wording rules, sender rules, link rules (reuses `UrlAnalyzer`) and attachment rules.
* **`ThreatData`** – the reference lists (brands and their official domains, risky TLDs, shorteners,
  keywords). Add entries here to make the detector smarter.
* **`Recommendations`** – advice shown to the user for each result.

> These rules give an initial risk assessment, not definitive proof. A reputation service
> (e.g. Google Safe Browsing) could be added later in `UrlAnalyzer`.

---

## 5. Project structure

```
phishshield/
├── pom.xml
├── database/schema.sql                    MySQL table structure (created automatically anyway)
└── src/
    ├── main/java/com/phishshield/
    │   ├── PhishShieldApplication.java    main class
    │   ├── detection/                     rule-based detection engine (plain Java)
    │   ├── model/                         JPA entities: User, Scan, Finding, QuizQuestion, QuizAttempt
    │   ├── repository/                    Spring Data JPA repositories
    │   ├── service/                       AuthService, ScanService, QrCodeService, DashboardService, QuizService
    │   ├── controller/                    REST API controllers
    │   ├── dto/                           request/response objects
    │   ├── security/                      session login check (AuthInterceptor)
    │   ├── exception/                     JSON error handling
    │   └── config/                        beans, admin account + quiz seed data
    ├── main/resources/
    │   ├── application.properties         MySQL settings
    │   ├── application-h2.properties      demo database settings
    │   └── static/                        frontend: *.html, css/, js/, vendor/chart.umd.min.js, fonts/
    └── test/                              JUnit + MockMvc tests
```

### Database tables

| Table | Purpose |
|---|---|
| `users` | accounts (username, full name, BCrypt password hash, role USER/ADMIN) |
| `scans` | every analysis: type (URL/EMAIL/QR), what was checked, score, risk level, date, user |
| `scan_findings` | each warning sign of a scan: rule code, title, explanation, points, severity |
| `quiz_questions` | the awareness quiz examples (loaded automatically) |
| `quiz_attempts` | quiz scores per user |

---

## 6. REST API

All endpoints except register/login need a logged-in session. `/api/admin/**` needs the ADMIN role.
Errors are returned as `{"error": "message"}`.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/register` | `{username, fullName, password}` |
| POST | `/api/auth/login` | `{username, password}` |
| POST | `/api/auth/logout` | end the session |
| GET | `/api/auth/me` | current user |
| POST | `/api/auth/password` | `{currentPassword, newPassword}` |
| POST | `/api/scan/url` | `{url}` → scan result |
| POST | `/api/scan/email` | `{sender, replyTo, subject, body}` → scan result |
| POST | `/api/scan/qr` | multipart `file` (image) → scan result |
| GET | `/api/scans?type=&level=` | your scan history |
| GET | `/api/scans/{id}` | full report |
| GET | `/api/scans/{id}/download` | report as a .txt file |
| DELETE | `/api/scans/{id}` | delete a scan |
| GET | `/api/dashboard` | your statistics |
| GET | `/api/quiz/questions?count=10` | random quiz questions (without answers) |
| POST | `/api/quiz/submit` | `{answers: [{questionId, answer: PHISHING/LEGITIMATE}]}` |
| GET | `/api/quiz/attempts` | your quiz history |
| GET | `/api/admin/overview` | admin statistics |
| GET | `/api/admin/scans` | all users' scans |

---

## 7. Safety notes
* Links are analysed as text only; PhishShield never visits, downloads or runs them.
* The quiz uses example messages; phone numbers are masked.
* Passwords are stored only as BCrypt hashes. Each login gets a new session (prevents session fixation).
* All user input is HTML-escaped before it is displayed (prevents XSS from pasted emails).

## 8. Credits
Chart.js (MIT licence), IBM Plex fonts (SIL Open Font Licence), ZXing (Apache 2.0) – licence
files are in `static/vendor` and `static/fonts`.
