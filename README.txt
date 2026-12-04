CAMPUSSECURE - STUDENT PROJECT PORTAL
======================================

A responsive 2–3 page secure web application for the Web Application Security practical.
Built with PHP, MySQL, HTML, CSS and JavaScript for XAMPP.

DESIGN FEATURES
- Responsive dark glassmorphism design with an aesthetic campus background.
- Student/campus photos loaded from Unsplash (internet connection required for images).
- Cursor-following ambient light / spotlight.
- Hero image tilts and follows cursor movement.
- Responsive login/register tabs and mobile layouts.
- Reduced-motion preference is respected.

INSTALLATION
1. Install and open XAMPP.
2. Start Apache and MySQL.
3. Copy the secure_web_app folder into C:\xampp\htdocs\
4. Open http://localhost/phpmyadmin
5. Import database.sql (creates database secure_web_app and users table).
6. If MySQL root has a password, edit DB_PASS in config.php.
7. Open http://localhost/secure_web_app/index.php

TEST
1. Create an account, then log in.
2. View dashboard and profile.
3. Update the username.
4. Log out and try opening dashboard.php directly.
5. For a quick timeout test, temporarily change SESSION_TIMEOUT in security.php to 60 seconds.

SECURITY
- Passwords: password_hash() and password_verify().
- Sessions: regenerated on login; HttpOnly, SameSite=Strict; 15-minute inactivity timeout; logout destroys session.
- Headers: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy.
- SQL injection: PDO prepared statements with bound parameters.
- XSS: htmlspecialchars() output encoding through e().
- Command injection: no shell commands are executed; username input uses allowlist validation.
- CSRF: cryptographically random token on forms, verified with hash_equals().

IMPORTANT
- CSS is embedded inside the PHP pages. No separate CSS file is needed.
- External campus photos load from images.unsplash.com; internet access is required for them.
- CSP allows images only from the listed Unsplash image host. Do not add untrusted image/script sources.
- This is an academic localhost demo, not a production-ready identity platform. Production deployment needs HTTPS,
  secure secrets management, rate limiting, monitoring and further operational controls.
