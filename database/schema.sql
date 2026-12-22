CREATE DATABASE IF NOT EXISTS lookalike;
USE lookalike;

CREATE TABLE IF NOT EXISTS target_domains (
    target_id INT AUTO_INCREMENT PRIMARY KEY,
    domain_name VARCHAR(253) NOT NULL UNIQUE,
    organization_name VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS candidate_domains (
    candidate_id INT AUTO_INCREMENT PRIMARY KEY,
    target_id INT NOT NULL,
    candidate_domain VARCHAR(253) NOT NULL UNIQUE,
    detection_method VARCHAR(50),
    risk_score INT DEFAULT 0,
    status VARCHAR(30) DEFAULT 'Pending',
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (target_id)
    REFERENCES target_domains(target_id)
);

CREATE TABLE IF NOT EXISTS dns (
    dns_id INT AUTO_INCREMENT PRIMARY KEY,
    candidate_id INT NOT NULL,
    record_type VARCHAR(10) NOT NULL,
    record_value TEXT NOT NULL,
    ttl INT,
    checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (candidate_id)
    REFERENCES candidate_domains(candidate_id)
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id INT AUTO_INCREMENT PRIMARY KEY,
    candidate_id INT NULL,
    url TEXT,
    alert_type VARCHAR(50) NOT NULL,
    message TEXT NOT NULL,
    severity VARCHAR(20) DEFAULT 'Medium',
    is_read BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (candidate_id)
    REFERENCES candidate_domains(candidate_id)
);

CREATE TABLE IF NOT EXISTS url_scans (
    scan_id INT AUTO_INCREMENT PRIMARY KEY,
    url TEXT, hostname VARCHAR(253), risk_score INT DEFAULT 0, risk_level VARCHAR(10),
    indicators TEXT, source VARCHAR(20) DEFAULT 'web',
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS reports (
    report_id INT AUTO_INCREMENT PRIMARY KEY,
    url TEXT NOT NULL, impersonated_domain VARCHAR(253) NOT NULL, reason TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(30) NOT NULL UNIQUE,
    password_hash VARCHAR(200) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash CHAR(64) PRIMARY KEY,
    user_id INT NOT NULL,
    expires_at DATETIME NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);
