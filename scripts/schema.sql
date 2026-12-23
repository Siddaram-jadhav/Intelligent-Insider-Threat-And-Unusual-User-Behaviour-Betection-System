-- Intelligent Insider Threat and Unusual User Behaviour Detection System
-- MySQL Schema Initialization Script

CREATE DATABASE IF NOT EXISTS insider_threat_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE insider_threat_db;

-- 1. Users Table
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(80) NOT NULL UNIQUE,
    email VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    department VARCHAR(80) DEFAULT 'General',
    failed_attempts INT NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME NULL,
    INDEX idx_user_username (username),
    INDEX idx_user_role (role),
    INDEX idx_user_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 2. Activity Logs Table
CREATE TABLE IF NOT EXISTS activity_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    activity_type VARCHAR(50) NOT NULL,
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resource_name VARCHAR(255) NULL,
    file_count INT NOT NULL DEFAULT 0,
    download_count INT NOT NULL DEFAULT 0,
    login_status VARCHAR(20) NOT NULL DEFAULT 'SUCCESS',
    ip_address VARCHAR(45) NOT NULL DEFAULT '127.0.0.1',
    details TEXT NULL,
    is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_act_user (user_id),
    INDEX idx_act_type (activity_type),
    INDEX idx_act_timestamp (timestamp)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 3. User Behaviour Profiles Table
CREATE TABLE IF NOT EXISTS user_behaviour_profiles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    normal_login_start_hour FLOAT NOT NULL DEFAULT 9.0,
    normal_login_end_hour FLOAT NOT NULL DEFAULT 18.0,
    avg_daily_file_access FLOAT NOT NULL DEFAULT 6.0,
    avg_daily_downloads FLOAT NOT NULL DEFAULT 2.0,
    normal_working_days VARCHAR(50) NOT NULL DEFAULT 'Mon,Tue,Wed,Thu,Fri',
    avg_failed_logins FLOAT NOT NULL DEFAULT 0.2,
    total_observed_days INT NOT NULL DEFAULT 1,
    total_recorded_activities INT NOT NULL DEFAULT 0,
    last_updated DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_prof_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 4. Anomaly Results Table
CREATE TABLE IF NOT EXISTS anomaly_results (
    id INT AUTO_INCREMENT PRIMARY KEY,
    activity_id INT NOT NULL,
    user_id INT NOT NULL,
    is_anomaly BOOLEAN NOT NULL DEFAULT FALSE,
    anomaly_score FLOAT NOT NULL DEFAULT 0.0,
    raw_decision_score FLOAT NOT NULL DEFAULT 0.0,
    ml_model VARCHAR(50) NOT NULL DEFAULT 'IsolationForest',
    detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    features_json TEXT NULL,
    FOREIGN KEY (activity_id) REFERENCES activity_logs(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_anom_act (activity_id),
    INDEX idx_anom_user (user_id),
    INDEX idx_anom_flag (is_anomaly)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 5. Risk Assessments Table
CREATE TABLE IF NOT EXISTS risk_assessments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    activity_id INT NOT NULL,
    user_id INT NOT NULL,
    risk_score FLOAT NOT NULL DEFAULT 0.0,
    risk_category VARCHAR(20) NOT NULL DEFAULT 'Low',
    score_reasons_json TEXT NULL,
    calculated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (activity_id) REFERENCES activity_logs(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_risk_act (activity_id),
    INDEX idx_risk_user (user_id),
    INDEX idx_risk_cat (risk_category),
    INDEX idx_risk_score (risk_score)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 6. Security Alerts Table
CREATE TABLE IF NOT EXISTS security_alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    activity_id INT NULL,
    user_id INT NOT NULL,
    username VARCHAR(80) NOT NULL,
    activity_description VARCHAR(255) NOT NULL,
    detection_reason TEXT NOT NULL,
    risk_score FLOAT NOT NULL,
    risk_category VARCHAR(20) NOT NULL,
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status VARCHAR(30) NOT NULL DEFAULT 'Active',
    FOREIGN KEY (activity_id) REFERENCES activity_logs(id) ON DELETE SET NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_alert_user (user_id),
    INDEX idx_alert_status (status),
    INDEX idx_alert_cat (risk_category),
    INDEX idx_alert_time (timestamp)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 7. Incident Investigations Table
CREATE TABLE IF NOT EXISTS incident_investigations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alert_id INT NOT NULL,
    user_id INT NOT NULL,
    admin_id INT NULL,
    status VARCHAR(40) NOT NULL DEFAULT 'Under Investigation',
    action_taken VARCHAR(80) NOT NULL DEFAULT 'None',
    investigation_notes TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES security_alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (admin_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_inv_alert (alert_id),
    INDEX idx_inv_user (user_id),
    INDEX idx_inv_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
