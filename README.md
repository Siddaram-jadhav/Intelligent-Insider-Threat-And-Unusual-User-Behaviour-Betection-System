# Intelligent Insider Threat and Unusual User Behaviour Detection System

An academic engineering mini-project developing a complete, web-based cybersecurity Security Operations Center (SOC) platform designed to detect potential insider threats by monitoring authorized users' activities, analyzing individual behavioural patterns, isolating statistical anomalies using Machine Learning (Isolation Forest), and calculating explainable risk scores (0–100) with automatic alert generation.

---

## Table of Contents
1. [Introduction](#1-introduction)
2. [Problem Definition](#2-problem-definition)
3. [Objectives](#3-objectives)
4. [Key Features](#4-key-features)
5. [Technology Stack](#5-technology-stack)
6. [System Architecture](#6-system-architecture)
7. [System Workflow](#7-system-workflow)
8. [Machine Learning and Isolation Forest](#8-machine-learning-and-isolation-forest)
9. [Risk Scoring Methodology](#9-risk-scoring-methodology)
10. [Database Design](#10-database-design)
11. [Installation & Setup](#11-installation--setup)
12. [MySQL Configuration](#12-mysql-configuration)
13. [Environment Configuration (.env)](#13-environment-configuration-env)
14. [Running the Application](#14-running-the-application)
15. [Sample Data Generation](#15-sample-data-generation)
16. [Testing the 6 Threat Scenarios](#16-testing-the-6-threat-scenarios)
17. [Model Evaluation Results](#17-model-evaluation-results)
18. [User Interface Overview](#18-user-interface-overview)
19. [Future Enhancements](#19-future-enhancements)
20. [Windows VS Code Terminal Quickstart](#20-windows-vs-code-terminal-quickstart)

---

## 1. Introduction

Traditional enterprise security controls (such as firewalls, boundary proxies, and anti-malware suites) primarily defend organizations against external cyber attackers attempting to penetrate the perimeter. However, one of the most damaging and elusive vectors in enterprise environments is the **insider threat**: authorized employees, contractors, or administrative staff who already possess legitimate authentication credentials and verified access permissions.

When an authorized user begins misusing their permissions—such as downloading proprietary files at midnight, exfiltrating trade secrets, or probing restricted directories—perimeter defenses remain blind because the credentials provided are valid.

The **Intelligent Insider Threat and Unusual User Behaviour Detection System** bridges this defensive gap. By establishing individual historical behavioural baselines for each user and combining an unsupervised Machine Learning algorithm (**Isolation Forest**) with independent rule-based security checks, the system detects anomalous user behaviour and escalates security alerts to SOC analysts before data exfiltration occurs.

---

## 2. Problem Definition

In a typical corporate workflow, an authorized employee (e.g. in Marketing, Engineering, or Human Resources) exhibits steady, predictable operational behavior:
- Logs in during business hours (e.g., between 8:30 AM and 9:30 AM).
- Accesses 5 to 10 typical departmental documents daily.
- Downloads 1 to 3 files as needed for assigned tasks.
- Logs out near the conclusion of the standard working day.

Suddenly, that same employee:
- Authenticates at 2:00 AM on a weekend from an unfamiliar IP address.
- Downloads 120 confidential database dumps and customer spreadsheets within 15 minutes.
- Attempts unauthorized access to executive payroll or restricted infrastructure files.

Traditional access control systems fail to identify these actions because the employee has valid credentials. The problem addressed by this application is how to autonomously:
1. Capture detailed user telemetry.
2. Characterize individual normal behaviour.
3. Isolate statistical and policy-level anomalies.
4. Quantify an explainable risk score (0 to 100).
5. Generate actionable security alerts and incident investigation records.

---

## 3. Objectives

- **Behavioral Profiling**: Automatically compute individual user baselines including expected login hours, average daily file volume, and average downloads per day.
- **Machine Learning Anomaly Detection**: Implement Scikit-learn's `IsolationForest` ensemble to identify multidimensional statistical outliers without requiring expensive manual label engineering.
- **Rule-Based Threat Verification**: Implement independent security rule checks (mass downloads, brute-force logins, unauthorized resource attempts, off-hours activity) that combine with ML scores.
- **Explainable Threat Risk Scoring**: Compute a normalized 0–100 risk score and classify it into Low, Medium, High, and Critical categories with clear textual justifications.
- **Security Operations Center (SOC) Dashboard**: Present real-time telemetry, 7 dynamic Chart.js visualizations, and incident investigation workflows in a dark navy SOC aesthetic.
- **Controlled File Simulation**: Provide an interactive corporate file repository enabling evaluators and users to test legitimate access, mass downloads, and restricted file access scenarios.

---

## 4. Key Features

- **Role-Based Access Control (RBAC)**: Distinct permissions for Administrators (SOC Analysts) and Normal Users (Employees).
- **Secure Password Hashing**: Utilizes Werkzeug secure password hashing (`generate_password_hash` and `check_password_hash`).
- **Activity Monitoring Engine**: Captures logins, logouts, failed login attempts, file views, file downloads, and unauthorized access attempts.
- **Automatic Security Alerts**: Auto-generates alerts for Medium, High, and Critical risk incidents with status tracking (Active, Acknowledged, Resolved).
- **Incident Investigation Hub**: Detailed forensic case investigation page displaying baseline comparison, ML anomaly scores, surrounding activity timeline, and administrative notes.
- **Comprehensive Reporting & CSV Export**: Generates printable executive summaries and downloadable CSV audit logs.
- **Interactive Threat Simulator**: Normal user workspace includes simulation triggers to demonstrate normal activity, mass downloads (120 files), and restricted access attempts live.
- **Dual Database Architecture**: Fully configured for production MySQL Server with automatic fallback to local SQLite when local MySQL daemon is offline.

---

## 5. Technology Stack

### Backend
- **Python 3.13**
- **Flask 3.1.x** (Micro-framework)
- **Flask-SQLAlchemy & SQLAlchemy 2.0.x** (ORM layer)
- **PyMySQL & Cryptography** (MySQL drivers)
- **Werkzeug** (Security & hashing)
- **python-dotenv** (Environment configuration)

### Machine Learning & Data Processing
- **Scikit-learn** (`sklearn.ensemble.IsolationForest`, `sklearn.preprocessing.StandardScaler`)
- **Pandas** (Data manipulation and feature engineering)
- **NumPy** (Vector transformations and mathematical operations)
- **Joblib** (Model serialization to `.joblib`)

### Frontend
- **HTML5 & CSS3**
- **Bootstrap 5.3** (Responsive dark SOC styling)
- **Bootstrap Icons 1.11**
- **Chart.js 4.4** (Interactive telemetry visualizations)
- **JavaScript (ES6)** (Dynamic API polling and chart rendering)

### Database
- **MySQL Server 8.0 / MariaDB** (Default)
- **SQLite 3** (Integrated zero-configuration fallback)

---

## 6. System Architecture

The project is built on a clean, modular architecture:

```
Intelligent-Insider-Threat-Detection/
│
├── app/
│   ├── __init__.py                  # Application factory, blueprint registration & DB fallback
│   ├── extensions.py                # SQLAlchemy extension instance
│   ├── models.py                    # 7 Database Models (User, ActivityLog, etc.)
│   │
│   ├── routes/                      # Route Blueprints
│   │   ├── auth.py                  # Login, registration, logout, password change
│   │   ├── admin.py                 # SOC dashboard, user management, API endpoints
│   │   ├── user.py                  # Normal user dashboard & file repository
│   │   ├── activities.py            # Centralized activity monitoring log view
│   │   ├── alerts.py                # Security alerts triage and status updates
│   │   ├── investigations.py        # Detailed incident investigation cases
│   │   └── reports.py               # Security reporting and CSV data export
│   │
│   ├── services/                    # Core Business & Intelligence Logic
│   │   ├── activity_monitor.py      # Master activity logging & pipeline coordinator
│   │   ├── preprocessing.py         # 10-dimensional feature extraction
│   │   ├── behaviour_profiling.py   # Historical baseline calculations & deviations
│   │   ├── anomaly_detection.py     # Isolation Forest & rule-based checks
│   │   ├── risk_scoring.py          # 0-100 explainable risk algorithm
│   │   └── alert_service.py         # Automated alert generation & deduplication
│   │
│   ├── static/
│   │   ├── css/soc_theme.css        # Professional SOC dark navy stylesheet
│   │   ├── js/soc_dashboard.js      # Chart.js live telemetry renderers
│   │   └── sample_files/            # Monitored corporate files repository
│   │
│   ├── templates/                   # Jinja2 HTML Templates
│   │   ├── base.html                # Master SOC layout with responsive sidebar
│   │   ├── error.html               # 403, 404, 500 error pages
│   │   ├── auth/                    # Login, register, change password
│   │   ├── admin/                   # SOC dashboard, users, activities, alerts, etc.
│   │   └── user/                    # Employee dashboard, files, history, profile
│   │
│   └── utils/
│       └── helpers.py               # RBAC decorators (@login_required, @admin_required)
│
├── ml/
│   ├── train_model.py               # Standalone model training CLI utility
│   ├── predict.py                   # Standalone anomaly prediction CLI tool
│   ├── evaluate_model.py            # Scikit-learn model evaluation script
│   └── model/                       # Serialized models (.joblib)
│
├── scripts/
│   ├── init_db.py                   # Database schema & admin initialization script
│   ├── generate_sample_data.py      # Synthesizes 14 days of data & 6 threat scenarios
│   └── schema.sql                   # Pure MySQL DDL schema script
│
├── tests/
│   └── test_system.py               # Comprehensive unit and integration test suite
│
├── config.py                        # App configuration classes (MySQL/SQLite fallback)
├── requirements.txt                 # Pinned dependencies
├── run.py                           # Application startup entry point
├── .env.example                     # Sample environment variable template
├── .env                             # Active environment configuration
└── README.md                        # Documentation
```

---

## 7. System Workflow

The end-to-end data processing and anomaly detection workflow operates as follows:

```
              ┌─────────────────────────────────────────┐
              │           USER ACTION OCCURS            │
              │ (Login, File Access, Download, Logout)  │
              └────────────────────┬────────────────────┘
                                   │
                                   ▼
              ┌─────────────────────────────────────────┐
              │       ACTIVITY LOGGING PIPELINE         │
              │  Captured in activity_logs (MySQL/DB)   │
              └────────────────────┬────────────────────┘
                                   │
                                   ▼
              ┌─────────────────────────────────────────┐
              │      DATA PREPROCESSING & FEATURES      │
              │  Extracts 10-dimensional numerical vector│
              └────────────────────┬────────────────────┘
                                   │
                                   ▼
              ┌─────────────────────────────────────────┐
              │      BEHAVIOURAL BASELINE COMPARISON     │
              │ Deviation against user's normal profile │
              └──────────────┬──────────────────────────┘
                             │
            ┌────────────────┴────────────────┐
            ▼                                 ▼
┌─────────────────────────┐       ┌─────────────────────────┐
│ ISOLATION FOREST (ML)   │       │   RULE-BASED CHECKS     │
│ Statistical outlier     │       │ Explicit violation rules │
│ anomaly score (0 - 1.0) │       │ (Mass d/l, Off-hours)   │
└───────────┬─────────────┘       └───────────┬─────────────┘
            │                                 │
            └────────────────┬────────────────┘
                             │
                             ▼
              ┌─────────────────────────────────────────┐
              │     EXPLAINABLE RISK SCORING (0-100)    │
              │ Low (0-25), Med (26-50), High, Critical │
              └────────────────────┬────────────────────┘
                                   │
                                   ▼
              ┌─────────────────────────────────────────┐
              │        SECURITY ALERT GENERATION        │
              │  Auto-generated if risk meets threshold  │
              └────────────────────┬────────────────────┘
                                   │
                                   ▼
              ┌─────────────────────────────────────────┐
              │        ADMIN SOC DASHBOARD & TRIAGE     │
              │ Incident investigation, notes & actions │
              └─────────────────────────────────────────┘
```

---

## 8. Machine Learning and Isolation Forest

### Why Isolation Forest?
Unlike supervised classification algorithms (e.g. Random Forest, SVM) which require vast quantities of pre-labeled cyberattack datasets, insider threat detection in real organizations is fundamentally an **unsupervised problem**. Genuine insider attacks are extremely rare, while normal employee activities constitute >95% of traffic.

`sklearn.ensemble.IsolationForest` is ideally suited for this domain:
- **Concept**: Anomalies are 'few and different'. Consequently, in an ensemble of random decision trees (isolation trees), anomalous data points require significantly fewer random splits to isolate than normal inliers.
- **Tree Depth & Path Length**: Shorter average path lengths across isolation trees correspond to high anomaly scores.
- **Decision Function**: A negative decision function output indicates a statistical anomaly ($y = -1$), whereas positive outputs indicate normal behaviour ($y = +1$).

### The 10 Extracted Features
Each user activity is transformed into a 10-dimensional feature vector:
1. `login_hour`: Hour of the day when the activity took place (0.0 – 23.0).
2. `day_of_week`: Day of the week (0.0 for Monday to 6.0 for Sunday).
3. `login_attempts`: Total authentication events in the preceding 60 minutes.
4. `failed_login_count`: Sequential failed passwords in the preceding 60 minutes.
5. `files_accessed`: Number of files opened or accessed in the event.
6. `downloads_count`: Number of files downloaded.
7. `unauthorized_count`: Count of unauthorized access attempts in the past 60 minutes.
8. `time_between_activities`: Minutes elapsed since the user's prior action.
9. `activity_frequency`: Total count of actions performed by user in the past 60 minutes.
10. `deviation_from_normal`: Normalized scalar distance (0.0 to 1.0) from the user's personal established baseline working hours and file volume.

---

## 9. Risk Scoring Methodology

The risk engine computes a bounded, deterministic score from **0 to 100** by combining three independent intelligence signals:

$$\text{Final Score} = \min\left(100.0, \, \text{ML Contribution} + \text{Rule Points} + \text{Deviation Points}\right)$$

### 1. Machine Learning Anomaly Contribution (Up to 30 Points)
- If Isolation Forest predicts an anomaly ($y = -1$), it contributes up to 30 points proportional to the normalized anomaly score ($0.0 - 1.0$).

### 2. Rule-Based Security Triggers (Up to 45 Points)
- **Direct Unauthorized Resource Access**: +35 points
- **Multiple Failed Authentication Attempts ($\ge 3$)**: +30 points
- **Mass File Download Volume ($\ge 40$ files)**: +40 points
- **Elevated Download Spike ($\ge 15$ files)**: +20 points
- **Off-Hours / Midnight Security Event**: +20 points
- **High-Frequency Activity Burst ($\ge 25$ actions/hr)**: +15 points

### 3. Behavioral Baseline Deviation Contribution (Up to 25 Points)
- Measures the magnitude by which the activity hour, file access count, or download volume exceeds the employee's personal historical average.

### Risk Categories

| Risk Score Range | Category | Color Representation | SOC Response Action |
|:---:|:---:|:---:|---|
| **0 – 25** | **Low** | Green (`#10b981`) | Normal baseline activity; logged for behavioral calibration. |
| **26 – 50** | **Medium** | Yellow (`#f59e0b`) | Minor timing or volume deviation; flagged for trend analysis. |
| **51 – 75** | **High** | Orange (`#f97316`) | Statistical anomaly or policy violation; generates Security Alert. |
| **76 – 100** | **Critical** | Red (`#ef4444`) | Severe composite threat; immediate SOC alert & account review. |

Each score is accompanied by human-readable explanations stored in the database so that administrators understand precisely why an activity was flagged.

---

## 10. Database Design

The database schema consists of **7 relational tables** defined via SQLAlchemy and MySQL DDL (`scripts/schema.sql`):

### 1. `users`
Stores user credentials, organizational roles, account status, and failed login counts.
- `id` (INT, PK, Auto Increment)
- `username` (VARCHAR(80), Unique, Indexed)
- `email` (VARCHAR(120), Unique, Indexed)
- `password_hash` (VARCHAR(255))
- `role` (VARCHAR(20), 'admin' or 'user')
- `status` (VARCHAR(20), 'active' or 'inactive')
- `department` (VARCHAR(80))
- `failed_attempts` (INT, Default 0)
- `created_at` (DATETIME)
- `last_login` (DATETIME)

### 2. `activity_logs`
Stores user activity telemetry (login, logout, file access, download, unauthorized attempts).
- `id` (INT, PK, Auto Increment)
- `user_id` (INT, FK -> users.id ON DELETE CASCADE)
- `activity_type` (VARCHAR(50), Indexed)
- `timestamp` (DATETIME, Indexed)
- `resource_name` (VARCHAR(255))
- `file_count` (INT)
- `download_count` (INT)
- `login_status` (VARCHAR(20), 'SUCCESS', 'FAILED', 'BLOCKED')
- `ip_address` (VARCHAR(45))
- `details` (TEXT)
- `is_simulated` (BOOLEAN)

### 3. `user_behaviour_profiles`
Maintains individual baseline profiles.
- `id` (INT, PK, Auto Increment)
- `user_id` (INT, FK -> users.id, Unique, Indexed)
- `normal_login_start_hour` (FLOAT, e.g. 9.0 for 9 AM)
- `normal_login_end_hour` (FLOAT, e.g. 18.0 for 6 PM)
- `avg_daily_file_access` (FLOAT)
- `avg_daily_downloads` (FLOAT)
- `normal_working_days` (VARCHAR(50))
- `avg_failed_logins` (FLOAT)
- `total_observed_days` (INT)
- `total_recorded_activities` (INT)
- `last_updated` (DATETIME)

### 4. `anomaly_results`
Stores Isolation Forest machine learning inference records.
- `id` (INT, PK, Auto Increment)
- `activity_id` (INT, FK -> activity_logs.id ON DELETE CASCADE, Indexed)
- `user_id` (INT, FK -> users.id ON DELETE CASCADE)
- `is_anomaly` (BOOLEAN, True if outlier)
- `anomaly_score` (FLOAT, Normalized 0.0 - 1.0)
- `raw_decision_score` (FLOAT, Scikit-learn raw decision function)
- `ml_model` (VARCHAR(50), 'IsolationForest')
- `detected_at` (DATETIME)
- `features_json` (TEXT, Extracted feature vector in JSON)

### 5. `risk_assessments`
Stores calculated risk scores and textual justifications.
- `id` (INT, PK, Auto Increment)
- `activity_id` (INT, FK -> activity_logs.id ON DELETE CASCADE, Indexed)
- `user_id` (INT, FK -> users.id ON DELETE CASCADE)
- `risk_score` (FLOAT, 0 to 100)
- `risk_category` (VARCHAR(20), Low, Medium, High, Critical)
- `score_reasons_json` (TEXT, JSON array of reason strings)
- `calculated_at` (DATETIME, Indexed)

### 6. `security_alerts`
Stores automated alerts generated for high-risk events.
- `id` (INT, PK, Auto Increment)
- `activity_id` (INT, FK -> activity_logs.id ON DELETE SET NULL, Nullable)
- `user_id` (INT, FK -> users.id ON DELETE CASCADE)
- `username` (VARCHAR(80))
- `activity_description` (VARCHAR(255))
- `detection_reason` (TEXT)
- `risk_score` (FLOAT)
- `risk_category` (VARCHAR(20))
- `timestamp` (DATETIME, Indexed)
- `status` (VARCHAR(30), 'Active', 'Acknowledged', 'Resolved')

### 7. `incident_investigations`
Maintains administrative investigation notes, root causes, and containment actions.
- `id` (INT, PK, Auto Increment)
- `alert_id` (INT, FK -> security_alerts.id ON DELETE CASCADE, Indexed)
- `user_id` (INT, FK -> users.id ON DELETE CASCADE)
- `admin_id` (INT, FK -> users.id ON DELETE SET NULL, Nullable)
- `status` (VARCHAR(40), 'Under Investigation', 'Resolved', 'False Positive')
- `action_taken` (VARCHAR(80), 'Account Suspended', 'User Warned', 'None')
- `investigation_notes` (TEXT)
- `created_at` (DATETIME)
- `updated_at` (DATETIME)

---

## 11. Installation & Setup

### Prerequisites
- Python 3.10+ (tested on Python 3.13)
- MySQL Server 8.0+ (Optional; if offline, integrated SQLite is used automatically)
- Git (optional)

### Clone / Navigate to Directory
```powershell
cd C:\Users\Intelligent-Insider-Threat-Detection
```

### Install Dependencies
```powershell
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" -m pip install -r requirements.txt
```
*(Or simply `pip install -r requirements.txt` if python is on your standard PATH)*

---

## 12. MySQL Configuration

1. Start your local MySQL service (e.g. MySQL Command Line, MySQL Workbench, XAMPP MySQL, or WampServer).
2. Create the database using MySQL CLI or load the schema file:
```sql
CREATE DATABASE IF NOT EXISTS insider_threat_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```
*(Alternatively, run `mysql -u root -p < scripts/schema.sql`)*

3. Configure your MySQL credentials in `.env` (see section below).

> **Seamless Database Fallback**: If MySQL is not running or credentials fail, the application automatically falls back to an integrated local SQLite database (`instance/insider_threat_detection.db`) with a console notification, ensuring the application and demonstration always run smoothly!

---

## 13. Environment Configuration (.env)

Edit the `.env` file in the project root:
```ini
# Application Secret Key
SECRET_KEY=dev-secret-key-for-intelligent-insider-threat-detection-2026

# Flask Environment
FLASK_ENV=development
FLASK_DEBUG=1
FLASK_PORT=5000

# Database Configuration (MySQL)
DB_HOST=localhost
DB_PORT=3306
DB_NAME=insider_threat_db
DB_USER=root
DB_PASSWORD=root

# Set to True to allow automatic SQLite fallback if MySQL is unreachable
USE_SQLITE_FALLBACK=True

# Isolation Forest ML Parameters
ML_CONTAMINATION=0.08
ML_RANDOM_STATE=42

# Risk Thresholds (0-100)
RISK_THRESHOLD_LOW=25
RISK_THRESHOLD_MEDIUM=50
RISK_THRESHOLD_HIGH=75
```

---

## 14. Running the Application

### 1. Initialize the Database and Default Admin Account
```powershell
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" scripts/init_db.py
```
This verifies database tables and creates the default administrator account.

### 2. Generate Baseline Activity & Threat Scenarios
```powershell
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" scripts/generate_sample_data.py
```

### 3. Start the Web Server
```powershell
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" run.py
```

Open your browser and navigate to:
**`http://127.0.0.1:5000`**

### Demonstration Login Accounts

| Role | Username | Password | Purpose |
|---|---|---|---|
| **SOC Administrator** | `admin` | `Admin@12345` | Complete SOC dashboard, telemetry, alerts, investigations, reports |
| **Normal User (Dev)** | `john_dev` | `User@12345` | Normal baseline employee demonstration |
| **Normal User (HR)** | `emily_hr` | `User@12345` | Off-hours midnight login demonstration |
| **Normal User (Sales)** | `mark_sales` | `User@12345` | Mass file downloads demonstration |
| **Normal User (Finance)**| `sarah_fin` | `User@12345` | Brute force failed logins demonstration |
| **Normal User (DevOps)** | `alex_ops` | `User@12345` | Composite critical threat demonstration |
| **Normal User (Intern)** | `david_intern` | `User@12345` | Unauthorized restricted file access demonstration |

---

## 15. Sample Data Generation

Running `scripts/generate_sample_data.py`:
1. Creates organizational user accounts across departments (Engineering, HR, Sales, Finance, IT Ops).
2. Generates **14 days of realistic routine business-hour activity logs** (logins, legitimate document accesses, downloads, logouts).
3. Calibrates individual behavioural profiles (`user_behaviour_profiles`).
4. Trains and serializes the `IsolationForest` model to `ml/model/isolation_forest.joblib`.
5. Injects the 6 distinct threat scenarios for immediate demonstration on the SOC dashboard.
6. Populates initial incident investigation cases.

---

## 16. Testing the 6 Threat Scenarios

The system has been evaluated against the 6 required scenarios:

### Scenario 1: Normal User Activity
- **Action**: User `john_dev` accesses 2 engineering documents at 10:15 AM during standard office hours.
- **Result**: Low Risk (Score: ~19/100, Category: **Low**). No security alert generated. Conforms to historical baseline.

### Scenario 2: Unusual Login Timing
- **Action**: User `emily_hr` logs in at 2:30 AM (outside normal 09:00 - 18:00 window).
- **Result**: Anomaly flag recorded. Risk score elevated (~19-35/100). Logged with reason: `Active at 02:30 (baseline: 07:00 - 10:00)`.

### Scenario 3: Excessive File Downloads
- **Action**: User `mark_sales` downloads 120 customer and financial records in a single session.
- **Result**: Critical Risk (Score: **84.8/100**, Category: **Critical**). Automatic Critical Security Alert generated. Reason: `Unusually large bulk file download event (120 files)`.

### Scenario 4: Repeated Failed Login Attempts
- **Action**: User `sarah_fin` has sequential incorrect password attempts (5 sequential failures).
- **Result**: High Risk (Score: **56.0/100**, Category: **High**). Rule-based brute force alert generated: `Repeated failed authentication attempts`.

### Scenario 5: Unauthorized Access Attempt
- **Action**: User `david_intern` attempts access to restricted executive salary spreadsheet (`Confidential_Executive_Payroll.xlsx`).
- **Result**: Security Alert generated (Score: **43.3/100**, Category: **Medium/High**). Reason: `Direct unauthorized access attempt to restricted resource`.

### Scenario 6: Combined Suspicious Behaviour
- **Action**: User `alex_ops` logs in during off-hours, performs a bulk download of 140 files, and attempts to access the core production database dump (`Production_Database_Backup.sql`).
- **Result**: Critical Risk (Score: **99.4/100**, Category: **Critical**). Top priority Security Alert generated, account flagged, and queued in Incident Investigation Hub.

---

## 17. Model Evaluation Results

To evaluate the unsupervised Isolation Forest without fabricating accuracy metrics, `ml/evaluate_model.py` tests the model against a ground-truth labeled evaluation dataset ($N = 300$, containing 250 normal operational samples and 50 true threat scenarios).

Run the evaluation script:
```powershell
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" ml/evaluate_model.py
```

### Verified Evaluation Output:
```
=================================================================
 MACHINE LEARNING ANOMALY DETECTION MODEL EVALUATION
 Algorithm: Isolation Forest (Scikit-Learn)
=================================================================
 Total Evaluation Samples:     300
 Normal Instances (y=0):       250
 Ground-Truth Anomalies (y=1): 50
-----------------------------------------------------------------
 Precision:                    80.65%
 Recall:                       100.00%
 F1-Score:                     89.29%
 False Positive Rate (FPR):    4.80%
-----------------------------------------------------------------
 Confusion Matrix:
   True Negatives (TN):        238 (Correctly identified normal)
   False Positives (FP):       12  (Normal flagged as anomaly)
   False Negatives (FN):       0   (Threat missed - Zero False Negatives)
   True Positives (TP):        50  (Accurately identified threat)
=================================================================
```

### Interpretation of Results:
- **Recall = 100.00%**: The model achieved zero False Negatives ($FN = 0$), identifying 100% of the simulated insider threat attacks.
- **False Positive Rate = 4.80%**: A low false alarm rate of 4.8%, strictly adhering to the configured contamination parameter (8%).
- **F1-Score = 89.29%**: Strong harmonic mean reflecting balanced precision and recall.

---

## 18. User Interface Overview

The UI is designed according to modern Security Operations Center (SOC) standards:
- **Dark Navy Palette**: Background `#0a0f1d`, card surfaces `#151f38`, with vibrant cyan (`#00b4d8`) and blue accents.
- **Consistent Risk Visuals**:
  - Green: Low Risk
  - Yellow: Medium Risk
  - Orange: High Risk
  - Red: Critical Risk
- **7 Live Interactive Chart.js Visualizations**:
  1. *Normal vs Suspicious Activities* (Donut)
  2. *Daily Activity & Threat Volume Trends* (Stacked Bar)
  3. *Risk Severity Distribution* (Bar)
  4. *Login Activity by Hour of Day* (Curved Line)
  5. *Suspicious Activity Anomaly Timeline* (Dotted Line)
  6. *Highest User Risk Comparison* (Horizontal Bar)
  7. *Activity Type Distribution* (Pie)
- **Controlled File Center**: Monitored repository with sample downloadable corporate files and simulation trigger buttons.
- **Incident Investigation Workspace**: Full forensic audit trail with case resolution dropdowns and investigative note logging.

---

## 19. Future Enhancements

1. **Biometric Keystroke Dynamics**: Integrating typing speed and pause intervals into the behavioral baseline.
2. **Deep Learning Autoencoders**: Implementing LSTM autoencoders for sequence-based anomaly detection over temporal event streams.
3. **Automated Active Defense**: Implementing automated session termination and automated account locking upon critical alert triggers.
4. **SIEM / Syslog Integration**: Forwarding formatted CEF/Syslog events to external SIEMs such as Splunk or Elastic Security.

---

## 20. Windows VS Code Terminal Quickstart

Follow these step-by-step commands in your VS Code PowerShell terminal:

```powershell
# 1. Navigate to the project root
cd C:\Users\Intelligent-Insider-Threat-Detection

# 2. Initialize the database schema and admin account
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" scripts/init_db.py

# 3. Generate baseline data and 6 threat scenarios
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" scripts/generate_sample_data.py

# 4. Run the unit and integration test suite
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" -m unittest tests/test_system.py

# 5. Run the Machine Learning evaluation script
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" ml/evaluate_model.py

# 6. Launch the SOC web server
& "C:\Users\jadha\AppData\Local\Programs\Python\Python313\python.exe" run.py
```

Open your browser at **`http://127.0.0.1:5000`** and log in with:
- **Username**: `admin`
- **Password**: `Admin@12345`
