-- setup.sql
START TRANSACTION;

-- Create database
CREATE DATABASE IF NOT EXISTS ScrapingToolDB
DEFAULT CHARACTER SET utf8mb4 
COLLATE utf8mb4_unicode_ci;

USE ScrapingToolDB;

-- UnitCoordinator Table
CREATE TABLE UnitCoordinator (
    CoordinatorID   INT PRIMARY KEY AUTO_INCREMENT,
    Name            VARCHAR(100),
    Email           VARCHAR(255),
    CONSTRAINT coordinator_email_chk CHECK (Email LIKE '%@gmail.com')
);

-- Unit Table
CREATE TABLE Unit (
    UnitOfferingID  INT PRIMARY KEY AUTO_INCREMENT,
    Semester        VARCHAR(3),
    UnitCode        VARCHAR(6),
    Year            INT,
    UnitName        VARCHAR(100),
    CoordinatorID   INT,
    FOREIGN KEY (CoordinatorID) REFERENCES UnitCoordinator(CoordinatorID),
    CONSTRAINT unit_info_chk UNIQUE (Semester, UnitCode, Year),
    CONSTRAINT unit_code_chk CHECK (UnitCode REGEXP '^[A-Z]{3}[0-9]{3}$'),
    CONSTRAINT unit_offering_year_chk CHECK (Year >= 25)
);

-- URL Table
CREATE TABLE URL (
    URLID           INT PRIMARY KEY AUTO_INCREMENT,
    URLLink         TEXT,
    CONSTRAINT url_chk UNIQUE KEY unique_urllink (URLLink(191)) 
);

-- Result Table
CREATE TABLE Result (
    ResultID        INT PRIMARY KEY AUTO_INCREMENT,
    Date            DATE,
    URLID           INT,
    ResultStatus    ENUM('Safe', 'Suspicious', 'Malicious','Unknown'),
    ResultScore     INT,
    ThreatCategory  VARCHAR(50),
    FOREIGN KEY (URLID) REFERENCES URL(URLID),
    CONSTRAINT result_score_chk CHECK (ResultScore > 0 AND ResultScore <= 97)
);

-- UnitURL Table
CREATE TABLE UnitURL (
    UnitUrlID       INT PRIMARY KEY AUTO_INCREMENT,
    UnitOfferingID  INT,
    URLID           INT,
    SourceType      VARCHAR(50),
    SourceName      VARCHAR(255),
    FOREIGN KEY (UnitOfferingID) REFERENCES Unit(UnitOfferingID),
    FOREIGN KEY (URLID) REFERENCES URL(URLID),
    CONSTRAINT url_instance_chk UNIQUE KEY (UnitOfferingID, URLID, SourceType(10), SourceName(100))
);


COMMIT;
