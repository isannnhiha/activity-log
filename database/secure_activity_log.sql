-- ============================================================================
-- SECURE ACTIVITY LOG
-- Integrity Monitoring Through Cryptographic Hash Chaining
-- Database Schema (MySQL 8+ / MariaDB 10.4+, InnoDB, utf8mb4)
-- Importable directly via phpMyAdmin or mysql CLI.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `secure_activity_log`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `secure_activity_log`;

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
SET time_zone = "+07:00";

-- ----------------------------------------------------------------------------
-- 1. users
-- Stores application accounts with role-based access control and soft deletion
-- so historical activity_logs.user_id references remain immutable.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `username` VARCHAR(50) NOT NULL,
  `email` VARCHAR(120) NOT NULL,
  `full_name` VARCHAR(100) NOT NULL,
  `password_hash` VARCHAR(255) NOT NULL,
  `role` ENUM('admin', 'user') NOT NULL DEFAULT 'user',
  `status` ENUM('active', 'inactive', 'deleted') NOT NULL DEFAULT 'active',
  `last_login_at` DATETIME NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_username` (`username`),
  UNIQUE KEY `uq_users_email` (`email`),
  KEY `idx_users_role_status` (`role`, `status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. hash_chain_state
-- Single-row InnoDB concurrency lock anchor used with SELECT ... FOR UPDATE
-- inside transactions to serialize hash chain appends and prevent forks.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `hash_chain_state` (
  `id` TINYINT UNSIGNED NOT NULL,
  `last_log_id` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `last_chain_seq` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `last_hash` CHAR(64) NOT NULL,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `hash_chain_state` (`id`, `last_log_id`, `last_chain_seq`, `last_hash`, `updated_at`)
VALUES (1, 0, 0, '0000000000000000000000000000000000000000000000000000000000000000', NOW())
ON DUPLICATE KEY UPDATE `id` = `id`;

-- ----------------------------------------------------------------------------
-- 3. activity_logs
-- Immutable append-only cryptographic audit log table.
-- Never UPDATE or DELETE rows in normal application operation.
-- Unique constraints on chain_seq, previous_hash, and current_hash prevent
-- sequence duplication or hash chain branching.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `activity_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `chain_seq` BIGINT UNSIGNED NOT NULL,
  `user_id` INT UNSIGNED NULL DEFAULT NULL,
  `activity_type` VARCHAR(50) NOT NULL,
  `description` TEXT NOT NULL,
  `ip_address` VARCHAR(45) NOT NULL,
  `user_agent` VARCHAR(512) NOT NULL,
  `created_at` DATETIME NOT NULL,
  `previous_hash` CHAR(64) NOT NULL,
  `current_hash` CHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_activity_chain_seq` (`chain_seq`),
  UNIQUE KEY `uq_activity_prev_hash` (`previous_hash`),
  UNIQUE KEY `uq_activity_curr_hash` (`current_hash`),
  KEY `idx_activity_user_id` (`user_id`),
  KEY `idx_activity_type` (`activity_type`),
  KEY `idx_activity_created_at` (`created_at`),
  CONSTRAINT `fk_activity_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. integrity_checkpoints
-- Signed HMAC-SHA-256 chain anchors using external CHECKPOINT_HMAC_SECRET.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `integrity_checkpoints` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `last_log_id` BIGINT UNSIGNED NOT NULL,
  `last_chain_seq` BIGINT UNSIGNED NOT NULL,
  `last_chain_hash` CHAR(64) NOT NULL,
  `total_logs` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `hmac_signature` CHAR(64) NOT NULL,
  `created_by` INT UNSIGNED NULL DEFAULT NULL,
  `notes` VARCHAR(255) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_checkpoint_log_id` (`last_log_id`),
  KEY `idx_checkpoint_created_at` (`created_at`),
  CONSTRAINT `fk_checkpoint_created_by` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. verification_reports
-- Stores actual results of IntegrityChecker runs for audit trails & exports.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `verification_reports` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `checked_by` INT UNSIGNED NULL DEFAULT NULL,
  `total_logs_checked` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `valid_logs` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `invalid_logs` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `broken_chains` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `checkpoint_status` ENUM('VALID', 'MISMATCH', 'NO_CHECKPOINT', 'ERROR') NOT NULL DEFAULT 'NO_CHECKPOINT',
  `overall_status` ENUM('VALID', 'TAMPERED', 'CHAIN_BROKEN', 'CHECKPOINT_MISMATCH', 'UNKNOWN') NOT NULL DEFAULT 'UNKNOWN',
  `first_tampered_log_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `findings_json` LONGTEXT NULL,
  `summary` TEXT NOT NULL,
  `duration_ms` INT UNSIGNED NOT NULL DEFAULT 0,
  `checked_at` DATETIME NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_report_status` (`overall_status`),
  KEY `idx_report_checked_at` (`checked_at`),
  CONSTRAINT `fk_report_checked_by` FOREIGN KEY (`checked_by`) REFERENCES `users` (`id`) ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. security_alerts
-- Records integrity tampering, broken chains, checkpoint mismatches, and
-- unauthorized access / brute-force events.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `security_alerts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `alert_type` VARCHAR(60) NOT NULL,
  `description` TEXT NOT NULL,
  `related_log_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `severity` ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  `status` ENUM('OPEN', 'REVIEWED') NOT NULL DEFAULT 'OPEN',
  `reviewed_by` INT UNSIGNED NULL DEFAULT NULL,
  `reviewed_at` DATETIME NULL DEFAULT NULL,
  `review_notes` VARCHAR(500) NULL DEFAULT NULL,
  `created_at` DATETIME NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_alert_severity_status` (`severity`, `status`),
  KEY `idx_alert_created_at` (`created_at`),
  KEY `idx_alert_related_log` (`related_log_id`),
  CONSTRAINT `fk_alert_reviewed_by` FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`id`) ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. login_attempts
-- Tracks authentication attempts for login rate limiting.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `login_attempts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `identifier` VARCHAR(120) NOT NULL,
  `ip_address` VARCHAR(45) NOT NULL,
  `attempted_at` DATETIME NOT NULL,
  `was_successful` TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `idx_attempts_identifier_ip` (`identifier`, `ip_address`, `attempted_at`),
  KEY `idx_attempts_ip_time` (`ip_address`, `attempted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 8. app_settings
-- Runtime administrative settings (e.g., toggle public registration).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `app_settings` (
  `setting_key` VARCHAR(64) NOT NULL,
  `setting_value` VARCHAR(255) NOT NULL,
  `updated_by` INT UNSIGNED NULL DEFAULT NULL,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`setting_key`),
  CONSTRAINT `fk_setting_updated_by` FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`) ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `app_settings` (`setting_key`, `setting_value`)
VALUES ('allow_public_registration', '0')
ON DUPLICATE KEY UPDATE `setting_key` = `setting_key`;
