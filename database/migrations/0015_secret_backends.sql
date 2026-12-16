CREATE TABLE IF NOT EXISTS `secret_backends` (
  `backend_id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `backend_type` enum('vault','bitwarden') NOT NULL,
  `url` varchar(255) DEFAULT NULL,
  `verify_tls` tinyint(1) NOT NULL DEFAULT 1,
  `ca_cert` text DEFAULT NULL,
  `vault_mount` varchar(255) DEFAULT NULL,
  `vault_namespace` varchar(255) DEFAULT NULL,
  `auth_method` varchar(20) DEFAULT NULL,
  `role_id` varchar(255) DEFAULT NULL,
  `encrypted_credential` text CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
  `last_test_at` datetime DEFAULT NULL,
  `last_test_result` varchar(255) DEFAULT NULL,
  `created_at` datetime DEFAULT current_timestamp(),
  PRIMARY KEY (`backend_id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE `secrets` MODIFY `encrypted_password` text CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL;

ALTER TABLE `secrets` ADD COLUMN IF NOT EXISTS `source` varchar(20) NOT NULL DEFAULT 'local' AFTER `secret_type`;

ALTER TABLE `secrets` ADD COLUMN IF NOT EXISTS `backend_id` int(11) DEFAULT NULL AFTER `source`;

ALTER TABLE `secrets` ADD COLUMN IF NOT EXISTS `reference` varchar(500) DEFAULT NULL AFTER `backend_id`;

ALTER TABLE `secrets` ADD COLUMN IF NOT EXISTS `passphrase_reference` varchar(500) DEFAULT NULL AFTER `reference`;
