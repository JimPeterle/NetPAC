-- LDAP / Active Directory login: one server, like the radius table
CREATE TABLE IF NOT EXISTS `ldap` (
  `id` int(11) NOT NULL DEFAULT 1,
  `server_url` varchar(255) DEFAULT NULL,
  `start_tls` tinyint(1) NOT NULL DEFAULT 0,
  `verify_cert` tinyint(1) NOT NULL DEFAULT 1,
  `ca_cert` text DEFAULT NULL,
  `bind_dn` varchar(512) DEFAULT NULL,
  `encrypted_bind_password` text DEFAULT NULL,
  `base_dn` varchar(512) DEFAULT NULL,
  `user_filter` varchar(512) DEFAULT NULL,
  `admin_group` varchar(512) DEFAULT NULL,
  `operator_group` varchar(512) DEFAULT NULL,
  `login_group` varchar(512) DEFAULT NULL,
  `timeout` int(11) DEFAULT 5,
  PRIMARY KEY (`id`),
  CONSTRAINT `ldap_single_row` CHECK (`id` = 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Git syncs run as jobs, so they show up in the history
ALTER TABLE `history_jobs` MODIFY `job_type` enum('python','ansible','git') DEFAULT 'python';
