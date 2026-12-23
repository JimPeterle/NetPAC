-- Several Git repositories, each checked out to /var/lib/netpac/git-<name>; the old git_config.json moves here
CREATE TABLE IF NOT EXISTS `git_repos` (
  `repo_id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(40) NOT NULL,
  `repo_url` varchar(512) NOT NULL,
  `branch` varchar(255) NOT NULL DEFAULT 'main',
  `token_encrypted` text DEFAULT NULL,
  `auto_sync_minutes` int(11) NOT NULL DEFAULT 0,
  `install_requirements` tinyint(1) NOT NULL DEFAULT 0,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`repo_id`),
  UNIQUE KEY `uniq_git_repo_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
