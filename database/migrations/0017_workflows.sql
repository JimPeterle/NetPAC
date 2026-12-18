CREATE TABLE IF NOT EXISTS `workflows` (
  `workflow_id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `created_by` varchar(100) DEFAULT NULL,
  `created_at` datetime DEFAULT current_timestamp(),
  `updated_at` datetime DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`workflow_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `workflow_nodes` (
  `workflow_id` int(11) NOT NULL,
  `node_key` varchar(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `name` varchar(255) NOT NULL,
  `template_id` int(11) DEFAULT NULL,
  `run_if` enum('any','all') NOT NULL DEFAULT 'any',
  `pos_x` int(11) NOT NULL DEFAULT 0,
  `pos_y` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`workflow_id`, `node_key`),
  KEY `idx_workflow_nodes_template` (`template_id`),
  CONSTRAINT `fk_workflow_nodes_workflow` FOREIGN KEY (`workflow_id`) REFERENCES `workflows` (`workflow_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_workflow_nodes_template` FOREIGN KEY (`template_id`) REFERENCES `playbook_templates` (`template_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `workflow_edges` (
  `workflow_id` int(11) NOT NULL,
  `from_key` varchar(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `to_key` varchar(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `run_on` enum('success','failure','always') NOT NULL DEFAULT 'success',
  PRIMARY KEY (`workflow_id`, `from_key`, `to_key`),
  CONSTRAINT `fk_workflow_edges_workflow` FOREIGN KEY (`workflow_id`) REFERENCES `workflows` (`workflow_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `workflow_runs` (
  `run_id` int(11) NOT NULL AUTO_INCREMENT,
  `workflow_id` int(11) DEFAULT NULL,
  `name` varchar(255) NOT NULL,
  `user_id` varchar(100) NOT NULL,
  `status` enum('running','completed','failed','cancelled') NOT NULL DEFAULT 'running',
  `edges` longtext NOT NULL,
  `started_at` datetime NOT NULL DEFAULT current_timestamp(),
  `finished_at` datetime DEFAULT NULL,
  PRIMARY KEY (`run_id`),
  KEY `idx_workflow_runs_status` (`status`),
  KEY `idx_workflow_runs_started` (`started_at`),
  CONSTRAINT `fk_workflow_runs_workflow` FOREIGN KEY (`workflow_id`) REFERENCES `workflows` (`workflow_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `workflow_run_nodes` (
  `run_id` int(11) NOT NULL,
  `node_key` varchar(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `name` varchar(255) NOT NULL,
  `template_id` int(11) DEFAULT NULL,
  `run_if` enum('any','all') NOT NULL DEFAULT 'any',
  `pos_x` int(11) NOT NULL DEFAULT 0,
  `pos_y` int(11) NOT NULL DEFAULT 0,
  `status` enum('waiting','running','completed','failed','timeout','cancelled','skipped') NOT NULL DEFAULT 'waiting',
  `job_id` int(11) DEFAULT NULL,
  `message` text DEFAULT NULL,
  `outputs` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
  PRIMARY KEY (`run_id`, `node_key`),
  KEY `idx_workflow_run_nodes_job` (`job_id`),
  CONSTRAINT `fk_workflow_run_nodes_run` FOREIGN KEY (`run_id`) REFERENCES `workflow_runs` (`run_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
