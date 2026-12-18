ALTER TABLE `api_tokens` ADD COLUMN IF NOT EXISTS `allow_jobs` tinyint(1) NOT NULL DEFAULT 0 AFTER `prefix`;
