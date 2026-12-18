ALTER TABLE `schedule_jobs` ADD COLUMN IF NOT EXISTS `workflow_id` int(11) DEFAULT NULL AFTER `template_id`;

CREATE INDEX IF NOT EXISTS `idx_schedule_workflow` ON `schedule_jobs` (`workflow_id`);

ALTER TABLE `workflow_runs` ADD COLUMN IF NOT EXISTS `notified_at` datetime DEFAULT NULL;

ALTER TABLE `notification_rules` MODIFY `job_type` enum('all','python','ansible','none') DEFAULT 'all';

ALTER TABLE `notification_rules` ADD COLUMN IF NOT EXISTS `workflows` tinyint(1) NOT NULL DEFAULT 0 AFTER `job_type`;
