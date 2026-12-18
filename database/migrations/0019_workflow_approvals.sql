ALTER TABLE `workflow_nodes`
  ADD COLUMN IF NOT EXISTS `kind` enum('template','approval') NOT NULL DEFAULT 'template' AFTER `name`,
  ADD COLUMN IF NOT EXISTS `instructions` text DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS `timeout_hours` int(11) NOT NULL DEFAULT 0;

ALTER TABLE `workflow_run_nodes`
  ADD COLUMN IF NOT EXISTS `kind` enum('template','approval') NOT NULL DEFAULT 'template' AFTER `name`,
  ADD COLUMN IF NOT EXISTS `instructions` text DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS `timeout_hours` int(11) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS `approval_since` datetime DEFAULT NULL,
  MODIFY `status` enum('waiting','running','approval','completed','failed','timeout','cancelled','skipped') NOT NULL DEFAULT 'waiting';

ALTER TABLE `notification_rules` ADD COLUMN IF NOT EXISTS `on_approval` tinyint(1) NOT NULL DEFAULT 0 AFTER `on_cancelled`;
