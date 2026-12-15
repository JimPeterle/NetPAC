ALTER TABLE `hosts` ADD COLUMN IF NOT EXISTS `type` varchar(10) NOT NULL DEFAULT 'netpac' AFTER `hostname`;

ALTER TABLE `hosts` ADD COLUMN IF NOT EXISTS `host_vars` text DEFAULT NULL AFTER `description`;

ALTER TABLE `hosts` ADD COLUMN IF NOT EXISTS `netbox_id` varchar(40) DEFAULT NULL;

ALTER TABLE `hosts` ADD COLUMN IF NOT EXISTS `netbox_data` text DEFAULT NULL;

ALTER TABLE `hosts` ADD COLUMN IF NOT EXISTS `netbox_missing` tinyint(1) NOT NULL DEFAULT 0;

ALTER TABLE `hosts` ADD COLUMN IF NOT EXISTS `netbox_synced_at` datetime DEFAULT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS `uniq_hosts_netbox_id` ON `hosts` (`netbox_id`);

CREATE TABLE IF NOT EXISTS `netbox_settings` (
  `id` int(11) NOT NULL DEFAULT 1,
  `url` varchar(255) DEFAULT NULL,
  `encrypted_token` text DEFAULT NULL,
  `verify_tls` tinyint(1) NOT NULL DEFAULT 1,
  `include_devices` tinyint(1) NOT NULL DEFAULT 1,
  `include_vms` tinyint(1) NOT NULL DEFAULT 0,
  `filter_status` varchar(255) DEFAULT 'active',
  `filter_site` varchar(255) DEFAULT NULL,
  `filter_role` varchar(255) DEFAULT NULL,
  `filter_tag` varchar(255) DEFAULT NULL,
  `platform_map` text DEFAULT NULL,
  `last_sync_at` datetime DEFAULT NULL,
  `last_sync_result` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
