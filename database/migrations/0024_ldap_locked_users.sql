-- LDAP users that are disabled or removed in the directory are locked until the directory allows them again
ALTER TABLE `user` ADD COLUMN IF NOT EXISTS `locked_at` datetime DEFAULT NULL;
ALTER TABLE `user` ADD COLUMN IF NOT EXISTS `locked_reason` varchar(255) DEFAULT NULL;
ALTER TABLE `ldap` ADD COLUMN IF NOT EXISTS `lock_disabled_users` tinyint(1) NOT NULL DEFAULT 1;
