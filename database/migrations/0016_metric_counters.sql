CREATE TABLE IF NOT EXISTS `metric_counters` (
  `metric` varchar(64) NOT NULL,
  `labels` varchar(255) NOT NULL DEFAULT '{}',
  `value` double NOT NULL DEFAULT 0,
  PRIMARY KEY (`metric`, `labels`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
