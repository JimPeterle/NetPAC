-- Sessions ended by a logout. Kept for good: an open session has no fixed end, it is extended by every request.
CREATE TABLE IF NOT EXISTS `revoked_sessions` (
  `session_id` varchar(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `revoked_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`session_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
