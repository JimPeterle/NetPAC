-- 'Update all' of the Python packages and Ansible collections runs as a job, so it shows up in the history
ALTER TABLE `history_jobs` MODIFY `job_type` enum('python','ansible','git','system') DEFAULT 'python';
