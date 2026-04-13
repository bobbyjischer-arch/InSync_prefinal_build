-- migrate_reminders.sql
-- Add per-user reminder preference to the users table.
-- Run once after updating to the new codebase.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS reminder_minutes_before INTEGER NOT NULL DEFAULT 60;
