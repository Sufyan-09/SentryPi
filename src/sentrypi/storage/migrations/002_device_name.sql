-- Owner-chosen device name (FR-04 device editing). Kept apart from ``hostname``,
-- which discovery overwrites whenever a device announces a new one.
ALTER TABLE devices ADD COLUMN name TEXT;
