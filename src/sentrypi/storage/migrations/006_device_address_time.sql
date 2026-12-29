-- When the device itself last confirmed `ip` (the time of the ARP frame that named it), so that
-- a frame processed late cannot put an older address back. NULL when that time is not known:
-- rows from before this migration, and addresses guessed from an IP packet.
ALTER TABLE devices ADD COLUMN ip_ts REAL;
