-- Why a device has its class: the kind of evidence (services/discovery/classify.py) and a
-- sentence for the owner. NULL for a class that was declared rather than worked out.
ALTER TABLE devices ADD COLUMN class_source TEXT;
ALTER TABLE devices ADD COLUMN class_reason TEXT;
