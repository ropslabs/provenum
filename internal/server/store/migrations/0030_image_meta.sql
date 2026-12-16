-- 0030: versions declared by container images (M4 step 2.6, ADR 0015).
--
-- The allowlisted version variables and OCI version labels of a
-- container's image (model.ImageMeta), as a JSON list of {kind, key, value}.
-- Containers ingested before have '[]' until their next scan.
ALTER TABLE workloads ADD COLUMN image_meta TEXT NOT NULL DEFAULT '[]';
