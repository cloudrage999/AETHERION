-- A product's project, where its environments are provisioned from allocated resources (CAP-RPF-005).
ALTER TABLE product_ideas ADD COLUMN project_id uuid REFERENCES projects(id) ON DELETE SET NULL;
