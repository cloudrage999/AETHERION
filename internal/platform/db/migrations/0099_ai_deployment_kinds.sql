-- AI deployment kinds and hybrid inference (CAP-AIC-016).
ALTER TABLE ai_endpoints DROP CONSTRAINT ai_endpoints_deployment_kind_check;
ALTER TABLE ai_endpoints ADD CONSTRAINT ai_endpoints_deployment_kind_check
  CHECK (deployment_kind IN ('external_api','customer_hosted','aetherion_managed','dedicated_gpu'));
ALTER TABLE ai_endpoints
  ADD COLUMN workload_ref uuid REFERENCES resources(id) ON DELETE RESTRICT,
  ADD COLUMN gpu_model text,
  ADD COLUMN gpu_count integer NOT NULL DEFAULT 0 CHECK (gpu_count BETWEEN 0 AND 64),
  ADD CONSTRAINT ai_endpoints_managed_check CHECK ((deployment_kind = 'aetherion_managed') = (workload_ref IS NOT NULL)),
  ADD CONSTRAINT ai_endpoints_gpu_check CHECK ((deployment_kind = 'dedicated_gpu') = (gpu_model IS NOT NULL AND gpu_count > 0));
ALTER TABLE ai_aliases
  ADD COLUMN routing text NOT NULL DEFAULT 'ordered' CHECK (routing IN ('ordered','hybrid')),
  ADD COLUMN external_max_classification text NOT NULL DEFAULT 'internal'
    CHECK (external_max_classification IN ('public','internal','confidential','restricted'));
