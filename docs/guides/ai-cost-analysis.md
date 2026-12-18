# GPU and AI workload cost analysis

`GET /api/v1/orgs/{org}/costs/ai-analysis?currency=EUR&from=2026-12-01&to=2027-01-01` (`cost:read`)
combines two sources AETHERION already holds:

* **GPU and AI infrastructure cost** from imported actual cost (FOCUS cloud exports, OpenCost,
  CSV). A line counts as GPU when one of these rules matches. The first match is reported, so
  the total is explainable:
  1. the label or tag `gpu=true`;
  2. FOCUS `ServiceCategory` "AI and Machine Learning";
  3. a managed AI service (SageMaker, Bedrock, Vertex AI, Azure Machine Learning, Azure OpenAI,
     Azure AI, Cloud TPU);
  4. a GPU instance family in the resource name or instance type (AWS p/g/trn/inf, Google
     Cloud a2/a3/g2, Azure NC/ND/NV);
  5. "GPU" in the service, resource, allocation or controller name.

  GPU cost is broken down by rule, project and service. Lines in other currencies are counted
  but not converted.
* **AI gateway spend** per model alias, with tokens, cost per million tokens and the cost of
  failed requests.
* **Self-hosted versus external.** Tag GPU cost with `ai_endpoint=<gateway endpoint name>`.
  For each customer-hosted endpoint, the report gives its GPU cost per million tokens served and
  the cheapest priced external model at the same input/output mix. An endpoint with GPU cost
  but no tokens is reported as **idle**.

Gateway model prices carry no currency. The self-hosted versus external verdict is withheld
unless you pass `ai_prices_in_currency=true` to state that they are in `currency`.

GPU utilization is not measured. Tested in `internal/api/aicost_e2e_test.go`: GPU cost goes
through the FOCUS import, and gateway requests are seeded in the database.
