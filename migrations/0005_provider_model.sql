-- Milestone 7: record which provider model actually answered.
--
-- LiteLLM echoes the logical alias in the response body: ask for
-- "triage-primary" and the body says "triage-primary". The provider model
-- behind the alias comes back in the `x-litellm-model-name` header instead.
--
-- Both are worth keeping, and for different reasons. The alias is what
-- routing means, and `used_fallback` is decided by comparing aliases - a
-- report that matched on the provider name would call every single call a
-- fallback. The provider name is what answers "which model produced this
-- verdict?", which is the question anyone auditing an eval, a cost line or a
-- bad call actually asks. Storing only the alias cannot answer it.
--
-- Additive and nullable: rows written before this migration simply do not
-- know, and an empty string says so honestly.

ALTER TABLE triage_results
    ADD COLUMN IF NOT EXISTS provider_model TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN triage_results.provider_model IS
    'Provider model that answered, from LiteLLM''s x-litellm-model-name header. '
    'Empty when the gateway did not say, or for the deterministic fake model.';
