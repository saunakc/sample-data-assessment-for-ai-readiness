"""
DAFM: read-only detection signals for the 2026 re:Invent agent and catalog launches.

Each signal makes one list call, caches it for the run, and reports one of three states:

    present  at least one resource was returned
    absent   the call succeeded and returned nothing
    unknown  the call failed (access denied, the service is not offered in the Region, or the
             installed SDK has no such operation)

Assessors use a signal only as an additional way to pass a criterion. An ``absent`` or
``unknown`` signal never lowers a result the existing checks already produced.

Every call is a List* or Get* request with a page size of at most 100. The IAM actions are in
dafm/role_provisioner/cfn_template.yaml.
"""
from dataclasses import dataclass

from dafm.pillar_assessors._common import RUN_CACHE, call_failed, safe_call

PRESENT, ABSENT, UNKNOWN = "present", "absent", "unknown"
# Glue 6.1 sends OpenLineage events to the Data Catalog for every table write.
GLUE_BUILT_IN_LINEAGE = (6, 1)


@dataclass(frozen=True)
class Signal:
    state: str
    count: int
    detail: str

    @property
    def present(self):
        return self.state == PRESENT


def _page_kwargs(client, operation, limit):
    """Page-size argument for ``operation``, or nothing if the model does not name one."""
    try:
        members = client.meta.service_model.operation_model(
            "".join(p.title() for p in operation.split("_"))).input_shape.members
    except Exception:  # a client without a service model, such as a test stub
        return {}
    for name in ("maxResults", "MaxResults"):
        if name in members:
            return {name: limit}
    return {}


def list_signal(get_client, region, service, operation, key, label, limit=1):
    """Run ``client.<operation>()`` once per run and summarize the list under ``key``."""
    cache_key = (service, operation, region, limit)
    if cache_key not in RUN_CACHE:
        client = get_client(service, region)
        if client is None or not hasattr(client, operation):
            RUN_CACHE[cache_key] = {"_error": f"installed SDK has no {service}.{operation}",
                                    "_code": "SdkLacksOperation"}
        else:
            RUN_CACHE[cache_key] = safe_call(
                lambda: getattr(client, operation)(**_page_kwargs(client, operation, limit)))
    result = RUN_CACHE[cache_key]
    if call_failed(result):
        return Signal(UNKNOWN, 0, f"{service} {operation} failed: {result.get('_code', 'unknown')}")
    n = len(result.get(key) or [])
    return Signal(PRESENT if n else ABSENT, n, f"{label}: {n if n else 'none'} found")


_AGENTCORE = "bedrock-agentcore-control"


def agentcore_policy_engines(get_client, region):
    return list_signal(get_client, region, _AGENTCORE, "list_policy_engines", "policyEngines",
                       "AgentCore policy engines")


def agentcore_gateways(get_client, region):
    return list_signal(get_client, region, _AGENTCORE, "list_gateways", "items", "AgentCore gateways")


def agentcore_workload_identities(get_client, region):
    return list_signal(get_client, region, _AGENTCORE, "list_workload_identities",
                       "workloadIdentities", "AgentCore workload identities", limit=2)


def agentcore_online_evaluations(get_client, region):
    return list_signal(get_client, region, _AGENTCORE, "list_online_evaluation_configs",
                       "onlineEvaluationConfigs", "AgentCore online evaluation configs")


def aws_context_agent_contexts(get_client, region):
    return list_signal(get_client, region, "context", "list_agent_contexts", "items",
                       "AWS Context agent contexts")


def omni_experiments(get_client, region):
    return list_signal(get_client, region, "cloudwatchomni", "list_experiments", "items",
                       "CloudWatch agent experiments")


def neptune_analytics_graphs(get_client, region):
    """Neptune Analytics graphs (the engine behind GraphRAG and Neptune Graph Sessions).

    Neptune Database clusters are a different API (``neptune``) and are checked separately."""
    return list_signal(get_client, region, "neptune-graph", "list_graphs", "graphs", "Neptune Analytics graphs")


def assurance_environments(get_client, region):
    return list_signal(get_client, region, "assurance", "list_environments", "environments",
                       "AWS Assurance environments")


def _version(text):
    try:
        return tuple(int(x) for x in str(text).split("."))
    except ValueError:
        return (0,)


def glue_built_in_lineage(get_client, region):
    """Glue jobs on version 6.1 or later (first page of up to 100 jobs).

    Glue 6.1 sends OpenLineage events to the Glue Data Catalog for every table write. The SDK
    has no operation that reports the setting, so a job on 6.1 or later is the proxy.
    """
    cache_key = ("glue", "get_jobs", region, 100)
    if cache_key not in RUN_CACHE:
        client = get_client("glue", region)
        RUN_CACHE[cache_key] = (safe_call(lambda: client.get_jobs(MaxResults=100))
                                if client is not None else
                                {"_error": "no glue client", "_code": "NoClient"})
    result = RUN_CACHE[cache_key]
    if call_failed(result):
        return Signal(UNKNOWN, 0, f"glue GetJobs failed: {result.get('_code', 'unknown')}")
    jobs = result.get("Jobs") or []
    recent = [j for j in jobs if _version(j.get("GlueVersion")) >= GLUE_BUILT_IN_LINEAGE]
    detail = f"{len(recent)} of {len(jobs)} Glue jobs (first page) run Glue 6.1 or later"
    return Signal(PRESENT if recent else ABSENT, len(recent), detail)
