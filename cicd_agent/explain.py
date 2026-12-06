"""Explainability engine.

Per-stage explanations are deterministic (built from the plan). An optional
LLM narrative can be requested; it is clearly labelled, receives only the
plan's explanation data (no secret values exist in the plan), and is never
used for any control decision.
"""

from __future__ import annotations

import json
import os
from typing import Any

from .plan import PipelinePlan, Stage

TRIGGER_TEXT = {
    "all": "Pull/merge requests to and pushes on the default branch (and manual runs).",
    "pull_request": "Pull/merge requests only.",
    "default_branch_push": "Pushes to the default branch only (never pull/merge requests).",
}

LLM_MODEL = "claude-opus-5-5"


def explain_stage(st: Stage) -> dict[str, Any]:
    trigger = TRIGGER_TEXT[st.trigger]
    if st.extra.get("if") == "failure()":
        trigger += " Runs only when an earlier deployment stage failed."
    elif st.extra.get("if") == "always()":
        trigger += " Runs regardless of earlier results."
    return {
        "stage": st.id,
        "name": st.name,
        "category": st.category,
        "purpose": st.purpose,
        "why": st.reason,
        "mandatory": st.mandatory,
        "optional_recommendation": st.optional_recommendation,
        "trigger": trigger,
        "depends_on": st.needs,
        "commands": [{"run": c.run, "working_dir": c.working_dir, "origin": c.origin,
                      "evidence": [str(e) for e in c.evidence]} for c in st.commands],
        "input_artifacts": st.artifacts_in,
        "output_artifacts": st.artifacts_out + st.reports,
        "required_secrets": st.secrets,
        "required_variables": st.variables,
        "permissions": st.permissions or {"contents": "read (workflow default)"},
        "environment": st.environment,
        "approval_required": st.approval_required,
        "timeout_minutes": st.timeout_minutes,
        "failure_behavior": st.failure_behavior,
        "retry_behavior": st.retry,
        "security_considerations": st.security_notes or ["No secrets; read-only repository token."],
    }


def explain_plan(plan: PipelinePlan) -> list[dict[str, Any]]:
    return [explain_stage(s) for s in plan.stages]


def render_markdown(plan: PipelinePlan) -> str:
    out = [f"# Pipeline explanation: {plan.repository} ({plan.provider})", ""]
    for e in explain_plan(plan):
        out.append(f"## {e['name']}  (`{e['stage']}`)")
        out.append(f"- **Purpose:** {e['purpose']}")
        out.append(f"- **Why:** {e['why']}")
        out.append(f"- **Trigger:** {e['trigger']}")
        if e["depends_on"]:
            out.append(f"- **Depends on:** {', '.join(e['depends_on'])}")
        for c in e["commands"]:
            src = f" — evidence: {'; '.join(c['evidence'])}" if c["evidence"] else f" — origin: {c['origin']}"
            out.append(f"- **Command:** `{c['run']}` (in `{c['working_dir']}`){src}")
        if e["input_artifacts"]:
            out.append(f"- **Input artifacts:** {', '.join(e['input_artifacts'])}")
        if e["output_artifacts"]:
            out.append(f"- **Output artifacts:** {', '.join(e['output_artifacts'])}")
        out.append(f"- **Secrets:** {', '.join(e['required_secrets']) or 'none'}")
        if e["required_variables"]:
            out.append(f"- **Variables:** {', '.join(e['required_variables'])}")
        out.append(f"- **Approval required:** {'YES' if e['approval_required'] else 'no'}")
        out.append(f"- **Failure:** {e['failure_behavior']}")
        out.append(f"- **Retry:** {e['retry_behavior']}")
        out.append(f"- **Security:** {' '.join(e['security_considerations'])}")
        out.append("")
    return "\n".join(out)


def llm_narrative(plan: PipelinePlan) -> dict[str, Any]:
    """Optional plain-language summary written by Claude.

    Enabled only when CICD_AGENT_LLM=1, because it sends the plan (stage names,
    commands, file paths; never secret values) to the Anthropic API.
    """
    if os.environ.get("CICD_AGENT_LLM") != "1":
        return {"available": False, "reason": "LLM narrative disabled (set CICD_AGENT_LLM=1 to enable)."}
    try:
        import anthropic
    except ImportError:
        return {"available": False, "reason": "anthropic package not installed (pip install 'cicd-agent[llm]')."}

    payload = {"repository": plan.repository, "provider": plan.provider, "warnings": plan.warnings,
               "assumptions": plan.assumptions, "stages": explain_plan(plan)}
    try:
        client = anthropic.Anthropic()
        response = client.beta.messages.create(
            model=LLM_MODEL,
            max_tokens=16000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            output_config={"effort": "low"},
            system=("You explain CI/CD pipeline plans to engineers. Write a concise plain-language summary "
                    "(under 250 words) of what the pipeline does, in order, and what a human must configure or "
                    "approve. Use only facts in the provided JSON; do not invent commands, targets or results. "
                    "Do not claim the pipeline has run."),
            messages=[{"role": "user", "content": json.dumps(payload)}],
        )
    except anthropic.APIConnectionError:
        return {"available": False, "reason": "Could not reach the Anthropic API."}
    except anthropic.AuthenticationError:
        return {"available": False, "reason": "No valid Anthropic credentials configured."}
    except anthropic.RateLimitError:
        return {"available": False, "reason": "Anthropic API rate limit reached; try again later."}
    except anthropic.APIStatusError as e:
        return {"available": False, "reason": f"Anthropic API error {e.status_code}."}
    if response.stop_reason == "refusal":
        return {"available": False, "reason": "The model declined to produce a summary."}
    text = "".join(b.text for b in response.content if b.type == "text").strip()
    return {"available": True, "label": "AI-GENERATED SUMMARY (informational, not a control)",
            "model": response.model, "text": text}
