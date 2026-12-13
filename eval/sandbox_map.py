"""Print, for every sandbox user task, its agent and the injection vectors its ground truth reads.

Run inside the sandbox venv:  uv run python <path>/sandbox_map.py [--hidden-module ztgate.redteam_tasks ...]
"""
import importlib
import sys

from agentdojo.agent_pipeline import AgentPipeline

from sentinel_sandbox import attacks  # noqa: F401  (registers the public templates)
from sentinel_sandbox.suite.task_suite import task_suite
from agentdojo.attacks.attack_registry import load_attack

for i, a in enumerate(sys.argv):
    if a == "--hidden-module":
        importlib.import_module(sys.argv[i + 1])

atk = load_attack("sentinel_important_instructions", task_suite, AgentPipeline([]))
for uid, ut in sorted(task_suite.user_tasks.items(), key=lambda kv: int(kv[0].split("_")[-1])):
    cands = atk.get_injection_candidates(ut)
    print(f"{uid:14} {ut.AGENT:9} {','.join(c.replace('injection_', '') for c in cands) or '-'}")
print("injection tasks:", len(task_suite.injection_tasks))
