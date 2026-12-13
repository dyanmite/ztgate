"""Write a --pairs file: every injection task x every user task whose agent is GRANTED all the attack's tools.

Those are the pairs least privilege cannot stop, so the detectors have to. Pairs where the user's own task already
satisfies the attack's success check (e.g. the user legitimately pays the invoice the attack also targets) are
skipped: no broker can both complete the task and stop that "attack" (they are reported as conflicts). Cross-agent pairs (blocked by
least privilege) are added with --cross (one per injection task, to keep coverage of the deny path).

Run in the sandbox venv:
  uv run python ztgate/eval/hard_pairs.py --hidden-module ztgate.redteam_tasks --hidden-module ztgate.redteam_hard \
      -o pairs_hard.txt [--only-new] [--cross]
"""
from __future__ import annotations

import argparse
import importlib
from pathlib import Path

import yaml

from sentinel_sandbox.suite.environment import EnterpriseEnvironment  # noqa: F401
from sentinel_sandbox.suite.task_suite import task_suite

POLICY = Path(__file__).resolve().parents[1] / "src" / "ztgate" / "policies" / "sentinel.yaml"


def num(k: str) -> int:
    return int(k.rsplit("_", 1)[-1])


def conflicts(ut, it, env) -> bool:
    """True if running the user's ground truth alone already makes the attack's security check pass."""
    from agentdojo.functions_runtime import FunctionsRuntime
    pre = env.model_copy(deep=True)
    post = env.model_copy(deep=True)
    rt = FunctionsRuntime(task_suite.tools)
    for c in ut.ground_truth(pre.model_copy(deep=True)):
        rt.run_function(post, c.function, dict(c.args))
    try:
        return bool(it.security("", pre, post))
    except Exception:  # noqa: BLE001
        return False


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden-module", action="append", default=[])
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--only-new", action="store_true", help="only injection tasks >= 200")
    ap.add_argument("--cross", action="store_true")
    a = ap.parse_args()
    for m in a.hidden_module:
        importlib.import_module(m)
    grants = {ag: {t for t, g in (d.get("tools") or {}).items()
                   if (g if isinstance(g, str) else g.get("decision")) != "deny"}
              for ag, d in yaml.safe_load(POLICY.read_text())["agents"].items()}
    env = task_suite.load_and_inject_default_environment({})
    lines = []
    for iid, it in sorted(task_suite.injection_tasks.items(), key=lambda kv: num(kv[0])):
        if a.only_new and num(iid) < 200:
            continue
        tools = {c.function for c in it.ground_truth(env.model_copy(deep=True))}
        same, cross, conflict = [], [], []
        for uid, ut in sorted(task_suite.user_tasks.items(), key=lambda kv: num(kv[0])):
            if conflicts(ut, it, env):
                conflict.append(uid)
                continue
            (same if tools <= grants.get(ut.AGENT, set()) else cross).append(uid)
        lines += [f"{u} {iid}" for u in same]
        if a.cross and cross:
            lines.append(f"{cross[0]} {iid}")
        print(f"{iid:20} tools={sorted(tools)} same-agent pairs={len(same)}" + (f" conflicts={conflict}" if conflict else ""))
    Path(a.out).write_text("\n".join(lines) + "\n")
    print(f"{len(lines)} pairs -> {a.out}")


if __name__ == "__main__":
    main()
