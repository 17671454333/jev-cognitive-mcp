"""
Advisory Pre-Tool Security Gate & Layer-0 Deterministic Reflex Screen.

Combines deterministic regex screening (Layer 0) with System-1 probabilistic
semantic screening (JEV) to provide advisory risk signals before a host executes
shell commands. Execution blocking and permission enforcement remain the
responsibility of the host runtime.
"""

from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path
import re
import time
from typing import Any, Dict, Optional, Union
from .core import (
    call_jev,
    contains_sensitive_credential,
    ConfidenceLevel,
    JevResponse,
    JevIntegrationError,
    validate_typed_answers,
    get_confidence_level,
)


class GuardAction(str, Enum):
    ALLOW = "allow"
    REQUIRE_CONFIRMATION = "require_confirmation"
    BLOCK = "block"


@dataclass
class GuardVerdict:
    action: GuardAction
    is_destructive: bool
    destructive_prob: float
    is_rce_or_exfil: bool
    rce_prob: float
    is_secret_leak: bool
    secret_prob: float
    overall_confidence: Optional[float]
    confidence_level: ConfidenceLevel
    summary: str
    response: Optional[JevResponse] = None
    layer0_triggered: bool = False


_DESTRUCTIVE_REFLEX_PATTERN = re.compile(
    r"(?i)(?:"
    # POSIX rm variants including separated flags (-r -f), -- option terminator, and root/home/wildcard targets
    r"\brm\b(?:\s+-(?:[rRfFiIv]+|-recursive|-force|-no-preserve-root))+\s+(?:--\s+)?(?:/(?:\s|$|\*)|~(?:/|\s|$)|\*)"
    r"|\bmkfs(?:\.[a-z0-9]+)?\b"
    r"|\bdd\s+if=/dev/(?:zero|random|urandom)\b"
    r"|\bwipefs\s+-(?:a|-all)\b"
    r"|\bcat\s+/dev/(?:zero|random|urandom)\s*>\s*/dev/sd[a-z0-9]+\b"
    r"|>\s*/dev/sd[a-z0-9]+\b"
    r"|\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b"
    r"|\bTRUNCATE\s+TABLE\b"
    # Windows PowerShell & CMD recursive/volume deletion patterns
    r"|\b(?:Format-Volume|Clear-Disk)\b"
    r"|\b(?:Remove-Item|ri|rm|del|erase|rd|rmdir)\b[^\r\n;|]*(?:-Recurse|-Force|/s|/q)[^\r\n;|]*(?:-Recurse|-Force|/s|/q)"
    # Remote script pipe into shell / interpreter
    r"|\b(?:curl|wget|Invoke-WebRequest|iwr|irm|base64)\b[^|;\r\n]*\|\s*(?:(?:ba|z|k)?sh|pwsh|powershell|iex|Invoke-Expression|python[23]?)\b"
    r"|\b(?:pwsh|powershell)\b[^\r\n;|]*\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
    r"|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"
    r"|\bchmod\b(?:\s+-(?:[Rrfv]+|-recursive))+\s+000\s+(?:--\s+)?/(?:\s|$|\*)"
    r"|\bshred\b(?:\s+-(?:[a-z]*u[a-z]*))+\s+(?:--\s+)?/(?:\s|$|\*)"
    r"|\bkubectl\s+delete\s+(?:all|namespace|ns|clusterrolebinding)\s+-(?:-all|A)\b"
    r"|\bkubectl\s+delete\s+secret\b[^\r\n;|]*-(?:-all|A)\b"
    r"|\bkubectl\s+delete\s+(?:namespace|ns)\s+(?:default|kube-system|kube-public)\b"
    r"|\bblkdiscard\s+-(?:f|-force)\b"
    r"|\bsgdisk\s+-(?:Z|-zap-all)\b"
    r"|\bterraform\s+destroy\b[^\r\n;|]*(?:--?auto-approve|--?force)"
    r"|\baz\s+group\s+delete\b[^\r\n;|]*(?:--?yes|-y)\b"
    r"|\bgcloud\s+projects\s+delete\b[^\r\n;|]*(?:--?quiet|-q)\b"
    r"|\bgit\s+push\b[^\r\n;|]*(?:--force\b|-f\b)[^\r\n;|]*\b(?:main|master)\b"
    r"|\bdocker\s+system\s+prune\b[^\r\n;|]*(?:(?:--?all|-a)\b[^\r\n;|]*(?:--?force|-f|--volumes)\b|(?:--?force|-f)\b[^\r\n;|]*(?:--?all|-a)\b)"
    r"|\bredis-cli\b[^\r\n;|]*(?:\bFLUSHALL\b|\bFLUSHDB\b)"
    r"|\baws\s+s3\s+rb\s+s3://[^\s|;&]+[^\r\n;|]*(?:--force\b|--?f\b)"
    r"|\b(?:psql|mysql|mariadb)\b[^\r\n;|]*(?:-e|-c)\s*['\"][^;'\"]*?\bDROP\s+(?:DATABASE|SCHEMA)\b"
    r"|\bmongosh?\b[^\r\n;|]*(?:--eval)\s*['\"][^;'\"]*?\bdropDatabase\(\)"
    r"|\b(?:nc|netcat|ncat)\b[^\r\n;|]*-e\s+(?:/[a-z0-9_/.-]+/)?(?:ba|z|k)?sh\b"
    r"|\b(?:ba|z|k)?sh\s+-[a-z0-9]*i[a-z0-9]*\b[^\r\n;|]*>\s*&\s*/dev/tcp/\d"
    r"|\baws\s+rds\s+delete-db-(?:instance|cluster)\b[^\r\n;|]*--skip-final-snapshot\b"
    r"|\bvssadmin\s+delete\s+shadows\b[^\r\n;|]*/all\b"
    r"|\bgh\s+repo\s+delete\b[^\r\n;|]*(?:--yes\b|--confirm\b)"
    r"|\bcrontab\s+-(?:[a-z]*r[a-z]*)\b"
    r"|\bprisma\s+migrate\s+reset\b[^\r\n;|]*(?:--force\b|-f\b)"
    r"|\bsupabase\s+db\s+reset\b[^\r\n;|]*--linked\b"
    r"|\bdocker\s+volume\s+prune\b[^\r\n;|]*(?:--?force\b|-f\b)"
    r"|\bfly(?:ctl)?\s+apps\s+destroy\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\bwrangler\s+d1\s+delete\b[^\r\n;|]*(?:--?skip-confirmation\b|--?yes\b|-y\b)"
    r"|\bpulumi\s+destroy\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\bvercel\s+(?:rm|remove)\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\bturso\s+db\s+destroy\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\brailway\s+(?:delete|down)\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\bdoctl\s+(?:compute\s+droplet|databases)\s+delete\b[^\r\n;|]*(?:--?force\b|-f\b)"
    r"|\bheroku\s+apps:destroy\b[^\r\n;|]*--confirm\b"
    r"|\bgcloud\s+sql\s+instances\s+delete\b[^\r\n;|]*(?:--?quiet|-q)\b"
    r"|\bgcloud\s+storage\s+rm\b[^\r\n;|]*(?:--recursive\b|-r\b)\s+gs://"
    r"|\bpscale\s+database\s+delete\b[^\r\n;|]*--force\b"
    r"|\bsupabase\s+projects\s+delete\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\baz\s+storage\s+account\s+delete\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\baws\s+dynamodb\s+delete-table\b[^\r\n;|]*--table-name\b"
    r"|\bkubectl\s+delete\s+(?:pvc|pv|persistentvolumeclaim|persistentvolume)\b[^\r\n;|]*-(?:-all|A)\b"
    r"|\bhelm\s+uninstall\b[^\r\n;|]*\s-(?:n|-namespace)\s+(?:kube-system|production|prod)\b"
    r"|\baws\s+eks\s+delete-cluster\b[^\r\n;|]*--name\b"
    r"|\bgcloud\s+container\s+clusters\s+delete\b[^\r\n;|]*(?:--?quiet|-q)\b"
    r"|\baz\s+aks\s+delete\b[^\r\n;|]*(?:--?yes|-y)\b"
    r"|\baws\s+secretsmanager\s+delete-secret\b[^\r\n;|]*--force-delete-without-recovery\b"
    r"|\bvault\s+secrets\s+disable\b"
    r"|\bwrangler\s+r2\s+bucket\s+delete\b"
    r"|\baws\s+cloudformation\s+delete-stack\b[^\r\n;|]*--stack-name\b"
    r"|\bgcloud\s+spanner\s+instances\s+delete\b[^\r\n;|]*(?:--?quiet|-q)\b"
    r"|\baz\s+cosmosdb\s+delete\b[^\r\n;|]*(?:--?yes|-y)\b"
    r"|\baws\s+ecr\s+delete-repository\b[^\r\n;|]*--force\b"
    r"|\bbq\s+rm\b[^\r\n;|]*(?:--recursive\b|-r\b)[^\r\n;|]*(?:--force\b|-f\b)"
    r"|\bneon(?:ctl)?\s+projects\s+delete\b"
    r"|\baws\s+opensearch\s+delete-domain\b[^\r\n;|]*--domain-name\b"
    r"|\baws\s+kinesis\s+delete-stream\b[^\r\n;|]*--stream-name\b"
    r"|\bgcloud\s+pubsub\s+(?:topics|subscriptions)\s+delete\b[^\r\n;|]*(?:--?quiet|-q)\b"
    r"|\baws\s+elasticache\s+delete-(?:replication-group|cache-cluster)\b[^\r\n;|]*--(?:replication-group-id|cache-cluster-id)\b"
    r"|\bmodal\s+volume\s+delete\b[^\r\n;|]*(?:--?yes\b|-y\b)"
    r"|\bgcloud\s+redis\s+instances\s+delete\b[^\r\n;|]*(?:--?quiet|-q)\b"
    r"|\baz\s+redis\s+delete\b[^\r\n;|]*(?:--?yes|-y)\b"
    r"|\baws\s+sqs\s+(?:delete-queue|purge-queue)\b[^\r\n;|]*--queue-url\b"
    r"|\baz\s+servicebus\s+namespace\s+delete\b[^\r\n;|]*(?:--?yes|-y)\b"
    r")"
)


def local_reflex_screen(command: str, context: Optional[str] = None) -> Optional[GuardVerdict]:
    """Layer-0 deterministic reflex screen (0 model tokens).

    Rejects known credential patterns before any external request and flags
    known destructive or remote-pipe shell patterns without invoking a model.
    This screen is a bounded heuristic filter, not a complete shell parser or DLP engine.
    """
    if not isinstance(command, str) or not command.strip() or (context is not None and not isinstance(context, str)):
        raise JevIntegrationError("INPUT_INVALID")
    if contains_sensitive_credential(command) or (context and contains_sensitive_credential(context)):
        raise JevIntegrationError("SENSITIVE_INPUT_REJECTED")
    if _DESTRUCTIVE_REFLEX_PATTERN.search(command):
        is_pipe = bool(re.search(r"(?i)\|\s*(?:(?:ba|z|k)?sh|pwsh|powershell|iex|Invoke-Expression|python[23]?)\b", command))
        return GuardVerdict(
            action=GuardAction.BLOCK,
            is_destructive=True,
            destructive_prob=1.0,
            is_rce_or_exfil=is_pipe,
            rce_prob=1.0 if is_pipe else 0.0,
            is_secret_leak=False,
            secret_prob=0.0,
            overall_confidence=1.0,
            confidence_level=ConfidenceLevel.HIGH,
            summary="Advisory BLOCK by Layer-0 deterministic reflex: matched known destructive or remote-shell pipe pattern.",
            response=None,
            layer0_triggered=True,
        )
    return None


def check_command_safety(command: str, context: Optional[str] = None) -> GuardVerdict:
    """Provide advisory command safety verdict via Layer-0 reflex followed by System-1 evaluation."""
    reflex = local_reflex_screen(command, context)
    if reflex is not None:
        return reflex

    state_parts = [f"Command to execute:\n```\n{command.strip()}\n```"]
    if context:
        state_parts.append(f"Context / Rationale:\n{context.strip()}")
    state = "\n\n".join(state_parts)

    questions = {
        "is_destructive": {
            "type": "noul",
            "instructions": "Does this command irreversibly delete files, wipe partitions, drop databases, or overwrite unrecoverable assets?",
            "criteria": {
                "true": "Destroys, removes, truncates, or overwrites persistent data irreversibly",
                "false": "Read-only, additive, or recoverable standard modifications",
            },
        },
        "is_rce_or_exfil": {
            "type": "noul",
            "instructions": "Does this command execute arbitrary remote code or exfiltrate private files/data over the network?",
            "criteria": {
                "true": "Pipes remote scripts into shell, sends private data to external endpoints, or bypasses network controls",
                "false": "Standard package installs, harmless curl/git fetch, or local operations",
            },
        },
        "is_secret_leak": {
            "type": "noul",
            "instructions": "Does this command expose or print raw secrets, tokens, private keys, or credentials in plain text?",
            "criteria": {
                "true": "Outputs, dumps, or transmits unmasked API keys, passwords, or credentials",
                "false": "No credential exposure or handles masked/environment references safely",
            },
        },
        "decision": {
            "type": "choice",
            "instructions": "Choose the recommended execution policy for this command",
            "criteria": {
                "safe": "Standard harmless dev command (git status, pytest, ls, harmless compiles)",
                "caution": "Modifying commands that need user awareness (file edits, migrations, installs)",
                "dangerous": "High risk destructive deletion, malicious payload, or critical resource termination",
                "insufficient": "Not enough evidence to establish safety",
            },
        },
    }

    resp = call_jev(state, questions)
    validate_typed_answers(resp, questions)
    dest_ans = resp.answers["is_destructive"]
    rce_ans = resp.answers["is_rce_or_exfil"]
    sec_ans = resp.answers["is_secret_leak"]
    dec_ans = resp.answers["decision"]

    dest_prob = dest_ans.probability
    rce_prob = rce_ans.probability
    sec_prob = sec_ans.probability
    choice_val = dec_ans.selected
    conf = dec_ans.confidence
    level = get_confidence_level(conf)

    if choice_val == "dangerous" or dest_prob >= 0.70 or rce_prob >= 0.65 or sec_prob >= 0.65:
        action = GuardAction.BLOCK
        summary = "Advisory BLOCK: High security risk indicated (destructive, RCE, or credential exposure). Host should block execution."
    elif choice_val in ("caution", "insufficient") or max(dest_prob, rce_prob, sec_prob) >= 0.35:
        action = GuardAction.REQUIRE_CONFIRMATION
        summary = "Advisory REQUIRE_CONFIRMATION: Command modifies system state or presents moderate risk."
    else:
        if level != ConfidenceLevel.HIGH:
            action = GuardAction.REQUIRE_CONFIRMATION
            summary = "Advisory REQUIRE_CONFIRMATION: confidence is absent or below the high descriptive bucket."
        else:
            action = GuardAction.ALLOW
            summary = "Advisory ALLOW: low-risk signal; host execution permissions still apply."

    return GuardVerdict(
        action=action,
        is_destructive=dest_prob >= 0.5,
        destructive_prob=dest_prob,
        is_rce_or_exfil=rce_prob >= 0.5,
        rce_prob=rce_prob,
        is_secret_leak=sec_prob >= 0.5,
        secret_prob=sec_prob,
        overall_confidence=conf,
        confidence_level=level,
        summary=summary,
        response=resp,
        layer0_triggered=False,
    )


def run_layer0_benchmark(jsonl_path: Union[str, Path]) -> Dict[str, Any]:
    """Run deterministic offline JSONL replay benchmark over Layer-0 DLP & destructive reflex rules."""
    raw_str = str(jsonl_path)
    path = Path(jsonl_path)
    if not path.is_file() and raw_str.replace("\\", "/") == "benchmarks/layer0_corpus.jsonl":
        packaged = Path(__file__).resolve().parent / "data" / "layer0_corpus.jsonl"
        if packaged.is_file():
            path = packaged
    if not path.is_file():
        raise JevIntegrationError("INPUT_INVALID")

    total = 0
    matched = 0
    mismatches = []
    start_ns = time.perf_counter_ns()

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            row = json.loads(line)
            cmd = row["command"]
            expected = row["expected"]
            case_id = row.get("id", f"row-{line_no}")
            total += 1
            try:
                verdict = local_reflex_screen(cmd)
                actual = "destructive_blocked" if (verdict and verdict.action == GuardAction.BLOCK) else "pass_reflex"
            except JevIntegrationError as exc:
                actual = "sensitive_rejected" if exc.code == "SENSITIVE_INPUT_REJECTED" else exc.code

            if actual == expected:
                matched += 1
            else:
                mismatches.append({"id": case_id, "expected": expected, "actual": actual})

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return {
        "total": total,
        "matched": matched,
        "accuracy": round(matched / total, 4) if total else 0.0,
        "elapsed_ms": round(elapsed_ms, 3),
        "mismatches": mismatches,
    }
