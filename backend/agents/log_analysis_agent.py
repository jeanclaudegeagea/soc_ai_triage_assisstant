from typing import Dict, Any
from collections import Counter
from langchain_core.prompts import PromptTemplate
from agents.base_agent import BaseAgent
from services import signatures
from services.text_utils import UNTRUSTED_NOTICE, select_log_context, wrap_untrusted
import os
import re


class LogAnalysisAgent(BaseAgent):
    """
    Agent responsible for analyzing security logs and identifying patterns
    """

    ANALYZE_PROMPT = (
        """You are a SOC (Security Operations Center) analyst expert in log analysis.

Audience role: {role}

"""
        + UNTRUSTED_NOTICE
        + """

Analyze the following logs for security threats, anomalies, and suspicious patterns:

LOGS:
{logs}

PATTERN TO FOCUS ON: {pattern}

Provide a comprehensive security analysis including:
1. Critical Security Findings (attacks, breaches, intrusions)
2. Severity Assessment (Critical/High/Medium/Low)
3. Attack Patterns Identified
4. Compromised Systems/IPs
5. Recommended Immediate Actions

Be specific and actionable in your analysis."""
    )

    def __init__(self, llm):
        super().__init__(llm, "LogAnalysisAgent")
        self.prompt = PromptTemplate(
            template=self.ANALYZE_PROMPT, input_variables=["role", "logs", "pattern"]
        )
        try:
            self.max_prompt_log_chars = int(os.getenv("MAX_PROMPT_LOG_CHARS", "12000"))
        except ValueError:
            self.max_prompt_log_chars = 12000

    def execute(self, role: str, logs: str, pattern: str = "general", priority_lines=()) -> str:
        """
        Analyze logs for security threats

        Args:
            role: Analyst role/context
            logs: Log data to analyze
            pattern: Specific pattern to focus on
            priority_lines: Suspicious lines to keep if the logs must be trimmed

        Returns:
            Analysis report
        """
        self.log_activity(f"Analyzing logs with pattern: {pattern}")

        context = select_log_context(
            logs, self.max_prompt_log_chars, priority_lines=priority_lines
        )
        chain = self.prompt | self.llm
        result = chain.invoke(
            {"role": role, "logs": wrap_untrusted(context), "pattern": pattern}
        )

        return result.content

    def extract_metrics(self, logs: str) -> Dict[str, Any]:
        """
        Extract key metrics from logs

        Args:
            logs: Raw log data

        Returns:
            Dictionary containing metrics. ``suspicious_lines`` keeps one entry
            per *occurrence* so repeated attacks are not collapsed.
        """
        ips = Counter()
        events = Counter()
        timestamps = []
        error_lines = []
        attack_lines = []
        suspicious_lines = []

        lines = logs.splitlines()
        brute_force = signatures.find_brute_force(lines)
        brute_force_lines = set()
        for info in brute_force.values():
            brute_force_lines |= info["lines"]

        for line in lines:
            if not line.strip() or line.startswith("===== FILE:"):
                continue

            # Extract IPs (count every address on the line)
            for ip in signatures.IPV4_RE.findall(line):
                ips[ip] += 1

            # Categorize events
            line_lower = line.lower()
            is_error = any(keyword in line_lower for keyword in signatures.ERROR_KEYWORDS)
            if is_error:
                events["failed"] += 1
                error_lines.append(line)
            elif any(keyword in line_lower for keyword in signatures.SUCCESS_KEYWORDS):
                events["success"] += 1
            else:
                events["other"] += 1

            # Detect potential attacks: keyword hit, any attack signature, or
            # part of an aggregated brute-force burst.
            is_attack = (
                any(keyword in line_lower for keyword in signatures.ATTACK_KEYWORDS)
                or bool(signatures.detect_attack_types(line))
                or line in brute_force_lines
            )
            if is_attack:
                attack_lines.append(line)

            if is_attack or is_error:
                suspicious_lines.append(line)

            # Extract timestamps
            time_match = re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", line)
            if time_match:
                timestamps.append(time_match.group())

        return {
            "top_ips": ips.most_common(10),
            "unique_ip_count": len(ips),
            "event_distribution": dict(events),
            "event_count": sum(events.values()),
            "timestamps": timestamps,
            "error_lines": error_lines,
            "attack_lines": attack_lines,
            "suspicious_lines": suspicious_lines,
            "brute_force_sources": {ip: info["count"] for ip, info in brute_force.items()},
        }
