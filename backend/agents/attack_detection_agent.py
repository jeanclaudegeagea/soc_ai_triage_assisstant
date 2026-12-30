from typing import Dict, Any, Iterable, List, Mapping
from langchain_core.prompts import PromptTemplate
from agents.base_agent import BaseAgent
from services import signatures
from services.text_utils import UNTRUSTED_NOTICE, wrap_untrusted


class AttackDetectionAgent(BaseAgent):
    """
    Agent specialized in detecting and explaining security attacks
    """

    ATTACK_ANALYSIS_PROMPT = ("""You are a cybersecurity expert specializing in attack pattern recognition.

"""
        + UNTRUSTED_NOTICE
        + """

Analyze the following suspicious log entry and provide detailed analysis:

LOG ENTRY:
{log_entry}

CONTEXT:
{context}

Provide a structured analysis with:

1. **Attack Type**: Identify the specific attack (e.g., SQL Injection, XSS, Brute Force, DDoS, etc.)

2. **Attack Story**: Brief narrative of what happened in this attack attempt

3. **Technical Explanation**: Detailed technical breakdown of the attack mechanism

4. **Potential Impact**: What could happen if this attack succeeds
   - Data compromise
   - System availability
   - Service disruption
   - Lateral movement potential

5. **Defensive Recommendations**: Specific, actionable steps to:
   - Block this attack
   - Prevent future similar attacks
   - Harden the affected system

6. **Severity Level**: Critical / High / Medium / Low

7. **IOCs (Indicators of Compromise)**: Extract relevant IPs, URLs, patterns

Be precise, technical, and actionable.""")

    def __init__(self, llm):
        super().__init__(llm, "AttackDetectionAgent")
        self.prompt = PromptTemplate(
            template=self.ATTACK_ANALYSIS_PROMPT,
            input_variables=["log_entry", "context"],
        )

        # Attack pattern signatures (shared with the pre-filter and FP guard)
        self.attack_patterns = signatures.ATTACK_PATTERNS

    def execute(
        self, log_entry: str, context: str = "", extra_patterns: Iterable[str] = ()
    ) -> Dict[str, Any]:
        """
        Analyze a log entry for attacks

        Args:
            log_entry: Single log entry to analyze
            context: Additional context information
            extra_patterns: Categories found by aggregate analysis (e.g. a
                brute-force burst) that a single line cannot show on its own

        Returns:
            Detailed attack analysis
        """
        self.log_activity("Analyzing potential attack in log entry")

        detected_attacks = self.detect_attack_type(log_entry)
        for pattern in extra_patterns or ():
            if pattern not in detected_attacks:
                detected_attacks.append(pattern)

        chain = self.prompt | self.llm
        result = chain.invoke(
            {
                "log_entry": wrap_untrusted(log_entry),
                "context": f"{context}\nDetected patterns: {', '.join(detected_attacks) if detected_attacks else 'None (flagged by error/keyword filter)'}",
            }
        )

        return {
            "log_entry": log_entry,
            "detected_patterns": detected_attacks,
            "analysis": result.content,
        }

    def detect_attack_type(self, log_entry: str) -> List[str]:
        """
        Detect attack types using pattern matching

        Args:
            log_entry: Log entry to check

        Returns:
            List of detected attack types
        """
        return signatures.detect_attack_types(log_entry)

    def batch_analyze(
        self,
        log_entries: List[str],
        context: str = "",
        extra_patterns: Mapping[str, List[str]] | None = None,
        occurrences: Mapping[str, int] | None = None,
    ) -> List[Dict[str, Any]]:
        """
        Analyze multiple log entries for attacks.

        Entries are expected to be pre-filtered as suspicious by the caller,
        so every entry is analyzed. Single-line signatures are only one input;
        aggregate detections are passed through ``extra_patterns``.

        Args:
            log_entries: List of log entries
            context: Additional context
            extra_patterns: Per-entry categories from aggregate detection
            occurrences: How many times each entry appeared in the logs

        Returns:
            List of attack analyses
        """
        extra_patterns = extra_patterns or {}
        occurrences = occurrences or {}
        results = []

        for entry in log_entries:
            analysis = self.execute(entry, context, extra_patterns.get(entry, []))
            analysis["occurrences"] = int(occurrences.get(entry, 1))
            results.append(analysis)

        return results
