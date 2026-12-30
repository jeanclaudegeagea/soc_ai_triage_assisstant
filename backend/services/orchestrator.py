from collections import Counter
from typing import Dict, Any, List, Tuple
import json
import math
import os
import re
from agents import (
    LogAnalysisAgent,
    AttackDetectionAgent,
    CorrelationAgent,
    ChatAgent,
    ReportGenerationAgent,
)
from services.mitre_mapper import MitreMapper
from services import signatures

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_NEGATION_RE = re.compile(
    r"(?i)\b(not|no|never|unlikely|unrelated|irrelevant|ruled? out|does ?n[o']t|doesn't|isn't|is not|n/a)\b"
)
_SECTION_HEADING_RE = re.compile(r"^(#+\s+.+|\d+[.)]\s*\*\*[^*]+\*\*.*|\*\*[^*]+\*\*:?\s*)$")
_ITEM_PREFIX_RE = re.compile(r"^(\d+[.)]|[-*•])\s+")


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


class SOCOrchestrator:
    """
    Main orchestrator that coordinates all agents for complete security analysis
    """

    def __init__(self, llm):
        """
        Initialize orchestrator with all agents

        Args:
            llm: Language model instance
        """
        self.llm = llm

        # Initialize all agents
        self.log_analysis_agent = LogAnalysisAgent(llm)
        self.attack_detection_agent = AttackDetectionAgent(llm)
        self.correlation_agent = CorrelationAgent(llm)
        self.chat_agent = ChatAgent(llm)
        self.report_agent = ReportGenerationAgent(llm)
        self.mitre_mapper = MitreMapper()

        print("[Orchestrator] All agents initialized")

    def analyze_logs(
        self, logs: str, role: str = "SOC Analyst", pattern: str = "general"
    ) -> Dict[str, Any]:
        """
        Perform comprehensive log analysis using all agents

        Args:
            logs: Raw log data
            role: Analyst role/context
            pattern: Specific pattern to focus on

        Returns:
            Complete analysis results
        """
        print("\n" + "=" * 80)
        print("STARTING COMPREHENSIVE SECURITY ANALYSIS")
        print("=" * 80 + "\n")

        results = {}
        max_attack_analyses = _int_env("MAX_ATTACK_ANALYSES", 20)
        max_correlation_groups = _int_env("MAX_CORRELATION_GROUPS", 10)

        # Step 1: Extract metrics and basic analysis
        print("📊 Step 1: Extracting metrics and performing initial analysis...")
        metrics = self.log_analysis_agent.extract_metrics(logs)

        # One entry per distinct line, with its occurrence count. Order:
        # signature hits first, then most frequent, then first appearance —
        # deterministic, and the riskiest lines survive any truncation.
        occurrences = Counter(metrics["suspicious_lines"])
        brute_force_lines = set()
        if metrics.get("brute_force_sources"):
            brute = signatures.find_brute_force(logs.splitlines())
            for info in brute.values():
                brute_force_lines |= info["lines"]
        line_categories = {}
        for line in occurrences:
            categories = signatures.detect_attack_types(line)
            if line in brute_force_lines and "brute_force" not in categories:
                categories.append("brute_force")
            line_categories[line] = categories
        suspicious_logs = sorted(
            occurrences,
            key=lambda line: (0 if line_categories[line] else 1, -occurrences[line]),
        )

        analysis_summary = self.log_analysis_agent.execute(
            role, logs, pattern, priority_lines=suspicious_logs
        )

        results["metrics"] = metrics
        results["analysis_summary"] = analysis_summary

        print(f"   ✓ Found {metrics['event_count']} total events")
        print(f"   ✓ Identified {len(metrics['error_lines'])} error/suspicious events")
        print(
            f"   ✓ Detected {len(metrics['attack_lines'])} potential attack indicators"
        )

        # Step 2: Detailed attack analysis
        print("\n🔍 Step 2: Performing detailed attack analysis...")
        attack_details = []
        to_analyze = suspicious_logs[:max_attack_analyses]
        skipped = suspicious_logs[max_attack_analyses:]

        if to_analyze:
            attack_details = self.attack_detection_agent.batch_analyze(
                to_analyze,
                context=f"Total events: {metrics['event_count']}",
                extra_patterns={
                    line: ["brute_force"] for line in to_analyze if line in brute_force_lines
                },
                occurrences=occurrences,
            )
            print(f"   ✓ Analyzed {len(attack_details)} suspicious log entries")
        else:
            print("   ℹ No suspicious log entries detected")

        results["coverage"] = {
            "suspicious_unique": len(suspicious_logs),
            "suspicious_total": sum(occurrences.values()),
            "analyzed": len(to_analyze),
            "not_analyzed": len(skipped),
            "not_analyzed_with_signatures": sum(1 for l in skipped if line_categories[l]),
        }
        if skipped:
            print(f"   ⚠ {len(skipped)} suspicious entries exceeded the analysis cap")

        for attack in attack_details:
            attack["mitre_attack"] = self.mitre_mapper.map_attack(
                log_entry=attack.get("log_entry", ""),
                detected_patterns=attack.get("detected_patterns", []),
            )

        results["attack_details"] = attack_details

        # Step 3: Correlation and false positive detection
        print("\n🔗 Step 3: Correlating events and detecting false positives...")
        correlation_results = []

        if suspicious_logs:
            # Group related events
            event_groups = self.correlation_agent.group_related_events(
                suspicious_logs, window_seconds=300
            )

            print(f"   ✓ Identified {len(event_groups)} correlation groups")

            # Analyze each group
            for group in event_groups[:max_correlation_groups]:
                corr_result = self.correlation_agent.execute(
                    group, metadata={"system_info": "Production environment"}
                )
                corr_result["mitre_attack"] = self.mitre_mapper.map_correlation_group(
                    corr_result.get("events", [])
                )
                correlation_results.append(corr_result)

            # Count false positives
            fp_count = sum(
                1
                for cr in correlation_results
                if cr.get("auto_fp_detection", {}).get("likely_false_positive")
            )
            print(f"   ✓ Detected {fp_count} likely false positives")

        results["correlation_results"] = correlation_results

        # Step 3.5: Derive triage metadata for API responses
        severity, severity_score = self._estimate_severity(
            occurrences=occurrences,
            line_categories=line_categories,
            correlation_results=correlation_results,
        )
        recommendations = self._extract_recommendations(
            attack_details=attack_details, correlation_results=correlation_results
        )
        cves = self._extract_cves(analysis_summary, attack_details)
        potential_impact = self._derive_potential_impact(
            attack_details, analysis_summary
        )

        results["severity"] = severity
        results["severity_score"] = severity_score
        results["recommendations"] = recommendations
        results["cves"] = cves
        results["potential_impact"] = potential_impact
        results["mitre_summary"] = self.mitre_mapper.summarize(attack_details)

        # Step 4: Generate comprehensive report
        print("\n📄 Step 4: Generating comprehensive security report...")
        report = self.report_agent.execute(
            analysis_summary=analysis_summary,
            attack_details=attack_details,
            correlation_results=correlation_results,
            metrics=metrics,
        )

        results["report"] = report
        print("   ✓ Report generated successfully")

        print("\n" + "=" * 80)
        print("ANALYSIS COMPLETE")
        print("=" * 80 + "\n")

        return results

    def _estimate_severity(
        self,
        occurrences: Counter,
        line_categories: Dict[str, List[str]],
        correlation_results: List[Dict[str, Any]],
    ) -> Tuple[str, int]:
        """
        Deterministic-first scoring.

        - Repeated lines add weight (log-scaled) instead of collapsing to one.
        - Signature hits count across ALL suspicious lines, not only the ones
          that fit under the LLM analysis cap.
        - Only the normalized verdict is used; raw LLM prose is never searched.
        - A FALSE_POSITIVE verdict can lower the score only for groups with no
          attack-signature match, and never below the category floor, so text
          injected into logs cannot talk the score down.
        """
        unique_count = len(occurrences)
        total_count = sum(occurrences.values())
        repetition_bonus = (
            min(30, int(round(4 * math.log2(1 + total_count - unique_count))))
            if total_count > unique_count
            else 0
        )
        categories = {c for cats in line_categories.values() for c in cats}
        signature_lines = sum(1 for cats in line_categories.values() if cats)

        true_positive_groups = 0
        false_positive_groups = 0
        for corr in correlation_results:
            verdict = str(
                corr.get("verdict")
                or (corr.get("correlation_structured") or {}).get("verdict")
                or ""
            ).upper()
            has_signature = bool(corr.get("signature_matches")) or any(
                signatures.detect_attack_types(e) for e in corr.get("events", [])
            )
            if verdict == "TRUE_POSITIVE":
                true_positive_groups += 1
            elif verdict == "FALSE_POSITIVE" and not has_signature:
                false_positive_groups += 1

        score = (
            unique_count * 3
            + repetition_bonus
            + signature_lines * 12
            + true_positive_groups * 10
            - false_positive_groups * 6
        )
        floor = signatures.severity_floor(categories)
        score = min(100, max(0, floor, score))

        if score >= 80:
            severity = "Critical"
        elif score >= 60:
            severity = "High"
        elif score >= 30:
            severity = "Medium"
        else:
            severity = "Low"

        return severity, score

    def _extract_recommendations(
        self,
        attack_details: List[Dict[str, Any]],
        correlation_results: List[Dict[str, Any]],
    ) -> List[str]:
        recs: List[str] = []

        for attack in attack_details:
            recs.extend(
                self._parse_recommendations_from_text(attack.get("analysis", ""))
            )

        for corr in correlation_results:
            struct = corr.get("correlation_structured", {})
            direct_recs = corr.get("recommendations", [])
            if isinstance(direct_recs, list):
                recs.extend(
                    [str(item).strip() for item in direct_recs if str(item).strip()]
                )
            struct_recs = struct.get("recommendations", [])
            if isinstance(struct_recs, list):
                recs.extend(
                    [str(item).strip() for item in struct_recs if str(item).strip()]
                )

            recs.extend(
                self._parse_recommendations_from_text(
                    corr.get("correlation_analysis", "")
                )
            )

            parsed = self._try_parse_json(corr.get("correlation_analysis", ""))
            if isinstance(parsed, dict):
                parsed_recs = parsed.get("recommendations", [])
                if isinstance(parsed_recs, list):
                    recs.extend(
                        [str(item).strip() for item in parsed_recs if str(item).strip()]
                    )

        # Preserve order and deduplicate
        unique_recs = list(dict.fromkeys([r for r in recs if r]))
        return (
            unique_recs[:10]
            if unique_recs
            else ["Review generated report for detailed actions."]
        )

    def _is_section_heading(self, line: str) -> bool:
        return bool(_SECTION_HEADING_RE.match(line.strip()))

    def _section_items(self, text: str, heading_keyword: str, limit: int) -> List[str]:
        """
        Collect the items listed under a heading that contains `heading_keyword`.

        Numbered items ("1. Block the IP") belong to the section; only a
        heading-styled line ("6. **Severity Level**", "## Next") ends it.
        """
        if not text:
            return []

        extracted: List[str] = []
        in_section = False
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            heading = self._is_section_heading(line)
            if heading or (not in_section and len(line) < 80):
                if heading_keyword in line.lower():
                    in_section = True
                    # "5. **Defensive Recommendations**: block X" - keep inline text
                    inline = re.sub(r"^.*?\*\*[^*]+\*\*\s*:?\s*", "", line) if heading else ""
                    if inline and not inline.endswith(":"):
                        extracted.append(inline)
                    continue
                if heading and in_section:
                    break
            if in_section:
                cleaned = _ITEM_PREFIX_RE.sub("", line).strip(" -*\t")
                if cleaned and not cleaned.endswith(":"):
                    extracted.append(cleaned)

        return extracted[:limit]

    def _parse_recommendations_from_text(self, text: str) -> List[str]:
        return self._section_items(text, "recommendation", 5)

    def _extract_cves(
        self, analysis_summary: str, attack_details: List[Dict[str, Any]]
    ) -> List[str]:
        """Extract CVE IDs, skipping ones the text explicitly says do not apply."""
        text_parts = [analysis_summary] + [
            a.get("analysis", "") for a in attack_details
        ]
        combined = "\n".join([t for t in text_parts if t])

        found: List[str] = []
        for match in _CVE_RE.finditer(combined):
            # Sentence containing the match
            left = max(
                combined.rfind(".", 0, match.start()),
                combined.rfind("\n", 0, match.start()),
                combined.rfind(";", 0, match.start()),
            ) + 1
            right_candidates = [
                i for i in (
                    combined.find(". ", match.end()),
                    combined.find("\n", match.end()),
                    combined.find(";", match.end()),
                ) if i != -1
            ]
            right = min(right_candidates) if right_candidates else len(combined)
            if _NEGATION_RE.search(combined[left:right]):
                continue
            found.append(match.group().upper())
        return list(dict.fromkeys(found))

    def _derive_potential_impact(
        self, attack_details: List[Dict[str, Any]], analysis_summary: str
    ) -> str:
        for attack in attack_details:
            impact_lines = self._section_items(
                attack.get("analysis", ""), "potential impact", 3
            )
            if impact_lines:
                return " ".join(impact_lines)

        return analysis_summary[:300]

    def _try_parse_json(self, text: str) -> Any:
        if not text:
            return None

        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return None

        try:
            return json.loads(match.group(0))
        except Exception:
            return None

    def ask_question(
        self, logs: str, report: str, question: str, role: str = "SOC Analyst"
    ) -> str:
        """
        Answer questions about the analysis

        Args:
            logs: Original logs
            report: Generated report
            question: User question
            role: Analyst role

        Returns:
            Answer to the question
        """
        return self.chat_agent.execute(role, logs, report, question)

    def export_results(self, results: Dict[str, Any], output_dir: str = "./output"):
        """
        Export analysis results to files

        Args:
            results: Analysis results
            output_dir: Output directory
        """
        import os
        from datetime import datetime

        os.makedirs(output_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Export text report
        report_file = os.path.join(output_dir, f"security_report_{timestamp}.txt")
        with open(report_file, "w") as f:
            f.write(results["report"])

        print(f"✓ Report exported to: {report_file}")

        # Export JSON data
        json_file = os.path.join(output_dir, f"analysis_data_{timestamp}.json")
        self.report_agent.export_json(
            {
                "metrics": results["metrics"],
                "analysis_summary": results["analysis_summary"],
                "attack_count": len(results["attack_details"]),
                "correlation_count": len(results["correlation_results"]),
            },
            json_file,
        )

        print(f"✓ Data exported to: {json_file}")

        return {"report_file": report_file, "json_file": json_file}


