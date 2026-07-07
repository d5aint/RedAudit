"""
src/red_audit/reporting/ai.py - AI Analysis & Summary Generation (Local & Remote)
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import ipaddress
import json
from typing import Any

from ollama import Client

from red_audit.reporting.finding import Finding
from red_audit.utils.logger import log


class IntelligenceEngine:
    """
    Responsible for executing LLM inference tasks based on provided payloads.
    """

    def __init__(self, ai_host: str, module_configs: dict[str, Any], ai_config: dict[str, Any] | None = None) -> None:
        """
        Constructor accepts configuration via parameters.
        """

        self.ai_host = ai_host
        self.module_configs = module_configs or {}
        self.ai_config = ai_config or {}
        self._client: Client | None = None

    def _check_ollama_reachable(self) -> bool:
        """
        Verifies Ollama is reachable by calling the lightweight list() endpoint.
        WHY: uses the same Client the tests mock — avoids a raw requests.get that
             bypasses @patch('Client') and causes false connectivity failures in tests.
        """
        try:
            if self._client is None:
                self._client = Client(host=self.ai_host)
            self._client.list()
            return True
        except Exception:
            return False

    def execute(self, payload: dict[str, Any]) -> dict[str, Any]:
        """
        Primary execution entry point.
        """

        try:
            findings: list[Finding] = payload.get("findings", [])
            module_name: str = payload.get("module_name", "general")
            target_name: str = payload.get("target_name", "unknown")
            loot_context: str = payload.get("loot_context", "")
            is_strategic: bool = payload.get("is_strategic", False)

            log.debug(f"[*] Module Name: {module_name}, Total Findings: {len(findings)}...")

            if not findings:
                return {
                    "status": "skipped",
                    "summary": "No vulnerabilities were discovered."
                }

            if module_name != "passive" and module_name != "network":
                target_findings = [
                    f for f in findings
                    if f.severity in ["Critical", "High", "Medium"]
                ]
            else:
                target_findings = findings

            if not target_findings and not is_strategic:
                return {
                    "status": "skipped",
                    "summary": "No high-value vulnerabilities discovered. Skipping."
                }

            if not self._check_ollama_reachable():
                log.error(f"[!] Ollama is not reachable at {self.ai_host}. Is the service running? (sudo systemctl status ollama)")
                return {
                    "status": "error",
                    "summary": f"⚠️ Ollama unreachable at {self.ai_host}. Run: sudo systemctl start ollama"
                }

            log.debug(f"[*] target_findings {len(target_findings)}...")

            # 1. Resolve Configuration Prefix dynamically using local variables from payload
            is_single_host = self._check_if_single_host(target_name)
            prefix = "single_host" if is_single_host else module_name

            # 2. Extract Context Limits (Fallback safely)
            ctx_info = self.module_configs.get(
                prefix,
                {"temp": 0.0, "ctx": 2048, "label": f"{prefix.capitalize()} Analysis"}
            )

            # 3. Dynamically map the prefix to the explicit keys from registry.py
            default_sys = "You are an expert security auditor. Summarize these findings."
            system_prompt_str = self.ai_config.get(
                f"{prefix}_system_prompt",
                self.ai_config.get("system_prompt", default_sys)
            )
            #log.debug(f"[*] system prompt: {system_prompt_str}")

            user_prompt_template = self.ai_config.get(
                f"{prefix}_user_prompt",
                self.ai_config.get("user_prompt", "{context_string}")
            )
            #log.debug(f"[*] user prompt template: {user_prompt_template}")

            # 4. Build the final prompt with context
            findings_json = json.dumps(
                [
                    {
                        "title": f.title,
                        "severity": f.severity,
                        "target": f.affected_object,
                        "category": f.category,
                        "description": f.description,
                        "evidence": f.evidence,
                        "mitre": f.mitre_attack_id,
                    }
                    for f in target_findings
                ],
                indent=2
            )
            context_string = f"```json\n{findings_json}\n```"

            if loot_context:
                context_string += f"\n\n--- LOOT CONTEXT ---\n{loot_context}"

            final_prompt = user_prompt_template.format(context_string=context_string)
            #log.debug(f"[*] final user prompt: {final_prompt}")

            # 5. Execute the AI inference
            log.info("[*] Transmitting data to AI.")
            log.debug(
                f"[*] Transmitting data to Ollama API at {self.ai_host} "
                f"(Context: {ctx_info.get('label', 'Analysis')})..."
            )

            log.debug(f"[*] Final user prompt sent to model (truncated to 500 characters):\n{final_prompt[:500]}")
            # Pass ctx_info directly into the model call
            response = self._call_ai_model(system_prompt_str, final_prompt, ctx_info, prefix)

            return {
                "status": "completed",
                "summary": response.get("response", ""),
                "confidence": response.get("confidence", 0.0),
                "tokens_used": response.get("tokens_used", 0)
            }

        except Exception as e:
            log.error(f"[-] IntelligenceEngine execution failed: {e}")
            return {
                "status": "error",
                "summary": f"⚠️ *AI Analysis failed {str(e)}*",
                "error": str(e)
            }

    def _check_if_single_host(self, target_name: str) -> bool:
        """
        Determines if the target is a single host for context optimization.
        """

        try:
            ip = ipaddress.ip_address(target_name)
            return ip.is_private and not ip.is_loopback
        except ValueError:
            return False

    def _call_ai_model(self, system_prompt: str, user_prompt: str, ctx_info: dict[str, Any], prefix: str) -> dict[str, Any]:
        """
        Makes the actual API call to the Ollama AI service.
        """

        if self._client is None:
            self._client = Client(host=self.ai_host)

        ctx_size = int(ctx_info.get("ctx", 1024))
        temperature = float(ctx_info.get("temp", 0.0))

        # --- Robust Model Resolution Logic ---
        module_data = self.module_configs.get(prefix, {})
        m_key: str | None = None
        model_name = None

        log.debug(f"[*] module data: {module_data}")
        if isinstance(module_data, dict) and "model_key" in module_data:

            # Step A: Get the key (e.g., 'passive' -> 'passive_ai_model')
            m_key = module_data["model_key"]

            # Step B: Get actual model string from ai_config (e.g., 'passive_ai_model' -> 'xploiter/...')
            model_name = self.ai_config.get(m_key)
        else:
            # Fallback if prefix is already a direct key in ai_config or no mapping exists
            model_name = self.ai_config.get(prefix)

        log.debug(f"[*] model key: {m_key} | model name: {model_name}")

        # SAFETY CHECK: Prevent 400 Error by validating model_name before API call
        if not model_name:
            log.error(f"[-] Model Resolution Failed! Prefix '{prefix}' did not map to a valid model in registry.")
            return {
                "status": "error",
                "summary": f"⚠️ AI Error: No model found for module '{prefix}'. Check your registry mappings.",
                "confidence": 0.0
            }

        log.debug(f"[*] Calling Ollama with model_name: {model_name}")
        log.debug(f"[*] system: {system_prompt}")
        log.debug(f"[*] user: {user_prompt}")

        response = self._client.chat(
            model=model_name,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            options={
                "temperature": temperature,
                "num_ctx": ctx_size,
                "num_predict": ctx_size + 100
            }
        )

        eval_count = getattr(response, 'eval_count', 0)
        prompt_eval_count = getattr(response, 'prompt_eval_count', 0)
        total_tokens = eval_count + prompt_eval_count

        confidence = 0.0
        if ctx_size > 0:
            confidence = total_tokens / (ctx_size + 100)

        message = getattr(response, 'message', {})
        content = getattr(message, 'content', '') if hasattr(message, 'content') else ''

        return {
            "response": content,
            "confidence": confidence,
            "tokens_used": total_tokens
        }

# --- Factory Function for Worker Creation ---
def create_intelligence_engine(ai_host: str = "", module_configs: dict[str, Any] | None = None, ai_config: dict[str, Any] | None = None) -> IntelligenceEngine:
    """
    Factory function for creating IntelligenceEngine worker.
    Enforces hub-and-spoke pattern - configuration via parameter or registry.
    """

    return IntelligenceEngine(
        ai_host=ai_host,
        module_configs=module_configs or {},
        ai_config=ai_config or {}
    )
