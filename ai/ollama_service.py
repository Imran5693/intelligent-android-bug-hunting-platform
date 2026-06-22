import json
import urllib.error
import urllib.request


def analyze_findings(scan, model):
    compact_findings = [
        {
            "rule_id": item["rule_id"],
            "title": item["title"],
            "severity": item["severity"],
            "category": item.get("category", "Uncategorized"),
            "description": item["description"],
            "evidence": item["evidence"],
            "remediation": item["remediation"],
        }
        for item in scan["findings"]
    ]
    prompt = (
        "Analyze this authorized Android security scan. Base every claim only on the supplied "
        "current findings; never invent findings, endpoints, severities, or signature failures. "
        "Do not generate exploit code. Return valid JSON only with this exact shape: "
        '{"summary":"...","risk_overview":"...","observations":['
        '{"title":"...","category":"...","severity":"...","evidence":"...","impact":"..."}],'
        '"priorities":[{"action":"...","reason":"..."}]}. '
        "Use the supplied project category verbatim for each observation. Clearly state when "
        "evidence is only a static indicator and needs runtime confirmation.\n\n"
        + json.dumps({"scan_type": scan["scan_type"], "findings": compact_findings}, indent=2)
    )
    payload = json.dumps(
        {
            "model": model,
            "stream": False,
            "messages": [
                {"role": "system", "content": "You are a careful Android security report assistant."},
                {"role": "user", "content": prompt},
            ],
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        "http://127.0.0.1:11434/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError("Ollama is not reachable at http://127.0.0.1:11434") from exc
    raw_output = result.get("message", {}).get("content", "").strip()
    if not raw_output:
        raise RuntimeError("Ollama returned an empty response.")
    cleaned = raw_output
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1]
        cleaned = cleaned.rsplit("```", 1)[0].strip()
    try:
        analysis = json.loads(cleaned)
    except json.JSONDecodeError:
        analysis = {
            "summary": raw_output,
            "risk_overview": "The model returned unstructured text; review the raw response.",
            "observations": [],
            "priorities": [],
        }
    analysis["model"] = model
    analysis["raw_output"] = raw_output
    return analysis
