# Intelligent Bug Hunting Platform — Demonstration Narration

## Slide 1 — Introduction

“This project is an Intelligent Bug Hunting Platform for authorized Android device and APK security testing. It combines deterministic scanning, a Flask dashboard, and local Ollama analysis.”

## Slide 2 — Prototype status

“The implemented system is complete enough for a student prototype. It demonstrates every major workflow, but it is not presented as a production antivirus.”

## Slides 3–5 — Problem and requirements

“The platform brings device checks, APK analysis and reporting into one local interface. It requires Python and Flask, SQLite, Android Studio with SDK and ADB, an emulator or USB-debugging-enabled phone, and Ollama with qwen2.5-coder:14b.”

## Slides 6–8 — Architecture and categories

“The design follows three tiers: presentation, application and data. Findings map directly to the project’s device and application security categories.”

## Slides 9–13 — Findings

“The signed DIVA training APK produces ten indicators. Each rule includes evidence, severity, category and remediation. Static indicators identify suspicious patterns; source-level or runtime analysis confirms exploitability.”

Mention one example from each group:

- Cleartext HTTP under Insecure Network Communication.
- Hardcoded credentials and weak provider access under Broken Authentication.
- Local storage, sensitive logging and backup exposure under Insecure Data Storage.
- SQL injection, improper input validation, exported components and debugging under Code Quality.

## Slide 14 — AI assistant

“The local Ollama model does not replace the scanner. It receives only current structured findings and produces an executive summary, categorized observations and remediation priorities. The dashboard immediately displays progress and retains the raw model output for review.”

## Slides 15–16 — Report and live demo

“The report preserves deterministic evidence separately from AI interpretation. During the live demo I connect the emulator, scan the device, upload the signed APK, inspect evidence, run AI analysis and open the report.”

## Slides 17–18 — Limitations and conclusion

“The prototype does not inspect encrypted payloads or reproduce vendor hardware weaknesses. Future work includes JADX, controlled dynamic analysis, RAG and a larger validation dataset. The current outcome is a safe, explainable and locally operated academic prototype.”
