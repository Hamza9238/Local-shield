# Engineering Security & Deployment Handbook

## Local Model Deployment Standards
All production LLMs must be served locally via Ollama, vLLM, SGLang, or llama.cpp on the air-gapped internal network.
Only `.safetensors` and `.gguf` weight formats are approved. Pickle-based formats (`.bin`, `.pkl`, `.pt`) are prohibited.

## Database Access Policy
AI assistants must connect exclusively with read-only database credentials.
Queries are validated by the sqlglot AST gateway with a 10-second timeout and 100-row cap.
Direct write operations (`INSERT`, `UPDATE`, `DELETE`, `DROP`) are strictly prohibited.

## Incident Escalation
Production gateway alerts route to the Platform Security on-call rotation via internal paging.
