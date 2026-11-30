# AI-Assisted VAPT Automation Workflow

An experimental AI-assisted Vulnerability Assessment and Penetration Testing (VAPT) project built using Python, FastAPI, NVIDIA NIM, and the Model Context Protocol (MCP).

## Project Objectives

- Integrate security assessment evidence into a unified workflow.
- Generate structured security findings.
- Use artificial intelligence to summarize and prioritize findings.
- Enforce authorization and scope restrictions.
- Provide security recommendations for human review.

## Current Features

### Backend and AI Integration

- FastAPI backend.
- NVIDIA NIM integration.
- MCP-based tool architecture.
- Pydantic response validation.
- Team API key authentication.

### Security Assessment Components

- Nmap integration.
- HTTP enumeration.
- TLS configuration analysis.
- Nuclei integration.
- Website crawling and endpoint discovery.
- Burp Suite MCP evidence integration.
- HTTP security header analysis.

### Reporting and Triage

- Structured security findings.
- Severity and confidence classification.
- Evidence-based reporting.
- Finding deduplication.
- AI-generated summaries and recommendations.
- Triage summary validation.
- Crawl statistics and page inventory.
- Mandatory human review.

### Authorization and Safety

- Target allowlist validation.
- Engagement-based authorization.
- Time-limited engagement records.
- Tool-level permission management.
- Tool-call budgets.
- Hash-chained audit logging.
- Fail-closed authorization checks.

Execution-related functionality remains subject to security review.

## Project Structure

| File                 | Responsibility            |
| -------------------- | ------------------------- |
| `vapt_api.py`        | FastAPI backend           |
| `agent_host.py`      | AI integration and triage |
| `mcp_server.py`      | MCP tool interface        |
| `engagement.py`      | Engagement authorization  |
| `scope_manager.py`   | Target scope validation   |
| `tools.py`           | Assessment components     |
| `findings.py`        | Structured findings       |
| `nmap_skill.py`      | Nmap integration          |
| `http_enum_skill.py` | HTTP enumeration          |
| `crawler.py`         | Website crawling          |
| `burp_reader.py`     | Burp evidence retrieval   |
| `burp_analysis.py`   | HTTP evidence analysis    |
| `requirements.txt`   | Python dependencies       |
| `test_triage.py`     | Triage validation tests   |
| `tests/`             | Automated tests           |

## Requirements

- Python 3.11 or a compatible version.
- Git.
- NVIDIA NIM credentials.
- Python dependencies listed in `requirements.txt`.

External security integrations include Nmap, Nuclei and Burp Suite.

## Installation

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Verify dependencies:

```bash
python -m pip check
```

## Testing

Run the automated tests:

```bash
python -m pytest tests/ -q
```

Run the offline triage validation tests:

```bash
python test_triage.py
```

The triage tests cover:

- Clean summaries.
- Duplicated structured content.
- Extra whitespace.
- Empty summary rejection.

## Security and Privacy

- Only assess explicitly authorized systems.
- Never commit API keys, passwords or access tokens.
- Keep engagement records and audit logs outside version control.
- Treat captured target data as untrusted.
- Independently verify AI-generated findings.
- Do not treat automated findings as proof of exploitation.

## Project Status

The project is under active development.

Backend integration, evidence collection, structured reporting and triage validation have been implemented. Additional security testing, authorization verification, evidence redaction and deployment hardening remain necessary.

This project is intended for authorized security research and educational purposes.
