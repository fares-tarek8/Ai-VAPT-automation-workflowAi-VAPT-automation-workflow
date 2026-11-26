from pathlib import Path
import re
import shutil

def replace_once(path, old, new):
    p = Path(path)
    text = p.read_text()
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"STOP: expected one match in {path}, found {count}. No patch applied.")
    p.write_text(text.replace(old, new, 1))

for name in ("engagement.py", "agent_host.py", "tests/test_metasploit_gateway.py"):
    p = Path(name)
    if not p.exists():
        raise SystemExit(f"STOP: missing {name}")
    shutil.copy2(p, p.with_name(p.name + ".backup-msf-test"))

replace_once(
    "engagement.py",
'''MSF_READ_ONLY_TOOLS = {
    "msf_search_modules",
    "msf_module_info",
    "msf_host_info",
    "msf_service_info",
    "msf_vulnerability_info",
}''',
'''MSF_READ_ONLY_TOOLS = {
    "msf_search_modules",
    "msf_module_info",
    "msf_host_info",
    "msf_service_info",
    "msf_vulnerability_info",
}

# Execution is opt-in per exact module name via MSF_MODULE_ALLOWLIST.
MSF_LAB_TOOLS = MSF_READ_ONLY_TOOLS | {
    "msf_module_check",
    "msf_module_execute",
}'''
)

replace_once(
    "engagement.py",
'''            "allowed_msf_tools": sorted(MSF_READ_ONLY_TOOLS),''',
'''            "allowed_msf_tools": sorted(MSF_LAB_TOOLS),'''
)

replace_once(
    "engagement.py",
'''    data.setdefault("allowed_tools", sorted(ALL_TOOLS))
    return data''',
'''    data.setdefault("allowed_tools", sorted(ALL_TOOLS))
    # Assessment engagements must explicitly opt in to execution tools.
    data.setdefault("allowed_msf_tools", sorted(MSF_READ_ONLY_TOOLS))
    return data'''
)

replace_once(
    "engagement.py",
'''        if tool not in MSF_READ_ONLY_TOOLS:
            raise ScopeError(f"Metasploit tool '{tool}' is not permitted.")''',
'''        if tool not in MSF_LAB_TOOLS:
            raise ScopeError(f"Metasploit tool '{tool}' is not permitted.")'''
)

replace_once(
    "engagement.py",
'''        # Only accept the arguments relevant to each read-only operation.
        if tool == "msf_search_modules":''',
'''        # Module execution is limited to exact names explicitly configured
        # by the operator. Model-supplied target addresses are never trusted.
        if tool in {"msf_module_check", "msf_module_execute"}:
            module_type = args.get("type")
            name = args.get("name")
            options = args.get("options", {})
            if module_type not in {"exploit", "auxiliary"}:
                raise ScopeError("Only exploit and auxiliary modules are permitted.")
            if not isinstance(name, str) or not name.strip() or len(name) > 500:
                raise ScopeError("Invalid Metasploit module name.")
            if not isinstance(options, dict):
                raise ScopeError("Metasploit module options must be an object.")

            configured = {
                item.strip()
                for item in os.environ.get("MSF_MODULE_ALLOWLIST", "").split(",")
                if item.strip()
            }
            if name.strip() not in configured:
                raise ScopeError(
                    "Module is not in MSF_MODULE_ALLOWLIST. Add its exact name "
                    "to the operator-controlled allowlist before testing it."
                )

            safe_options = {}
            for key, value in options.items():
                if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_:.-]{1,80}", key):
                    raise ScopeError("Invalid Metasploit option name.")
                if not (value is None or isinstance(value, (str, int, float, bool))):
                    raise ScopeError("Metasploit option values must be scalar.")
                if isinstance(value, str) and len(value) > 500:
                    raise ScopeError("Metasploit option value is too long.")
                safe_options[key] = value

            # Force both common target option names to the authorized host.
            safe_options.pop("RHOST", None)
            safe_options["RHOSTS"] = dest["ip"]
            safe_args = {
                "type": module_type,
                "name": name.strip(),
                "options": safe_options,
            }

        # Only accept the arguments relevant to each read-only operation.
        elif tool == "msf_search_modules":'''
)

replace_once(
    "agent_host.py",
'''MSF_ALLOWED_TOOLS = {
    "msf_search_modules",
    "msf_module_info",
    "msf_host_info",
    "msf_service_info",
    "msf_vulnerability_info",
}''',
'''MSF_ALLOWED_TOOLS = {
    "msf_search_modules",
    "msf_module_info",
    "msf_host_info",
    "msf_service_info",
    "msf_vulnerability_info",
    "msf_module_check",
    "msf_module_execute",
}'''
)

replace_once(
    "agent_host.py",
'''- Metasploit access is read-only and restricted by the engagement gateway.
- Module information is not proof that a vulnerability exists on the target.
- Never claim a module was checked or executed unless a tool confirms it.
- Do not attempt to call unavailable Metasploit tools.''' ,
'''- Use Metasploit module search and module information to identify relevant modules
  for services and versions discovered on the authorized target.
- Use msf_module_check before execution when the module supports checking.
- You may execute only exact modules permitted by the engagement gateway's
  operator-configured MSF_MODULE_ALLOWLIST. Never attempt to bypass that allowlist.
- The gateway forces the module target to the original authorized target.
- Module information or a successful check is not proof of compromise.
- Never claim a module was checked or executed unless the tool confirms it.
- Do not call session command-write tools or attempt to use unavailable tools.'''
)

p = Path("tests/test_metasploit_gateway.py")
test_text = p.read_text()
test_text += '''

def test_module_execution_denied_without_operator_allowlist(monkeypatch):
    monkeypatch.delenv("MSF_MODULE_ALLOWLIST", raising=False)
    with pytest.raises(ScopeError):
        eng.authorize_msf_call(
            "msf_module_execute",
            "127.0.0.1",
            {
                "type": "exploit",
                "name": "unix/ftp/example",
                "options": {"RHOSTS": "8.8.8.8"},
            },
        )


def test_module_execution_forces_authorized_target(monkeypatch):
    monkeypatch.setenv("MSF_MODULE_ALLOWLIST", "unix/ftp/example")
    result = eng.authorize_msf_call(
        "msf_module_execute",
        "127.0.0.1",
        {
            "type": "exploit",
            "name": "unix/ftp/example",
            "options": {"RHOSTS": "8.8.8.8", "RPORT": 21},
        },
    )
    assert result["name"] == "unix/ftp/example"
    assert result["options"]["RHOSTS"] == "127.0.0.1"
    assert result["options"]["RPORT"] == 21


def test_module_check_forces_authorized_target(monkeypatch):
    monkeypatch.setenv("MSF_MODULE_ALLOWLIST", "unix/ftp/example")
    result = eng.authorize_msf_call(
        "msf_module_check",
        "127.0.0.1",
        {
            "type": "exploit",
            "name": "unix/ftp/example",
            "options": {"RHOSTS": "8.8.8.8"},
        },
    )
    assert result["options"]["RHOSTS"] == "127.0.0.1"


def test_module_execution_rejects_unapproved_module(monkeypatch):
    monkeypatch.setenv("MSF_MODULE_ALLOWLIST", "unix/ftp/approved")
    with pytest.raises(ScopeError):
        eng.authorize_msf_call(
            "msf_module_execute",
            "127.0.0.1",
            {
                "type": "exploit",
                "name": "unix/ftp/not-approved",
                "options": {},
            },
        )


def test_module_execution_rejects_invalid_options(monkeypatch):
    monkeypatch.setenv("MSF_MODULE_ALLOWLIST", "unix/ftp/example")
    with pytest.raises(ScopeError):
        eng.authorize_msf_call(
            "msf_module_execute",
            "127.0.0.1",
            {
                "type": "exploit",
                "name": "unix/ftp/example",
                "options": {"RHOSTS": ["127.0.0.1"]},
            },
        )
'''
p.write_text(test_text)

print("Patch applied.")
