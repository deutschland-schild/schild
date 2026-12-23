"""The config of a gateway under test: a schild.yaml, and the settings of its modules, which live in Caddy's JSON
only (docs/gateway/02-betrieb.md, "Einstellungen der Module"). For the harnesses group, group/hardening and group-lab.
"""
import json


def with_modules(adapted, modules):
    """The JSON that `schild adapt` printed, with the settings of these modules. The modules not named here keep
    their defaults."""
    config = json.loads(adapted)
    config["apps"]["schild"]["modules"].update(modules)
    return json.dumps(config, indent=2) + "\n"


def old_schild_yaml(site, modules):
    """The same settings as a release up to 0.1.0-alpha.17 reads them: all in schild.yaml (JSON is YAML too).
    For the scenarios with mixed versions."""
    old = dict(site, listen=dict(site.get("listen", {}), dashboard=modules["dashboard"]["listen"]))
    for name, settings in modules.items():
        if name == "allowlist":
            old["allowlist"] = settings["entries"]
        elif name != "dashboard":
            old[{"agentapi": "agent_api", "waf": "rules"}.get(name, name)] = settings
    return json.dumps(old, indent=2) + "\n"
