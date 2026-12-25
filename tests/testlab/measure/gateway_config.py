"""The config of a gateway under test, a Caddyfile (docs/gateway/02-betrieb.md, "Konfiguration ändern"). For the
harnesses group, group/hardening and group-lab.
"""
import json


def schild_option(gateway, modules):
    """The lines of the global option schild: the settings of the gateway, and a block for each module."""
    return _block("schild", {**gateway, **modules}, "\t")


def _block(name, settings, indent):
    lines = [indent + name + " {"]
    for key, value in settings.items():
        if isinstance(value, dict):
            lines += _block(key, value, indent + "\t")
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            for entry in value:
                lines += _block(key, entry, indent + "\t")
        elif isinstance(value, list):
            lines.append(" ".join([indent + "\t" + key, *map(_word, value)]))
        else:
            lines.append("%s\t%s %s" % (indent, key, _word(value)))
    return lines + [indent + "}"]


def _word(value):
    if isinstance(value, bool):
        return "on" if value else "off"
    return json.dumps(value, ensure_ascii=False) if isinstance(value, str) else str(value)


def old_schild_yaml(gateway, modules, site):
    """The same settings as a release up to 0.1.0-alpha.17 reads them: all in schild.yaml (JSON is YAML too), site is
    what stood there beside them. For the scenarios with mixed versions."""
    old = {"config_version": 0, **site, "storage": {"path": gateway["data_dir"]}}
    if "node_name" in gateway:
        old["node_name"] = gateway["node_name"]
    listen = dict(site.get("listen", {}))
    for name, settings in modules.items():
        if name in ("dashboard", "metrics"):
            listen[name] = settings["listen"]
        elif name == "allowlist":
            old["allowlist"] = settings["entries"]
        else:
            old[{"agentapi": "agent_api", "waf": "rules"}.get(name, name)] = settings
    old["listen"] = listen
    return json.dumps(old, indent=2) + "\n"
