"""The config of a gateway under test, a Caddyfile (docs/gateway/02-betrieb.md, "Konfiguration ändern"). For the
harnesses group, group/hardening and group-lab.
"""
import json


def schild_option(gateway, modules):
    """The lines of the global option schild: the settings of the gateway, and a block for each module."""
    return _block("schild", {**gateway, **modules}, "\t")


# What stands behind the name of a block, and which blocks are off without a word.
_ARGUMENTS = {"dashboard": ["listen"], "agent_api": ["listen"], "integration_api": ["listen"], "metrics": ["listen"],
              "cluster": ["listen"], "agents": ["listen"], "otlp": ["endpoint"], "nats": ["urls"],
              "tls": ["cert_file", "key_file"], "key": ["keyid"], "entry": ["address"]}
_OFF_BY_DEFAULT = ("integration_api", "cluster", "agents", "otlp", "nats")
_ONE_OF = {"keys": "key", "entries": "entry"}


def _block(name, settings, indent):
    settings = dict(settings)
    head = indent + name
    if not settings.pop("enabled", name not in _OFF_BY_DEFAULT):
        return [head + " off"]
    for key in _ARGUMENTS.get(name, []):
        value = settings.pop(key, None)
        if value is not None:
            head += "".join(" " + _word(v) for v in (value if isinstance(value, list) else [value]))
    if not settings:
        return [head]
    lines = [head + " {"]
    for key, value in settings.items():
        if isinstance(value, dict):
            lines += _block(key, value, indent + "\t")
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            for entry in value:
                lines += _block(_ONE_OF.get(key, key), entry, indent + "\t")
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
            old["allowlist"] = [_old_entry(e) for e in settings["entries"]]
        elif name == "geo":
            old["geo"] = {"db_path": settings["database_file"]}
        elif name == "bots":
            old["bots"] = {"ranges_fetch": settings["auto_update"]}
        else:
            old[{"server_check": "host_check", "waf": "rules"}.get(name, name)] = settings
    old["listen"] = listen
    return json.dumps(old, indent=2) + "\n"


def _old_entry(entry):
    entry = dict(entry)
    address = entry.pop("address")
    kind = "cidr" if "/" in address else "ip" if address.replace(".", "").isdigit() or ":" in address else "host"
    return {kind: address, **entry}
