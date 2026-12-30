#!/usr/bin/env python3
import argparse
import json
import os
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from adapters.base import expand_env, C2Error
from adapters.sliver import SliverAdapter
from adapters.adaptix import AdaptixAdapter
from adapters.cobaltstrike import CobaltStrikeAdapter
from adapters.generic_http import GenericHttpAdapter

ADAPTER_CLASSES = {
    "sliver": SliverAdapter,
    "adaptix": AdaptixAdapter,
    "adaptixc2": AdaptixAdapter,
    "cobaltstrike": CobaltStrikeAdapter,
    "cobalt-strike": CobaltStrikeAdapter,
    "cs": CobaltStrikeAdapter,
    "generic_http": GenericHttpAdapter,
    "generic": GenericHttpAdapter,
    "http": GenericHttpAdapter,
}


def load_adapters(config_path):
    with open(config_path, encoding="utf-8") as f:
        raw = expand_env(json.load(f))
    default = raw.get("default") or raw.get("_default")
    if isinstance(raw.get("adapters"), dict):
        mapping = raw["adapters"]
    else:
        mapping = {k: v for k, v in raw.items() if isinstance(v, dict) and not k.startswith("_")}
    adapters = {}
    for name, cfg in mapping.items():
        if not isinstance(cfg, dict):
            continue
        kind = str(cfg.get("kind") or name).lower()
        cls = ADAPTER_CLASSES.get(kind, GenericHttpAdapter)
        adapters[name] = cls(name, cfg)
    if not adapters:
        raise C2Error("no adapters configured in %s" % config_path)
    default_name = os.environ.get("ARTEX_C2_NAME") or default or next(iter(adapters))
    return adapters, default_name


def get_adapter(config_path, name=None):
    adapters, default_name = load_adapters(config_path)
    chosen = name or default_name
    if chosen not in adapters:
        raise C2Error("unknown C2 adapter %r (available: %s)" % (chosen, ", ".join(sorted(adapters))))
    return adapters[chosen]


def build_parser():
    p = argparse.ArgumentParser(prog="c2-adapter", description="ARTEX Arsenal Kit C2 adapter (authorized use only)")
    p.add_argument("--config", default=os.environ.get("ARTEX_C2_CONFIG", "c2-config.json"))
    p.add_argument("--c2", default=None, help="adapter name in config (default: ARTEX_C2_NAME or config default)")
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("status")
    sub.add_parser("sessions")
    sub.add_parser("listeners")
    ex = sub.add_parser("execute")
    ex.add_argument("--session", required=True)
    ex.add_argument("--command", required=True)
    up = sub.add_parser("upload")
    up.add_argument("--session", required=True)
    up.add_argument("--local", required=True)
    up.add_argument("--remote", required=True)
    dn = sub.add_parser("download")
    dn.add_argument("--session", required=True)
    dn.add_argument("--remote", required=True)
    dn.add_argument("--local", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--protocol", default="https")
    gen.add_argument("--host", required=True)
    gen.add_argument("--port", type=int, default=443)
    gen.add_argument("--os", dest="os_name", default="linux")
    gen.add_argument("--arch", default="amd64")
    gen.add_argument("--save", default="")
    gen.add_argument("--format", dest="fmt", default="")
    kill = sub.add_parser("kill")
    kill.add_argument("--session", required=True)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        adapter = get_adapter(args.config, args.c2)
    except Exception as ex:
        print(json.dumps({"ok": False, "error": str(ex)}))
        return 1
    kwargs = {}
    if args.action == "execute":
        kwargs = {"session": args.session, "command": args.command}
    elif args.action == "upload":
        kwargs = {"session": args.session, "local": args.local, "remote": args.remote}
    elif args.action == "download":
        kwargs = {"session": args.session, "remote": args.remote, "local": args.local}
    elif args.action == "generate":
        kwargs = {"protocol": args.protocol, "host": args.host, "port": args.port, "os_name": args.os_name, "arch": args.arch, "save": args.save, "fmt": args.fmt}
    elif args.action == "kill":
        kwargs = {"session": args.session}
    res = adapter.perform(args.action, **kwargs)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
