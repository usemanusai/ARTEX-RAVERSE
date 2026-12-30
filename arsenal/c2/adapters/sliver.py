import os
import tempfile

from .base import Adapter, C2Error, check_single_line


class SliverAdapter(Adapter):
    defaults = {
        "status": ["sessions", "beacons", "jobs"],
        "sessions": ["sessions", "beacons"],
        "listeners": ["jobs"],
    }

    def _rc_lines(self, action, values):
        cmap = self.cfg.get("command_map") or {}
        if action in cmap:
            return [str(line).format(**values) for line in cmap[action]]
        if action in self.defaults:
            return list(self.defaults[action])
        if action == "execute":
            return ["use %s" % values["session"], "execute %s" % values["command"]]
        if action == "upload":
            return ["use %s" % values["session"], "upload %s %s" % (values["local"], values["remote"])]
        if action == "download":
            return ["use %s" % values["session"], "download %s %s" % (values["remote"], values["local"])]
        if action == "generate":
            line = "generate --%s %s:%s --os %s --arch %s --save %s" % (
                values.get("protocol", "https"), values["host"], values["port"],
                values["os"], values["arch"], values["save"])
            return [line]
        if action == "kill":
            return ["use %s" % values["session"], "close"]
        raise C2Error("sliver: unsupported action %s" % action)

    def _run_rc(self, action, values):
        lines = self._rc_lines(action, values)
        for line in lines:
            check_single_line("rc line", line)
        client = self.cfg.get("client_bin", "sliver-client")
        args = [client] + [str(a) for a in (self.cfg.get("client_args") or [])]
        cfg_path = self.cfg.get("config_path")
        if cfg_path:
            args += [self.cfg.get("config_flag", "--config"), cfg_path]
        fd, path = tempfile.mkstemp(prefix="sliver-rc-", suffix=".rc", text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            args += [self.cfg.get("rc_flag", "--rc"), path]
            res = self.run_cli(args)
            res["rc_commands"] = len(lines)
            return res
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def status(self):
        return self._run_rc("status", {})

    def sessions(self):
        return self._run_rc("sessions", {})

    def listeners(self):
        return self._run_rc("listeners", {})

    def execute(self, session, command):
        check_single_line("session", session)
        check_single_line("command", command)
        if not session or not command:
            raise C2Error("session and command are required")
        return self._run_rc("execute", {"session": session, "command": command})

    def upload(self, session, local, remote):
        for k, v in (("session", session), ("local", local), ("remote", remote)):
            check_single_line(k, v)
        return self._run_rc("upload", {"session": session, "local": local, "remote": remote})

    def download(self, session, remote, local):
        for k, v in (("session", session), ("remote", remote), ("local", local)):
            check_single_line(k, v)
        return self._run_rc("download", {"session": session, "remote": remote, "local": local})

    def generate(self, protocol="https", host="", port=443, os_name="linux", arch="amd64", save="", fmt=""):
        for k, v in (("protocol", protocol), ("host", host), ("os", os_name), ("arch", arch), ("save", save)):
            check_single_line(k, v)
        if not host:
            raise C2Error("host is required")
        try:
            port = int(port)
        except Exception:
            raise C2Error("port must be an integer")
        return self._run_rc("generate", {"protocol": protocol, "host": host, "port": port, "os": os_name, "arch": arch, "save": save})

    def kill(self, session):
        check_single_line("session", session)
        if not session:
            raise C2Error("session is required")
        return self._run_rc("kill", {"session": session})
