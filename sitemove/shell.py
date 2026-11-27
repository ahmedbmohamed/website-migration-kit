"""Running commands locally and on the old server over SSH (read-only use)."""
import shlex
import subprocess


class CommandError(Exception):
    pass


def run(cmd, input=None, timeout=3600, check=True, binary=False):
    """Run a local command (list). Returns stdout (str, or bytes when binary)."""
    p = subprocess.run(cmd, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                       universal_newlines=not binary)
    if check and p.returncode != 0:
        err = p.stderr if not binary else p.stderr.decode("utf-8", "replace")
        raise CommandError("%s failed (%d): %s" % (cmd[0], p.returncode, err.strip()[-500:]))
    return p.stdout


class Source:
    """The old server. Every command here is read-only."""

    def __init__(self, target, port=22, sudo=False, identity=None):
        self.target = target          # user@host
        self.port = int(port)
        self.sudo = sudo
        self.identity = identity

    def ssh_base(self):
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-p", str(self.port)]
        if self.identity:
            cmd += ["-i", self.identity]
        return cmd + [self.target]

    def ssh_option(self):
        """The -e value for rsync."""
        parts = ["ssh", "-o", "BatchMode=yes", "-p", str(self.port)]
        if self.identity:
            parts += ["-i", self.identity]
        return " ".join(shlex.quote(p) for p in parts)

    def wrap(self, command):
        return "sudo -n sh -c %s" % shlex.quote(command) if self.sudo else command

    def run(self, command, input=None, timeout=600, check=True, binary=False):
        return run(self.ssh_base() + [self.wrap(command)], input=input, timeout=timeout, check=check, binary=binary)

    def popen(self, command, stdin=subprocess.PIPE):
        return subprocess.Popen(self.ssh_base() + [self.wrap(command)], stdin=stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    @property
    def host(self):
        return self.target.split("@")[-1]


def q(s):
    return shlex.quote(str(s))
