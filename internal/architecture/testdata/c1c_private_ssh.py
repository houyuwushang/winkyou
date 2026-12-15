"""Observe one test-only OpenSSH child in a fresh Linux loopback namespace."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def command(*args, data=None):
    return subprocess.run(args, check=True, timeout=5, input=data, stdout=subprocess.PIPE,
                          text=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).stdout


# Only a SYN to the closed fixture port and its kernel-generated RST
# may leave a socket. The final two rules also cover IPv6.
POLICY = """table inet c1c {
    counter c1c_syn {}
    counter c1c_reset {}
    counter c1c_udp {}
    counter c1c_other {}
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport 40222 tcp flags & (syn | ack) == syn counter name c1c_syn accept
        oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport 40222 tcp flags & rst == rst counter name c1c_reset accept
        meta l4proto udp counter name c1c_udp drop
        counter name c1c_other drop
    }
}
"""


def counters():
    entries = json.loads(command("nft", "-j", "list", "table", "inet", "c1c"))["nftables"]
    return {e["counter"]["name"].removeprefix("c1c_"): e["counter"]["packets"] for e in entries if "counter" in e}


def verify(start, end, traces):
    require(start == dict(syn=0, reset=0, udp=0, other=0), "baseline")
    require(end == dict(syn=1, reset=1, udp=0, other=0), "egress")

    def events(prefix):
        return [(pid, i, line) for pid, lines in traces.items() for i, line in enumerate(lines)
                if line.startswith(prefix)]

    execs = events(("execve(", "execveat("))
    require(len(execs) == 3 and all(re.search(r'=\s*0$', line) for _, _, line in execs), "children")

    def execution(path):
        matches = [(pid, i) for pid, i, line in execs if line.startswith(f'execve("{path}",')]
        require(len(matches) == 1, "children")
        return matches[0]

    wrapper, drop = execution("/usr/bin/setpriv")
    parent, probe = execution("./proof.test")
    child, ssh = execution("/usr/bin/ssh")
    require(wrapper == parent and drop < probe and parent != child, "children")
    require(not events("listen("), "listener")
    sockets = events(("socket(AF_INET", "socket(AF_PACKET"))
    require(len(sockets) == 1, "socket_budget")
    pid, opened, line = sockets[0]
    match = re.fullmatch(r"socket\(AF_INET, SOCK_STREAM(?:\|SOCK_\w+)*, [^)]*\)\s*=\s*(\d+)", line)
    require(pid == child and opened > ssh and match, "socket_budget")
    fd = match[1]
    calls = [e for e in events("connect(") if "sa_family=AF_INET" in e[2]]
    require(len(calls) == 1, "target")
    pid, connected, call = calls[0]
    require(pid == child and connected > opened and
            call.startswith("connect(" + fd + ", {sa_family=AF_INET, sin_port=htons(40222), ") and
            'inet_addr("127.0.0.1")' in call, "target")
    live = []
    for line in traces[child][opened+1:]:
        if line.startswith("close(" + fd + ")"):
            break
        live.append(line)
    require(call in live, "target")
    if re.search(r"=\s*-1 ECONNREFUSED\b", call):
        return
    require(re.search(r"=\s*-1 EINPROGRESS\b", call) and any(
        re.fullmatch(r"getsockopt\(" + fd + r", SOL_SOCKET, SO_ERROR, \[ECONNREFUSED\], \[4\]\)\s*=\s*0", line)
        for line in live[live.index(call)+1:]), "refusal")


def self_test():
    start = dict(syn=0, reset=0, udp=0, other=0)
    end = dict(syn=1, reset=1, udp=0, other=0)
    parent = ['execve("/usr/bin/setpriv", [], []) = 0', 'execve("./proof.test", [], []) = 0']
    ssh = 'execve("/usr/bin/ssh", [], []) = 0'
    opened = "socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3"
    connect = 'connect(3, {sa_family=AF_INET, sin_port=htons(40222), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS'
    error = "getsockopt(3, SOL_SOCKET, SO_ERROR, [ECONNREFUSED], [4]) = 0"
    close = "close(3) = 0"

    def traces(*child, extra=()):
        return {2: list(child), 1: parent, 3: list(extra)}

    normal = traces(ssh, opened, connect, error, close)
    verify(start, end, normal)
    verify(start, end, traces(ssh, opened, connect.replace("EINPROGRESS", "ECONNREFUSED"), close))
    cases = [
        ("baseline", {}, end, normal),
        ("egress", start, dict(end, udp=1), normal),
        ("egress", start, dict(end, syn=0), normal),
        ("egress", start, dict(end, other=1), normal),
        ("children", start, end, traces(ssh, opened, connect, error, ssh)),
        ("socket_budget", start, end, traces(ssh, opened, connect, error, extra=["socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) = -1"])),
        ("socket_budget", start, end, traces(opened, connect, error, ssh)),
        ("socket_budget", start, end, traces(ssh, extra=[opened, connect, error])),
        ("target", start, end, traces(ssh, opened, connect, error, connect)),
        ("target", start, end, traces(ssh, opened, connect.replace("40222", "40223"), error)),
        ("target", start, end, traces(ssh, opened, connect.replace("(3,", "(5,"), error)),
        ("target", start, end, traces(ssh, opened, close, connect, error)),
        ("target", start, end, traces(ssh, opened, error, extra=[connect])),
        ("refusal", start, end, traces(ssh, opened, connect)),
        ("refusal", start, end, traces(ssh, opened, connect, error.replace("(3,", "(5,"))),
        ("refusal", start, end, traces(ssh, opened, connect, extra=[error])),
        ("refusal", start, end, traces(ssh, opened, error, connect)),
        ("refusal", start, end, traces(ssh, opened, connect, close, error)),
        ("listener", start, end, traces(ssh, opened, connect, error, extra=["listen(3, 1) = 0"])),
    ]
    for expected, before, after, changed in cases:
        try:
            verify(before, after, changed)
        except RuntimeError as err:
            require(str(err) == expected, "wrong rejection")
        else:
            raise RuntimeError("mutation accepted")
    print("C1C_COUNTER_TEST mutations_rejected=" + str(len(cases)))


def run():
    # The workflow invokes this file via unshare. Never change networking
    # before proving that both the PID and network namespaces are private.
    require(os.getpid() == 1 and os.geteuid() == 0 and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("GITHUB_ACTIONS") == "true", "environment")
    parent = os.environ["WINKYOU_C1C_PARENT_NET"]
    require(re.fullmatch(r"net:\[[0-9]+\]", parent) and
            os.readlink("/proc/self/ns/net") != parent, "namespace")
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    require(uid > 0 and gid > 0, "unprivileged user")
    links = json.loads(command("ip", "-j", "link"))
    require([link["ifname"] for link in links] == ["lo"] and "UP" not in links[0]["flags"], "interfaces")
    command("ip", "link", "set", "lo", "up")
    require(not command("ss", "-H", "-lntu").strip(), "listener")
    command("nft", "-f", "-", data=POLICY)
    before = counters()
    # The root tracer owns a separate 0700 directory. The tracee sees
    # only its scratch directory and drops privileges before exec.
    with tempfile.TemporaryDirectory() as evidence, tempfile.TemporaryDirectory() as temp:
        root = Path(evidence)
        require(root.stat().st_uid == 0 and root.stat().st_mode & 0o777 == 0o700, "trace_owner")
        os.chown(temp, uid, gid)
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": temp,
               "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
               "WINKYOU_C1C_PRIVATE_SSH_PROOF": "1", "WINKYOU_C1C_PARENT_NET": parent,
               "GORACE": "halt_on_error=1"}
        result = subprocess.run([
            "/usr/bin/strace", "-ff", "-qq", "-s", "80",
            "-e", "trace=execve,execveat,socket,connect,getsockopt,listen,close", "-o", str(root / "trace"),
            "/usr/bin/setpriv", "--reuid", str(uid), "--regid", str(gid), "--clear-groups",
            "--no-new-privs", "--bounding-set=-all",
            "./proof.test", "-test.run", "^TestPeerAbsentLinuxSSH$", "-test.v", "-test.count=1",
            "-test.timeout=35s"], env=env, umask=0o077, timeout=45, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        after = counters()
        print("C1C_COUNTERS", before, after, flush=True)
        # Print only the sanitized witness, never SSH output, command
        # arguments, files, raw traces or Go runtime dumps.
        proof = [s.split("C1C_PRIVATE_SSH ", 1)[1] for s in result.stdout.splitlines()
                 if "C1C_PRIVATE_SSH " in s]
        if result.returncode or not proof:
            print("C1C_PROOF_FAILED exit", result.returncode, "test_lines",
                  re.findall(r"peer_absent_ssh_linux_test\.go:(\d+):", result.stdout),
                  "skipped", "--- SKIP:" in result.stdout, flush=True)
        require(result.returncode == 0 and proof == [
            "class=oob_stream_closed stage=present ssh_exited=true drained=true owner_reacquired=true journal_absent=true trip_unchanged=true replay_denied=true"
        ], "test_witness")
        traces = {}
        for p in root.glob("trace.*"):
            require(p.stat().st_uid == 0 and p.stat().st_mode & 0o077 == 0, "trace_owner")
            traces[p.name] = p.read_text(encoding="utf-8", errors="replace").splitlines()
        verify(before, after, traces)
        require(not command("ss", "-H", "-lntu").strip(), "listener residue")
        require([p.name for p in Path("/proc").iterdir() if p.name.isdigit()] == ["1"], "process residue")
        print("C1C_PRIVATE_SSH", proof[0], "children=1 tcp_connect=1 udp_sockets=0 residual_processes=0")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        require(len(sys.argv) == 1, "arguments")
        run()
