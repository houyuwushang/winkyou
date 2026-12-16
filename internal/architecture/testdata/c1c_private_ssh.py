"""Observe test controllers and one SSH refusal in a private Linux namespace."""

import hashlib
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
    pin = "0" * 64
    records = [pin]
    for index in range(9):
        records.append(json.dumps(dict(Enrollment=pin, Index=index, Previous=str(index) * 64 if index else "",
                                       Next=str(index + 1) * 64), separators=(",", ":")))
    valid = ("\n".join(records) + "\n").encode("ascii")
    check_chain(valid)
    changed = [valid[:-1], valid + b"\n", valid.replace(b'"Index":1', b'"Index":2', 1),
               valid.replace(b'"Index":1', b'"Index":1,"Index":1', 1),
               valid.replace(b'"Previous":"1', b'"Previous":"2', 1),
               valid.replace(b'"Enrollment":"0', b'"Enrollment":"1', 1)]
    for data in changed:
        try:
            check_chain(data)
        except RuntimeError:
            continue
        raise RuntimeError("checkpoint mutation accepted")
    print("C1C_CHECKPOINT_TEST mutations_rejected=" + str(len(changed)))
    absent = 'connect(3, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)'
    verify_handoff_io([])
    verify_handoff_io([absent, absent.replace("/var/run/", "/run/")])
    prohibited = [[opened], ["socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) = 4"],
                  ["socket(AF_PACKET, SOCK_RAW, 0) = 4"], [connect], ["listen(3, 1) = 0"],
                  [absent.split(" = ")[0] + " = 0"], [absent.replace("ENOENT", "ECONNREFUSED")],
                  [absent.replace("nscd/socket", "unexpected")], ["connect(3, NULL, 0) = -1 EINVAL"],
                  [absent] * 9, [absent, connect]]
    for calls in prohibited:
        try:
            verify_handoff_io(calls)
        except RuntimeError as err:
            require(str(err) == "handoff socket", "wrong socket rejection")
        else:
            raise RuntimeError("socket mutation accepted")
    print("C1C_HANDOFF_IO_TEST mutations_rejected=" + str(len(prohibited)))


def check_chain(raw):
    require(len(raw) <= 4096 and raw.endswith(b"\n"), "checkpoint size")
    records = raw[:-1].decode("ascii").split("\n")
    require(len(records) == 10 and re.fullmatch("[0-9a-f]{64}", records[0]), "checkpoint enrollment")
    previous = ""
    for i, line in enumerate(records[1:]):
        item = json.loads(line)
        require(isinstance(item, dict) and set(item) == {"Enrollment", "Index", "Previous", "Next"} and
                json.dumps(item, separators=(",", ":")) == line and type(item["Index"]) is int and
                item["Index"] == i and item["Enrollment"] == records[0] and
                item["Previous"] == previous and re.fullmatch("[0-9a-f]{64}", item["Next"]), "checkpoint link")
        previous = item["Next"]


def handoff_io_counts(calls):
    # NSS can look for a missing local cache during account resolution.
    # No successful connection, unknown address or other path is allowed.
    counts = dict(ip_or_packet=0, nscd_missing=0, unix_other=0, other_connect=0, listen=0)
    for line in calls:
        if line.startswith(("socket(AF_INET", "socket(AF_PACKET")):
            counts["ip_or_packet"] += 1
        elif line.startswith("listen("):
            counts["listen"] += 1
        elif line.startswith("connect("):
            if re.fullmatch(r'connect\(\d+, \{sa_family=AF_UNIX, sun_path="/(?:var/)?run/nscd/socket"\}, \d+\)'
                            r'\s*=\s*-1 ENOENT \(No such file or directory\)', line):
                counts["nscd_missing"] += 1
            elif "sa_family=AF_UNIX" in line:
                counts["unix_other"] += 1
            else:
                counts["other_connect"] += 1
    return counts


def verify_handoff_io(calls):
    counts = handoff_io_counts(calls)
    require(counts.pop("nscd_missing") <= 8 and not any(counts.values()), "handoff socket")


def handoff(uid, gid, env):
    # Only the manager inherits the already-open file. Process-local
    # restore fixtures live on a different filesystem under the test UID.
    with tempfile.TemporaryDirectory(dir="/var/tmp") as private, tempfile.TemporaryDirectory(dir="/dev/shm") as local:
        root = Path(private)
        require(root.stat().st_uid == 0 and root.stat().st_mode & 0o777 == 0o700, "observer owner")
        os.chown(local, uid, gid)
        path = root / "checks"
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags, 0o600), "a+b") as store:
            before = os.fstat(store.fileno())
            require(before.st_uid == 0 and before.st_mode & 0o777 == 0o600 and
                    before.st_dev != os.stat(local).st_dev, "checkpoint separation")
            result = subprocess.run([
                "/usr/bin/strace", "-ff", "-qq", "-s", "256", "-e", "trace=execve,execveat,socket,connect,listen",
                "-o", str(root / "trace"),
                "/usr/bin/setpriv", "--reuid", str(uid), "--regid", str(gid), "--clear-groups",
                "--no-new-privs", "--bounding-set=-all",
                "./proof.test", "-test.run", "^TestPeerAbsentLinuxControllerHandoff$", "-test.v",
                "-test.count=1", "-test.timeout=40s"], stdin=store, env=dict(env, TMPDIR=local), umask=0o077,
                timeout=50, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode:
                print("C1C_HANDOFF_FAILED exit", result.returncode, "test_lines",
                      re.findall(r"peer_absent_(\w+)_test\.go:(\d+):", result.stdout), flush=True)
            require(result.returncode == 0 and "--- SKIP:" not in result.stdout, "handoff exit")
            require(os.path.samestat(before, path.lstat()) and path.stat().st_nlink == 1, "checkpoint identity")
            raw = os.pread(store.fileno(), 4097, 0)
            check_chain(raw)
            lines = [s[s.index("C1C_HANDOFF"):] for s in result.stdout.splitlines() if "C1C_HANDOFF" in s]
            require(lines == [
                "C1C_HANDOFF active_frames=1 live_takeover=denied original_reaped=true",
                "C1C_HANDOFF local_rollback=denied missing_exit=denied stale_release=denied recovery_frames=0 checkpoints=9 terminal=cleaned",
                "C1C_HANDOFF_DIGEST " + hashlib.sha256(raw).hexdigest(),
            ], "handoff witness")
        calls = []
        for trace in root.glob("trace.*"):
            require(trace.stat().st_uid == 0 and trace.stat().st_mode & 0o077 == 0, "trace owner")
            calls.extend(trace.read_text(encoding="utf-8", errors="replace").splitlines())
        executed = [s for s in calls if s.startswith(("execve(", "execveat("))]
        require(len(executed) == 8 and all(re.search(r"=\s*0$", s) for s in executed) and
                sum(s.startswith('execve("/usr/bin/setpriv",') for s in executed) == 1 and
                sum(s.startswith('execve("./proof.test",') for s in executed) == 1 and
                sum(s.startswith(f'execve("{Path("proof.test").resolve()}",') for s in executed) == 6, "handoff children")
        observed = counters()
        print("C1C_HANDOFF_IO", handoff_io_counts(calls), "egress", observed, flush=True)
        verify_handoff_io(calls)
        require(observed == dict(syn=0, reset=0, udp=0, other=0), "handoff egress")
        require([p.name for p in Path("/proc").iterdir() if p.name.isdigit()] == ["1"], "handoff residue")
        print(*lines[:2], "C1C_HANDOFF controllers=6 independent_fs=true residual_processes=0", sep="\n", flush=True)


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
        handoff(uid, gid, env)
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
