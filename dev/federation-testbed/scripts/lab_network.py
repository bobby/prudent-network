"""Shared process and network-namespace plumbing for isolated drills."""

import os
import subprocess
import time


def run(*command):
    return subprocess.check_output(command, text=True, timeout=12).strip()


def start(stack, *command, **kwargs):
    process = stack.enter_context(subprocess.Popen(command, **kwargs))
    stack.callback(stop, process)
    return process


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def eventually(check, label, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError(label)


def namespace(process, *command):
    if process.poll() is not None:
        raise RuntimeError(f"namespace holder {process.pid} exited")
    return ("nsenter", "--target", str(process.pid), "--net", "--", *command)


def isolated_node(stack):
    parent = os.readlink("/proc/self/ns/net")
    node = start(stack, "unshare", "--net", "--", "cat", stdin=subprocess.PIPE)
    path = f"/proc/{node.pid}/ns/net"
    eventually(lambda: node.poll() is None and os.readlink(path) != parent,
               "child network namespace failed to initialize")
    run(*namespace(node, "ip", "link", "set", "lo", "up"))
    return node


def network_node(stack, index, *, bridge="lab"):
    node = isolated_node(stack)
    attached = f"bench{index}"
    run("ip", "link", "add", attached, "type", "veth", "peer", "name", "upstream",
        "netns", str(node.pid))
    run("ip", "link", "set", attached, "master", bridge)
    run("ip", "link", "set", attached, "up")
    run(*namespace(node, "ip", "addr", "add", f"192.0.2.{index}/24", "dev", "upstream"))
    run(*namespace(node, "ip", "link", "set", "upstream", "up"))
    return node
