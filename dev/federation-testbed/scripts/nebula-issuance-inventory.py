#!/usr/bin/env python3
"""Issue and record Nebula certificates and project receiver withdrawal state."""

import argparse
import base64
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

import yaml

VERSION = "1.12.0"
MAX_CERTIFICATE_BYTES = 16 * 1024
MAX_CA_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 16 * 1024
MAX_RECORDS = 65536
MAX_GROUPS = 128
MAX_NETWORKS = 16
MAX_DURATION_SECONDS = 7 * 86400
SCHEMA_VERSION = 1
APPLICATION_ID = 0x504E4231
HEX32 = re.compile(r"[0-9a-f]{64}\Z")
MARKER_NAME = re.compile(r"([0-9a-f]{64})\.revoked\.yaml\Z")
HEX16 = re.compile(r"[0-9a-f]{32}\Z")


class InvalidInput(ValueError):
    pass


class ArtifactLoader(yaml.SafeLoader):
    """Load only the shallow, unique-key maps emitted by the local agent."""

    depth = 0

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent) or self.depth >= 4:
            raise InvalidInput("unexpected alias or nesting in Prudent artifact")
        self.depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise InvalidInput("invalid or duplicate Prudent artifact field")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def bounded_bytes(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if not data or len(data) > limit:
        raise InvalidInput("missing or oversized input")
    return data


def artifact(path, fields):
    try:
        value = yaml.load(bounded_bytes(path, MAX_MANIFEST_BYTES), Loader=ArtifactLoader)
    except yaml.YAMLError:
        raise InvalidInput("could not parse Prudent artifact") from None
    if not isinstance(value, dict) or set(value) != fields:
        raise InvalidInput("wrong fields in Prudent artifact")
    return value


def identifier(value, pattern, field):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidInput(f"invalid {field}")
    return value


def groups(value):
    if not isinstance(value, list) or not 0 < len(value) <= MAX_GROUPS:
        raise InvalidInput("invalid group list")
    if any(not isinstance(group, str) or not 0 < len(group) <= 256 for group in value):
        raise InvalidInput("invalid group name")
    if len(set(value)) != len(value):
        raise InvalidInput("duplicate group name")
    return set(value)


def networks(value):
    if not isinstance(value, list) or not 0 < len(value) <= MAX_NETWORKS:
        raise InvalidInput("invalid endpoint network list")
    if any(not isinstance(interface, str) or len(interface) > 64 for interface in value):
        raise InvalidInput("invalid endpoint network")
    normalized = {ipaddress.ip_interface(interface) for interface in value}
    if len(normalized) != len(value):
        raise InvalidInput("duplicate endpoint network")
    return normalized


def epoch_ms(value):
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        raise InvalidInput("certificate time lacks offset")
    delta = instant - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def nebula_cert(executable, arguments, data=None):
    result = subprocess.run([executable, *arguments], input=data, capture_output=True, timeout=8)
    if result.returncode != 0:
        raise InvalidInput("nebula-cert rejected the input")
    return result.stdout


@dataclass(frozen=True)
class IssuancePolicy:
    subject: str
    vc_id: str
    public_key: str
    scopes: set
    approved_networks: set
    seconds: int
    deadline: int


def issuance_policy(args):
    manifest = artifact(args.manifest, {"name", "vc_id", "groups", "host_pubkey_x25519_hex",
                                        "duration_secs", "not_after_ms"})
    subject = identifier(manifest["name"], HEX32, "manifest subject")
    vc_id = identifier(manifest["vc_id"], HEX16, "VC identifier")
    public_key = identifier(manifest["host_pubkey_x25519_hex"], HEX32, "X25519 key")
    scopes = groups(manifest["groups"])
    approved_networks = networks(args.network)
    seconds, deadline = manifest["duration_secs"], manifest["not_after_ms"]
    if (type(seconds) is not int or not 0 < seconds <= MAX_DURATION_SECONDS
            or type(deadline) is not int or not 0 < deadline < 2**63):
        raise InvalidInput("invalid manifest validity")
    return IssuancePolicy(subject, vc_id, public_key, scopes, approved_networks, seconds, deadline)


def checked_cert_binary(path):
    executable = path.resolve(strict=True)
    if nebula_cert(executable, ["-version"]).strip() != f"Version: {VERSION}".encode():
        raise InvalidInput(f"expected nebula-cert {VERSION}")
    return executable


def verify_issuance(executable, certificate, ca_bundle, policy):
    if not certificate or len(certificate) > MAX_CERTIFICATE_BYTES:
        raise InvalidInput("missing or oversized input")
    # Both invocations see exactly the same certificate bytes. The CA snapshot
    # prevents replacement of the on-disk inputs during verification.
    with tempfile.TemporaryDirectory() as directory:
        ca_path = Path(directory) / "ca.crt"
        ca_path.write_bytes(ca_bundle)
        nebula_cert(executable, ["verify", "-ca", ca_path, "-crt", "-"], certificate)
    printed = json.loads(nebula_cert(executable, ["print", "-json", "-path", "-"], certificate))
    if not isinstance(printed, list) or len(printed) != 1:
        raise InvalidInput("expected one issued Nebula host certificate")
    cert, = printed
    details = cert["details"]
    start, expiry = epoch_ms(details["notBefore"]), epoch_ms(details["notAfter"])
    if (details["isCa"] is not False or cert["curve"] != "CURVE25519"
            or details["name"] != policy.subject or cert["publicKey"] != policy.public_key
            or groups(details["groups"]) != policy.scopes
            or networks(details["networks"]) != policy.approved_networks
            or details["unsafeNetworks"] not in (None, [])
            or not 0 < expiry - start <= policy.seconds * 1000 or expiry > policy.deadline):
        raise InvalidInput("verified certificate does not match the Prudent manifest and endpoint networks")
    fingerprint = identifier(cert["fingerprint"], HEX32, "certificate fingerprint")
    issuer = identifier(details["issuer"], HEX32, "CA fingerprint")
    return fingerprint, policy.subject, issuer, policy.vc_id, expiry


def sign_certificate(executable, args, policy):
    seconds_left = (policy.deadline - time.time_ns() // 1_000_000) // 1000
    seconds = min(policy.seconds, seconds_left, args.max_duration_seconds)
    if not 0 < args.max_duration_seconds <= MAX_DURATION_SECONDS or seconds <= 0:
        raise InvalidInput("no permitted certificate lifetime remains")
    if any("," in scope for scope in policy.scopes):
        raise InvalidInput("Nebula signer cannot encode a comma in a group name")
    public_key = base64.b64encode(bytes.fromhex(policy.public_key))
    pem = b"-----BEGIN NEBULA X25519 PUBLIC KEY-----\n" + public_key + (
        b"\n-----END NEBULA X25519 PUBLIC KEY-----\n"
    )
    return nebula_cert(executable, [
        "sign", "-ca-crt", args.signing_ca, "-ca-key", args.signing_key,
        "-name", policy.subject, "-duration", f"{seconds}s",
        "-networks", ",".join(sorted(map(str, policy.approved_networks))),
        "-groups", ",".join(sorted(policy.scopes)), "-in-pub", "-", "-out-crt", "-",
    ], pem)


SCHEMA = """
CREATE TABLE issued (
    fingerprint TEXT PRIMARY KEY, subject TEXT NOT NULL, ca TEXT NOT NULL,
    vc_id TEXT NOT NULL, expiry_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX issued_subject ON issued (subject);
CREATE TABLE withdrawn (subject TEXT PRIMARY KEY) STRICT;
CREATE TABLE inventory (id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL) STRICT;
INSERT INTO inventory VALUES (1, 0);
"""


def private_inventory(path, initialize=False):
    directory = path.parent.stat()
    if directory.st_uid != os.geteuid() or directory.st_mode & 0o077:
        raise InvalidInput("inventory directory must be private and owned by the operator")
    if initialize:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o077 or metadata.st_nlink != 1):
        raise InvalidInput("inventory file must be private and owned by the operator")
    return sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True, timeout=5,
                           isolation_level=None)


def initialize(path):
    with closing(private_inventory(path, initialize=True)) as database:
        database.execute("PRAGMA synchronous = FULL")
        database.executescript(f"BEGIN IMMEDIATE; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; "
                               f"PRAGMA application_id = {APPLICATION_ID}; COMMIT;")
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def assert_space(database, table):
    # Only fixed internal table names reach this query.
    if database.execute(f"SELECT count(*) FROM {table}").fetchone()[0] >= MAX_RECORDS:
        raise InvalidInput("inventory capacity reached")


def record_issuance(database, record):
    fingerprint, member, ca, vc_id, expiry = record
    if database.execute("SELECT 1 FROM withdrawn WHERE subject = ?", (member,)).fetchone():
        raise InvalidInput("subject already withdrawn")
    previous = database.execute("SELECT subject, ca, vc_id, expiry_ms FROM issued WHERE fingerprint = ?",
                                (fingerprint,)).fetchone()
    if previous is not None:
        if previous != (member, ca, vc_id, expiry):
            raise InvalidInput("fingerprint already bound to a different issuance")
        return
    assert_space(database, "issued")
    database.execute("INSERT INTO issued VALUES (?, ?, ?, ?, ?)", record)
    database.execute("UPDATE inventory SET generation = generation + 1 WHERE id = 1")


def read_marker(path):
    marker = artifact(path, {"name", "revoked_at_ms"})
    subject = identifier(marker["name"], HEX32, "withdrawn subject")
    named = MARKER_NAME.fullmatch(path.name)
    if named is not None and named[1] != subject:
        raise InvalidInput("withdrawal marker filename differs from its subject")
    if type(marker["revoked_at_ms"]) is not int or marker["revoked_at_ms"] < 0:
        raise InvalidInput("invalid withdrawal observation time")
    return subject


def check_pending_withdrawal(directory, subject):
    metadata = directory.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o022):
        raise InvalidInput("withdrawal directory must be owned and writable only by the operator")
    marker = directory / f"{subject}.revoked.yaml"
    try:
        metadata = marker.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(metadata.st_mode):
        raise InvalidInput("unsafe pending withdrawal marker")
    read_marker(marker)
    raise InvalidInput("subject already withdrawn")


def read_spool(path):
    subjects = set()
    with os.scandir(path) as entries:
        for entry in entries:
            if not MARKER_NAME.fullmatch(entry.name):
                continue
            if not entry.is_file(follow_symlinks=False) or len(subjects) >= MAX_RECORDS:
                raise InvalidInput("unsafe or oversized withdrawal marker spool")
            subjects.add(read_marker(Path(entry.path)))
    return subjects


def record_withdrawals(database, subjects):
    remaining = MAX_RECORDS - database.execute("SELECT count(*) FROM withdrawn").fetchone()[0]
    applied = 0
    for subject in subjects:
        cursor = database.execute("INSERT OR IGNORE INTO withdrawn VALUES (?)", (subject,))
        applied += cursor.rowcount
        if applied > remaining:
            raise InvalidInput("inventory capacity reached")
    if applied:
        database.execute("UPDATE inventory SET generation = generation + ? WHERE id = 1", (applied,))


def snapshot(database):
    generation, = database.execute("SELECT generation FROM inventory WHERE id = 1").fetchone()
    fingerprints = database.execute("""
        SELECT issued.fingerprint FROM issued JOIN withdrawn USING (subject)
        ORDER BY issued.fingerprint LIMIT ?
        """, (MAX_RECORDS + 1,))
    blocklist = [identifier(fingerprint, HEX32, "stored fingerprint") for fingerprint, in fingerprints]
    if len(blocklist) > MAX_RECORDS:
        raise InvalidInput("inventory exceeds the blocklist capacity")
    unknown, = database.execute("""
        SELECT count(*) FROM withdrawn WHERE NOT EXISTS
        (SELECT 1 FROM issued WHERE issued.subject = withdrawn.subject)
        """).fetchone()
    return {"generation": generation, "pki": {"blocklist": blocklist},
            "withdrawn_subjects_without_records": unknown}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    operations = parser.add_subparsers(dest="operation", required=True)
    operations.add_parser("init")
    register = operations.add_parser("record")
    register.add_argument("--certificate", type=Path, required=True)
    issue = operations.add_parser("issue")
    issue.add_argument("--signing-ca", type=Path, required=True)
    issue.add_argument("--signing-key", type=Path, required=True)
    issue.add_argument("--withdrawal-dir", type=Path, required=True)
    issue.add_argument("--max-duration-seconds", type=int, default=MAX_DURATION_SECONDS)
    for operation in (register, issue):
        for path in ("manifest", "ca", "nebula-cert"):
            operation.add_argument(f"--{path}", type=Path, required=True)
        operation.add_argument("--network", action="append", required=True)
    withdraw = operations.add_parser("withdraw")
    withdraw.add_argument("--marker", type=Path, required=True)
    spool = operations.add_parser("withdraw-spool")
    spool.add_argument("--directory", type=Path, required=True)
    operations.add_parser("snapshot")
    args = parser.parse_args()
    if args.operation == "init":
        initialize(args.inventory)
        return
    with closing(private_inventory(args.inventory)) as database:
        if (database.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
                or database.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION):
            raise InvalidInput("unexpected inventory schema")
        if args.operation == "snapshot":
            database.execute("BEGIN")
            result = snapshot(database)
            database.commit()
            print(json.dumps(result))
            return
        certificates = args.operation in {"record", "issue"}
        if certificates:
            policy = issuance_policy(args)
            executable = checked_cert_binary(args.nebula_cert)
            ca_bundle = bounded_bytes(args.ca, MAX_CA_BYTES)
            certificate = (sign_certificate(executable, args, policy) if args.operation == "issue"
                           else bounded_bytes(args.certificate, MAX_CERTIFICATE_BYTES))
            record = verify_issuance(executable, certificate, ca_bundle, policy)
        elif args.operation == "withdraw":
            subjects = [read_marker(args.marker)]
        else:
            subjects = read_spool(args.directory)
        database.execute("PRAGMA synchronous = FULL")
        database.execute("BEGIN IMMEDIATE")
        if certificates:
            if args.operation == "issue":
                check_pending_withdrawal(args.withdrawal_dir, policy.subject)
                if time.time_ns() // 1_000_000 >= record[-1]:
                    raise InvalidInput("certificate expired before it could be recorded")
            record_issuance(database, record)
        else:
            record_withdrawals(database, subjects)
        database.commit()
        if args.operation == "issue":
            sys.stdout.buffer.write(certificate)


if __name__ == "__main__":
    try:
        main()
    except InvalidInput as error:
        sys.exit(str(error))
    except (OSError, sqlite3.Error, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        sys.exit("could not validate or persist the Nebula inventory operation")
