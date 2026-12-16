#!/usr/bin/env python3
"""Issue and record Nebula certificates and project receiver withdrawal state."""

import argparse
import base64
from contextlib import closing
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from hashlib import file_digest, sha256
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

import yaml

from nebula_withdrawal_io import MAX_RECONCILIATION_CREDENTIALS

VERSION = "1.12.0"
MAX_CERTIFICATE_BYTES = 16 * 1024
MAX_CA_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 16 * 1024
MAX_RECORDS = 65536
MAX_PILOT_CREDENTIALS = 16
# Bounded copies of standalone backups for the fixed-width inventory tables.
MAX_REFERENCE_BYTES = 128 * 1024 * 1024
MAX_SPOOL_ENTRIES = 2 * MAX_RECORDS
MAX_GROUPS = 128
MAX_NETWORKS = 16
MAX_DURATION_SECONDS = 7 * 86400
SCHEMA_VERSION = 4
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
    manifest = artifact(args.manifest, {"name", "deployment", "vc_id", "groups",
                                        "host_pubkey_x25519_hex", "duration_secs", "not_after_ms"})
    if manifest["deployment"] != args.deployment:
        raise InvalidInput("manifest belongs to a different deployment")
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
    return (fingerprint, policy.subject, policy.public_key, issuer, policy.vc_id, expiry), start


@dataclass(frozen=True)
class SigningTime:
    earliest: int
    latest: int


@dataclass(frozen=True)
class AuthorityObservation:
    earliest_ms: int
    latest_ms: int
    received_at_ms: int
    oldest_at_ms: int
    max_elapsed_ms: int
    max_width_ms: int
    max_drift_ppm: int

    @classmethod
    def load(cls, path):
        def private_path(path, expected):
            mode = path.lstat().st_mode
            return expected(mode) and not mode & 0o077

        if (not path.is_absolute() or not private_path(path.parent, stat.S_ISDIR)
                or not private_path(path, stat.S_ISSOCK) or not hasattr(time, "CLOCK_BOOTTIME")):
            raise InvalidInput("authenticated time requires a private Linux operator socket")
        connection = HTTPConnection("localhost", timeout=2)
        with closing(connection), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(2)
            stream.connect(str(path))
            connection.sock = stream
            connection.request("GET", "/authority-time", headers={"Connection": "close"})
            with connection.getresponse() as response:
                if response.status != 200:
                    raise InvalidInput("authenticated signer time is unavailable")
                data = response.read(1025)
        if len(data) > 1024:
            raise InvalidInput("invalid authenticated signer time response")

        def unique(fields):
            result = dict(fields)
            if len(result) != len(fields):
                raise InvalidInput("duplicate authenticated signer time field")
            return result

        payload = json.loads(data, object_pairs_hook=unique)
        required = {field.name for field in fields(cls)} | {"time_namespace"}
        if (not isinstance(payload, dict) or set(payload) != required
                or any(type(value) is not int or not 0 <= value < 2**64 for value in payload.values())):
            raise InvalidInput("invalid authenticated signer time response")
        if payload.pop("time_namespace") != Path("/proc/self/ns/time").stat().st_ino:
            raise InvalidInput("signer and issuer must share the Linux time namespace")
        anchor = cls(**payload)
        if (not 0 < anchor.earliest_ms <= anchor.latest_ms < 2**63
                or anchor.oldest_at_ms > anchor.received_at_ms
                or min(anchor.max_elapsed_ms, anchor.max_width_ms) == 0
                or anchor.max_drift_ppm >= 1_000_000):
            raise InvalidInput("invalid authenticated signer time response")
        return anchor

    def sample(self):
        # Same outward rounding as prudent_core::roughtime, using the original
        # receipt and oldest contributing observation in the shared namespace.
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        elapsed = now - self.received_at_ms
        scale = 1_000_000
        slow = scale - self.max_drift_ppm

        def elapsed_upper(measured):
            return ((measured + 1) * scale + slow - 1) // slow

        if elapsed < 0 or elapsed_upper(now - self.oldest_at_ms) > self.max_elapsed_ms:
            raise InvalidInput("authenticated signer time has expired")
        earliest = self.earliest_ms + max(elapsed - 1, 0) * scale // (scale + self.max_drift_ppm)
        latest = self.latest_ms + elapsed_upper(elapsed)
        if latest - earliest > self.max_width_ms:
            raise InvalidInput("authenticated signer time exceeds its uncertainty bound")
        return SigningTime(earliest, latest)


def signer_observation(path):
    if path is None:
        return None
    try:
        return AuthorityObservation.load(path)
    except (OSError, HTTPException):
        raise InvalidInput("authenticated signer time is unavailable") from None


def checked_signer_time(floor_ms, observation=None):
    if observation is None:
        now_ms = time.time_ns() // 1_000_000
        sample = SigningTime(now_ms, now_ms)
    else:
        sample = observation.sample()
    if not max(floor_ms, 1) <= sample.earliest <= sample.latest < 2**63:
        raise InvalidInput("signer clock is below the retained issuance time floor or invalid")
    return sample


def check_nebula_host_clock(observation, sample):
    if observation is not None and not sample.earliest <= time.time_ns() // 1_000_000 <= sample.latest:
        raise InvalidInput("Nebula host clock disagrees with authenticated time")


def wait_until_certificate_starts(observation, floor, start, deadline):
    # nebula-cert stamps its wall clock into the certificate. Timestamp
    # rounding can leave the certificate just ahead of the earliest UTC bound.
    while True:
        checked = checked_signer_time(floor, observation)
        if checked.latest >= deadline:
            raise InvalidInput("certificate expired before it could be recorded")
        if start > checked.latest:
            raise InvalidInput("certificate start time differs from the checked signing interval")
        if start <= checked.earliest:
            return
        floor = checked.earliest
        time.sleep(min(0.05, (start - checked.earliest) / 1000))


def sign_certificate(executable, args, policy, now_ms):
    seconds_left = (policy.deadline - now_ms) // 1000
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
    fingerprint TEXT PRIMARY KEY, subject TEXT NOT NULL, host_key TEXT NOT NULL, ca TEXT NOT NULL,
    vc_id TEXT NOT NULL, expiry_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX issued_subject_host ON issued (subject, host_key);
CREATE TABLE retired_host_keys (
    subject TEXT NOT NULL, host_key TEXT NOT NULL, PRIMARY KEY (subject, host_key)
) STRICT;
CREATE TABLE withdrawn (subject TEXT PRIMARY KEY) STRICT;
CREATE TABLE inventory (
    id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL,
    deployment TEXT NOT NULL,
    signer_time_floor_ms INTEGER NOT NULL CHECK (signer_time_floor_ms >= 0)
) STRICT;
"""


def check_inventory_directory(path):
    directory = path.stat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or directory.st_mode & 0o077:
        raise InvalidInput("inventory directory must be private and owned by the operator")


def check_inventory_file(metadata):
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o077 or metadata.st_nlink != 1):
        raise InvalidInput("inventory file must be private and owned by the operator")


def private_inventory(path, initialize=False, *, read_only=False):
    check_inventory_directory(path.parent)
    if initialize:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
    check_inventory_file(path.lstat())
    mode = "ro" if read_only else "rw"
    return sqlite3.connect(path.absolute().as_uri() + f"?mode={mode}", uri=True, timeout=5,
                           isolation_level=None)


def initialize(path, deployment, observation=None):
    floor_ms = checked_signer_time(0, observation).earliest
    with closing(private_inventory(path, initialize=True)) as database:
        database.execute("PRAGMA synchronous = FULL")
        database.executescript(f"BEGIN IMMEDIATE; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; "
                               f"PRAGMA application_id = {APPLICATION_ID};")
        database.execute("INSERT INTO inventory VALUES (1, 0, ?, ?)", (deployment, floor_ms))
        database.commit()
    sync_inventory_directory(path.parent)


def read_signer_floor(database):
    floor_ms, = database.execute("SELECT signer_time_floor_ms FROM inventory WHERE id = 1").fetchone()
    if type(floor_ms) is not int or not 0 < floor_ms < 2**63:
        raise InvalidInput("invalid retained signer time floor")
    return floor_ms


def sync_inventory_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def assert_space(database, table):
    # Only fixed internal table names reach this query.
    if database.execute(f"SELECT count(*) FROM {table}").fetchone()[0] >= MAX_RECORDS:
        raise InvalidInput("inventory capacity reached")


def check_inventory_denials(database, subject, host_key, *, issuing):
    withdrawn, retired = database.execute("""
        SELECT EXISTS(SELECT 1 FROM withdrawn WHERE subject = ?),
               EXISTS(SELECT 1 FROM retired_host_keys WHERE subject = ? AND host_key = ?)
    """, (subject, subject, host_key)).fetchone()
    if withdrawn:
        raise InvalidInput("subject already withdrawn")
    if issuing and retired:
        raise InvalidInput("host key already retired")


def record_issuance(database, record, *, issuing):
    fingerprint, member, host_key, ca, vc_id, expiry = record
    check_inventory_denials(database, member, host_key, issuing=issuing)
    previous = database.execute("SELECT subject, host_key, ca, vc_id, expiry_ms FROM issued WHERE fingerprint = ?",
                                (fingerprint,)).fetchone()
    if previous is not None:
        if previous != (member, host_key, ca, vc_id, expiry):
            raise InvalidInput("fingerprint already bound to a different issuance")
        return
    assert_space(database, "issued")
    database.execute("INSERT INTO issued VALUES (?, ?, ?, ?, ?, ?)", record)
    database.execute("UPDATE inventory SET generation = generation + 1 WHERE id = 1")


def retire_host_key(database, fingerprint):
    identity = database.execute(
        "SELECT subject, host_key FROM issued WHERE fingerprint = ?", (fingerprint,),
    ).fetchone()
    if identity is None:
        raise InvalidInput("certificate fingerprint is absent from the issuance inventory")
    if database.execute("SELECT 1 FROM retired_host_keys WHERE subject = ? AND host_key = ?",
                        identity).fetchone():
        return
    assert_space(database, "retired_host_keys")
    database.execute("INSERT INTO retired_host_keys VALUES (?, ?)", identity)
    database.execute("UPDATE inventory SET generation = generation + 1 WHERE id = 1")


def read_marker(path, deployment):
    marker = artifact(path, {"name", "deployment", "revoked_at_ms"})
    if marker["deployment"] != deployment:
        raise InvalidInput("withdrawal marker belongs to a different deployment")
    subject = identifier(marker["name"], HEX32, "withdrawn subject")
    named = MARKER_NAME.fullmatch(path.name)
    if named is not None and named[1] != subject:
        raise InvalidInput("withdrawal marker filename differs from its subject")
    if type(marker["revoked_at_ms"]) is not int or marker["revoked_at_ms"] < 0:
        raise InvalidInput("invalid withdrawal observation time")
    return subject


def check_withdrawal_directory(directory):
    metadata = directory.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o022):
        raise InvalidInput("withdrawal directory must be owned and writable only by the operator")


def check_pending_withdrawal(directory, subject, deployment):
    check_withdrawal_directory(directory)
    marker = directory / f"{subject}.revoked.yaml"
    try:
        metadata = marker.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(metadata.st_mode):
        raise InvalidInput("unsafe pending withdrawal marker")
    read_marker(marker, deployment)
    raise InvalidInput("subject already withdrawn")


def read_spool(path, deployment):
    check_withdrawal_directory(path)
    subjects = set()
    invalid = 0
    with os.scandir(path) as entries:
        for index, entry in enumerate(entries):
            if index >= MAX_SPOOL_ENTRIES:
                raise InvalidInput("withdrawal marker directory exceeds scan limit")
            if not MARKER_NAME.fullmatch(entry.name):
                continue
            if len(subjects) + invalid >= MAX_RECORDS:
                raise InvalidInput("withdrawal marker spool exceeds marker limit")
            try:
                if not entry.is_file(follow_symlinks=False):
                    raise InvalidInput("withdrawal marker must be a regular file")
                subjects.add(read_marker(Path(entry.path), deployment))
            except (InvalidInput, OSError):
                invalid += 1
    return subjects, invalid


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
        SELECT issued.fingerprint FROM issued
        WHERE EXISTS (SELECT 1 FROM withdrawn WHERE withdrawn.subject = issued.subject)
           OR EXISTS (SELECT 1 FROM retired_host_keys
                      WHERE retired_host_keys.subject = issued.subject
                        AND retired_host_keys.host_key = issued.host_key)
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


def reconciliation_roster(database, observation=None):
    # Include certificates that may still be active anywhere in the interval.
    now_ms = checked_signer_time(read_signer_floor(database), observation).earliest
    rows = database.execute("""
        SELECT DISTINCT issued.subject, issued.vc_id FROM issued
        WHERE issued.expiry_ms > ?
          AND NOT EXISTS (SELECT 1 FROM withdrawn WHERE withdrawn.subject = issued.subject)
          AND NOT EXISTS (SELECT 1 FROM retired_host_keys
                          WHERE retired_host_keys.subject = issued.subject
                            AND retired_host_keys.host_key = issued.host_key)
        ORDER BY issued.subject, issued.vc_id LIMIT ?
        """, (now_ms, MAX_RECONCILIATION_CREDENTIALS + 1))
    roster = [(identifier(subject, HEX32, "stored subject"),
               identifier(vc_id, HEX16, "stored credential identifier")) for subject, vc_id in rows]
    if len(roster) > MAX_RECONCILIATION_CREDENTIALS:
        raise InvalidInput("active issuance roster exceeds the reconciliation limit")
    return roster


def check_scope(database, deployment):
    if (database.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
            or database.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION):
        raise InvalidInput("unexpected inventory schema")
    if database.execute("SELECT deployment FROM inventory WHERE id = 1").fetchone() != (deployment,):
        raise InvalidInput("inventory belongs to a different deployment")


def recovery_state(database, deployment):
    database.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 64 * 1024)
    check_scope(database, deployment)
    if database.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
        raise InvalidInput("inventory integrity check failed")
    generation, = database.execute("SELECT generation FROM inventory WHERE id = 1").fetchone()
    floor_ms = read_signer_floor(database)
    issued = set()
    for record in database.execute(
        "SELECT fingerprint, subject, host_key, ca, vc_id, expiry_ms FROM issued LIMIT ?", (MAX_RECORDS + 1,),
    ):
        fingerprint, subject, host_key, ca, vc_id, expiry = record
        identifier(fingerprint, HEX32, "stored fingerprint")
        identifier(subject, HEX32, "stored subject")
        identifier(host_key, HEX32, "stored host key")
        identifier(ca, HEX32, "stored CA fingerprint")
        identifier(vc_id, HEX16, "stored credential identifier")
        if type(expiry) is not int or not 0 < expiry < 2**63:
            raise InvalidInput("invalid stored certificate expiry")
        issued.add(record)
    withdrawn = set()
    for subject, in database.execute("SELECT subject FROM withdrawn LIMIT ?", (MAX_RECORDS + 1,)):
        withdrawn.add(identifier(subject, HEX32, "stored withdrawn subject"))
    retired = set(database.execute("SELECT subject, host_key FROM retired_host_keys LIMIT ?",
                                   (MAX_RECORDS + 1,)))
    issued_keys = {(record[1], record[2]) for record in issued}
    if (len(issued) > MAX_RECORDS or len(withdrawn) > MAX_RECORDS or len(retired) > MAX_RECORDS
            or not retired.issubset(issued_keys)
            or generation != len(issued) + len(withdrawn) + len(retired)):
        raise InvalidInput("inventory generation does not match issuance, withdrawal and retirement records")
    return generation, issued, withdrawn, retired, floor_ms


def backup_inventory(database, destination, deployment):
    check_inventory_directory(destination.parent)
    deadline = time.monotonic() + 30

    def backup_progress(*_):
        if time.monotonic() > deadline:
            raise InvalidInput("inventory backup did not finish within its time budget")

    with tempfile.NamedTemporaryFile(dir=destination.parent, mode="w+b", delete=False) as file:
        temporary = Path(file.name)
        try:
            with closing(sqlite3.connect(temporary, isolation_level=None)) as copy:
                database.backup(copy, pages=256, progress=backup_progress)
                copy.execute("BEGIN")
                generation, _, _, _, _ = recovery_state(copy, deployment)
            os.fsync(file.fileno())
            if os.fstat(file.fileno()).st_size > MAX_REFERENCE_BYTES:
                raise InvalidInput("inventory backup exceeds the recovery size limit")
            digest = file_digest(file, "sha256").hexdigest()
            try:
                os.link(temporary, destination)
            except FileExistsError:
                raise InvalidInput("inventory backup already exists") from None
        finally:
            temporary.unlink(missing_ok=True)
    sync_inventory_directory(destination.parent)
    print(json.dumps({"generation": generation, "sha256": digest}))


def read_reference_state(path, deployment):
    with closing(private_inventory(path, read_only=True)) as reference:
        reference.execute("BEGIN")
        return recovery_state(reference, deployment)


def verified_reference_state(path, deployment, expected_sha256):
    identifier(expected_sha256, HEX32, "expected reference inventory digest")
    check_inventory_directory(path.parent)
    with tempfile.TemporaryDirectory(prefix="prudent-nebula-reference-") as directory:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as copy:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as source:
                check_inventory_file(os.fstat(source.fileno()))
                digest = sha256()
                remaining = MAX_REFERENCE_BYTES
                while chunk := source.read(min(1024 * 1024, remaining + 1)):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise InvalidInput("reference inventory exceeds the recovery size limit")
                    digest.update(chunk)
                    copy.write(chunk)
        if digest.hexdigest() != expected_sha256:
            raise InvalidInput("reference inventory differs from the independently approved digest")
        return read_reference_state(Path(copy.name), deployment)


def check_recovery(database, inventory_path, reference_path, deployment, expected_sha256):
    if inventory_path.resolve() == reference_path.resolve():
        raise InvalidInput("use a separately retained reference inventory")
    if expected_sha256 is None:
        reference = read_reference_state(reference_path, deployment)
    else:
        reference = verified_reference_state(reference_path, deployment, expected_sha256)
    reference_generation, reference_issued, reference_withdrawn, reference_retired, reference_floor = reference
    generation, issued, withdrawn, retired, floor_ms = recovery_state(database, deployment)
    if generation < reference_generation:
        raise InvalidInput("recovered inventory generation regressed")
    if not reference_issued.issubset(issued):
        raise InvalidInput("recovered inventory lost or changed a certificate record")
    if not reference_withdrawn.issubset(withdrawn):
        raise InvalidInput("recovered inventory lost a recorded withdrawal")
    if not reference_retired.issubset(retired):
        raise InvalidInput("recovered inventory lost a recorded host key retirement")
    if floor_ms < reference_floor:
        raise InvalidInput("recovered inventory signer time floor regressed")
    return {"generation": generation, "reference_generation": reference_generation}


def pilot_credentials(args, deployment):
    if args.witnessed_device_stdin:
        # ADR-0157. Keep the raw witness out of process arguments and the roster.
        line = sys.stdin.buffer.read(66)
        if not re.fullmatch(rb"[0-9a-f]{64}\n?", line):
            raise InvalidInput("expected one full lowercase device thumbprint on stdin")
        subject = sha256(b"prudent-nebula-certificate-name-v1\0" + bytes.fromhex(deployment)
                         + bytes.fromhex(line.decode("ascii"))).hexdigest()
    else:
        subject = identifier(args.subject, HEX32, "pilot subject")
    cutoff = args.earliest_baseline_ms
    if not 0 < cutoff < 2**63:
        raise InvalidInput("invalid pilot baseline time")
    generation, issued, withdrawn, _, _ = verified_reference_state(args.inventory, deployment, args.reference_sha256)
    if not any(record[1] == subject for record in issued):
        raise InvalidInput("pilot subject has no issuance record in this deployment")
    if subject in withdrawn:
        raise InvalidInput("pilot reference already records withdrawal for this subject")
    fingerprints = sorted(fingerprint for fingerprint, member, _, _, _, expiry in issued
                          if member == subject and expiry > cutoff)
    if len(fingerprints) > MAX_PILOT_CREDENTIALS:
        raise InvalidInput("pilot credential roster exceeds the limit")
    return {
        "version": 1,
        "deployment": deployment,
        "subject": subject,
        "earliest_baseline_ms": cutoff,
        "inventory_sha256": args.reference_sha256,
        "generation": generation,
        "fingerprints": fingerprints,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--deployment", default=os.environ.get("NEBULA_WITHDRAWAL_DEPLOYMENT"))
    parser.add_argument("--authority-time-socket", type=Path,
                        default=os.environ.get("NEBULA_AUTHORITY_TIME_SOCKET"),
                        help="private Site enrollment operator socket on this host")
    operations = parser.add_subparsers(dest="operation", required=True)
    operations.add_parser("init")
    operations.add_parser("check-deployment")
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
    retire = operations.add_parser("retire-host-key")
    retire.add_argument("--fingerprint", required=True)
    withdraw = operations.add_parser("withdraw")
    withdraw.add_argument("--marker", type=Path, required=True)
    spool = operations.add_parser("withdraw-spool")
    spool.add_argument("--directory", type=Path, required=True)
    snapshot_operation = operations.add_parser("snapshot")
    snapshot_operation.add_argument("--reference", type=Path, help="verify recovery history in the snapshot transaction")
    operations.add_parser("reconciliation-roster")
    backup = operations.add_parser("backup")
    backup.add_argument("--out", type=Path, required=True)
    recovery = operations.add_parser("check-recovery")
    recovery.add_argument("--reference", type=Path, required=True)
    pilot = operations.add_parser("pilot-credentials")
    pilot.add_argument("--reference-sha256", required=True)
    selector = pilot.add_mutually_exclusive_group(required=True)
    selector.add_argument("--subject", help="deployment-scoped certificate name from the issuance manifest")
    selector.add_argument("--witnessed-device-stdin", action="store_true",
                          help="derive the certificate name from one witnessed device thumbprint on stdin")
    pilot.add_argument("--earliest-baseline-ms", type=int, required=True)
    for operation in (snapshot_operation, recovery):
        operation.add_argument("--reference-sha256", help="independently approved digest of the private reference backup")
    args = parser.parse_args()
    if args.operation == "snapshot" and (args.reference is None) != (args.reference_sha256 is None):
        parser.error("--reference and --reference-sha256 must be supplied together for a recovery snapshot")
    deployment = identifier(args.deployment, HEX32, "deployment identifier")
    if deployment == "00" * 32:
        raise InvalidInput("deployment identifier cannot be zero")
    if args.operation == "init":
        initialize(args.inventory, deployment, signer_observation(args.authority_time_socket))
        return
    if args.operation == "pilot-credentials":
        print(json.dumps(pilot_credentials(args, deployment)))
        return
    read_only = args.operation in {"backup", "check-deployment", "check-recovery", "snapshot",
                                   "reconciliation-roster"}
    with closing(private_inventory(args.inventory, read_only=read_only)) as database:
        check_scope(database, deployment)
        if args.operation == "check-deployment":
            return
        if args.operation == "backup":
            backup_inventory(database, args.out, deployment)
            return
        if args.operation in {"check-recovery", "snapshot", "reconciliation-roster"}:
            database.execute("BEGIN")
            if args.operation == "check-recovery":
                result = check_recovery(database, args.inventory, args.reference, deployment, args.reference_sha256)
            elif args.operation == "snapshot":
                if args.reference is not None:
                    check_recovery(database, args.inventory, args.reference, deployment, args.reference_sha256)
                result = snapshot(database)
            else:
                result = reconciliation_roster(database, signer_observation(args.authority_time_socket))
            database.commit()
            print(json.dumps(result))
            return
        certificates = args.operation in {"record", "issue"}
        if certificates:
            policy = issuance_policy(args)
            executable = checked_cert_binary(args.nebula_cert)
            ca_bundle = bounded_bytes(args.ca, MAX_CA_BYTES)
            if args.operation == "issue":
                observation = signer_observation(args.authority_time_socket)
                signing_started = checked_signer_time(read_signer_floor(database), observation)
                check_nebula_host_clock(observation, signing_started)
                certificate = sign_certificate(executable, args, policy, signing_started.latest)
            else:
                certificate = bounded_bytes(args.certificate, MAX_CERTIFICATE_BYTES)
            record, certificate_start_ms = verify_issuance(executable, certificate, ca_bundle, policy)
            if args.operation == "issue" and observation is not None:
                wait_until_certificate_starts(
                    observation, signing_started.earliest, certificate_start_ms, record[-1]
                )
        elif args.operation == "retire-host-key":
            retiring = identifier(args.fingerprint, HEX32, "issued certificate fingerprint")
        elif args.operation == "withdraw":
            subjects = [read_marker(args.marker, deployment)]
        else:
            subjects, invalid_markers = read_spool(args.directory, deployment)
        database.execute("PRAGMA synchronous = FULL")
        database.execute("BEGIN IMMEDIATE")
        if certificates:
            if args.operation == "issue":
                check_pending_withdrawal(args.withdrawal_dir, policy.subject, deployment)
                now = checked_signer_time(max(signing_started.earliest, read_signer_floor(database)), observation)
                if now.latest >= record[-1]:
                    raise InvalidInput("certificate expired before it could be recorded")
                if not signing_started.earliest // 1000 * 1000 <= certificate_start_ms <= now.earliest:
                    raise InvalidInput("certificate start time differs from the checked signing interval")
                database.execute("UPDATE inventory SET signer_time_floor_ms = ? WHERE id = 1", (now.earliest,))
            record_issuance(database, record, issuing=args.operation == "issue")
        elif args.operation == "retire-host-key":
            retire_host_key(database, retiring)
        else:
            record_withdrawals(database, subjects)
        database.commit()
        if args.operation == "issue":
            check_pending_withdrawal(args.withdrawal_dir, policy.subject, deployment)
            check_inventory_denials(database, policy.subject, policy.public_key, issuing=True)
            release = checked_signer_time(max(now.earliest, read_signer_floor(database)), observation)
            if release.latest >= record[-1]:
                raise InvalidInput("certificate expired before release")
            sys.stdout.buffer.write(certificate)
        if args.operation == "withdraw-spool":
            print(json.dumps({"valid_markers": len(subjects), "invalid_markers": invalid_markers}))
            return 2 if invalid_markers else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except InvalidInput as error:
        sys.exit(str(error))
    except (OSError, sqlite3.Error, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        sys.exit("could not validate or persist the Nebula inventory operation")
