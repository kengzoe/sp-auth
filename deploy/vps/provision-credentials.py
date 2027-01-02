#!/usr/bin/python3 -I
import argparse
import base64
import binascii
import fcntl
import getpass
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
import tempfile
import warnings


ROOT = Path("/etc/syntheticpulse")
ACTIVE = "credentials"
AUTH = "sp-auth.env"
ENGINE = "sp-engine.env"
SUPABASE_URL = "https://wbvpfakeeemiezuspdcx.supabase.co"
SUPABASE_ANON_KEY = "sb_publishable_VKt7eR9nC5jOT5GH4oDqjg_0ZYyKxm1"


def require_private(path, *, directory=False):
    info = path.lstat()
    correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not correct_type or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600):
        raise ValueError(f"Check ownership and permissions on {path.name}.")


def active_set(root):
    require_private(root, directory=True)
    active = root / ACTIVE
    for name in (AUTH, ENGINE):
        path = root / name
        if path.is_symlink():
            if path.readlink() == Path(ACTIVE) / name:
                continue
            raise ValueError(f"{name} points to a different credential store.")
        if path.exists():
            raise ValueError(f"{name} is already managed as a separate file.")

    if not active.is_symlink():
        if active.exists():
            raise ValueError("The active credential path is already in use.")
        return None
    target = active.readlink()
    if len(target.parts) != 1 or not target.name.startswith(".credentials-"):
        raise ValueError("The active credential path points outside the managed store.")
    generation = root / target
    require_private(generation, directory=True)
    for name in (AUTH, ENGINE):
        require_private(generation / name)
        if not (root / name).is_symlink():
            raise ValueError(f"The service credential link for {name} is missing.")
    return generation


def read_assignments(path):
    assignments = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        name, separator, value = line.partition("=")
        name = name.strip()
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
            raise ValueError(f"Review the assignments in {path.name} before replacing credentials.")
        assignments[name] = value
    return assignments


def env_value(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_assignments(path, assignments):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        for name, value in sorted(assignments.items()):
            handle.write(f"{name}={value}\n")
        handle.flush()
        os.fsync(handle.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage(root, credentials):
    require_private(root, directory=True)
    with (root / ".credentials.lock").open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = active_set(root)
        auth = read_assignments(previous / AUTH) if previous else {}
        engine = read_assignments(previous / ENGINE) if previous else {}
        if auth.get("CONTROL_SECRET") != engine.get("CONTROL_SECRET"):
            raise ValueError("Review the shared control secret before replacing credentials.")
        shared = {
            "SUPABASE_URL": env_value(SUPABASE_URL),
            "SUPABASE_SERVICE_KEY": env_value(credentials["SUPABASE_SERVICE_KEY"]),
            "CONTROL_SECRET": auth.get("CONTROL_SECRET") or env_value(secrets.token_urlsafe(32)),
        }
        auth.update(shared)
        auth["SUPABASE_ANON_KEY"] = env_value(SUPABASE_ANON_KEY)
        for name in ("VAULT_KEY", "PESAPAL_CONSUMER_KEY", "PESAPAL_CONSUMER_SECRET"):
            auth[name] = env_value(credentials[name])
        engine.update(shared)

        generation = Path(tempfile.mkdtemp(prefix=".credentials-", dir=root))
        pending_link = root / (generation.name + ".link")
        active_link = root / ACTIVE
        try:
            write_assignments(generation / AUTH, auth)
            write_assignments(generation / ENGINE, engine)
            sync_directory(generation)
            for name in (AUTH, ENGINE):
                path = root / name
                if not path.is_symlink():
                    path.symlink_to(Path(ACTIVE) / name)
            pending_link.symlink_to(generation.name)
            pending_link.replace(active_link)
            sync_directory(root)
        except BaseException:
            pending_link.unlink(missing_ok=True)
            if not active_link.is_symlink() or active_link.readlink() != Path(generation.name):
                shutil.rmtree(generation)
            raise

        if previous:
            try:
                shutil.rmtree(previous)
            except OSError:
                print("The previous private credential set needs cleanup.", file=sys.stderr)


def prompt_credentials():
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("Use an interactive terminal over SSH to enter credentials.")
    fields = (
        ("SUPABASE_SERVICE_KEY", "Supabase service key"),
        ("VAULT_KEY", "Existing Deriv vault key"),
        ("PESAPAL_CONSUMER_KEY", "Pesapal consumer key"),
        ("PESAPAL_CONSUMER_SECRET", "Pesapal consumer secret"),
    )
    credentials = {}
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        for name, label in fields:
            value = getpass.getpass(f"{label}: ")
            if not value or len(value) > 8192 or any(not 33 <= ord(char) <= 126 for char in value):
                raise ValueError(f"Enter a valid value for {label}.")
            credentials[name] = value
    if credentials["SUPABASE_SERVICE_KEY"].startswith("sb_publishable_"):
        raise ValueError("Use the server-side Supabase service key.")
    try:
        vault_key = base64.b64decode(credentials["VAULT_KEY"], altchars=b"-_", validate=True)
    except binascii.Error:
        vault_key = b""
    if len(vault_key) != 32:
        raise ValueError("Use the existing Fernet vault key from the auth service.")
    return credentials


def main():
    parser = argparse.ArgumentParser(description="Stage the Synthetic Pulse service credentials.")
    parser.add_argument("--status", action="store_true", help="Show whether credentials have been staged.")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "Run this command with sudo.\n")
    os.umask(0o077)
    try:
        previous = active_set(ROOT)
        if args.status:
            print("Credentials staged." if previous else "Credentials are ready to be entered.")
            return
        print("Enter credentials for the existing Synthetic Pulse project. Input is hidden.")
        stage(ROOT, prompt_credentials())
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        parser.exit(1, "Credential entry ended. Use an interactive SSH terminal.\n")
    except (OSError, UnicodeError):
        parser.exit(1, "The private credential store could not be updated. Check --status.\n")
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    print("Credentials staged for the auth and engine services.")


if __name__ == "__main__":
    main()
