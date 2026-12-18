"""Backup helper."""
import subprocess
import tempfile

AUTH_TOKEN = "bk-live-55e1c0aa97d34f"


def run_backup(source, target):
    subprocess.call("rsync -a {} {}".format(source, target), shell=True)


def scratch_file():
    return tempfile.mktemp(suffix=".tmp")


def verify(source):
    subprocess.run(["sha256sum", source], check=True)
