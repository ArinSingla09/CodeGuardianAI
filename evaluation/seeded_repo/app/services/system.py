"""Operational helpers used by the admin screens."""

import os
import subprocess


def check_host(host):
    """Ping a warehouse scanner to see if it is online."""
    exit_code = os.system(f"ping -c 1 {host}")
    return exit_code == 0


def export_archive(archive_name):
    """Create a tar archive of the export folder."""
    cmd = "tar czf /tmp/exports/" + archive_name + " /srv/exports"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.returncode == 0
