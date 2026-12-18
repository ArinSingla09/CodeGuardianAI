"""Diagnostics for the operations team."""
import os
import subprocess

import requests


def ping(host):
    return os.system("ping -c 1 " + host)


def archive_logs(folder):
    command = f"tar czf /backup/logs.tgz {folder}"
    subprocess.run(command, shell=True, check=True)


def disk_usage(folder):
    return subprocess.run(["du", "-sh", "--", folder], capture_output=True, check=True).stdout


def partner_status(url):
    return requests.get(url, verify=False, timeout=5).status_code
