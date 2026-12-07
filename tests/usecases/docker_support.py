"""Docker helpers for real adapter use-case tests (opt-in via XF_USECASE_DOCKER=1)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from tests.usecases.support import ROOT, docker_available


USECASE_IMAGE = "xf-usecase-kali:latest"
BASE_IMAGE = "xf-kali-ctf:latest"


def image_exists(tag: str) -> bool:
    proc = subprocess.run(
        ["docker", "image", "inspect", tag, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return proc.returncode == 0


def ensure_usecase_image() -> str:
    """Ensure a Kali image with nmap file-caps stripped and the bundled wordlist.

    The image is cached across runs; building is offline (FROM local base image + COPY).
    """
    if not docker_available():
        raise RuntimeError("docker daemon not available")
    if image_exists(USECASE_IMAGE):
        return USECASE_IMAGE
    if not image_exists(BASE_IMAGE):
        raise RuntimeError(f"base image {BASE_IMAGE} not available")
    with tempfile.TemporaryDirectory(prefix="xf_uc_image_") as tmp:
        context = Path(tmp)
        (context / "Dockerfile").write_text(
            f"FROM {BASE_IMAGE}\n"
            "USER root\n"
            "RUN setcap -r /usr/lib/nmap/nmap 2>/dev/null || true\n"
            "COPY common.txt /opt/xf/wordlists/common.txt\n"
            "WORKDIR /work\n",
            encoding="utf-8",
        )
        shutil.copyfile(
            ROOT / "xterfusion" / "toolpacks" / "wordlists" / "common.txt",
            context / "common.txt",
        )
        proc = subprocess.run(
            [
                "docker",
                "build",
                "-q",
                "-t",
                USECASE_IMAGE,
                "-f",
                str(context / "Dockerfile"),
                str(context),
            ],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"use-case image build failed: {proc.stderr[-800:]}")
    return USECASE_IMAGE


def bridge_gateway() -> str:
    proc = subprocess.run(
        [
            "docker",
            "network",
            "inspect",
            "bridge",
            "-f",
            "{{(index .IPAM.Config 0).Gateway}}",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    gateway = proc.stdout.strip()
    if proc.returncode != 0 or not gateway:
        raise RuntimeError(f"cannot resolve docker bridge gateway: {proc.stderr[-400:]}")
    return gateway
