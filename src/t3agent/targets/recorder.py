"""Bounded same-origin Playwright HAR capture for operator-driven workflows."""
from __future__ import annotations

import fnmatch
import os
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from t3agent.targets.profile import TargetProfile
from t3agent.targets.workflow import scrub_playwright_har


def _in_scope(profile: TargetProfile, url: str) -> bool:
    base = urlsplit(profile.service.base_url)
    candidate = urlsplit(url)
    base_port = base.port or (443 if base.scheme == "https" else 80)
    candidate_port = candidate.port or (443 if candidate.scheme == "https" else 80)
    if (candidate.scheme, candidate.hostname, candidate_port) != (base.scheme, base.hostname, base_port):
        return False
    engagement = profile.engagement
    if engagement and engagement.scope_hosts and not any(
        fnmatch.fnmatch((candidate.hostname or "").lower(), pattern.lower()) for pattern in engagement.scope_hosts
    ):
        return False
    if engagement and engagement.scope_paths and not any(
        fnmatch.fnmatch(candidate.path or "/", pattern) for pattern in engagement.scope_paths
    ):
        return False
    return True


async def record_playwright_har(
    profile: TargetProfile,
    output: Path,
    *,
    identity_id: str = "",
    duration_s: int = 180,
    headless: bool = False,
) -> dict:
    """Open the profile's origin for manual interaction and save a scrubbed HAR."""
    if not profile.authorized:
        raise PermissionError(f"target '{profile.id}' is marked authorized=false")
    if not profile.service:
        raise ValueError(f"target '{profile.id}' has no service")
    if identity_id and not any(i.id == identity_id for i in profile.service.identities):
        raise ValueError(f"identity '{identity_id}' is not configured for target '{profile.id}'")
    if not 1 <= int(duration_s) <= 600:
        raise ValueError("capture duration must be between 1 and 600 seconds")
    try:
        from playwright.async_api import async_playwright
    except ImportError as e:
        raise RuntimeError("install the optional browser extra and Chromium: pip install -e '.[browser]' && playwright install chromium") from e

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".capture.har", dir=output.parent)
    os.close(fd)
    os.unlink(temp_name)
    capture_path = Path(temp_name)
    browser = None
    context = None
    started = time.monotonic()
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=headless)
            context = await browser.new_context(
                record_har_path=str(capture_path),
                record_har_mode="full",
                ignore_https_errors=profile.service.verify_tls is False or profile.is_lab,
            )

            async def scope_route(route):
                if _in_scope(profile, route.request.url):
                    await route.continue_()
                else:
                    await route.abort()

            await context.route("**/*", scope_route)
            page = await context.new_page()
            try:
                await page.goto(profile.service.base_url, wait_until="domcontentloaded", timeout=int(profile.service.timeout_s * 1000))
                await page.wait_for_timeout(int(duration_s * 1000))
            finally:
                await context.close()  # Playwright writes the HAR when the context closes.
                await browser.close()
    except BaseException:
        # A Ctrl+C still closes/scrubs the recording before propagating cancellation.
        if capture_path.exists():
            try:
                scrub_playwright_har(capture_path)
            except Exception:
                pass
            try:
                capture_path.unlink()
            except OSError:
                pass
        raise
    try:
        scrubbed = scrub_playwright_har(capture_path)
    except Exception:
        try:
            capture_path.unlink()
        except OSError:
            pass
        raise
    os.replace(capture_path, output)
    return {
        "target_id": profile.id,
        "identity_id": identity_id or None,
        "duration_s": round(time.monotonic() - started, 2),
        "entries": scrubbed["entries"],
        "har_sha256": scrubbed["sha256"],
        "output": str(output),
    }
