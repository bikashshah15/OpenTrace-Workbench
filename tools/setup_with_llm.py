#!/usr/bin/env python3
"""Prepare the optional `with-llm` profile and run its read-only preflight; it starts no service. Admitted platform: one Docker Desktop
build on Apple silicon macOS (see README.md). `with-llm` is unsupported on Windows.

    python3 tools/setup_with_llm.py       then  python3 tools/start.py --profile with-llm

Order: platform check (nothing is written unless it passes) -> key file -> billing and pricing checks -> opentrace.yml -> AI-BOM images
(built locally from public, hash-pinned inputs when missing) -> `tools/start.py --profile with-llm --check`.

Rerunning is safe: valid settings, key files, pricing records, downloads and images are reused. No container is started, stopped or replaced.
The key is never printed or logged. Standard library only.
"""
import sys

if sys.version_info < (3, 10):
    sys.exit("Python 3.10 or newer is required (found %d.%d)." % sys.version_info[:2])

import argparse
import datetime
import getpass
import http.client
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
import urllib.request
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import start as ST  # noqa: E402  (config, pricing and image checks are the launcher's own)
import build_aibom_images as BUILD  # noqa: E402  (start puts tools/uip07c on the path)

PF, Stop = ST.PF, ST.Stop
LOCAL_PRICING = ".opentrace/aibom-pricing.json"
TEMPLATE_PRICING = os.path.join("deploy", "docker", "gateway", "pricing.json")
CONTEXT_DIR = ".aibom-context"
KB_URL = "https://github.com/cisco-ai-defense/aibom/releases/download/1.10.1/" + BUILD.KB_NAME
BASE_IMAGE = "python:3.13-slim-bookworm@" + BUILD.BASE_DIGEST
MAX_DOWNLOAD = 200 * 1024 ** 2
# Pages to read before attesting a pricing record. Suggestions only: the operator confirms or replaces each one.
PRICING_PAGES = ("https://developers.openai.com/api/docs/pricing",
                 "https://developers.openai.com/api/docs/models/gpt-6-luna",
                 "https://developers.openai.com/api/docs/guides/token-counting")


def log(message):
    print(message, flush=True)


def command(script, *extra, system=None):
    prefix = "py -3" if (system or platform.system()) == "Windows" else "python3"
    return " ".join((prefix, "tools/" + script) + extra)


# -- platform ---------------------------------------------------------------------------------------------------------------------------
def check_platform(runner, system, log=log):
    """Python was checked at import. Docker, Compose and the preflight's own platform allowlist; returns the Engine's architecture."""
    log("Host: %s %s, %s; Python %s" % (system, platform.mac_ver()[0] if system == "Darwin" else platform.release(), platform.machine(), platform.python_version()))
    try:
        ST.require_docker(runner)
    except Stop as stop:
        advice = {"Darwin": "Install Docker Desktop for Mac (Apple silicon), open it and wait until it reports that it is running.",
                  "Windows": "Install Docker Desktop for Windows, open it, switch to Linux containers and wait until it reports that it is running."}
        raise Stop(stop.problems + [advice.get(system, "Install and start Docker Engine with the Compose plugin."), "Check with: docker version && docker compose version"
                                    if system != "Windows" else "Check with: docker version; docker compose version"])
    try:
        server = PF.run_json(runner, ["docker", "version", "--format", "{{json .Server}}"], "docker version")
    except PF.Refusal as exc:
        raise Stop([str(exc)])
    name = (server.get("Platform") or {}).get("Name")
    log("Docker: %s; Engine %s, %s/%s, kernel %s" % (name, server.get("Version"), server.get("Os"), server.get("Arch"), server.get("KernelVersion")))
    problem = ST.engine_problem(runner)
    if problem:
        lines = [problem]
        if server.get("Os") != "linux":
            lines.append("Docker is not running Linux containers: switch Docker Desktop to Linux-container mode and rerun.")
        if server.get("Arch") != "arm64":
            lines.append("The pinned AI-BOM wheels (tools/live/cisco-aibom/requirements.lock) are hash-locked for linux/arm64 only, so no %s image can be built." % server.get("Arch"))
        if system == "Windows":
            lines.append("The with-llm profile is not verified on Windows.")
        lines += ["The one admitted platform is listed above and in deploy/docker/README.md; this script does not bypass that check.",
                  "Nothing was written or changed. The default profile still works: %s" % command("start.py", system=system)]
        raise Stop(lines)
    return server["Arch"]


# -- files ------------------------------------------------------------------------------------------------------------------------------
def write_atomic(path, text, mode, protect=None):
    """Write beside the target and rename over it, so an interruption leaves the old file or the new one. `protect` runs before any content is written."""
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".setup-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            if protect:
                protect(temp)
            handle.write(text)
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.remove(temp)


def set_llm_setting(text, key, value):
    """Replace or add one setting inside the `llm:` block; every other line is kept byte for byte."""
    lines = text.splitlines(keepends=True)
    newline = "\r\n" if "\r\n" in text else "\n"
    start = next(i for i, line in enumerate(lines) if line.split("#", 1)[0].rstrip() == "llm:")
    indent = None
    for i in range(start + 1, len(lines)):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            continue
        width = len(lines[i]) - len(lines[i].lstrip(" "))
        if width == 0:
            break
        indent = width if indent is None else indent
        if width == indent and stripped.partition(":")[0] == key:
            lines[i] = "%s%s: %s%s" % (" " * indent, key, value, newline)
            return "".join(lines)
    if not lines[start].endswith("\n"):
        lines[start] += newline
    lines.insert(start + 1, "%s%s: %s%s" % (" " * (indent or 2), key, value, newline))
    return "".join(lines)


# -- API key ----------------------------------------------------------------------------------------------------------------------------
def key_problems(path, root):
    return ST.validate_llm({"provider": ST.LIVE_PROVIDER, "api_key_file": path}, root)[1]


def default_key_path(system, environ):
    if system == "Windows":
        base = environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
        return os.path.join(base, "OpenTrace", "openai.key")
    base = environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "opentrace", "openai.key")


def restrict_to_user(path, runner):
    """Windows: drop inherited access and grant only the current user (by SID, so names with spaces or other languages work)."""
    who = runner(["whoami", "/user", "/fo", "csv", "/nh"], 30)
    sid = who.stdout.strip().rsplit(",", 1)[-1].strip().strip('"')
    if who.returncode != 0 or not sid.startswith("S-1-"):
        raise Stop(["cannot determine the current Windows user; the key was not saved."])
    if runner(["icacls", path, "/inheritance:r", "/grant:r", "*%s:F" % sid], 30).returncode != 0:
        raise Stop(["icacls could not restrict the key file to your user; the key was not saved."])


def obtain_key(io, runner, root, system, environ):
    """The path of a usable key file outside the checkout: an existing one, or one created from hidden input."""
    answer = io.ask("Press Enter to type the OpenAI API key (hidden), or enter `file` to use an existing key file: ").strip().lower()
    if answer == "file":
        path = os.path.expanduser(io.ask("Absolute path of the key file (the path, not the key): ").strip().strip('"'))
        if path.startswith("sk-"):
            raise Stop(["That looks like a key, not a path. It may be visible in your terminal history; consider revoking it. Rerun and press Enter at the first prompt."])
        problems = key_problems(path, root)
        if problems:
            raise Stop(problems)
        return path
    if answer:
        raise Stop(["Unrecognised answer (not shown). Rerun and press Enter, or enter `file`."])
    path = default_key_path(system, environ)
    if ST.inside(path, root):
        raise Stop(["the default key location %s is inside the repository; rerun and choose `file`." % path])
    if os.path.exists(path) and not key_problems(path, root):
        if io.ask("A key file already exists at %s. Reuse it? [Y/n] " % path).strip().lower() in ("", "y", "yes"):
            return path
        raise Stop(["The existing key file was left unchanged. Move it, or rerun and choose `file`."])
    key = io.secret("OpenAI API key (input hidden): ").strip()
    if not key or any(c.isspace() for c in key):
        raise Stop(["The key was empty or contained spaces; nothing was saved."])
    protect = (lambda temp: restrict_to_user(temp, runner)) if system == "Windows" else None
    write_atomic(path, key, 0o600, protect)
    log("Saved the key to %s (readable by your user only)." % path)
    return path


# -- billing and pricing ----------------------------------------------------------------------------------------------------------------
def attest(io, question):
    if io.ask(question + "\nType `verified` to confirm (anything else stops): ").strip() != "verified":
        raise Stop(["Not confirmed. Nothing was attested; rerun when you have checked. Saved files are reused."])


def confirm_billing(io):
    log("\nAssistant billing check. The Lab Assistant calls /v1/responses/input_tokens before each generation. Verify with OpenAI how that call is billed")
    log("(the token-counting guide did not state a billing rule when this script was written; check your account's usage and billing terms).")
    attest(io, "Have you independently verified how OpenAI bills /v1/responses/input_tokens for your account?")


def gateway_module():
    """The gateway's own pricing constants and validation."""
    spec = importlib.util.spec_from_file_location("opentrace_gateway_pricing", os.path.join(ST.REPO, "src", "workers", "gateway", "gateway.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_pricing(io, path, reason, now):
    gateway = gateway_module()
    constants = gateway.PRICING_CONSTANTS
    log("\nPricing check needed: %s" % reason)
    log("Open the official pages and compare them with the limits this program enforces (deploy/docker/gateway/README.md):")
    for page in PRICING_PAGES:
        log("    " + page)
    log("    model %(model)s, context %(context_tokens)d tokens, completion cap %(max_completion_tokens)d tokens" % constants)
    log("    spend is reserved at $%.2f per 1M input and $%.2f per 1M output tokens; $%.3f per request" % (
        constants["reserve_input_nusd_per_token"] / 1000, constants["reserve_output_nusd_per_token"] / 1000, constants["reservation_nusd"] / 1e9))
    log("If the official prices or limits are not covered by these figures, stop here: the record must not be written.")
    sources = []
    for number, page in enumerate(PRICING_PAGES, 1):
        sources.append(io.ask("Official source %d you read [Enter = %s]: " % (number, page)).strip() or page)
    days = io.ask("Days this record stays valid, 1-14 [7]: ").strip() or "7"
    if not (days.isascii() and days.isdigit() and 1 <= int(days) <= 14):
        raise Stop(["Validity must be a whole number of days from 1 to 14; no pricing record was written."])
    attest(io, "Have you read all three sources today, are the enforced figures correct for your account, and does your OpenAI project use no data-residency/"
               "regional or default Fast processing?")
    stamp = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = dict(constants, sources=sources, verified_on=stamp(now), valid_until=stamp(now + int(days) * 86400), note="Verified by the operator through tools/setup_with_llm.py.")
    candidate = path + ".new"
    write_atomic(candidate, json.dumps(record, indent=2) + "\n", 0o644)      # not secret; the gateway's non-root user must be able to read it
    try:
        _record, problem = gateway.load_pricing(candidate, now)
        if problem:
            raise Stop(["The new pricing record was rejected (%s); sources must be three https:// URLs. Your previous record is unchanged." % problem])
        if os.path.isfile(path):
            shutil.copyfile(path, path + ".previous")
        os.replace(candidate, path)
    finally:
        if os.path.exists(candidate):
            os.remove(candidate)
    log("Wrote %s (valid until %s)." % (path, record["valid_until"]))


# -- opentrace.yml ----------------------------------------------------------------------------------------------------------------------
def configure(io, runner, root, system, environ, now=None):
    """Complete the local config and pricing record. Usable settings are never changed; the config is written once, atomically, and only if something differs.
    Returns True if a new pricing record was written."""
    now = time.time() if now is None else now
    path = os.path.join(root, "opentrace.yml")
    exists = os.path.isfile(path)
    source = path if exists else os.path.join(root, "opentrace.example.yml")
    llm = ST.load_llm_section(source)
    with open(source, encoding="utf-8", newline="") as handle:
        original = text = handle.read()
    provider = str(llm.get("provider", "")).strip().lower()
    if provider and provider != ST.LIVE_PROVIDER:
        raise Stop(["opentrace.yml sets llm.provider %r; only `openai` is supported. The file was not changed." % llm.get("provider")])
    if not provider:
        text = set_llm_setting(text, "provider", ST.LIVE_PROVIDER)
    # Judge every other setting before prompting: a bad value the operator chose is reported, never overwritten.
    settings, _ = ST.validate_llm(llm, root)
    other = [p for p in ST.validate_llm(dict(llm, provider=ST.LIVE_PROVIDER), root)[1] if "api_key_file" not in p]
    if other:
        raise Stop(["Fix these settings in opentrace.yml, then rerun (the file was not changed):"] + other)

    current = settings["key"]
    problems = key_problems(current, root)
    if problems:
        if exists:
            log("The key file configured in opentrace.yml cannot be used:\n  " + "\n  ".join(problems))
        key = obtain_key(io, runner, root, system, environ)
        if " #" in key or "\n" in key:
            raise Stop(["The key file path cannot contain ' #' or a line break; choose another path."])
        text = set_llm_setting(text, "api_key_file", key)
    else:
        log("Reusing the configured key file.")

    if not (exists and settings["billing_verified"]):
        confirm_billing(io)
        text = set_llm_setting(text, "assistant_billing_verified", "true")

    pricing = settings["pricing"]
    template = os.path.join(root, TEMPLATE_PRICING)
    if not llm.get("gateway_pricing_file") or os.path.realpath(pricing) == os.path.realpath(template):
        pricing = os.path.join(root, *LOCAL_PRICING.split("/"))              # the committed template is expired on purpose and is never edited
        text = set_llm_setting(text, "gateway_pricing_file", LOCAL_PRICING)
    reason = ST.pricing_problem(pricing, now=now, root=root) if os.path.exists(pricing) else "no local pricing record exists at %s" % pricing
    if reason:
        write_pricing(io, pricing, reason, now)
    else:
        log("Reusing the current pricing record %s." % pricing)

    if not exists or text != original:
        if exists:
            write_atomic(os.path.join(root, ".opentrace", "opentrace.yml.previous"), original, 0o600)
        write_atomic(path, text, os.stat(path).st_mode & 0o777 if exists else 0o600)
        log("%s %s" % ("Updated (previous copy in .opentrace/)" if exists else "Created", path))
    else:
        log("opentrace.yml is complete; left unchanged.")
    return bool(reason)


# -- images -----------------------------------------------------------------------------------------------------------------------------
def image_platform(runner, image):
    done = runner(["docker", "image", "inspect", image, "--format", "{{.Os}}/{{.Architecture}}"], 30)
    return done.stdout.strip() if done.returncode == 0 else None


def image_size(runner, image):
    done = runner(["docker", "image", "inspect", image, "--format", "{{.Size}}"], 30)
    text = done.stdout.strip()
    if done.returncode != 0 or not (text.isascii() and text.isdigit()):
        raise Stop(["cannot read the size of image %s, so it cannot be checked against the builder's cap. Check Docker and rerun." % image])
    return int(text)


def fetch(url, target, digest, opener=urllib.request.urlopen):
    """Download to a temporary file and move it into place only if its SHA-256 equals the pin."""
    if not url.startswith("https://"):
        raise Stop(["refusing a non-https download: %s" % url])
    os.makedirs(os.path.dirname(target), exist_ok=True)
    temp = target + ".part"
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "opentrace-setup"})
        with opener(request, timeout=120) as response, open(temp, "wb") as handle:
            size = 0
            for block in iter(lambda: response.read(1 << 20), b""):
                size += len(block)
                if size > MAX_DOWNLOAD:
                    raise Stop(["download from %s is larger than expected" % url])
                handle.write(block)
        if BUILD.sha256(temp) != digest:
            raise Stop(["%s does not match its pinned SHA-256; it was discarded." % url])
        os.replace(temp, target)
    except (OSError, http.client.HTTPException) as exc:
        hint = " On a python.org macOS install, run 'Install Certificates.command' first." if "CERTIFICATE" in str(exc) else ""
        raise Stop(["download failed: %s (%s).%s Rerun to resume; verified files are kept." % (url, exc, hint)])
    finally:
        if os.path.exists(temp):
            os.remove(temp)


def prepare_inputs(prep, opener=urllib.request.urlopen):
    """The hash-locked wheels from PyPI and the knowledge base from Cisco's public release. Files already matching a pin are reused."""
    entries = BUILD.lock_hashes()
    wanted = {digest for _name, _version, digest in entries}
    wheelhouse = os.path.join(prep, "wheelhouse")
    os.makedirs(wheelhouse, exist_ok=True)
    have = set()
    for name in sorted(os.listdir(wheelhouse)):                              # this directory belongs to setup: drop anything the lock does not name
        path = os.path.join(wheelhouse, name)
        digest = BUILD.sha256(path)
        if digest in wanted:
            have.add(digest)
        else:
            os.remove(path)
    missing = [e for e in entries if e[2] not in have]
    if missing:
        log("Downloading %d of %d locked wheels from PyPI ..." % (len(missing), len(entries)))
    for name, version, digest in missing:
        project = name.split("[")[0]
        meta = "https://pypi.org/pypi/%s/%s/json" % (project, version)
        try:
            with opener(urllib.request.Request(meta, headers={"User-Agent": "opentrace-setup"}), timeout=60) as response:
                files = json.load(response)["urls"]
        except (OSError, http.client.HTTPException, ValueError, KeyError) as exc:
            raise Stop(["cannot read %s (%s). Rerun to resume." % (meta, exc)])
        match = [f for f in files if f["digests"]["sha256"] == digest]
        if not match or os.path.basename(match[0]["filename"]) != match[0]["filename"]:
            raise Stop(["BLOCKER: PyPI offers no file for %s %s with the locked SHA-256 %s." % (project, version, digest)])
        fetch(match[0]["url"], os.path.join(wheelhouse, match[0]["filename"]), digest, opener)
    kb = os.path.join(prep, "kb", BUILD.KB_NAME)
    if not (os.path.isfile(kb) and BUILD.sha256(kb) == BUILD.KB_SHA256):
        log("Downloading the Cisco AI-BOM knowledge base (%d MB) ..." % (BUILD.KB_SIZE // 10 ** 6))
        fetch(KB_URL, kb, BUILD.KB_SHA256, opener)


def run_visible(argv, env):
    return subprocess.run(argv, env=env).returncode


def ensure_images(runner, root, arch, env, execute=run_visible, prepare=prepare_inputs):
    want = "linux/" + arch
    found = {image: image_platform(runner, image) for image in ST.IMAGES_PREBUILT}
    wrong = ["%s is %s" % (i, p) for i, p in found.items() if p and p != want]
    if wrong:
        raise Stop(["existing image(s) have the wrong platform (need %s): %s." % (want, "; ".join(wrong)), "Setup does not delete images. Remove them yourself and rerun."])
    # The builder fails an oversized build but leaves the image tagged, so a reused image is held to the same cap.
    large = ["%s is %d bytes" % (image, size) for image, size in ((i, image_size(runner, i)) for i, p in found.items() if p) if size > BUILD.MAX_IMAGE_BYTES]
    if large:
        raise Stop(["existing image(s) exceed the builder's %d byte cap: %s." % (BUILD.MAX_IMAGE_BYTES, "; ".join(large)),
                    "Setup does not delete images. Remove them yourself and rerun."])
    missing = [image for image, p in found.items() if not p]
    if not missing:
        log("Reusing the existing AI-BOM images (%s)." % want)
        return
    context = os.path.join(root, CONTEXT_DIR)
    prep = os.path.join(context, "prep")
    prepare(prep)
    if image_platform(runner, "python@" + BUILD.BASE_DIGEST) != want:
        log("Pulling the digest-pinned base image ...")
        if execute(["docker", "pull", BASE_IMAGE], env) != 0:
            raise Stop(["could not pull %s. Check network access to Docker Hub and rerun." % BASE_IMAGE])
    builder = [sys.executable, os.path.join(root, "tools", "uip07c", "build_aibom_images.py")]
    if execute(builder + ["context", "--prep", prep, "--out", context], env) != 0:
        raise Stop(["the offline builder rejected the build inputs (see above)."])
    ledger = os.path.join(context, "build-ledger.jsonl")
    for service, tag in BUILD.IMAGES.items():
        if tag not in missing:
            continue
        if execute(builder + ["build", "--out", context, "--ledger", ledger, "--only", service], env) != 0:
            raise Stop(["building %s failed (see above). Builder attempts are recorded in %s and capped at %d." % (tag, ledger, BUILD.MAX_BUILDS)])
        built = image_platform(runner, tag)
        if built != want:
            raise Stop(["%s was built as %s, expected %s." % (tag, built, want)])
    log("AI-BOM images are ready (%s)." % want)


# -- preflight --------------------------------------------------------------------------------------------------------------------------
def preflight(runner, root, project, system, new_pricing=False, port=None, log=log):
    """The launcher's own `--check`. If an existing stack would need replacing, repeat it with --replace (still read-only) and say so.
    The gateway mounts the pricing record as a single file, so after setup renames a new record into place a running gateway needs a restart."""
    extra = [] if project == PF.DEFAULT_PROJECT else ["--project", project]
    if port is not None:
        extra += ["--port", str(port)]
    base = [sys.executable, os.path.join(root, "tools", "start.py"), "--profile", "with-llm"] + extra
    done = runner(base + ["--check"], 600)
    log(done.stdout.rstrip())
    replace = done.returncode == 2
    if replace:
        log("\nRepeating the read-only check as it would apply with --replace. Setup changes no container.")
        done = runner(base + ["--check", "--replace"], 600)
        log(done.stdout.rstrip())
    if done.returncode != 0:
        raise Stop([done.stderr.strip() or "The preflight failed (see above).", "Fix the reported requirement and rerun: %s" % command("setup_with_llm.py", *extra, system=system)])
    launch = command("start.py", "--profile", "with-llm", *extra, system=system)
    if "is already running" in done.stdout and new_pricing:
        log("\nSetup wrote a new pricing record while this profile was running. Restart it so the gateway can read the record; until then expect")
        log("AI-BOM requests to be refused. Nothing was restarted. A restart replaces containers (in-memory scans, sessions and chats are lost;")
        log("volumes and ledgers are kept). When you are ready, run:\n    %s --replace" % launch)
    elif "is already running" in done.stdout:
        log("\nSetup complete. This profile is already running, so the launcher did not repeat the preflight. Nothing was restarted.")
    elif replace:
        log("\nSetup complete and the preflight passed. An OpenTrace stack already exists, so starting with-llm replaces its containers")
        log("(in-memory scans, sessions and chats are lost; volumes and ledgers are kept). When you are ready, run:\n    %s --replace" % launch)
    else:
        log("\nSetup complete and the preflight passed. Nothing was started. Launch with:\n    %s" % launch)
    log("A passing preflight does not prove that a live AI-BOM scan or Lab Assistant request succeeds.")


# -- main -------------------------------------------------------------------------------------------------------------------------------
def port_number(text):
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 65535):
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 65535")
    return int(text)


class Terminal:
    """Prompts need a real terminal: an attestation is never read from a pipe, and a key is never echoed."""

    def _require(self):
        if not sys.stdin.isatty():
            raise Stop(["Setup needs an interactive terminal for this step. Run it directly in Terminal or PowerShell."])

    def ask(self, prompt):
        self._require()
        return input(prompt)

    def secret(self, prompt):
        self._require()
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                return getpass.getpass(prompt)
            except getpass.GetPassWarning:
                raise Stop(["This terminal cannot hide input. Create the key file yourself and rerun, choosing `file`."])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--project", default=PF.DEFAULT_PROJECT, help="Compose project the preflight checks (default: %(default)s)")
    parser.add_argument("--port", type=port_number, help="host port passed to the preflight and added to the printed commands (default: the launcher's)")
    args = parser.parse_args(argv)
    system = platform.system()
    env = {k: v for k, v in os.environ.items() if k != "DOCKER_DEFAULT_PLATFORM"}      # build for the Engine's own architecture
    runner = ST.make_runner(env)
    try:
        arch = check_platform(runner, system)
        new_pricing = configure(Terminal(), runner, ST.REPO, system, os.environ)
        ensure_images(runner, ST.REPO, arch, env)
        preflight(runner, ST.REPO, args.project, system, new_pricing, port=args.port)
        return 0
    except Stop as stop:
        log("\n".join(stop.problems))
        return stop.code
    except OSError as exc:
        log("cannot read or write a file: %s. Fix it and rerun; completed steps are reused." % exc)
        return 1
    except (KeyboardInterrupt, EOFError):
        log("\nInterrupted. No service was changed; rerun to continue.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
