"""tools/setup_with_llm.py. Docker, PyPI and the terminal are all faked; keys are dummies; nothing is downloaded, built or started.
The Windows cases exercise the script's branches with a fake Docker identity; they are not evidence that anything runs on Windows."""
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import setup_with_llm as SU  # noqa: E402

ST, PF = SU.ST, SU.PF
DUMMY_KEY = "sk-DUMMY-not-a-real-key-0123456789"
VERSION, OS, ARCH, NAME, KERNEL = PF.VERIFIED_ENGINES[0]


def read(path):
    with open(path, encoding="utf-8", newline="") as handle:
        return handle.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def docker(arch=ARCH, os_name=OS, platform_name=NAME, kernel=KERNEL, missing=False, images=None, sizes=None):
    calls = []

    def run(argv, timeout=60):
        calls.append(list(argv))
        if missing:
            return PF.Result(127, "", "No such file or directory: 'docker'")
        if argv[:2] == ["docker", "version"] and "{{json .Server}}" in argv:
            return PF.Result(0, json.dumps({"Version": VERSION, "Os": os_name, "Arch": arch, "Platform": {"Name": platform_name}, "KernelVersion": kernel}), "")
        if argv[:3] == ["docker", "image", "inspect"]:
            found = (images or {}).get(argv[3])
            if found and argv[-1] == "{{.Size}}":
                found = str((sizes or {}).get(argv[3], 1000))
            return PF.Result(0, found + "\n", "") if found else PF.Result(1, "", "No such image")
        if argv[0] == "docker":
            return PF.Result(0, "ok", "")
        raise AssertionError(argv)
    run.calls = calls
    return run


class Answers:
    def __init__(self, *answers, key=DUMMY_KEY):
        self.answers, self.key, self.prompts = list(answers), key, []

    def ask(self, prompt):
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError("unexpected prompt: " + prompt)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def secret(self, prompt):
        self.prompts.append(prompt)
        return self.key


# Enter (type the key), billing, three sources, days, pricing attestation
FIRST_RUN = ("", "verified", "", "", "", "", "verified")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = os.path.join(self.tmp, "checkout with space")
        for name in ("opentrace.example.yml", os.path.join("deploy", "docker", "gateway", "pricing.json")):
            os.makedirs(os.path.dirname(os.path.join(self.root, name)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, name), os.path.join(self.root, name))
        self.environ = {"XDG_CONFIG_HOME": os.path.join(self.tmp, "home config")}
        self.key = os.path.join(self.environ["XDG_CONFIG_HOME"], "opentrace", "openai.key")
        self.config = os.path.join(self.root, "opentrace.yml")
        self.pricing = os.path.join(self.root, ".opentrace", "aibom-pricing.json")
        self.out = io.StringIO()
        patcher = mock.patch("sys.stdout", self.out)
        patcher.start()
        self.addCleanup(patcher.stop)

    def configure(self, answers, system="Darwin", now=None):
        return SU.configure(answers, docker(), self.root, system, self.environ, now=now)

    def settings(self):
        return ST.validate_llm(ST.load_llm_section(self.config), self.root)


class PlatformTest(Base):
    def test_the_admitted_platform_passes(self):
        self.assertEqual(SU.check_platform(docker(), "Darwin"), "arm64")

    def test_missing_docker_stops_with_instructions_and_writes_nothing(self):
        for system in ("Darwin", "Windows"):
            with self.assertRaises(ST.Stop) as caught:
                SU.check_platform(docker(missing=True), system)
            text = "\n".join(caught.exception.problems)
            self.assertIn("Docker is not available", text)
            self.assertIn("Docker Desktop", text)
        self.assertFalse(os.path.exists(self.config))

    def test_windows_is_refused_without_a_bypass(self):
        runner = docker(arch="amd64", platform_name="Docker Desktop 9.9.9 (1)", kernel="6.0.0-microsoft-standard-WSL2")
        with self.assertRaises(ST.Stop) as caught:
            SU.check_platform(runner, "Windows")
        text = "\n".join(caught.exception.problems)
        for expected in ("not supported", "not verified on Windows", "linux/arm64 only", "py -3 tools/start.py"):
            self.assertIn(expected, text)
        self.assertFalse([c for c in runner.calls if "pull" in c or "build" in c or "run" in c])

    def test_windows_containers_and_another_desktop_build_are_refused(self):
        with self.assertRaises(ST.Stop) as caught:
            SU.check_platform(docker(os_name="windows", arch="amd64"), "Windows")
        self.assertIn("Linux-container mode", "\n".join(caught.exception.problems))
        with self.assertRaises(ST.Stop):
            SU.check_platform(docker(platform_name="Docker Desktop 4.99.0 (1)"), "Darwin")

    def test_the_header_and_help_offer_no_windows_launch_path(self):
        with self.assertRaises(SystemExit):
            SU.main(["--help"])
        help_text = " ".join(self.out.getvalue().split())
        self.assertIn("unsupported on Windows", help_text)
        self.assertIn("unsupported on Windows", " ".join(SU.__doc__.split()))
        for text in (help_text, SU.__doc__):
            self.assertNotIn("py -3", text)
            self.assertNotIn("PowerShell", text)

    def test_main_stops_at_the_platform_check_before_prompting(self):
        with mock.patch.object(ST, "make_runner", return_value=docker(missing=True)), mock.patch.object(SU, "configure") as configure:
            self.assertEqual(SU.main([]), 1)
        configure.assert_not_called()


class ConfigureTest(Base):
    def test_first_setup_then_a_rerun_changes_nothing_and_never_shows_the_key(self):
        answers = Answers(*FIRST_RUN)
        self.assertTrue(self.configure(answers))
        settings, problems = self.settings()
        self.assertEqual(problems, [])
        self.assertTrue(settings["billing_verified"])
        self.assertEqual(settings["key"], self.key)
        self.assertEqual(settings["pricing"], self.pricing)
        self.assertIsNone(ST.pricing_problem(self.pricing, root=self.root))
        self.assertEqual(read(self.key), DUMMY_KEY)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(self.pricing).st_mode), 0o644)
        shown = self.out.getvalue() + "".join(answers.prompts) + read(self.config) + read(self.pricing)
        self.assertNotIn(DUMMY_KEY, shown)
        before = {p: (read(p), os.stat(p).st_mtime_ns) for p in (self.config, self.key, self.pricing)}
        self.assertFalse(self.configure(Answers()))                           # no prompt at all
        self.assertEqual(before, {p: (read(p), os.stat(p).st_mtime_ns) for p in before})
        self.assertEqual(read(os.path.join(self.root, "deploy", "docker", "gateway", "pricing.json")),
                         read(os.path.join(ROOT, "deploy", "docker", "gateway", "pricing.json")))

    def test_a_valid_existing_config_with_custom_paths_is_byte_for_byte_preserved(self):
        key = os.path.join(self.tmp, "my.key")
        pricing = os.path.join(self.tmp, "my-pricing.json")
        write(key, DUMMY_KEY)
        record = dict(SU.gateway_module().PRICING_CONSTANTS, sources=list(SU.PRICING_PAGES),
                      verified_on=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), valid_until=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)))
        write(pricing, json.dumps(record))
        text = "# mine\r\nllm:\r\n  provider: openai\r\n  api_key_file: %s\r\n  gateway_pricing_file: %s\r\n  assistant_billing_verified: true\r\n  assistant_dispatch_allowance: 800\r\n" % (key, pricing)
        write(self.config, text)
        self.configure(Answers())
        self.assertEqual(read(self.config), text)
        self.assertEqual(read(pricing), json.dumps(record))
        self.assertFalse(os.path.exists(os.path.join(self.root, ".opentrace")))

    def test_completing_an_existing_config_keeps_other_lines_and_saves_a_copy(self):
        key = os.path.join(self.tmp, "my.key")
        write(key, DUMMY_KEY)
        text = "# mine\nllm:\n  provider: openai\n  api_key_file: %s\n  # assistant_billing_verified: true\n  assistant_dispatch_allowance: 800\n" % key
        write(self.config, text)
        self.configure(Answers("verified", "", "", "", "", "verified"))
        new = read(self.config)
        added = {"  assistant_billing_verified: true", "  gateway_pricing_file: .opentrace/aibom-pricing.json"}
        self.assertEqual([line for line in new.splitlines() if line not in added], text.splitlines())
        self.assertEqual(read(os.path.join(self.root, ".opentrace", "opentrace.yml.previous")), text)
        self.assertEqual(self.settings()[1], [])

    def test_a_bad_operator_setting_or_provider_is_reported_and_not_overwritten(self):
        for extra in ("  provider: anthropic\n", "  provider: openai\n  assistant_dispatch_allowance: lots\n", "  provider: openai\n  surprise: 1\n"):
            text = "llm:\n" + extra
            write(self.config, text)
            with self.assertRaises(ST.Stop):
                self.configure(Answers())
            self.assertEqual(read(self.config), text)

    def test_interruption_leaves_no_partial_config_and_the_rerun_reuses_the_key(self):
        with self.assertRaises(KeyboardInterrupt):
            self.configure(Answers("", KeyboardInterrupt()))
        self.assertFalse(os.path.exists(self.config))
        self.assertEqual(read(self.key), DUMMY_KEY)
        answers = Answers("", "y", "verified", "", "", "", "", "verified", key="must-not-be-used")
        self.configure(answers)
        self.assertEqual(read(self.key), DUMMY_KEY)
        self.assertEqual(self.settings()[1], [])

    def test_declining_an_attestation_writes_no_attestation(self):
        for answers in (Answers("", "yes"), Answers("", "verified", "", "", "", "", "")):
            with self.assertRaises(ST.Stop):
                self.configure(answers)
            self.assertFalse(os.path.exists(self.config))
            self.assertFalse(os.path.exists(self.pricing))
            if os.path.exists(self.key):
                os.remove(self.key)

    def test_non_https_sources_and_long_validity_are_rejected(self):
        for answers in (Answers("", "verified", "http://a", "", "", "", "verified"), Answers("", "verified", "", "", "", "15")):
            with self.assertRaises(ST.Stop):
                self.configure(answers)
            self.assertFalse(os.path.exists(self.pricing))
            self.assertFalse(os.path.exists(self.pricing + ".new"))
            os.remove(self.key)

    def test_an_expired_record_is_reverified_and_kept_as_previous(self):
        self.configure(Answers(*FIRST_RUN), now=time.time() - 30 * 86400)
        old, config = read(self.pricing), read(self.config)
        self.assertTrue(self.configure(Answers("", "", "", "", "verified")))
        self.assertEqual(read(self.pricing + ".previous"), old)
        self.assertEqual(read(self.config), config)
        self.assertIsNone(ST.pricing_problem(self.pricing, root=self.root))

    def test_an_existing_key_file_is_used_in_place_and_a_pasted_key_is_not_echoed(self):
        mine = os.path.join(self.tmp, "existing.key")
        write(mine, DUMMY_KEY)
        self.configure(Answers("file", mine, "verified", "", "", "", "", "verified"))
        self.assertEqual(self.settings()[0]["key"], mine)
        self.assertFalse(os.path.exists(self.key))
        os.remove(self.config)
        for answers in (Answers("file", DUMMY_KEY), Answers(DUMMY_KEY)):
            with self.assertRaises(ST.Stop) as caught:
                self.configure(answers)
            self.assertNotIn(DUMMY_KEY, "\n".join(caught.exception.problems) + self.out.getvalue())

    def test_a_key_inside_the_checkout_is_refused(self):
        inside = os.path.join(self.root, "my.key")
        write(inside, DUMMY_KEY)
        with self.assertRaises(ST.Stop):
            self.configure(Answers("file", inside))
        self.assertFalse(os.path.exists(self.config))

    def test_windows_restricts_the_key_before_writing_and_saves_nothing_if_that_fails(self):
        self.environ = {"LOCALAPPDATA": os.path.join(self.tmp, "App Data")}
        path = os.path.join(self.environ["LOCALAPPDATA"], "OpenTrace", "openai.key")
        sizes = []

        def runner(argv, timeout=60, rc=0):
            if argv[0] == "whoami":
                return PF.Result(0, '"pc\\some user","S-1-5-21-1-2-3-1001"\r\n', "")
            sizes.append(os.path.getsize(argv[1]))
            self.assertEqual(argv[2:], ["/inheritance:r", "/grant:r", "*S-1-5-21-1-2-3-1001:F"])
            return PF.Result(rc, "", "")
        self.assertEqual(SU.obtain_key(Answers(""), runner, self.root, "Windows", self.environ), path)
        self.assertEqual(sizes, [0])
        os.remove(path)
        with self.assertRaises(ST.Stop):
            SU.obtain_key(Answers(""), lambda a, t=60: runner(a, t, rc=5), self.root, "Windows", self.environ)
        self.assertEqual(os.listdir(os.path.dirname(path)), [])


class ImagesTest(Base):
    def ensure(self, runner, execute=None, prepare=None):
        SU.ensure_images(runner, self.root, "arm64", {}, execute=execute or self.fail, prepare=prepare or self.fail)

    def test_existing_images_are_reused_without_download_or_build(self):
        self.ensure(docker(images={i: "linux/arm64" for i in ST.IMAGES_PREBUILT}))

    def test_a_wrong_architecture_stops_without_replacing_anything(self):
        with self.assertRaises(ST.Stop) as caught:
            self.ensure(docker(images={i: "linux/amd64" for i in ST.IMAGES_PREBUILT}))
        self.assertIn("wrong platform", caught.exception.problems[0])

    def test_an_image_left_by_an_oversized_build_is_still_rejected_on_the_next_run(self):
        worker, gateway = SU.BUILD.IMAGES["aibom-worker"], SU.BUILD.IMAGES["gateway"]
        images, sizes, ran = {gateway: "linux/arm64"}, {}, []

        def execute(argv, env):
            ran.append(argv)
            if "build" in argv:                     # as the builder does: the image is tagged, then the size check fails
                images[worker], sizes[worker] = "linux/arm64", SU.BUILD.MAX_IMAGE_BYTES + 1
                return 1
            return 0
        runner = docker(images=images, sizes=sizes)
        with self.assertRaises(ST.Stop):
            self.ensure(runner, execute=execute, prepare=lambda prep: None)
        self.assertIn(worker, images)
        before = len(ran)
        with self.assertRaises(ST.Stop) as caught:
            self.ensure(runner, execute=execute, prepare=lambda prep: None)
        self.assertIn("exceed", caught.exception.problems[0])
        self.assertIn(worker, caught.exception.problems[0])
        self.assertEqual(len(ran), before)
        self.assertFalse([c for c in runner.calls if "rmi" in c or "rm" in c])

    def test_the_size_cap_applies_to_each_reused_image_and_allows_the_exact_cap(self):
        images = {i: "linux/arm64" for i in ST.IMAGES_PREBUILT}
        self.ensure(docker(images=images, sizes={i: SU.BUILD.MAX_IMAGE_BYTES for i in images}))
        for image in images:
            with self.assertRaises(ST.Stop):
                self.ensure(docker(images=images, sizes={image: SU.BUILD.MAX_IMAGE_BYTES + 1}))
        with self.assertRaises(ST.Stop):
            self.ensure(docker(images=images, sizes={ST.IMAGES_PREBUILT[0]: "unknown"}))

    def test_only_missing_images_are_built_and_verified(self):
        worker, gateway = SU.BUILD.IMAGES["aibom-worker"], SU.BUILD.IMAGES["gateway"]
        images = {worker: "linux/arm64"}
        ran = []

        def execute(argv, env):
            ran.append(argv)
            if "build" in argv:
                images[gateway] = "linux/arm64"
            return 0
        self.ensure(docker(images=images), execute=execute, prepare=lambda prep: None)
        self.assertEqual(ran[0], ["docker", "pull", SU.BASE_IMAGE])
        builds = [a for a in ran if "build" in a]
        self.assertEqual(len(builds), 1)
        self.assertEqual(builds[0][-2:], ["--only", "gateway"])

    def test_a_download_that_misses_its_pin_is_discarded(self):
        class Response(io.BytesIO):
            def __enter__(self):
                return self

        target = os.path.join(self.tmp, "wheel.whl")
        with self.assertRaises(ST.Stop):
            SU.fetch("https://example.invalid/x", target, "0" * 64, opener=lambda r, timeout: Response(b"bad"))
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith("wheel")], [])
        SU.fetch("https://example.invalid/x", target, hashlib.sha256(b"good").hexdigest(), opener=lambda r, timeout: Response(b"good"))
        self.assertEqual(read(target), "good")


class PreflightTest(Base):
    def run_preflight(self, results, system="Darwin", project="opentrace", new_pricing=False, port=None):
        calls = []

        def runner(argv, timeout=60):
            calls.append(argv)
            return results.pop(0)
        SU.preflight(runner, self.root, project, system, new_pricing, port=port)
        return calls

    RUNNING = "OpenTrace (with-llm) is already running: http://127.0.0.1:8765/"

    def test_new_pricing_on_a_running_stack_prints_the_restart_command_without_running_it(self):
        for project, command in (("opentrace", "python3 tools/start.py --profile with-llm --replace"),
                                 ("other", "python3 tools/start.py --profile with-llm --project other --replace")):
            calls = self.run_preflight([PF.Result(0, self.RUNNING, "")], project=project, new_pricing=True)
            self.assertIn("Restart it so the gateway can read the record", self.out.getvalue())
            self.assertIn(command, self.out.getvalue())
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][-1], "--check")

    def test_an_ordinary_rerun_on_a_running_stack_prints_no_restart_command(self):
        self.run_preflight([PF.Result(0, self.RUNNING, "")])
        self.assertIn("already running", self.out.getvalue())
        self.assertNotIn("Restart it", self.out.getvalue())
        self.assertNotIn("--replace", self.out.getvalue())

    def test_new_pricing_without_a_running_stack_prints_only_the_normal_launch_command(self):
        self.run_preflight([PF.Result(0, "--check: passed", "")], new_pricing=True)
        self.assertNotIn("Restart it", self.out.getvalue())
        self.assertNotIn("--replace", self.out.getvalue())

    def test_a_custom_project_and_port_reach_every_check_and_printed_command(self):
        options = ["--project", "other", "--port", "9876"]
        launch = "python3 tools/start.py --profile with-llm --project other --port 9876"
        exists, passed = "An OpenTrace stack already exists", "--check: passed"
        for results, new_pricing, printed in (([PF.Result(0, passed, "")], False, launch),
                                              ([PF.Result(2, exists, ""), PF.Result(0, passed, "")], False, launch + " --replace"),
                                              ([PF.Result(0, self.RUNNING, "")], True, launch + " --replace")):
            self.out.seek(0)
            self.out.truncate()
            calls = self.run_preflight(results, project="other", port=9876, new_pricing=new_pricing)
            self.assertIn("    " + printed + "\n", self.out.getvalue())
            for call in calls:
                self.assertEqual(call[call.index("--profile") + 2:call.index("--check")], options)
        with self.assertRaises(ST.Stop) as caught:
            self.run_preflight([PF.Result(1, "REFUSED", "")], project="other", port=9876)
        self.assertIn("python3 tools/setup_with_llm.py --project other --port 9876", "\n".join(caught.exception.problems))

    def test_main_passes_the_port_option_to_the_preflight_and_rejects_a_bad_one(self):
        with mock.patch.object(SU, "check_platform", return_value="arm64"), mock.patch.object(SU, "configure", return_value=False) as configure, \
                mock.patch.object(SU, "ensure_images"), mock.patch.object(SU, "preflight") as preflight:
            self.assertEqual(SU.main(["--project", "other", "--port", "9876"]), 0)
            self.assertEqual((preflight.call_args.args[2], preflight.call_args.kwargs["port"]), ("other", 9876))
            for bad in ("0", "65536", "http"):
                with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                    SU.main(["--port", bad])
            self.assertEqual(configure.call_count, 1)

    def test_main_passes_the_pricing_result_to_the_preflight(self):
        for new_pricing in (True, False):
            with mock.patch.object(SU, "check_platform", return_value="arm64"), mock.patch.object(SU, "configure", return_value=new_pricing), \
                    mock.patch.object(SU, "ensure_images"), mock.patch.object(SU, "preflight") as preflight:
                self.assertEqual(SU.main([]), 0)
            self.assertIs(preflight.call_args.args[4], new_pricing)

    def test_the_launch_command_matches_the_os_and_every_launcher_call_is_a_check(self):
        for system, prefix in (("Darwin", "python3"), ("Windows", "py -3")):
            calls = self.run_preflight([PF.Result(0, "--check: passed", "")], system)
            self.assertIn("%s tools/start.py --profile with-llm" % prefix, self.out.getvalue())
            self.assertTrue(all("--check" in c for c in calls))

    def test_an_existing_stack_is_checked_read_only_and_the_replace_flag_is_only_printed(self):
        calls = self.run_preflight([PF.Result(2, "An OpenTrace stack already exists", ""), PF.Result(0, "--check: passed", "")])
        self.assertEqual([c[-2:] for c in calls], [["with-llm", "--check"], ["--check", "--replace"]])
        self.assertIn("python3 tools/start.py --profile with-llm --replace", self.out.getvalue())

    def test_a_failed_preflight_is_a_failed_setup(self):
        with self.assertRaises(ST.Stop):
            self.run_preflight([PF.Result(1, "REFUSED", "")])


if __name__ == "__main__":
    unittest.main()
