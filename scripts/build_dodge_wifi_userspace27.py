#!/usr/bin/env python3
"""Build the Dodge Wi-Fi userspace addon with the pinned native WPA engine."""
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "userspace/DodgeAudioHal27"))
from build_support import Build, CLANG, HOST_FLAGS, WIFI_REF, build_args, git, require, run, sha

ATH12K = "61c3fac122ccfdc54c4adc70eae93c545918928c"
WPA_SHA = "08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6"


def edit(path, old, new):
    source = path.read_text()
    require(source.count(old) == 1, f"Unexpected upstream adapter context in {path.name}")
    path.write_text(source.replace(old, new))


def make_wpa(build, compiler, directory, flags, link, target):
    log = build.stage / f"wpa-{target}.log"
    command = ["make", "-j4", "wpa_supplicant", "V=1", f"CC={compiler}",
               f"BUILDDIR={build.stage / ('wpa-' + target)}", f"EXTRA_CFLAGS={shlex.join(flags)}",
               f"LDFLAGS={shlex.join(link)}"]
    (directory / "wpa_supplicant").unlink(missing_ok=True)
    with log.open("w") as stream:
        result = subprocess.run(command, cwd=directory, env=build.env, stdout=stream, stderr=subprocess.STDOUT,
                                timeout=120)
    if result.returncode:
        errors = [line for line in log.read_text().splitlines()
                  if "error:" in line or line.startswith(("make:", "/usr/bin/ld:", "Undefined symbols"))]
        print("\n".join(errors)[-9000:], file=sys.stderr)
        raise SystemExit(result.returncode)
    return log.read_text().splitlines()


def supplicant(build, executable):
    require(git(WIFI_REF, "rev-parse", "HEAD", text=True).strip() == ATH12K and
            not git(WIFI_REF, "status", "--porcelain"), "Expected the pinned Ath12kWifi reference")
    work = build.stage / "ath12k"
    for directory in ("include", "userspace", "src"):
        shutil.copytree(WIFI_REF / directory, work / directory)
    tools = work / "tools"
    tools.mkdir()
    for name in ("prepare-supplicant.py", "source-lock.json"):
        shutil.copyfile(WIFI_REF / "tools" / name, tools / name)
    info = json.loads((tools / "source-lock.json").read_text())["supplicant"]
    require(info["sha256"] == WPA_SHA, "Unexpected supplicant pin")
    deps = work / "deps"
    deps.mkdir()
    archive = deps / info["archive"]
    cached = build.build / archive.name
    if cached.is_file():
        shutil.copyfile(cached, archive)
    else:
        run(["curl", "-fsSL", "--retry", "2", info["url"], "-o", archive], env=build.env)
    require(sha(archive) == WPA_SHA, "WPA engine archive digest mismatch")
    if not cached.exists():
        archive_copy = build.stage / archive.name
        shutil.copyfile(archive, archive_copy)
        archive_copy.replace(cached)
    (work / "out").mkdir()
    prepare = tools / "prepare-supplicant.py"
    edit(prepare, 'subprocess.run(["python3", str(root / "tools/fetch-sources.py"), "--check"], check=True)\n', "")
    run([sys.executable, prepare], env=build.env)
    upstream = work / "out/wpa-src"
    frontend = work / "userspace/nw_supplicant_frontend.c"
    edit(frontend, '#include "nw_supplicant_frontend.h"',
         '#include "nw_supplicant_frontend.h"\n#include "DodgeWifi27.h"')
    edit(frontend, '  const char *key_mgmt = "NONE";', '''  enum DodgeWifiPolicy policy = dodge_wifi_policy(event, getenv("DODGE_LEGACY_TKIP") != NULL, hex_pmk);
  if (policy == DodgeWifiDenied) goto fail;
  const char *key_mgmt = "NONE";''')
    edit(frontend, '  os_snprintf(text, sizeof(text), "SET_NETWORK %d key_mgmt %s", id, key_mgmt);',
         '''  if (policy == DodgeWifiWpa2 || policy == DodgeWifiTkip) key_mgmt = "WPA-PSK";
  else if (policy == DodgeWifiSae) key_mgmt = "SAE";
  else if (policy == DodgeWifiTransition) key_mgmt = "SAE WPA-PSK";
  os_snprintf(text, sizeof(text), "SET_NETWORK %d key_mgmt %s", id, key_mgmt);''')
    for before, after in (
        ('"SET_NETWORK %d proto WPA RSN", id', '"SET_NETWORK %d proto %s", id, policy == DodgeWifiTkip ? "WPA" : "RSN"'),
        ('"SET_NETWORK %d pairwise CCMP TKIP", id', '"SET_NETWORK %d pairwise %s", id, policy == DodgeWifiTkip ? "TKIP" : "CCMP"'),
        ('"SET_NETWORK %d group CCMP TKIP", id', '"SET_NETWORK %d group %s", id, policy == DodgeWifiTkip ? "TKIP" : "CCMP"'),
        ('"SET_NETWORK %d ieee80211w 1", id', '"SET_NETWORK %d ieee80211w %d", id, policy == DodgeWifiTkip ? 0 : policy == DodgeWifiSae ? 2 : 1'),
    ):
        edit(frontend, before, after)
    driver = work / "userspace/driver_sheng.c"
    edit(driver, '#include "nw_control_client.h"', '#include "nw_control_client.h"\n#include "DodgeWifi27.h"')
    edit(driver, 'if (count == 256 || parameters->freqs[count] <= 0)', 'if (count == 32 || parameters->freqs[count] <= 0)')
    edit(driver, '  if (sheng_begin(driver, &b, bytes, sizeof(bytes), NW_CONTROL_ASSOCIATE)) return -1;',
         '''  if (!dodge_wifi_association(wpa_versions, pairwise, group, akm,
        parameters->mgmt_frame_protection == MGMT_FRAME_PROTECTION_REQUIRED,
        parameters->freq.freq, getenv("DODGE_LEGACY_TKIP") != NULL)) return -1;
  if (sheng_begin(driver, &b, bytes, sizeof(bytes), NW_CONTROL_ASSOCIATE)) return -1;''')
    wire_events = work / "userspace/nw_wireless_event.c"
    edit(wire_events, '#include "nw_control.h"', '#include "nw_control.h"\n#include "DodgeWifi27.h"')
    edit(wire_events, '    event.rx_mgmt.frame = frame.data;', '''    dodge_wifi_awdl_frame(frame.data, frame.length);
    event.rx_mgmt.frame = frame.data;''')
    # iOS and the Linux test use the same supervisor entry point and WPA adapter.
    wpa = upstream / "wpa_supplicant"
    edit(wpa / "main.c", "int main(int argc, char *argv[])", "int dodge_wpa_main(int argc, char *argv[])")
    compiler = CLANG / "clang"
    includes = ["-I" + str(path) for path in (work / "include", work / "userspace", wpa, build.source)]
    flags = [*build.target_flags, *includes, "-fstack-protector-strong", "-Werror=implicit-function-declaration"]
    objects = []
    for name in ("main", "DodgeWifi27"):
        obj = build.stage / f"dodge-{name}.o"
        run([compiler, *flags, "-Wall", "-Wextra", "-Werror", "-c", build.source / (name + ".c"),
             "-o", obj], env=build.env)
        objects.append(str(obj))
    make_wpa(build, compiler, wpa, flags, [*build.target_flags, *build.link_flags, *objects], "ios")
    shutil.copy2(wpa / "wpa_supplicant", executable)
    return work, includes


def offline_association(build, work, includes, policy):
    wpa = work / "out/wpa-src/wpa_supplicant"
    compiler = "clang-14"
    # The Darwin scalar shim shadows the fuller Linux UAPI on the host.
    (work / "userspace/linux/types.h").unlink()
    flags = [arg for arg in HOST_FLAGS if arg not in {"-Werror", "-Wextra"}] + includes
    supervisor = build.stage / "offline-supervisor.o"
    run([compiler, *flags, "-c", build.source / "main.c", "-o", supervisor], env=build.env)
    lines = make_wpa(build, compiler, wpa, flags, [*flags, "-no-pie", str(supervisor), str(policy)], "host")
    link, = (shlex.split(line) for line in lines if " -o wpa_supplicant " in line)
    driver, = (shlex.split(line) for line in lines if " -c " in line and line.endswith("/driver_sheng.c"))
    definitions = [arg for arg in driver if arg.startswith("-D")]
    objects = [arg for arg in link if arg.endswith(".o") and Path(arg) not in {supervisor, policy} and
               Path(arg).name not in {"main.o", "nw_control_client.o"}]
    source = work / "out/wpa-src/src"
    flags += ["-pthread", *definitions, "-I" + str(source), "-I" + str(source / "utils")]
    client = build.stage / "offline-client.o"
    run([compiler, *flags, "-Dnw_control_client_open=nw_unused_native_open", "-c",
         work / "userspace/nw_control_client.c", "-o", client], env=build.env)
    fixture = build.stage / "supplicant_test.c"
    shutil.copyfile(WIFI_REF / "tests/supplicant_test.c", fixture)
    # The Dodge kernel can select the station policy with the existing WPA_VERSIONS attribute.
    edit(fixture, "      if (!open_network) {\n        if (wpa1_mode || transition_pmk) {",
         "      if (!open_network) {\n"
        "        if (wpa1_mode) assert(!nw_control_put_u32(&b, NW_CONTROL_ATTR_WPA_VERSIONS, 1));\n"
         "        if (wpa1_mode || transition_pmk) {")
    harness = build.stage / "offline-ap"
    run([compiler, *flags, "-no-pie", fixture, source / "crypto/aes-wrap.c", client, policy,
         *objects, "-o", harness], env=build.env)
    config = build.stage / "offline-ap.conf"
    config.write_text("ap_scan=1\n")
    cases = []
    for mode in ("scan", "wpa2", "wpa3-sae", "wpa1-tkip"):
        env = {k: v for k, v in build.env.items() if k != "DODGE_LEGACY_TKIP"}
        if mode == "wpa1-tkip":
            env["DODGE_LEGACY_TKIP"] = "1"
        result = subprocess.run([harness, config, mode], env=env, capture_output=True, text=True, timeout=20)
        require(result.returncode == 0, f"Offline AP {mode} failed\n{result.stdout}\n{result.stderr}")
        cases.append("Upstream supplicant and Dodge policy against offline AP: " + mode)
    return cases


def main():
    build = Build("DodgeWifiUserspace27", "wifi-userspace", build_args(__doc__))
    try:
        executable = build.payload / "dodge-wifid"
        work, includes = supplicant(build, executable)
        build.binary(executable)
        build.launchd("org.unixnu.dodge.wifid", executable.name)
        objects = []
        include = ["-I", WIFI_REF / "include", "-I", WIFI_REF / "userspace"]
        for name, src in (("policy", build.source / "DodgeWifi27.c"),
                          ("wire", WIFI_REF / "src/nw_control_wire.c"),
                          ("client", WIFI_REF / "userspace/nw_control_client.c")):
            obj = build.stage / (name + ".o")
            run(["clang-14", *HOST_FLAGS, *include, "-c", src, "-o", obj], env=build.env)
            objects.append(obj)
        supervisor = build.stage / "supervisor.o"
        run(["clang-14", *HOST_FLAGS, *include, "-Dmain=dodge_wifi_supervisor", "-c",
             build.source / "main.c", "-o", supervisor], env=build.env)
        objects.append(supervisor)
        tests = build.host("wifi", [], objects, include)
        cases = offline_association(build, work, includes, objects[0])
        tests["cases"].extend(cases)
        tests["passed"] += len(cases)
        tests["total"] += len(cases)
        build.finish(tests, "Linux control-wire, offline WPA handshakes, AWDL peer synchronization and supervisor checks.",
                     engines={"wpa_supplicant": "2.12", "archive_sha256": WPA_SHA, "ath12k_wifi": ATH12K},
                     launchd_cache="launchd-cache.plist",
                     legacy_tkip={"default": False, "daemon_argument": "--legacy-tkip",
                                  "join_wpa_versions": 1},
                     device_dependencies=["Dodge nw_control kernel endpoint and native station event provider",
                                          "Kernel AWDL channel scheduling and radio validation"])
    finally:
        build.close()


if __name__ == "__main__":
    main()
