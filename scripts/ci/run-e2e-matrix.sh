#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Exhaustive Feature x Network Scenario E2E Gate for Mycelium.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

echo "=== [1/3] Static Client, Trusted Types, HTML5 /v Pattern, Jargon & OSS Purge Gates ==="
python3 - <<'PY'
import html
import os
import re
import subprocess
import sys
from html.parser import HTMLParser

# 1. Zero Trusted Types sinks in app.js
app_js_path = "crates/mycelium-ui/assets/app.js"
with open(app_js_path, "r", encoding="utf-8") as fh:
    app_js = fh.read()
for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "document.write", "new Function"):
    matches = [i + 1 for i, line in enumerate(app_js.splitlines()) if sink in line]
    if matches:
        sys.exit(f"Trusted Types sink `{sink}` forbidden in {app_js_path} (lines {matches})")
for sink_label, sink_re in (
    ("document.write/writeln", re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(")),
):
    matches = [i + 1 for i, line in enumerate(app_js.splitlines()) if sink_re.search(line)]
    if matches:
        sys.exit(f"Trusted Types sink `{sink_label}` forbidden in {app_js_path} (lines {matches})")

# 2. Parse index.html: forbid onclick=/style=/innerHTML & inline handlers, and validate HTML5 /v patterns
index_html_path = "crates/mycelium-ui/assets/index.html"
with open(index_html_path, "r", encoding="utf-8") as fh:
    index_html = fh.read()

for forbidden_html_label, forbidden_html_re in (
    ("onclick=", re.compile(r"\bonclick\s*=", re.IGNORECASE)),
    ("style=", re.compile(r"\bstyle\s*=", re.IGNORECASE)),
    ("innerHTML", re.compile(r"innerHTML")),
):
    matches = [i + 1 for i, line in enumerate(index_html.splitlines()) if forbidden_html_re.search(line)]
    if matches:
        sys.exit(f"Forbidden `{forbidden_html_label}` found in {index_html_path} (lines {matches})")

class PatternAndAttrCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.patterns = []
        self.bad_attrs = []
    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            kl = k.lower()
            if kl == "style" or kl.startswith("on"):
                self.bad_attrs.append((tag, k, self.getpos()[0]))
            if k == "pattern" and v is not None:
                self.patterns.append((tag, v))

collector = PatternAndAttrCollector()
collector.feed(index_html)
if collector.bad_attrs:
    sys.exit(f"Forbidden inline style/event attribute(s) in {index_html_path}: {collector.bad_attrs}")
if not collector.patterns:
    sys.exit(f"Expected at least one pattern=\"...\" attribute in {index_html_path}")

def check_v_char_classes(pat: str) -> None:
    i = 0
    n = len(pat)
    in_class = False
    class_start = 0
    while i < n:
        ch = pat[i]
        if ch == "\\":
            i += 2
            continue
        if not in_class:
            if ch == "[":
                in_class = True
                class_start = i + 1
                if i + 1 < n and pat[i + 1] == "^":
                    class_start = i + 2
        else:
            if ch == "]":
                in_class = False
            elif ch == "/":
                sys.exit(f"Unescaped `/` inside [...] in HTML5 /v pattern `{pat}` at index {i}")
            elif ch == "-":
                # '-' inside [...] in /v mode is valid only as a valid range a-z / A-Z / 0-9 or escaped '\-'
                is_at_edge = (i == class_start) or (i + 1 < n and pat[i + 1] == "]")
                prev_ok = i > class_start and pat[i - 1].isalnum()
                next_ok = i + 1 < n and pat[i + 1].isalnum() and pat[i - 1] <= pat[i + 1]
                if not is_at_edge and not (prev_ok and next_ok):
                    sys.exit(f"Unescaped `-` inside [...] in HTML5 /v pattern `{pat}` at index {i}")
        i += 1
    if in_class:
        sys.exit(f"Unterminated character class `[` in pattern `{pat}`")

for tag, raw_pat in collector.patterns:
    pat = html.unescape(raw_pat)
    check_v_char_classes(pat)

# 3. Zero legacy ontology symbols across crates/ and apps/, plus zero legacy/protocol UI jargon
legacy_re = re.compile(r"(campfire|cant_make_it|CantMakeIt)", re.IGNORECASE)
ui_jargon_re = re.compile(r"(\bspore\b|device-as|campfire|cant_make_it|CantMakeIt)", re.IGNORECASE)
protocol_jargon_cs_re = re.compile(
    r"(\b(?:SPRT|ECVRF|DAMP|BaoRoot|2252A|2258A|TreeKEM|6NF|EigenTrust|CSAE|NCII|bLSAG|RLN)\b|Stripped & optimized on device)"
)
protocol_jargon_ci_re = re.compile(
    r"(\b(?:SPRT|ECVRF|DAMP|2252A|2258A|TreeKEM|6NF|EigenTrust|CSAE|bLSAG|RLN)\b|Stripped & optimized on device)",
    re.IGNORECASE,
)
android_ui_jargon_ci_re = re.compile(
    r"(\b(?:SPRT|ECVRF|DAMP|BaoRoot|2252A|2258A|TreeKEM|6NF|EigenTrust|CSAE|NCII|bLSAG|RLN)\b|Stripped & optimized on device)",
    re.IGNORECASE,
)
skip_dirs = {"target", ".gradle", "build", ".git", "Pods"}

for base in ("crates", "apps"):
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fname in filenames:
            if not fname.endswith((".rs", ".kt", ".kts", ".swift", ".js", ".html", ".css", ".toml", ".md", ".sh")):
                continue
            fpath = os.path.join(dirpath, fname)
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, 1):
                    if legacy_re.search(line):
                        sys.exit(f"Forbidden legacy ontology symbol in {fpath}:{lineno}: {line.strip()}")

for base in ("crates/mycelium-ui/assets", "apps"):
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fname in filenames:
            if not fname.endswith((".rs", ".kt", ".kts", ".swift", ".js", ".html", ".css", ".toml", ".md", ".sh", ".json", ".xml", ".service", ".yml")):
                continue
            fpath = os.path.join(dirpath, fname)
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, 1):
                    if ui_jargon_re.search(line):
                        sys.exit(f"Forbidden legacy UI jargon symbol in {fpath}:{lineno}: {line.strip()}")

for base in ("crates/mycelium-ui/assets", "apps/android/app/src/main", "apps/apple/MyceliumApp", "apps/desktop/packaging"):
    if not os.path.isdir(base):
        continue
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        is_android_ui = dirpath.replace("\\", "/").startswith("apps/android/app/src/main/java/com/mycelium/app/ui")
        for fname in filenames:
            if not fname.endswith((".kt", ".swift", ".js", ".html", ".css", ".xml", ".service", ".yml")):
                continue
            fpath = os.path.join(dirpath, fname)
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, 1):
                    if protocol_jargon_cs_re.search(line) or protocol_jargon_ci_re.search(line):
                        sys.exit(f"Forbidden protocol/statutory jargon in UI surface {fpath}:{lineno}: {line.strip()}")
                    if is_android_ui and fname.endswith(".kt") and android_ui_jargon_ci_re.search(line):
                        sys.exit(f"Forbidden protocol/statutory jargon in Android UI {fpath}:{lineno}: {line.strip()}")

for pkg_script in ("scripts/ci/package-installers.sh", "scripts/ci/build-native-ffmpeg.sh"):
    with open(pkg_script, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if ui_jargon_re.search(line) or protocol_jargon_cs_re.search(line) or protocol_jargon_ci_re.search(line):
                sys.exit(f"Forbidden UI/protocol jargon symbol in {pkg_script}:{lineno}: {line.strip()}")

# 4. Welded protocol delivery receipts: no "Delivery receipts" toggle in any client UI
for ui_path in (
    "apps/android/app/src/main/java/com/mycelium/app/ui/screens/SettingsScreen.kt",
    "apps/apple/MyceliumApp/Views/ProfileView.swift",
    "crates/mycelium-ui/assets/index.html",
):
    if not os.path.isfile(ui_path):
        sys.exit(f"Missing required UI file for delivery-receipts invariant check: {ui_path}")
    with open(ui_path, "r", encoding="utf-8") as fh:
        txt = fh.read()
    if re.search(r"delivery\s+receipts", txt, re.IGNORECASE):
        sys.exit(f"Forbidden \"Delivery receipts\" UI toggle found in {ui_path}")

# 5. Repo-wide tracked-file open-source purge gate (zero private domains, handles, or local home paths)
purge_checks = [
    ("private domain", "semantically" + "invalid" + r"\.net", ["-I", "-n", "-i"], re.compile("semantically" + "invalid" + r"\.net", re.IGNORECASE)),
    ("private handle", "@michael" + "mcculloch", ["-I", "-n", "-i"], re.compile("@michael" + "mcculloch", re.IGNORECASE)),
    ("hardcoded local home path", "/home/" + "michael", ["-I", "-n"], re.compile("/home/" + "michael")),
]

git_repo_dir = None
for cand in (os.getcwd(), os.environ.get("CI_PROJECT_DIR", "")):
    if cand and os.path.exists(os.path.join(cand, ".git")):
        probe = subprocess.run(
            ["git", "-C", cand, "rev-parse", "--is-inside-work-tree"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if probe.returncode == 0:
            git_repo_dir = cand
            break

if git_repo_dir is not None:
    for label, git_pat, git_flags, _ in purge_checks:
        res = subprocess.run(
            ["git", "-C", git_repo_dir, "grep", *git_flags, "-e", git_pat],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if res.returncode == 0:
            sample = "\n".join(res.stdout.strip().splitlines()[:20])
            sys.exit(f"Forbidden {label} (`{git_pat}`) found in tracked files:\n{sample}")
        elif res.returncode != 1:
            sys.exit(f"`git grep` failed checking {label} (rc={res.returncode}): {res.stderr.strip()}")
else:
    walk_skip_dirs = skip_dirs | {"dist", ".tmp", ".sccache", ".kani", ".cargo", "node_modules"}
    walk_skip_files = {".env", ".env.local"}
    for dirpath, dirnames, filenames in os.walk("."):
        dirnames[:] = [d for d in dirnames if d not in walk_skip_dirs and not d.startswith(".dist-stage.")]
        for fname in filenames:
            if fname in walk_skip_files or fname.endswith((".dec.env", ".apk", ".aab", ".jks", ".sqlite", ".redb", ".pdb", ".cwasm")):
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                with open(fpath, "rb") as raw_fh:
                    chunk = raw_fh.read(65536)
                    if b"\x00" in chunk:
                        continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    for lineno, line in enumerate(fh, 1):
                        for label, git_pat, _, pat_re in purge_checks:
                            if pat_re.search(line):
                                sys.exit(f"Forbidden {label} (`{git_pat}`) found in {fpath}:{lineno}: {line.strip()}")
            except OSError:
                continue

print(
    f"Static gates passed ({len(collector.patterns)} HTML5 /v pattern(s), 0 sinks, "
    "0 inline handlers/styles, 0 legacy/protocol UI jargon, 0 delivery-receipt toggles, 0 private domain/path leaks)."
)
PY

if command -v node >/dev/null 2>&1; then
    node --check crates/mycelium-ui/assets/app.js
    python3 - <<'PY' | node -e '
const fs = require("fs");
const pats = JSON.parse(fs.readFileSync(0, "utf8"));
for (const pat of pats) {
  new RegExp("^(?:" + pat + ")$", "v");
}
console.log("Node RegExp(..., \"v\") check passed for " + pats.length + " pattern(s).");
'
import html, json
from html.parser import HTMLParser
class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.pats = []
    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k == "pattern" and v is not None:
                self.pats.append(html.unescape(v))
p = P()
with open("crates/mycelium-ui/assets/index.html", "r", encoding="utf-8") as fh:
    p.feed(fh.read())
print(json.dumps(p.pats))
PY
fi

echo "=== [2/3] Android Offline JVM Unit Tests ==="
if [ -d /opt/android-studio/jbr ]; then
    export JAVA_HOME=/opt/android-studio/jbr
fi
if [ -n "${HOME:-}" ] && [ -d "${HOME}/Android/Sdk" ]; then
    export ANDROID_SDK_ROOT="${HOME}/Android/Sdk"
    export ANDROID_HOME="${HOME}/Android/Sdk"
fi
if [ -x apps/android/gradlew ] && [ -n "${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}" ] && [ -d "${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}" ] && { [ -n "${JAVA_HOME:-}" ] || command -v java >/dev/null 2>&1; }; then
    ./apps/android/gradlew -p apps/android :app:testDebugUnitTest --offline --no-daemon
else
    echo "Skipping Android Gradle JVM unit tests (Android SDK / Java not configured in this environment)."
fi

echo "=== [3/3] Two-Engine Replaceability, Spacetime Backend Seams & Exhaustive Feature x Network Scenario E2E Matrix ==="
if [ "${SKIP_CARGO_E2E_RUN:-0}" = "1" ]; then
    echo "SKIP_CARGO_E2E_RUN=1 set (executed via unified workspace test run)."
elif command -v cargo-nextest >/dev/null 2>&1; then
    cargo nextest run -p mycelium-ui \
        --test two_engine_replaceability_e2e \
        --test fabric_typestate_and_vault \
        --test fabric_osc_custody_and_iblt \
        --test fabric_apk_dht_and_trace \
        --test fabric_engine_parity_and_chaos \
        --test live_mesh_transport_and_nat \
        --test negative_trust_and_tribunals \
        --test unified_groups_local_airshare \
        --test wire_entropy_and_zero_leak \
        --test exhaustive_feature_scenario_e2e \
        --no-fail-fast --success-output immediate
else
    cargo test -p mycelium-ui \
        --test two_engine_replaceability_e2e \
        --test fabric_typestate_and_vault \
        --test fabric_osc_custody_and_iblt \
        --test fabric_apk_dht_and_trace \
        --test fabric_engine_parity_and_chaos \
        --test live_mesh_transport_and_nat \
        --test negative_trust_and_tribunals \
        --test unified_groups_local_airshare \
        --test wire_entropy_and_zero_leak \
        -- --nocapture --test-threads=4
    cargo test -p mycelium-ui --test exhaustive_feature_scenario_e2e -- --nocapture --test-threads=2
fi
