#!/usr/bin/env python3
"""Exhaustive 3-emulator Android QA sweep for Mycelium over a keyed relay.

Off-CI, Python 3 stdlib only (uses `magick` for the final proof collage PNG).
Verifies domain stages across 3 single-display medium-phone AVDs:
  - PROBE: Bounded UDP probe against a dead port + keyed relay startup/probe/readyz.
  - AUTH_GUARD: Failed account recovery leaves 0 vault/bridge files on disk and uses
        consumer-friendly error copy with zero internal jargon.
  - STORAGE: Onboarding (Alice, Bob, Carol), keyed Home Relay setup, `MYCE` magic on
        `bridges.mycenc`, zero plaintext secrets in `shared_prefs/`, and cold
        force-stop relaunch persistence.
  - SOCIAL: Pairing (`endpoints.mycenc`), live 1-line DM Delivered -> Read transition,
        bubble action bar vs receipt Delivery Info sheet + Back dismissal, heart
        reaction, quote-reply, sender-only Delete guard, Friend Introduction +
        bilateral auto-promotion + direct DM, Feed text+image post + Like/Repost/
        Comment counts, Profile Wall note + like/reply, Events past-date and
        RSVP-deadline blocking + host auto-Going + guest Going venue unlock/Maps/
        Calendar + Not-going collapse + Event Chat Back -> Events, Groups WoT
        lifecycle + branch eviction + Messages filter chips + Local board default
        opt-in + live 2-emulator AirShare MediaStore delivery,
        Community Notes cross-peer bridging + 5-rung Unfollow/Mute/Muted Accounts +
        non-destructive symmetric Unfriend (preserving 1:1 DM history) + 4-track
        Report sheet + non-punitive 988 crisis card + mature media blur gate,
        plus Blind Community Review opt-in & inbox UI (`0` respondent free-text
        EditText, `0` forbidden jargon) and Block / Blocked Accounts / 48-hour
        re-block cooldown enforcement.
  - MULTIDEVICE: Multi-device recovery (`Alice-Device2` on cleared Emulator C),
        2 Linked Devices, synced Friends/wall/posts, live multi-device DM sync,
        and cold force-stop persistence.
  - AUDIT: Keyed-relay replay audit (`0` `reason=replay` drops), 3-emulator logcat
        audit (`0` fatal/ANR/panic/BLE DeadObjectException), and proof collage.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import os
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Callable, Optional

APP_ID = "com.mycelium.app"
MAIN_ACTIVITY = f"{APP_ID}/.MainActivity"
DEFAULT_SDK_ROOT = str(Path.home() / "Android" / "Sdk")
DEFAULT_JAVA_HOME = "/opt/android-studio/jbr"
HOST_RUST_TOOLCHAIN = "+1.100.1-x86_64-unknown-linux-gnu"
DEFAULT_AVD_A = "Medium_Phone_API_37.0"
DEFAULT_AVD_B = "Medium_Phone_2_API_37.0"
DEFAULT_AVD_C = "Medium_Phone_3_API_37.0"
DEFAULT_MEMORY_MB = 4096
DEFAULT_RELAY_KEY = "MyceliumQa3EmuRelayKey"
DEFAULT_STAGES = ("PROBE", "AUTH_GUARD", "STORAGE", "SOCIAL", "MULTIDEVICE", "AUDIT")
ALL_STAGES = DEFAULT_STAGES
RUNTIME_PERMISSIONS = (
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.ACCESS_LOCAL_NETWORK",
)
BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
CLIPBOARD_LOCK = threading.Lock()
_SCREEN_SIZE_LOCK = threading.Lock()
_SCREEN_SIZE_CACHE: dict[str, tuple[int, int]] = {}
_ROOTED_SERIALS_LOCK = threading.Lock()
_ROOTED_SERIAL_LOCKS: dict[str, threading.Lock] = {}
_ROOTED_SERIALS: set[str] = set()
HEART_EMOJI = "\u2764\ufe0f"
HEART_BASE = "\u2764"
RECOVERY_KEY_RE = re.compile(r"MYC-[A-Z0-9]{4,}(?:-[A-Z0-9]{4,}){2,}")
RELAY_DROP_REASONS = (
    "replay",
    "missing_auth_envelope",
    "mac_mismatch",
    "clock_skew",
    "inner_frame_invalid",
    "nested_relay_auth",
    "malformed",
)
RELAY_FAIL_KEYS = (
    "reason=replay",
    "reason=mac_mismatch",
    "reason=inner_frame_invalid",
    "reason=nested_relay_auth",
    "panic",
    "metrics_scrape_failed",
)
JARGON_PATTERNS = (
    re.compile(
        r"\b(?:sqlite|sled|tokio|bincode|aead|chacha|ml-kem|ml-dsa|crdt|stun|mfsk|bao|spore|"
        r"sprt|ecvrf|damp|baoroot|2252a|2258a|treekem|6nf|eigentrust|csae|ncii|blsag)\b",
        re.I,
    ),
    re.compile(r"\b(?:uierror|panicked|traceback|exception|unwrap|nullpointer|0x[0-9a-f]{4,})\b", re.I),
)
FATAL_LOG_PATTERNS = (
    ("FATAL_EXCEPTION", re.compile(r"FATAL EXCEPTION", re.IGNORECASE)),
    ("ANR", re.compile(r"ANR in " + re.escape(APP_ID))),
    ("RUST_PANIC", re.compile(r"panicked at", re.IGNORECASE)),
    ("FATAL_SIGNAL", re.compile(r"Fatal signal \d+ \((?:SIGSEGV|SIGABRT|SIGILL|SIGBUS)\)")),
    ("BLE_DEAD_OBJ", re.compile(r"BleProximity.*DeadObjectException|DeadObjectException.*BleProximity", re.I)),
)


class QaError(RuntimeError):
    """Raised when a QA stage assertion or command fails."""


@dataclasses.dataclass(frozen=True)
class UiNode:
    text: str
    content_desc: str
    resource_id: str
    clazz: str
    clickable: bool
    enabled: bool
    focused: bool
    scrollable: bool
    bounds: tuple[int, int, int, int]
    checkable: bool = False
    checked: bool = False

    @property
    def center(self) -> tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return ((x1 + x2) // 2, (y1 + y2) // 2)

    @property
    def cy(self) -> int:
        return (self.bounds[1] + self.bounds[3]) // 2

    @property
    def label(self) -> str:
        return self.text or self.content_desc or self.resource_id or self.clazz


@dataclasses.dataclass
class CheckResult:
    stage: str
    name: str
    passed: bool
    detail: str


class QaReporter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.results: list[CheckResult] = []

    def record(self, stage: str, name: str, passed: bool, detail: str) -> None:
        with self._lock:
            self.results.append(CheckResult(stage=stage, name=name, passed=passed, detail=detail))
            status = "PASS" if passed else "FAIL"
            print(f"[{status}] [{stage}] {name}: {detail}", flush=True)

    @property
    def all_passed(self) -> bool:
        with self._lock:
            return bool(self.results) and all(r.passed for r in self.results)

    def has_check(self, name: str) -> bool:
        with self._lock:
            return any(r.name == name for r in self.results)

    def print_table(self, elapsed_s: float) -> None:
        print(f"\n=== Mycelium Exhaustive 3-Emulator QA Summary ({elapsed_s:.1f}s) ===", flush=True)
        stage_w = max([len("Stage")] + [len(r.stage) for r in self.results])
        name_w = max([len("Check")] + [len(r.name) for r in self.results])
        status_w = 6
        header = f"{'Stage':<{stage_w}} | {'Check':<{name_w}} | {'Status':<{status_w}} | Detail"
        print(header, flush=True)
        print("-" * len(header), flush=True)
        for r in self.results:
            st = "PASS" if r.passed else "FAIL"
            print(f"{r.stage:<{stage_w}} | {r.name:<{name_w}} | {st:<{status_w}} | {r.detail}", flush=True)
        print("=" * len(header), flush=True)


@dataclasses.dataclass
class DagStep:
    name: str
    device: str  # "A", "B", "C", or "HOST"
    deps: set[str]
    est_s: float
    fn: Callable[[], None]
    stage: str = "SOCIAL"
    ttl_urgent: bool = False


class EmulatorDagScheduler:
    """Fine-grained critical-path partial-order DAG scheduler over 3 emulators (A, B, C) + HOST.

    Each node locks only its single device, allowing independent 1-emu, 2-emu, and 3-emu
    sub-steps to braid freely as soon as their causal dependencies complete.
    """

    def __init__(self, steps: list[DagStep], selected_names: Optional[set[str]] = None) -> None:
        by_name: dict[str, DagStep] = {}
        for st in steps:
            if st.name in by_name:
                raise QaError(f"duplicate DAG step name: {st.name}")
            by_name[st.name] = st
        for st in steps:
            missing = st.deps - by_name.keys()
            if missing:
                raise QaError(f"DAG step {st.name!r} has unknown deps: {sorted(missing)}")

        if selected_names:
            unknown = selected_names - by_name.keys()
            if unknown:
                raise QaError(f"unknown --tests entries: {sorted(unknown)}")
            closure: set[str] = set()
            stack = list(selected_names)
            while stack:
                cur = stack.pop()
                if cur in closure:
                    continue
                closure.add(cur)
                stack.extend(by_name[cur].deps)
            by_name = {k: v for k, v in by_name.items() if k in closure}

        self.steps = by_name
        self.children: dict[str, set[str]] = {k: set() for k in by_name}
        for name, st in by_name.items():
            for dep in st.deps:
                self.children[dep].add(name)

        # Topological cycle check + critical-path bottom-level weights (longest path to sink).
        indeg = {k: len(st.deps) for k, st in by_name.items()}
        order: list[str] = []
        queue = [k for k, d in indeg.items() if d == 0]
        while queue:
            u = queue.pop()
            order.append(u)
            for v in self.children[u]:
                indeg[v] -= 1
                if indeg[v] == 0:
                    queue.append(v)
        if len(order) != len(by_name):
            raise QaError("cycle detected in emulator QA DAG")

        self.cp_weight: dict[str, float] = {}
        for u in reversed(order):
            child_max = max((self.cp_weight[v] for v in self.children[u]), default=0.0)
            self.cp_weight[u] = by_name[u].est_s + child_max

    def run(self) -> dict[str, float]:
        """Execute all scheduled steps across dedicated per-device workers and return timing stats."""
        t0 = time.monotonic()
        lock = threading.Lock()
        cv = threading.Condition(lock)
        remaining_deps = {k: set(st.deps) for k, st in self.steps.items()}
        completed: set[str] = set()
        ready_by_dev: dict[str, list[str]] = {"A": [], "B": [], "C": [], "HOST": []}
        for name, deps in remaining_deps.items():
            if not deps:
                ready_by_dev[self.steps[name].device].append(name)

        dev_active_s: dict[str, float] = {"A": 0.0, "B": 0.0, "C": 0.0, "HOST": 0.0}
        first_error: list[tuple[str, BaseException]] = []

        def _worker(dev: str) -> None:
            while True:
                with cv:
                    while True:
                        if first_error:
                            return
                        if ready_by_dev[dev]:
                            ready_by_dev[dev].sort(
                                key=lambda n: (1 if self.steps[n].ttl_urgent else 0, self.cp_weight[n]),
                                reverse=True,
                            )
                            step_name = ready_by_dev[dev].pop(0)
                            break
                        if len(completed) == len(self.steps):
                            return
                        has_future = any(
                            self.steps[k].device == dev for k in self.steps if k not in completed
                        )
                        if not has_future:
                            return
                        cv.wait(timeout=0.5)

                step = self.steps[step_name]
                st_t0 = time.monotonic()
                print(f"[DAG:{dev}] -> {step.name} (cp={self.cp_weight[step.name]:.0f}s)", flush=True)
                try:
                    step.fn()
                except BaseException as exc:
                    with cv:
                        if not first_error:
                            first_error.append((step.name, exc))
                        cv.notify_all()
                    return
                dt = time.monotonic() - st_t0
                print(f"[DAG:{dev}] <- {step.name} ({dt:.1f}s)", flush=True)
                with cv:
                    dev_active_s[dev] += dt
                    completed.add(step_name)
                    for child in self.children[step_name]:
                        remaining_deps[child].discard(step_name)
                        if not remaining_deps[child]:
                            ready_by_dev[self.steps[child].device].append(child)
                    cv.notify_all()

        active_devs = [d for d in ("A", "B", "C", "HOST") if any(st.device == d for st in self.steps.values())]
        threads = [threading.Thread(target=_worker, args=(d,), name=f"dag-{d}", daemon=True) for d in active_devs]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        if first_error:
            step_name, exc = first_error[0]
            raise QaError(f"DAG step {step_name!r} failed: {exc}") from exc

        makespan = max(time.monotonic() - t0, 0.001)
        emu_active = dev_active_s["A"] + dev_active_s["B"] + dev_active_s["C"]
        return {
            "makespan_s": makespan,
            "active_a_s": dev_active_s["A"],
            "active_b_s": dev_active_s["B"],
            "active_c_s": dev_active_s["C"],
            "parallelism": emu_active / makespan,
        }


def simulate_dag_schedule(sched: EmulatorDagScheduler) -> dict[str, float]:
    """Deterministic discrete-event simulation of EmulatorDagScheduler using step est_s."""
    remaining_deps = {k: set(st.deps) for k, st in sched.steps.items()}
    ready_by_dev: dict[str, list[str]] = {"A": [], "B": [], "C": [], "HOST": []}
    for name, deps in remaining_deps.items():
        if not deps:
            ready_by_dev[sched.steps[name].device].append(name)
    busy_dev: set[str] = set()
    running: list[tuple[float, str]] = []
    completed: set[str] = set()
    dev_active_s: dict[str, float] = {"A": 0.0, "B": 0.0, "C": 0.0, "HOST": 0.0}
    now = 0.0

    while len(completed) < len(sched.steps):
        for dev in ("A", "B", "C", "HOST"):
            if dev not in busy_dev and ready_by_dev[dev]:
                ready_by_dev[dev].sort(
                    key=lambda n: (1 if sched.steps[n].ttl_urgent else 0, sched.cp_weight[n]),
                    reverse=True,
                )
                step_name = ready_by_dev[dev].pop(0)
                st = sched.steps[step_name]
                busy_dev.add(dev)
                dev_active_s[dev] += st.est_s
                running.append((now + st.est_s, step_name))
        if not running:
            raise QaError("schedule simulation deadlocked before all DAG steps completed")
        running.sort(key=lambda item: item[0])
        now = running[0][0]
        while running and running[0][0] <= now + 1e-9:
            _, finished_name = running.pop(0)
            fin_dev = sched.steps[finished_name].device
            busy_dev.discard(fin_dev)
            completed.add(finished_name)
            for child in sched.children[finished_name]:
                remaining_deps[child].discard(finished_name)
                if not remaining_deps[child]:
                    ready_by_dev[sched.steps[child].device].append(child)

    makespan = max(now, 0.001)
    cp_bound = max(sched.cp_weight.values(), default=0.0)
    emu_active = dev_active_s["A"] + dev_active_s["B"] + dev_active_s["C"]
    return {
        "steps": float(len(sched.steps)),
        "cp_bound_s": cp_bound,
        "makespan_s": makespan,
        "active_a_s": dev_active_s["A"],
        "active_b_s": dev_active_s["B"],
        "active_c_s": dev_active_s["C"],
        "active_host_s": dev_active_s["HOST"],
        "parallelism": emu_active / makespan,
    }


VALID_SCENARIO_PHASES = ("BOOTSTRAP", "FEATURE", "DESTRUCTIVE_C", "MULTIDEVICE_C", "DESTRUCTIVE_AB")


def _noop_step() -> None:
    return None


@dataclasses.dataclass(frozen=True)
class StepSpec:
    name: str
    device: str
    est_s: float
    fn: Callable[[], None]
    deps: frozenset[str] = frozenset()
    stage: str = "SOCIAL"
    touches_peers: frozenset[str] = frozenset()
    ttl_urgent: bool = False


@dataclasses.dataclass(frozen=True)
class ScenarioSpec:
    id: str
    stage: str
    phase: str
    steps: tuple[StepSpec, ...]


def build_declarative_scenarios(
    ctx_or_none: Optional[dict[str, Callable[[], None]]] = None,
) -> list[ScenarioSpec]:
    """Single source of truth for both `--list-tests` dry-run scheduling and live 3-emulator DAG execution."""

    def _fn(step_name: str) -> Callable[[], None]:
        if ctx_or_none is None:
            return _noop_step
        return ctx_or_none.get(step_name, _noop_step)

    return [
        ScenarioSpec(
            id="auth_guard",
            stage="AUTH_GUARD",
            phase="BOOTSTRAP",
            steps=(
                StepSpec(
                    "auth_failed_recovery",
                    "C",
                    10.5,
                    _fn("auth_failed_recovery"),
                    stage="AUTH_GUARD",
                ),
            ),
        ),
        ScenarioSpec(
            id="onboard_peers",
            stage="STORAGE",
            phase="BOOTSTRAP",
            steps=(
                StepSpec("a_onboard_relay", "A", 25.0, _fn("a_onboard_relay"), stage="STORAGE"),
                StepSpec("b_onboard_relay", "B", 23.5, _fn("b_onboard_relay"), stage="STORAGE"),
                StepSpec(
                    "c_onboard_relay",
                    "C",
                    24.5,
                    _fn("c_onboard_relay"),
                    deps=frozenset({"auth_failed_recovery"}),
                    stage="STORAGE",
                ),
            ),
        ),
        ScenarioSpec(
            id="storage_hygiene",
            stage="STORAGE",
            phase="BOOTSTRAP",
            steps=(
                StepSpec(
                    "storage_disk_relaunch",
                    "C",
                    17.5,
                    _fn("storage_disk_relaunch"),
                    deps=frozenset({"c_onboard_relay", "pair_verify_vaults"}),
                    stage="STORAGE",
                ),
            ),
        ),
        ScenarioSpec(
            id="pairing",
            stage="SOCIAL",
            phase="BOOTSTRAP",
            steps=(
                StepSpec(
                    "pair_a_mint",
                    "A",
                    9.0,
                    _fn("pair_a_mint"),
                    deps=frozenset({"a_onboard_relay"}),
                ),
                StepSpec(
                    "pair_b_mint",
                    "B",
                    9.0,
                    _fn("pair_b_mint"),
                    deps=frozenset({"b_onboard_relay"}),
                ),
                StepSpec(
                    "pair_c_redeem_b",
                    "C",
                    7.5,
                    _fn("pair_c_redeem_b"),
                    deps=frozenset({"c_onboard_relay", "pair_b_mint"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "pair_b_redeem_a",
                    "B",
                    10.5,
                    _fn("pair_b_redeem_a"),
                    deps=frozenset({"pair_b_mint", "pair_a_mint"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "pair_a_see_b",
                    "A",
                    16.0,
                    _fn("pair_a_see_b"),
                    deps=frozenset({"pair_b_redeem_a"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "pair_b_see_c",
                    "B",
                    10.0,
                    _fn("pair_b_see_c"),
                    deps=frozenset({"pair_c_redeem_b", "pair_b_redeem_a"}),
                    touches_peers=frozenset({"A", "C"}),
                ),
                StepSpec(
                    "pair_verify_vaults",
                    "C",
                    4.5,
                    _fn("pair_verify_vaults"),
                    deps=frozenset({"pair_a_see_b", "pair_b_see_c", "pair_c_redeem_b"}),
                    touches_peers=frozenset({"A", "B"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="friend_intro",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "intro_b_send",
                    "B",
                    9.0,
                    _fn("intro_b_send"),
                    deps=frozenset({"pair_verify_vaults"}),
                    touches_peers=frozenset({"A", "C"}),
                ),
                StepSpec(
                    "intro_a_accept",
                    "A",
                    6.5,
                    _fn("intro_a_accept"),
                    deps=frozenset({"intro_b_send"}),
                    touches_peers=frozenset({"C"}),
                ),
                StepSpec(
                    "intro_c_promoted",
                    "C",
                    4.5,
                    _fn("intro_c_promoted"),
                    deps=frozenset({"intro_a_accept", "storage_disk_relaunch"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "intro_a_send_dm",
                    "A",
                    10.0,
                    _fn("intro_a_send_dm"),
                    deps=frozenset({"intro_a_accept", "intro_c_promoted"}),
                    touches_peers=frozenset({"C"}),
                ),
                StepSpec(
                    "intro_c_recv_dm",
                    "C",
                    6.5,
                    _fn("intro_c_recv_dm"),
                    deps=frozenset({"intro_a_send_dm"}),
                    touches_peers=frozenset({"A"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="dm_lifecycle",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "dm_a_send",
                    "A",
                    11.5,
                    _fn("dm_a_send"),
                    deps=frozenset({"pair_a_see_b"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "dm_b_open_and_read",
                    "B",
                    6.0,
                    _fn("dm_b_open_and_read"),
                    deps=frozenset({"dm_a_send"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "dm_a_read_and_sheet",
                    "A",
                    23.0,
                    _fn("dm_a_read_and_sheet"),
                    deps=frozenset({"dm_b_open_and_read"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "dm_b_react_and_reply",
                    "B",
                    19.0,
                    _fn("dm_b_react_and_reply"),
                    deps=frozenset({"dm_a_read_and_sheet"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "dm_a_verify_rx_reply",
                    "A",
                    9.0,
                    _fn("dm_a_verify_rx_reply"),
                    deps=frozenset({"dm_b_react_and_reply"}),
                    touches_peers=frozenset({"B"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="profile_wall",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "wall_b_post",
                    "B",
                    10.0,
                    _fn("wall_b_post"),
                    deps=frozenset({"intro_b_send"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "wall_a_interact",
                    "A",
                    11.0,
                    _fn("wall_a_interact"),
                    deps=frozenset({"wall_b_post"}),
                    touches_peers=frozenset({"B"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="feed_social",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "feed_a_publish",
                    "A",
                    25.0,
                    _fn("feed_a_publish"),
                    deps=frozenset({"intro_a_accept"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
                StepSpec(
                    "feed_b_interact",
                    "B",
                    17.5,
                    _fn("feed_b_interact"),
                    deps=frozenset({"feed_a_publish"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "feed_c_interact",
                    "C",
                    18.0,
                    _fn("feed_c_interact"),
                    deps=frozenset({"feed_a_publish", "intro_c_promoted"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "feed_a_verify_counts",
                    "A",
                    5.0,
                    _fn("feed_a_verify_counts"),
                    deps=frozenset({"feed_b_interact", "feed_c_interact"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="events_lifecycle",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "events_a_create",
                    "A",
                    39.0,
                    _fn("events_a_create"),
                    deps=frozenset({"intro_a_accept"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
                StepSpec(
                    "events_b_chat_send",
                    "B",
                    22.5,
                    _fn("events_b_chat_send"),
                    deps=frozenset({"events_a_create"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "events_c_decline",
                    "C",
                    6.0,
                    _fn("events_c_decline"),
                    deps=frozenset({"events_a_create", "intro_c_promoted"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "events_a_chat_reply",
                    "A",
                    14.0,
                    _fn("events_a_chat_reply"),
                    deps=frozenset({"events_a_create", "events_b_chat_send"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "events_b_verify_back",
                    "B",
                    12.0,
                    _fn("events_b_verify_back"),
                    deps=frozenset({"events_a_chat_reply", "events_c_decline"}),
                    touches_peers=frozenset({"A"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="groups_wot",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "grp_a_create",
                    "A",
                    26.5,
                    _fn("grp_a_create"),
                    deps=frozenset({"intro_a_accept"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "grp_b_verify_and_vouch_c",
                    "B",
                    13.0,
                    _fn("grp_b_verify_and_vouch_c"),
                    deps=frozenset({"grp_a_create", "pair_b_see_c"}),
                    touches_peers=frozenset({"A", "C"}),
                ),
                StepSpec(
                    "grp_c_verify_vouched",
                    "C",
                    10.0,
                    _fn("grp_c_verify_vouched"),
                    deps=frozenset({"grp_b_verify_and_vouch_c"}),
                    touches_peers=frozenset({"A", "B"}),
                ),
                StepSpec(
                    "grp_a_post",
                    "A",
                    15.5,
                    _fn("grp_a_post"),
                    deps=frozenset({"grp_c_verify_vouched"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
                StepSpec(
                    "grp_b_verify_post_and_chat",
                    "B",
                    14.0,
                    _fn("grp_b_verify_post_and_chat"),
                    deps=frozenset({"grp_a_post"}),
                    touches_peers=frozenset({"A", "C"}),
                ),
                StepSpec(
                    "grp_c_verify_chat_and_react",
                    "C",
                    12.0,
                    _fn("grp_c_verify_chat_and_react"),
                    deps=frozenset({"grp_b_verify_post_and_chat"}),
                    touches_peers=frozenset({"A", "B"}),
                ),
                StepSpec(
                    "grp_a_verify_chat_and_create_event",
                    "A",
                    9.0,
                    _fn("grp_a_verify_chat_and_create_event"),
                    deps=frozenset({"grp_c_verify_chat_and_react"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
                StepSpec(
                    "grp_b_verify_group_event_unlock",
                    "B",
                    8.5,
                    _fn("grp_b_verify_group_event_unlock"),
                    deps=frozenset({"grp_a_verify_chat_and_create_event"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "grp_a_evict_branch",
                    "A",
                    22.0,
                    _fn("grp_a_evict_branch"),
                    deps=frozenset({"grp_b_verify_group_event_unlock"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
                StepSpec(
                    "grp_c_verify_evicted",
                    "C",
                    13.5,
                    _fn("grp_c_verify_evicted"),
                    deps=frozenset({"grp_a_evict_branch"}),
                    touches_peers=frozenset({"A"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="community_notes",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "notes_b_propose",
                    "B",
                    18.5,
                    _fn("notes_b_propose"),
                    deps=frozenset({"feed_a_verify_counts"}),
                    touches_peers=frozenset({"A", "C"}),
                ),
                StepSpec(
                    "notes_c_rate_helpful",
                    "C",
                    12.0,
                    _fn("notes_c_rate_helpful"),
                    deps=frozenset({"notes_b_propose"}),
                    touches_peers=frozenset({"A", "B"}),
                ),
                StepSpec(
                    "notes_a_verify_bridged",
                    "A",
                    11.0,
                    _fn("notes_a_verify_bridged"),
                    deps=frozenset({"notes_c_rate_helpful"}),
                    touches_peers=frozenset({"B", "C"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="local_board",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "local_b_default_opted_in",
                    "B",
                    13.5,
                    _fn("local_b_default_opted_in"),
                    deps=frozenset({"intro_b_send"}),
                ),
                StepSpec(
                    "local_b_opt_in_and_post_pseudo",
                    "B",
                    23.0,
                    _fn("local_b_opt_in_and_post_pseudo"),
                    deps=frozenset({"local_b_default_opted_in", "pair_b_redeem_a"}),
                ),
                StepSpec(
                    "local_a_post_and_event",
                    "A",
                    27.5,
                    _fn("local_a_post_and_event"),
                    deps=frozenset({"intro_a_accept"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "local_b_block_purge_and_opt_out",
                    "B",
                    21.0,
                    _fn("local_b_block_purge_and_opt_out"),
                    deps=frozenset({"local_b_opt_in_and_post_pseudo", "local_a_post_and_event"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "local_a_opt_out",
                    "A",
                    7.0,
                    _fn("local_a_opt_out"),
                    deps=frozenset({"local_a_post_and_event", "local_b_block_purge_and_opt_out"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="airshare_live",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "airshare_b_receive_start",
                    "B",
                    17.5,
                    _fn("airshare_b_receive_start"),
                    deps=frozenset({"pair_verify_vaults"}),
                ),
                StepSpec(
                    "airshare_a_send_offer",
                    "A",
                    13.0,
                    _fn("airshare_a_send_offer"),
                    deps=frozenset({"airshare_b_receive_start", "pair_a_see_b"}),
                    touches_peers=frozenset({"B"}),
                    ttl_urgent=True,
                ),
                StepSpec(
                    "airshare_a_close_and_zero_friends",
                    "A",
                    5.5,
                    _fn("airshare_a_close_and_zero_friends"),
                    deps=frozenset({"airshare_a_send_offer"}),
                    touches_peers=frozenset({"B"}),
                    ttl_urgent=True,
                ),
                StepSpec(
                    "airshare_b_stop_and_zero_friends",
                    "B",
                    20.0,
                    _fn("airshare_b_stop_and_zero_friends"),
                    deps=frozenset({"airshare_a_send_offer"}),
                    touches_peers=frozenset({"A"}),
                    ttl_urgent=True,
                ),
            ),
        ),
        ScenarioSpec(
            id="messages_search",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "msg_a_filter_chips",
                    "A",
                    17.0,
                    _fn("msg_a_filter_chips"),
                    deps=frozenset(
                        {"dm_a_verify_rx_reply", "events_a_chat_reply", "grp_a_verify_chat_and_create_event"}
                    ),
                    touches_peers=frozenset({"B"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="report_and_blur",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "report_b_redirect_to_context_note",
                    "B",
                    14.5,
                    _fn("report_b_redirect_to_context_note"),
                    deps=frozenset({"notes_b_propose"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "report_b_four_track_and_988_card",
                    "B",
                    24.0,
                    _fn("report_b_four_track_and_988_card"),
                    deps=frozenset({"report_b_redirect_to_context_note"}),
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "report_b_flag_mature_media",
                    "B",
                    21.0,
                    _fn("report_b_flag_mature_media"),
                    deps=frozenset({"report_b_four_track_and_988_card"}),
                    touches_peers=frozenset({"A"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="community_review",
            stage="SOCIAL",
            phase="FEATURE",
            steps=(
                StepSpec(
                    "tribunal_b_opt_in_and_inbox",
                    "B",
                    16.0,
                    _fn("tribunal_b_opt_in_and_inbox"),
                    deps=frozenset({"pair_verify_vaults"}),
                ),
                StepSpec(
                    "tribunal_c_default_off_inbox",
                    "C",
                    15.5,
                    _fn("tribunal_c_default_off_inbox"),
                    deps=frozenset({"pair_verify_vaults"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="negative_trust_c",
            stage="SOCIAL",
            phase="DESTRUCTIVE_C",
            steps=(
                StepSpec(
                    "trust_a_unfollow_and_refollow_c",
                    "A",
                    9.0,
                    _fn("trust_a_unfollow_and_refollow_c"),
                    touches_peers=frozenset({"C"}),
                ),
                StepSpec(
                    "trust_a_mute_and_settings_unmute_c",
                    "A",
                    18.0,
                    _fn("trust_a_mute_and_settings_unmute_c"),
                    deps=frozenset({"trust_a_unfollow_and_refollow_c"}),
                    touches_peers=frozenset({"C"}),
                ),
                StepSpec(
                    "unfriend_a_remove_c",
                    "A",
                    16.0,
                    _fn("unfriend_a_remove_c"),
                    deps=frozenset({"trust_a_mute_and_settings_unmute_c"}),
                    touches_peers=frozenset({"C"}),
                ),
                StepSpec(
                    "unfriend_c_verify",
                    "C",
                    7.0,
                    _fn("unfriend_c_verify"),
                    deps=frozenset({"unfriend_a_remove_c"}),
                    touches_peers=frozenset({"A"}),
                ),
            ),
        ),
        ScenarioSpec(
            id="multidevice_recovery",
            stage="MULTIDEVICE",
            phase="MULTIDEVICE_C",
            steps=(
                StepSpec(
                    "multidevice_c_recover",
                    "C",
                    25.0,
                    _fn("multidevice_c_recover"),
                    stage="MULTIDEVICE",
                    touches_peers=frozenset({"A", "B"}),
                ),
                StepSpec(
                    "multidevice_c_verify_synced",
                    "C",
                    6.5,
                    _fn("multidevice_c_verify_synced"),
                    deps=frozenset({"multidevice_c_recover"}),
                    stage="MULTIDEVICE",
                    touches_peers=frozenset({"A"}),
                ),
                StepSpec(
                    "multidevice_b_send_dm",
                    "B",
                    9.0,
                    _fn("multidevice_b_send_dm"),
                    deps=frozenset({"multidevice_c_verify_synced", "dm_a_verify_rx_reply"}),
                    stage="MULTIDEVICE",
                    touches_peers=frozenset({"A", "C"}),
                ),
                StepSpec(
                    "multidevice_a_verify_dm",
                    "A",
                    6.0,
                    _fn("multidevice_a_verify_dm"),
                    deps=frozenset({"multidevice_b_send_dm"}),
                    stage="MULTIDEVICE",
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "multidevice_c_verify_and_relaunch",
                    "C",
                    16.5,
                    _fn("multidevice_c_verify_and_relaunch"),
                    deps=frozenset({"multidevice_b_send_dm"}),
                    stage="MULTIDEVICE",
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "multidevice_record_pass",
                    "HOST",
                    0.2,
                    _fn("multidevice_record_pass"),
                    deps=frozenset({"multidevice_a_verify_dm", "multidevice_c_verify_and_relaunch"}),
                    stage="MULTIDEVICE",
                ),
            ),
        ),
        ScenarioSpec(
            id="block_and_cooldown",
            stage="SOCIAL",
            phase="DESTRUCTIVE_AB",
            steps=(
                StepSpec(
                    "block_a_block_b_and_hide",
                    "A",
                    17.0,
                    _fn("block_a_block_b_and_hide"),
                    touches_peers=frozenset({"B", "C"}),
                ),
                StepSpec(
                    "block_a_unblock_and_48h_cooldown",
                    "A",
                    23.5,
                    _fn("block_a_unblock_and_48h_cooldown"),
                    deps=frozenset({"block_a_block_b_and_hide"}),
                    touches_peers=frozenset({"B"}),
                ),
                StepSpec(
                    "safety_final_gate",
                    "HOST",
                    0.2,
                    _fn("safety_final_gate"),
                    deps=frozenset(
                        {
                            "block_a_unblock_and_48h_cooldown",
                            "multidevice_record_pass",
                            "tribunal_b_opt_in_and_inbox",
                            "tribunal_c_default_off_inbox",
                        }
                    ),
                ),
            ),
        ),
    ]


def compile_scenarios_to_dag(
    scenarios: list[ScenarioSpec],
    stages: set[str],
    *,
    live_fns: Optional[dict[str, Callable[[], None]]] = None,
) -> list[DagStep]:
    """Compile declarative ScenarioSpecs into fine-grained DagSteps with automatic destructive-phase isolation."""
    all_steps: dict[str, tuple[ScenarioSpec, StepSpec]] = {}
    for sc in scenarios:
        if sc.phase not in VALID_SCENARIO_PHASES:
            raise QaError(f"scenario {sc.id!r} has invalid phase {sc.phase!r}")
        for st in sc.steps:
            if st.name in all_steps:
                raise QaError(f"duplicate StepSpec name: {st.name}")
            all_steps[st.name] = (sc, st)

    if live_fns is not None:
        unknown_live = set(live_fns.keys()) - all_steps.keys()
        if unknown_live:
            raise QaError(f"live step closures contain undeclared steps: {sorted(unknown_live)}")

    def _is_active(sc: ScenarioSpec, st: StepSpec) -> bool:
        if sc.id == "onboard_peers":
            return bool(stages & {"STORAGE", "SOCIAL", "MULTIDEVICE"})
        return st.stage in stages

    active_names = {name for name, (sc, st) in all_steps.items() if _is_active(sc, st)}

    # Wire explicit deps + automatic destructive-phase isolation across the full scenario graph.
    feature_touching_c = {
        st.name
        for sc, st in all_steps.values()
        if sc.phase == "FEATURE" and (st.device == "C" or "C" in st.touches_peers)
    }
    prior_touching_ac = {
        st.name
        for sc, st in all_steps.values()
        if sc.phase in ("FEATURE", "DESTRUCTIVE_C", "MULTIDEVICE_C")
        and (st.device in ("A", "C") or bool(st.touches_peers & {"A", "C"}))
    }

    raw_deps: dict[str, set[str]] = {}
    for name, (sc, st) in all_steps.items():
        deps = set(st.deps)
        if sc.phase == "DESTRUCTIVE_C" and not (deps & {s.name for s in sc.steps}):
            deps |= feature_touching_c
        elif sc.phase == "MULTIDEVICE_C" and not (deps & {s.name for s in sc.steps}):
            deps |= {"unfriend_c_verify", "feed_a_publish", "wall_a_interact"}
        elif sc.phase == "DESTRUCTIVE_AB" and not (deps & {s.name for s in sc.steps}):
            deps |= prior_touching_ac
        raw_deps[name] = deps

    # Project dependencies onto active_names, bridging transitively across inactive stages.
    dag_out: list[DagStep] = []
    for sc in scenarios:
        for st in sc.steps:
            if st.name not in active_names:
                continue
            if live_fns is not None and st.name not in live_fns:
                raise QaError(f"active StepSpec {st.name!r} missing live implementation closure")
            proj: set[str] = set()
            visited: set[str] = set()
            stack = list(raw_deps[st.name])
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                if cur not in all_steps:
                    raise QaError(f"StepSpec {st.name!r} references unknown dependency {cur!r}")
                if cur in active_names:
                    proj.add(cur)
                else:
                    stack.extend(raw_deps[cur])
            dag_out.append(DagStep(st.name, st.device, proj, st.est_s, st.fn, st.stage, st.ttl_urgent))
    return dag_out


class Runner:
    def __init__(self, repo_root: Path, sdk_root: str, java_home: str, verbose: bool) -> None:
        self.repo_root = repo_root
        self.sdk_root = sdk_root
        self.java_home = java_home
        self.verbose = verbose
        self.adb_bin = str(Path(sdk_root) / "platform-tools" / "adb")
        self.emulator_bin = str(Path(sdk_root) / "emulator" / "emulator")

    def base_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["ANDROID_SDK_ROOT"] = self.sdk_root
        env["ANDROID_HOME"] = self.sdk_root
        env["JAVA_HOME"] = self.java_home
        java_bin = str(Path(self.java_home) / "bin")
        env["PATH"] = f"{java_bin}:{env.get('PATH', '')}"
        return env

    def run(
        self,
        cmd: list[str],
        *,
        cwd: Optional[Path] = None,
        env: Optional[dict[str, str]] = None,
        timeout: float = 120.0,
        check: bool = True,
        capture: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if self.verbose:
            print(f"$ {' '.join(shlex.quote(c) for c in cmd)}", flush=True)
        proc = subprocess.run(
            cmd,
            cwd=str(cwd or self.repo_root),
            env=env or self.base_env(),
            timeout=timeout,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            check=False,
        )
        if check and proc.returncode != 0:
            err = (proc.stderr or "").strip() if capture else ""
            out = (proc.stdout or "").strip() if capture else ""
            detail = err or out or f"exit {proc.returncode}"
            raise QaError(f"command failed ({' '.join(cmd[:4])}): {detail[-600:]}")
        return proc

    def adb(
        self,
        serial: str,
        *args: str,
        timeout: float = 30.0,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        return self.run([self.adb_bin, "-s", serial, *args], timeout=timeout, check=check)

    def adb_shell(
        self,
        serial: str,
        shell_cmd: str,
        *,
        timeout: float = 30.0,
        check: bool = True,
    ) -> str:
        proc = self.adb(serial, "shell", shell_cmd, timeout=timeout, check=check)
        return proc.stdout or ""

    def adb_shell_bytes(
        self,
        serial: str,
        shell_cmd: str,
        *,
        timeout: float = 20.0,
    ) -> bytes:
        proc = subprocess.run(
            [self.adb_bin, "-s", serial, "exec-out", "sh", "-c", shell_cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.base_env(),
            timeout=timeout,
            check=False,
        )
        return proc.stdout


def parse_stages(raw: str) -> list[str]:
    items = [tok.strip().upper() for tok in raw.split(",") if tok.strip()]
    if not items:
        return list(ALL_STAGES)
    unknown = [s for s in items if s not in ALL_STAGES]
    if unknown:
        raise QaError(f"unknown stage(s) {unknown}; valid={list(ALL_STAGES)}")
    return items


def read_gradle_version(build_gradle: Path) -> tuple[Optional[str], Optional[int]]:
    text = build_gradle.read_text(encoding="utf-8")
    m_name = re.search(r'versionName\s*=\s*"([^"]+)"', text)
    m_code = re.search(r"versionCode\s*=\s*(\d+)", text)
    return (m_name.group(1) if m_name else None, int(m_code.group(1)) if m_code else None)


def detect_lan_ip() -> str:
    try:
        out = subprocess.check_output(
            ["ip", "-4", "route", "get", "1.1.1.1"], text=True, timeout=5.0
        )
        tokens = out.split()
        for idx, tok in enumerate(tokens[:-1]):
            if tok == "src":
                return tokens[idx + 1]
    except (subprocess.SubprocessError, OSError):
        pass
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=5.0)
        for cand in out.split():
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", cand) and not cand.startswith("127."):
                return cand
    except (subprocess.SubprocessError, OSError):
        pass
    raise QaError("unable to detect host LAN IPv4 address; pass --relay-host explicitly")


def pick_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pick_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return int(s.getsockname()[1])


def assert_udp_port_free(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("0.0.0.0", port))
        except OSError as exc:
            raise QaError(f"UDP port {port} is not free: {exc}") from exc


def cargo_target_dir(repo_root: Path) -> Path:
    env_dir = os.environ.get("CARGO_TARGET_DIR")
    if env_dir:
        return Path(env_dir)
    cfg_path = repo_root / ".cargo" / "config.toml"
    if cfg_path.is_file():
        m = re.search(r'^\s*target-dir\s*=\s*"([^"]+)"', cfg_path.read_text("utf-8"), re.M)
        if m:
            return Path(m.group(1))
    return repo_root / "target"


def find_latest_ndk(sdk_root: str) -> Path:
    ndk_root = Path(sdk_root) / "ndk"
    if not ndk_root.is_dir():
        raise QaError(f"Android NDK directory not found under {ndk_root}")
    candidates = sorted(p for p in ndk_root.iterdir() if p.is_dir())
    if not candidates:
        raise QaError(f"No Android NDK versions installed under {ndk_root}")
    return candidates[-1]


def list_avds(runner: Runner) -> list[str]:
    proc = runner.run([runner.emulator_bin, "-list-avds"], timeout=15.0)
    return [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]


def validate_avds(runner: Runner, avds: tuple[str, str, str]) -> None:
    available = list_avds(runner)
    for avd in avds:
        if "fold" in avd.lower():
            raise QaError(f"refusing foldable AVD: {avd}")
        if avd not in available:
            raise QaError(f"AVD {avd!r} not found in {available}")
    if len(set(avds)) != 3:
        raise QaError(f"all 3 AVDs must be distinct, got {avds}")


def build_artifacts(
    runner: Runner,
    repo_root: Path,
    target_dir: Path,
    jni_dest: Path,
    temp_dir: Path,
    release_apk: bool = False,
) -> tuple[Path, Path, bool]:
    print("Building host `mycelium` binary...", flush=True)
    host_cargo_cmd = ["cargo"]
    if not os.environ.get("CI"):
        host_cargo_cmd.append(HOST_RUST_TOOLCHAIN)
    host_cargo_cmd.extend([
        "build",
        "--offline",
        "--locked",
        "-p",
        "mycelium-node",
        "--bin",
        "mycelium",
    ])
    runner.run(
        host_cargo_cmd,
        timeout=600.0,
        capture=not runner.verbose,
    )
    mycelium_bin = target_dir / "debug" / "mycelium"
    if not mycelium_bin.is_file():
        raise QaError(f"built mycelium binary missing at {mycelium_bin}")

    ndk_home = find_latest_ndk(runner.sdk_root)
    toolchain = ndk_home / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
    if not toolchain.is_dir():
        raise QaError(f"NDK LLVM toolchain not found at {toolchain}")

    android_env = runner.base_env()
    android_env["AR_x86_64_linux_android"] = str(toolchain / "llvm-ar")
    android_env["CC_x86_64_linux_android"] = str(toolchain / "x86_64-linux-android29-clang")
    android_env["CXX_x86_64_linux_android"] = str(toolchain / "x86_64-linux-android29-clang++")
    android_env["CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"] = str(
        toolchain / "x86_64-linux-android29-clang"
    )
    android_env["RUSTFLAGS"] = "-C link-arg=-Wl,-z,max-page-size=16384"

    print("Building Android x86_64 JNI library...", flush=True)
    runner.run(
        [
            "cargo",
            "build",
            "--offline",
            "--locked",
            "--manifest-path",
            str(repo_root / "apps" / "android" / "rust-bridge" / "Cargo.toml"),
            "--release",
            "--target",
            "x86_64-linux-android",
        ],
        env=android_env,
        timeout=900.0,
        capture=not runner.verbose,
    )
    so_src = target_dir / "x86_64-linux-android" / "release" / "libmycelium_android.so"
    if not so_src.is_file():
        raise QaError(f"built Android JNI library missing at {so_src}")

    existed_before = jni_dest.exists()
    jni_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(so_src, jni_dest)

    if release_apk:
        gradle_env = runner.base_env()
        if not gradle_env.get("MYCELIUM_STORE_FILE", "").strip():
            ks_path = temp_dir / "mycelium-qa-release.p12"
            keytool_bin = Path(runner.java_home) / "bin" / "keytool"
            keytool_cmd = str(keytool_bin) if keytool_bin.is_file() else "keytool"
            print(f"Generating ephemeral QA release keystore at {ks_path}...", flush=True)
            runner.run(
                [
                    keytool_cmd,
                    "-genkeypair",
                    "-v",
                    "-keystore",
                    str(ks_path),
                    "-storetype",
                    "PKCS12",
                    "-keyalg",
                    "RSA",
                    "-keysize",
                    "2048",
                    "-validity",
                    "30",
                    "-alias",
                    "mycelium-qa",
                    "-storepass",
                    "myceliumqa",
                    "-keypass",
                    "myceliumqa",
                    "-dname",
                    "CN=Mycelium QA",
                ],
                timeout=60.0,
                capture=not runner.verbose,
            )
            gradle_env["MYCELIUM_STORE_FILE"] = str(ks_path)
            gradle_env["MYCELIUM_STORE_PASSWORD"] = "myceliumqa"
            gradle_env["MYCELIUM_KEY_ALIAS"] = "mycelium-qa"
            gradle_env["MYCELIUM_KEY_PASSWORD"] = "myceliumqa"
        print("Building Android R8/ProGuard release APK...", flush=True)
        runner.run(
            ["./gradlew", "--no-daemon", ":app:assembleRelease", "--offline"],
            cwd=repo_root / "apps" / "android",
            env=gradle_env,
            timeout=600.0,
            capture=not runner.verbose,
        )
        runner.run(
            ["./gradlew", "--stop"],
            cwd=repo_root / "apps" / "android",
            env=gradle_env,
            timeout=30.0,
            check=False,
        )
        apk_path = (
            repo_root
            / "apps"
            / "android"
            / "app"
            / "build"
            / "outputs"
            / "apk"
            / "release"
            / "app-release.apk"
        )
        if not apk_path.is_file():
            raise QaError(f"built release APK missing at {apk_path}")
    else:
        print("Building Android debug APK...", flush=True)
        runner.run(
            ["./gradlew", "--no-daemon", ":app:assembleDebug", "--offline"],
            cwd=repo_root / "apps" / "android",
            timeout=600.0,
            capture=not runner.verbose,
        )
        runner.run(
            ["./gradlew", "--stop"],
            cwd=repo_root / "apps" / "android",
            timeout=30.0,
            check=False,
        )
        apk_path = (
            repo_root / "apps" / "android" / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
        )
        if not apk_path.is_file():
            raise QaError(f"built debug APK missing at {apk_path}")

    # In ephemeral CI pods (20 GiB cgroup limit), stage the two final artifacts out of the
    # multi-GiB Cargo/Gradle build trees, print & stop sccache, and reclaim build trees +
    # JVM/compiler daemons before booting 3 x 4 GiB emulators. Never touches host ZFS caches.
    if os.environ.get("CI") and str(target_dir.resolve()).startswith("/opt/mycelium-build"):
        staged_bin = temp_dir / "mycelium"
        staged_apk = temp_dir / apk_path.name
        shutil.copy2(mycelium_bin, staged_bin)
        os.chmod(staged_bin, 0o755)
        shutil.copy2(apk_path, staged_apk)
        mycelium_bin = staged_bin
        apk_path = staged_apk
        if shutil.which("sccache"):
            runner.run(["sccache", "--show-stats"], timeout=15.0, capture=False, check=False)
            runner.run(["sccache", "--stop-server"], timeout=15.0, check=False)
        for reclaim_dir in (
            target_dir,
            repo_root / "apps" / "android" / "app" / "build",
            repo_root / "apps" / "android" / "build",
            repo_root / "apps" / "android" / ".gradle",
        ):
            shutil.rmtree(reclaim_dir, ignore_errors=True)
        if jni_dest.is_file():
            try:
                jni_dest.unlink()
            except OSError:
                pass
        try:
            mem_cur = int(Path("/sys/fs/cgroup/memory.current").read_text().strip()) / (1024 ** 3)
            mem_max_raw = Path("/sys/fs/cgroup/memory.max").read_text().strip()
            mem_max_str = f"{int(mem_max_raw) / (1024 ** 3):.2f} GiB" if mem_max_raw.isdigit() else mem_max_raw
            print(f"[CI-MEM] Post-build cleanup complete: cgroup memory={mem_cur:.2f} GiB / {mem_max_str}", flush=True)
        except OSError:
            pass

    return mycelium_bin, apk_path, (not existed_before)


def probe_dead_udp_port(runner: Runner, mycelium_bin: Path) -> float:
    dead_port = pick_free_udp_port()
    t0 = time.monotonic()
    runner.run(
        ["timeout", "3", str(mycelium_bin), "probe-udp", f"127.0.0.1:{dead_port}", "--timeout-ms", "500"],
        timeout=5.0,
        check=False,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if elapsed_ms >= 2000.0:
        raise QaError(f"bounded dead-port probe-udp took {elapsed_ms:.0f} ms (>= 2000 ms)")
    return elapsed_ms


def start_relay(
    runner: Runner,
    mycelium_bin: Path,
    relay_host: str,
    relay_port: int,
    health_port: int,
    relay_key: str,
    relay_log_path: Path,
    relay_data_dir: Path,
) -> tuple[subprocess.Popen[bytes], object]:
    relay_log_path.parent.mkdir(parents=True, exist_ok=True)
    log_file = open(relay_log_path, "wb")
    cmd = [
        str(mycelium_bin),
        "relay",
        "--data-dir",
        str(relay_data_dir),
        "--udp-bind",
        f"0.0.0.0:{relay_port}",
        "--health-listen",
        f"127.0.0.1:{health_port}",
        "--relay-key",
        relay_key,
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        env=runner.base_env(),
    )
    deadline = time.monotonic() + 20.0
    ready_url = f"http://127.0.0.1:{health_port}/readyz"
    last_err = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_file.flush()
            tail = relay_log_path.read_text("utf-8", errors="replace")[-500:]
            log_file.close()
            raise QaError(f"relay exited early ({proc.returncode}): {tail}")
        try:
            with urllib.request.urlopen(ready_url, timeout=1.5) as resp:
                if resp.status == 200:
                    break
        except (urllib.error.URLError, OSError) as exc:
            last_err = str(exc)
        time.sleep(0.25)
    else:
        proc.terminate()
        log_file.close()
        raise QaError(f"relay /readyz did not return 200 at {ready_url}: {last_err}")

    host_probe_ip = "127.0.0.1" if relay_host == "10.0.2.2" else relay_host
    probe_target = f"{host_probe_ip}:{relay_port}#{relay_key}"
    probe_proc = runner.run(
        ["timeout", "5", str(mycelium_bin), "probe-udp", probe_target, "--timeout-ms", "1500"],
        timeout=8.0,
        check=False,
    )
    probe_out = (probe_proc.stdout or "").strip()
    if probe_proc.returncode != 0:
        proc.terminate()
        log_file.close()
        raise QaError(f"bounded probe-udp failed against {probe_target}: {probe_out} {probe_proc.stderr}")
    try:
        probe_json = json.loads(probe_out)
    except json.JSONDecodeError as exc:
        proc.terminate()
        log_file.close()
        raise QaError(f"probe-udp returned invalid JSON: {probe_out}") from exc
    if not probe_json.get("ok"):
        proc.terminate()
        log_file.close()
        raise QaError(f"probe-udp returned ok=false: {probe_json}")
    return proc, log_file


def connected_serials(runner: Runner) -> set[str]:
    proc = runner.run([runner.adb_bin, "devices"], timeout=10.0, check=False)
    serials: set[str] = set()
    for line in (proc.stdout or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.add(parts[0])
    return serials


def boot_emulator(
    runner: Runner,
    avd_name: str,
    port: int,
    memory_mb: int,
    boot_timeout: float,
    headless: bool,
    log_dir: Path,
    stagger_s: float = 0.0,
    on_started: Optional[Callable[[str, subprocess.Popen[bytes]], None]] = None,
) -> tuple[str, subprocess.Popen[bytes]]:
    if stagger_s > 0:
        time.sleep(stagger_s)
    serial = f"emulator-{port}"
    if serial in connected_serials(runner):
        raise QaError(f"{serial} is already running; stop it first or pass a free port")
    env = runner.base_env()
    env["QT_QPA_PLATFORM"] = "offscreen" if headless else "xcb"
    cmd = [
        runner.emulator_bin,
        "-avd",
        avd_name,
        "-port",
        str(port),
        "-gpu",
        "swiftshader_indirect",
        "-memory",
        str(memory_mb),
        "-no-audio",
        "-no-boot-anim",
        "-no-snapshot-load",
        "-no-snapshot-save",
    ]
    if headless:
        cmd.append("-no-window")
    if os.environ.get("CI"):
        cmd.extend(["-cores", "2", "-partition-size", "6144"])
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        print(f"[WARN] /dev/kvm not accessible; booting {avd_name} ({serial}) with -no-accel", flush=True)
        cmd.append("-no-accel")
    log_path = log_dir / f"emu_{port}.log"
    proc: Optional[subprocess.Popen[bytes]] = None
    last_err = ""
    for attempt in range(2):
        log_fh = open(log_path, "wb")
        proc = subprocess.Popen(cmd, env=env, stdout=log_fh, stderr=subprocess.STDOUT)
        if on_started is not None:
            on_started(serial, proc)
        suffix = "" if attempt == 0 else f" (retry {attempt + 1}/2)"
        print(f"Booting {avd_name} on {serial} ({memory_mb} MiB){suffix}...", flush=True)
        deadline = time.monotonic() + boot_timeout
        booted_ok = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                log_fh.flush()
                log_fh.close()
                tail = log_path.read_text("utf-8", errors="replace")[-800:]
                last_err = f"emulator {avd_name} ({serial}) exited early with code {proc.returncode}: {tail}"
                break
            try:
                if serial in connected_serials(runner):
                    booted = runner.adb_shell(serial, "getprop sys.boot_completed", timeout=10.0, check=False).strip()
                    if booted == "1":
                        pm_check = runner.adb_shell(serial, "pm path android", timeout=10.0, check=False)
                        am_check = runner.adb_shell(serial, "service check activity", timeout=10.0, check=False)
                        if "package:" in pm_check and "not found" not in am_check and "activity: found" in am_check:
                            # On brand-new first-boot AVDs, wait until User 0 CE storage is unlocked
                            # and first-boot FallbackHome ("Pixel is starting...") has finished handing off
                            # to Launcher so it cannot steal foreground focus after `am start`.
                            boot_state = runner.adb_shell(
                                serial,
                                "dumpsys user | grep -E 'STATE_RUNNING_UNLOCKED|RUNNING_UNLOCKED' || true; "
                                "dumpsys activity activities | grep -E 'ResumedActivity|topResumedActivity' || true",
                                timeout=12.0,
                                check=False,
                            )
                            if "UNLOCKED" in boot_state and "FallbackHome" not in boot_state:
                                booted_ok = True
                                break
            except (QaError, subprocess.TimeoutExpired):
                pass
            time.sleep(2.0)
        if booted_ok:
            log_fh.close()
            break
        if proc.poll() is None:
            kill_emulator(runner, serial, proc)
            log_fh.close()
            tail = log_path.read_text("utf-8", errors="replace")[-500:]
            last_err = f"emulator {avd_name} ({serial}) timed out waiting for boot: {tail}"
        if attempt == 0:
            print(f"[WARN] {last_err.splitlines()[0]}; retrying cold boot once...", flush=True)
            time.sleep(2.0)
    else:
        raise QaError(last_err)
    assert proc is not None
    runner.adb_shell(
        serial,
        "cmd package bg-dexopt-job --cancel; "
        "wm dismiss-keyguard; "
        "input keyevent 82; "
        "settings put global stay_on_while_plugged_in 3; "
        "settings put global window_animation_scale 0; "
        "settings put global transition_animation_scale 0; "
        "settings put global animator_duration_scale 0; "
        "settings put global heads_up_notifications_enabled 0",
        check=False,
    )
    return serial, proc


def kill_emulator(runner: Runner, serial: str, proc: Optional[subprocess.Popen[bytes]]) -> None:
    runner.run([runner.adb_bin, "-s", serial, "emu", "kill"], timeout=15.0, check=False)
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if serial not in connected_serials(runner) and (proc is None or proc.poll() is not None):
            return
        time.sleep(0.5)
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def clear_and_launch_app(runner: Runner, serial: str, clear_logcat: bool = False) -> None:
    runner.adb_shell(serial, f"pm clear {APP_ID}", timeout=20.0)
    time.sleep(0.15)
    perms_joined = " ".join(shlex.quote(p) for p in RUNTIME_PERMISSIONS)
    runner.adb_shell(
        serial,
        f"for p in {perms_joined}; do pm grant {APP_ID} \"$p\" 2>/dev/null || true; done",
        timeout=15.0,
        check=False,
    )
    if clear_logcat:
        runner.adb(serial, "logcat", "-c", timeout=10.0, check=False)
    last_exc: Optional[QaError] = None
    for attempt in range(5):
        try:
            runner.adb_shell(serial, f"am start -W -n {MAIN_ACTIVITY}", timeout=30.0)
            last_exc = None
            break
        except QaError as exc:
            last_exc = exc
            msg = str(exc)
            if attempt < 4 and (
                "does not exist" in msg
                or "Broken pipe" in msg
                or "DeadObjectException" in msg
                or "Can't find service" in msg
                or "Failure calling service activity" in msg
            ):
                wait_dl = time.monotonic() + 15.0
                while time.monotonic() < wait_dl:
                    am_ok = runner.adb_shell(serial, "service check activity", timeout=8.0, check=False)
                    if "activity: found" in am_ok and "not found" not in am_ok:
                        break
                    time.sleep(1.5)
                time.sleep(2.0)
                continue
            raise
    if last_exc is not None:
        raise last_exc
    # Verify MainActivity holds top resumed focus (re-assert if first-boot Launcher or system dialog stole focus).
    focus_dl = time.monotonic() + 20.0
    while time.monotonic() < focus_dl:
        resumed = runner.adb_shell(
            serial,
            "dumpsys activity activities | grep -E 'ResumedActivity|topResumedActivity' || true",
            timeout=10.0,
            check=False,
        )
        if APP_ID in resumed:
            break
        runner.adb_shell(serial, "wm dismiss-keyguard", timeout=8.0, check=False)
        runner.adb_shell(serial, f"am start -W -n {MAIN_ACTIVITY}", timeout=20.0, check=False)
        time.sleep(1.5)


def force_stop_and_relaunch(runner: Runner, serial: str) -> None:
    runner.adb_shell(serial, f"am force-stop {APP_ID}", timeout=15.0)
    time.sleep(0.15)
    runner.adb_shell(serial, f"am start -W -n {MAIN_ACTIVITY}", timeout=30.0)


def dispatch_view_uri_intent(runner: Runner, serial: str, uri: str) -> None:
    runner.adb_shell(
        serial,
        f"am start -W -a android.intent.action.VIEW --activity-single-top --activity-clear-top -d {shlex.quote(uri)} {APP_ID}",
        timeout=20.0,
    )


def install_and_verify_app(
    runner: Runner,
    serial: str,
    apk_path: Path,
    expected_version_name: str,
    expected_version_code: int,
) -> tuple[str, int]:
    runner.adb(serial, "uninstall", APP_ID, timeout=20.0, check=False)
    last_install_exc: Optional[QaError] = None
    for attempt in range(4):
        try:
            runner.adb(serial, "install", "-r", "-g", str(apk_path), timeout=120.0)
            last_install_exc = None
            break
        except QaError as exc:
            last_install_exc = exc
            msg = str(exc)
            if attempt < 3 and (
                "Can't find service: package" in msg
                or "device offline" in msg
                or "closed" in msg
                or "Broken pipe" in msg
            ):
                time.sleep(3.0)
                continue
            raise
    if last_install_exc is not None:
        raise last_install_exc
    dump = runner.adb_shell(serial, f"dumpsys package {APP_ID}", timeout=20.0)
    m_code = re.search(r"versionCode=(\d+)", dump)
    m_name = re.search(r"versionName=([^\s]+)", dump)
    if not m_code or not m_name:
        raise QaError(f"{serial}: unable to parse versionCode/versionName from dumpsys package")
    actual_code = int(m_code.group(1))
    actual_name = m_name.group(1).strip()
    if actual_name != expected_version_name or actual_code != expected_version_code:
        raise QaError(
            f"{serial}: version mismatch got {actual_name} ({actual_code}), "
            f"expected {expected_version_name} ({expected_version_code})"
        )
    # On brand-new first-boot AVDs, ActivityManager can lag PackageManager by a few seconds.
    resolve_dl = time.monotonic() + 20.0
    while time.monotonic() < resolve_dl:
        resolved = runner.adb_shell(
            serial, f"cmd package resolve-activity --brief {MAIN_ACTIVITY}", timeout=10.0, check=False
        )
        if "MainActivity" in resolved:
            break
        time.sleep(1.0)
    clear_and_launch_app(runner, serial, clear_logcat=True)
    return actual_name, actual_code


def dump_ui(runner: Runner, serial: str, retries: int = 5) -> list[UiNode]:
    def _build_dump_cmd(compressed: bool) -> str:
        flag = "--compressed " if compressed else ""
        return (
            "rm -f /data/local/tmp/myc_ui.xml && "
            f"out=$(uiautomator dump {flag}/data/local/tmp/myc_ui.xml 2>&1); rc=$?; "
            "if [ $rc -eq 0 ] && [ -s /data/local/tmp/myc_ui.xml ]; then "
            "  cat /data/local/tmp/myc_ui.xml; "
            "else "
            "  printf 'UI_DUMP_ERR rc=%s %s\\n' \"$rc\" \"$out\"; "
            "fi"
        )

    eff_retries = max(retries, 3)
    last_err = ""
    for attempt in range(eff_retries):
        use_compressed = attempt != 2
        raw = runner.adb_shell(
            serial,
            _build_dump_cmd(compressed=use_compressed),
            timeout=20.0,
            check=False,
        )
        xml_start = raw.find("<?xml")
        if xml_start < 0:
            xml_start = raw.find("<hierarchy")
        if xml_start >= 0:
            try:
                root = ET.fromstring(raw[xml_start:])
                nodes = parse_nodes(root)
                # Auto-dismiss cold-boot emulator system ANRs (e.g. "Pixel Launcher isn't responding" or
                # "System UI isn't responding") across every dump_ui caller, never masking Mycelium ANRs.
                anr_titles = [n.text for n in nodes if "isn't responding" in n.text]
                if anr_titles and not any("mycelium" in t.lower() for t in anr_titles) and attempt + 1 < eff_retries:
                    for label in ("Wait", "Close app"):
                        btn = find_node(nodes, text=label)
                        if btn is not None:
                            x, y = btn.center
                            runner.adb_shell(serial, f"input tap {x} {y}", timeout=10.0, check=False)
                            time.sleep(0.6)
                            break
                    continue
                return nodes
            except ET.ParseError as exc:
                last_err = f"xml parse error: {exc}"
        else:
            last_err = raw.strip()[-200:] or "empty dump"
        if attempt + 1 < eff_retries:
            if any(
                tok in last_err.lower()
                for tok in ("could not get idle state", "null root node", "ui_dump_err", "xml parse error")
            ):
                print(
                    f"[WARN] {serial}: uiautomator dump retry {attempt + 1}/{eff_retries}: {last_err}",
                    flush=True,
                )
            time.sleep(min(0.35 * (attempt + 1), 1.2))
    raise QaError(f"{serial}: uiautomator dump failed after {eff_retries} attempts: {last_err}")


def parse_nodes(root: ET.Element) -> list[UiNode]:
    nodes: list[UiNode] = []
    for elem in root.iter("node"):
        m = BOUNDS_RE.match(elem.attrib.get("bounds", ""))
        if not m:
            continue
        bounds = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))
        if bounds[2] <= bounds[0] or bounds[3] <= bounds[1]:
            continue
        nodes.append(
            UiNode(
                text=elem.attrib.get("text", ""),
                content_desc=elem.attrib.get("content-desc", ""),
                resource_id=elem.attrib.get("resource-id", ""),
                clazz=elem.attrib.get("class", ""),
                clickable=elem.attrib.get("clickable") == "true",
                enabled=elem.attrib.get("enabled", "true") == "true",
                focused=elem.attrib.get("focused") == "true",
                checkable=elem.attrib.get("checkable") == "true",
                checked=elem.attrib.get("checked") == "true",
                scrollable=elem.attrib.get("scrollable") == "true",
                bounds=bounds,
            )
        )
    return nodes


def dismiss_permission_dialog_if_present(runner: Runner, serial: str, nodes: list[UiNode]) -> bool:
    # Auto-dismiss cold-boot emulator system ANRs (e.g. "Pixel Launcher isn't responding"),
    # never masking any ANR mentioning Mycelium itself.
    anr_titles = [n.text for n in nodes if "isn't responding" in n.text]
    if anr_titles and not any("mycelium" in t.lower() for t in anr_titles):
        for label in ("Wait", "Close app"):
            btn = find_node(nodes, text=label)
            if btn is not None:
                tap_node(runner, serial, btn)
                time.sleep(0.6)
                return True
    if not any(n.resource_id.startswith("com.android.permissioncontroller:") for n in nodes):
        return False
    for label in ("While using the app", "Allow"):
        for n in nodes:
            if n.text == label and n.clickable:
                tap_node(runner, serial, n)
                time.sleep(0.5)
                return True
    return False


def find_node(
    nodes: list[UiNode],
    *,
    text: Optional[str] = None,
    text_contains: Optional[str] = None,
    desc: Optional[str] = None,
    desc_contains: Optional[str] = None,
    clazz: Optional[str] = None,
    predicate: Optional[Callable[[UiNode], bool]] = None,
) -> Optional[UiNode]:
    for n in nodes:
        if text is not None and n.text != text:
            continue
        if text_contains is not None and text_contains not in n.text:
            continue
        if desc is not None and n.content_desc != desc:
            continue
        if desc_contains is not None and desc_contains not in n.content_desc:
            continue
        if clazz is not None and n.clazz != clazz:
            continue
        if predicate is not None and not predicate(n):
            continue
        return n
    return None


def find_all_nodes(
    nodes: list[UiNode],
    *,
    text: Optional[str] = None,
    text_contains: Optional[str] = None,
    desc: Optional[str] = None,
    desc_contains: Optional[str] = None,
    clazz: Optional[str] = None,
    predicate: Optional[Callable[[UiNode], bool]] = None,
) -> list[UiNode]:
    out: list[UiNode] = []
    for n in nodes:
        if text is not None and n.text != text:
            continue
        if text_contains is not None and text_contains not in n.text:
            continue
        if desc is not None and n.content_desc != desc:
            continue
        if desc_contains is not None and desc_contains not in n.content_desc:
            continue
        if clazz is not None and n.clazz != clazz:
            continue
        if predicate is not None and not predicate(n):
            continue
        out.append(n)
    return out


def wait_for_node(
    runner: Runner,
    serial: str,
    timeout: float,
    description: str,
    **kwargs: object,
) -> tuple[UiNode, list[UiNode]]:
    deadline = time.monotonic() + timeout
    last_nodes: list[UiNode] = []
    poll_idx = 0
    while time.monotonic() < deadline:
        try:
            nodes = dump_ui(runner, serial, retries=2)
            last_nodes = nodes
        except QaError:
            time.sleep(0.25)
            continue
        if dismiss_permission_dialog_if_present(runner, serial, nodes):
            continue
        hit = find_node(nodes, **kwargs)  # type: ignore[arg-type]
        if hit is not None:
            return hit, nodes
        sleep_s = 0.22 if poll_idx == 0 else (0.35 if poll_idx == 1 else 0.50)
        poll_idx += 1
        time.sleep(sleep_s)
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(f"{serial}: timed out waiting for {description}; visible=[{sample}]")


def wait_until_absent(
    runner: Runner,
    serial: str,
    timeout: float,
    description: str,
    **kwargs: object,
) -> list[UiNode]:
    deadline = time.monotonic() + timeout
    last_nodes: list[UiNode] = []
    poll_idx = 0
    while time.monotonic() < deadline:
        try:
            nodes = dump_ui(runner, serial, retries=2)
            last_nodes = nodes
        except QaError:
            time.sleep(0.25)
            continue
        if find_node(nodes, **kwargs) is None:  # type: ignore[arg-type]
            return nodes
        sleep_s = 0.22 if poll_idx == 0 else (0.35 if poll_idx == 1 else 0.50)
        poll_idx += 1
        time.sleep(sleep_s)
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(f"{serial}: timed out waiting for absence of {description}; visible=[{sample}]")


def tap_xy(runner: Runner, serial: str, x: int, y: int) -> None:
    runner.adb_shell(serial, f"input tap {x} {y}", timeout=10.0)


def tap_node(runner: Runner, serial: str, node: UiNode) -> None:
    x, y = node.center
    tap_xy(runner, serial, x, y)


def long_press_node(runner: Runner, serial: str, node: UiNode, ms: int = 750) -> None:
    x, y = node.center
    runner.adb_shell(serial, f"input swipe {x} {y} {x} {y} {ms}", timeout=10.0)


def press_back(runner: Runner, serial: str) -> None:
    runner.adb_shell(serial, "input keyevent 4", timeout=10.0, check=False)
    time.sleep(0.45)


def is_keyboard_shown(runner: Runner, serial: str) -> bool:
    out = runner.adb_shell(serial, "dumpsys input_method", timeout=10.0, check=False)
    return "mInputShown=true" in out


def hide_keyboard_if_shown(runner: Runner, serial: str) -> None:
    if not is_keyboard_shown(runner, serial):
        return
    # Brief settle + single-shell atomic re-verify so we never send KEYCODE_BACK after IME already dismissed.
    time.sleep(0.08)
    out = runner.adb_shell(
        serial,
        "if dumpsys input_method | grep -q 'mInputShown=true'; then input keyevent 4; echo IME_DISMISSED; fi",
        timeout=10.0,
        check=False,
    )
    if "IME_DISMISSED" not in out:
        return
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if not is_keyboard_shown(runner, serial):
            break
        time.sleep(0.15)
    # Allow WindowInsets.ime collapse animation to finish reflowing ModalBottomSheet bounds.
    time.sleep(0.45)


def clear_focused_text(runner: Runner, serial: str) -> None:
    runner.adb_shell(serial, "input keycombination 113 29", timeout=10.0, check=False)
    time.sleep(0.1)
    runner.adb_shell(serial, "input keyevent 67", timeout=10.0, check=False)
    time.sleep(0.1)


def input_text_chunked(runner: Runner, serial: str, value: str, chunk_size: int = 72) -> None:
    for i in range(0, len(value), chunk_size):
        chunk = value[i : i + chunk_size].replace(" ", "%s")
        runner.adb_shell(serial, f"input text {shlex.quote(chunk)}", timeout=15.0)
        time.sleep(0.12)


def fill_edit_by_index_verified(
    runner: Runner,
    serial: str,
    index: int,
    value: str,
    desc: str,
    chunk_size: int = 72,
    case_insensitive: bool = False,
    force_clear: bool = False,
) -> None:
    target = value.strip().lower() if case_insensitive else value.strip()
    for attempt in range(3):
        edits = sorted(
            find_all_nodes(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText"),
            key=lambda n: n.bounds[1],
        )
        if len(edits) <= index:
            raise QaError(f"{serial}: EditText[{index}] missing for {desc} (found {len(edits)})")
        cur_got = edits[index].text.strip()
        if (cur_got.lower() == target) if case_insensitive else (cur_got == target or value in cur_got):
            return
        tap_node(runner, serial, edits[index])
        time.sleep(0.28)
        focus_dl = time.monotonic() + 1.2
        while time.monotonic() < focus_dl:
            cur_edits = sorted(
                find_all_nodes(dump_ui(runner, serial, retries=1), clazz="android.widget.EditText"),
                key=lambda n: n.bounds[1],
            )
            if len(cur_edits) > index and cur_edits[index].focused:
                break
            time.sleep(0.12)
        if attempt > 0 or force_clear:
            clear_focused_text(runner, serial)
        input_text_chunked(runner, serial, value, chunk_size=chunk_size)
        time.sleep(0.22)
        check_edits = sorted(
            find_all_nodes(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText"),
            key=lambda n: n.bounds[1],
        )
        if len(check_edits) > index:
            got = check_edits[index].text.strip()
            if (got.lower() == target) if case_insensitive else (got == target or value in got):
                return
    raise QaError(f"{serial}: failed to enter {value!r} into EditText[{index}] ({desc})")


def find_edit_below_label(nodes: list[UiNode], label_text: str) -> Optional[UiNode]:
    direct = find_node(nodes, clazz="android.widget.EditText", text=label_text)
    if direct is not None:
        return direct
    label = find_node(nodes, text=label_text)
    if label is None:
        return find_node(nodes, clazz="android.widget.EditText", text_contains=label_text)
    edits = [n for n in nodes if n.clazz == "android.widget.EditText"]
    containing = [n for n in edits if n.bounds[1] <= label.cy <= n.bounds[3]]
    if containing:
        containing.sort(key=lambda n: n.bounds[1])
        return containing[0]
    below = [n for n in edits if n.bounds[1] >= label.bounds[1] - 24]
    if not below:
        return None
    below.sort(key=lambda n: n.bounds[1])
    return below[0]


def is_button_enabled(nodes: list[UiNode], btn_node: UiNode) -> bool:
    if not btn_node.enabled:
        return False
    cx, cy = btn_node.center
    for anc in nodes:
        if (
            not anc.enabled
            and anc is not btn_node
            and anc.bounds[0] <= cx <= anc.bounds[2]
            and anc.bounds[1] <= cy <= anc.bounds[3]
            and (anc.bounds[2] - anc.bounds[0]) <= 1040
            and (anc.bounds[3] - anc.bounds[1]) <= 240
        ):
            return False
    return True


def fill_labeled_edit_verified(
    runner: Runner,
    serial: str,
    label_text: str,
    value: str,
    step_timeout: float,
) -> None:
    ed: Optional[UiNode] = None
    for _ in range(4):
        nodes = dump_ui(runner, serial, retries=2)
        ed = find_edit_below_label(nodes, label_text)
        if ed is not None:
            if ed.cy > 2220:
                scroll_down_screen(runner, serial, 1650, 1150)
                ed = find_edit_below_label(dump_ui(runner, serial, retries=2), label_text) or ed
            break
        time.sleep(0.25)
    if ed is None:
        raise QaError(f"{serial}: EditText for {label_text!r} not found")
    filled = False
    for attempt in range(2):
        tap_node(runner, serial, ed)
        time.sleep(0.25)
        if attempt > 0:
            clear_focused_text(runner, serial)
        input_text_chunked(runner, serial, value)
        time.sleep(0.2)
        cur_nodes = dump_ui(runner, serial, retries=2)
        cur_ed = find_edit_below_label(cur_nodes, label_text)
        if cur_ed is not None and value in cur_ed.text:
            filled = True
            break
        if any(value in n.text for n in find_all_nodes(cur_nodes, clazz="android.widget.EditText")):
            filled = True
            break
        if cur_ed is not None:
            ed = cur_ed
    hide_keyboard_if_shown(runner, serial)
    if not filled:
        cur_texts = [n.text for n in find_all_nodes(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")]
        raise QaError(f"{serial}: {label_text!r} EditText did not retain {value!r}; current={cur_texts!r}")


def submit_new_post_sheet_verified(
    runner: Runner,
    serial: str,
    body_text: str,
    step_timeout: float,
    *,
    label: str = "New Post",
    before_share: Optional[Callable[[], None]] = None,
) -> None:
    post_ed, _ = wait_for_node(runner, serial, step_timeout, f"{label} EditText", clazz="android.widget.EditText")
    filled = False
    for attempt in range(2):
        tap_node(runner, serial, post_ed)
        time.sleep(0.25)
        if attempt > 0:
            clear_focused_text(runner, serial)
        input_text_chunked(runner, serial, body_text)
        time.sleep(0.2)
        cur_ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")
        if cur_ed is not None and body_text in cur_ed.text:
            filled = True
            break
        if cur_ed is not None:
            post_ed = cur_ed
    hide_keyboard_if_shown(runner, serial)
    if not filled:
        cur_ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")
        raise QaError(f"{serial}: {label} EditText did not retain {body_text!r} (got {cur_ed.text if cur_ed else None!r})")
    if before_share is not None:
        before_share()
        hide_keyboard_if_shown(runner, serial)

    share_btn: Optional[UiNode] = None
    nodes: list[UiNode] = []
    for _ in range(4):
        nodes = dump_ui(runner, serial, retries=2)
        share_btn = find_node(nodes, text="Share")
        if share_btn is not None:
            break
        scroll_up_screen(runner, serial, 1150, 1550)
    if share_btn is None:
        share_btn, nodes = wait_for_node(runner, serial, step_timeout, f"Share {label} button", text="Share")
    if not is_button_enabled(nodes, share_btn):
        raise QaError(f"{serial}: Share button in {label} sheet is disabled")
    for _ in range(4):
        time.sleep(0.25)
        nodes = dump_ui(runner, serial, retries=2)
        nxt = find_node(nodes, text="Share")
        if nxt is not None and nxt.bounds == share_btn.bounds:
            share_btn = nxt
            break
        if nxt is not None:
            share_btn = nxt
    tap_node(runner, serial, share_btn)
    wait_until_absent(runner, serial, step_timeout, f"{label} sheet dismissed after Share", text="New Post")


def publish_event_sheet_verified(
    runner: Runner,
    serial: str,
    step_timeout: float,
    *,
    label: str = "Create Event",
) -> None:
    hide_keyboard_if_shown(runner, serial)
    pub_btn: Optional[UiNode] = None
    nodes: list[UiNode] = []
    for _ in range(6):
        nodes = dump_ui(runner, serial, retries=2)
        pub_btn = find_node(nodes, text="Publish Event")
        if pub_btn is not None:
            if pub_btn.cy > 2200:
                # Perform one extra scroll in case Publish Event is peeking near the bottom nav bar with scroll range left.
                scroll_down_screen(runner, serial, 1650, 1050)
                nodes = dump_ui(runner, serial, retries=2)
                pub_btn = find_node(nodes, text="Publish Event") or pub_btn
            break
        scroll_down_screen(runner, serial, 1650, 1050)
    if pub_btn is None:
        raise QaError(f"{serial}: Publish Event button not found in {label} sheet")
    if not is_button_enabled(nodes, pub_btn):
        ed_texts = [n.text for n in find_all_nodes(nodes, clazz="android.widget.EditText")]
        raise QaError(f"{serial}: Publish Event button is disabled in {label} sheet; edits={ed_texts!r}")
    for _ in range(3):
        time.sleep(0.2)
        nodes = dump_ui(runner, serial, retries=2)
        nxt = find_node(nodes, text="Publish Event")
        if nxt is not None and nxt.bounds == pub_btn.bounds:
            pub_btn = nxt
            break
        if nxt is not None:
            pub_btn = nxt
    tap_node(runner, serial, pub_btn)
    wait_until_absent(runner, serial, step_timeout, f"{label} sheet dismissed after Publish Event", text="Event title")


def wait_for_post_on_home(
    runner: Runner,
    serial: str,
    post_text: str,
    filter_label: str,
    step_timeout: float,
    search_timeout: float,
) -> tuple[UiNode, list[UiNode]]:
    select_tab(runner, serial, "Home", step_timeout)
    pill = find_node(
        dump_ui(runner, serial, retries=2),
        predicate=lambda n: n.text == filter_label and n.bounds[1] < 500,
    )
    if pill is not None:
        tap_node(runner, serial, pill)
        time.sleep(0.3)
    deadline = time.monotonic() + search_timeout
    attempt = 0
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        last_nodes = dump_ui(runner, serial, retries=2)
        hit = find_node(last_nodes, text=post_text)
        if hit is not None:
            return hit, last_nodes
        attempt += 1
        # Scroll upward toward index 0 in case LazyColumn key-anchored to index 1 when a post prepended.
        if attempt % 4 in (1, 2):
            scroll_up_screen(runner, serial, 900, 1750)
        elif attempt % 4 == 3:
            scroll_down_screen(runner, serial, 1650, 950)
        else:
            pill = find_node(last_nodes, predicate=lambda n: n.text == filter_label and n.bounds[1] < 500)
            if pill is not None:
                tap_node(runner, serial, pill)
            time.sleep(0.4)
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(f"{serial}: timed out waiting for post {post_text!r} on Home ({filter_label}); visible=[{sample}]")


def wait_for_event_on_events_tab(
    runner: Runner,
    serial: str,
    event_title: str,
    scope_label: str,
    step_timeout: float,
    search_timeout: float,
) -> tuple[UiNode, list[UiNode]]:
    select_tab(runner, serial, "Events", step_timeout)
    chip, _ = wait_for_node(
        runner,
        serial,
        step_timeout,
        f"{scope_label} scope chip on Events",
        predicate=lambda n: n.text == scope_label and n.bounds[1] < 550,
    )
    if not chip.checked:
        tap_node(runner, serial, chip)
        time.sleep(0.35)
    deadline = time.monotonic() + search_timeout
    scroll_phase = 0
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        last_nodes = dump_ui(runner, serial, retries=2)
        hit = find_node(last_nodes, text=event_title)
        if hit is not None:
            return hit, last_nodes
        # Pause briefly on initial top viewport before scrolling so freshly published top cards are caught without overshooting.
        if scroll_phase == 0:
            time.sleep(0.6)
            last_nodes = dump_ui(runner, serial, retries=2)
            hit = find_node(last_nodes, text=event_title)
            if hit is not None:
                return hit, last_nodes
        if scroll_phase < 3:
            scroll_down_screen(runner, serial, 1600, 950)
            scroll_phase += 1
        elif scroll_phase < 6:
            scroll_up_screen(runner, serial, 950, 1650)
            scroll_phase += 1
        else:
            scroll_phase = 0
            time.sleep(0.5)
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(f"{serial}: timed out waiting for event {event_title!r} under {scope_label} on Events; visible=[{sample}]")


def get_screen_size(runner: Runner, serial: str) -> tuple[int, int]:
    with _SCREEN_SIZE_LOCK:
        cached = _SCREEN_SIZE_CACHE.get(serial)
        if cached is not None:
            return cached
    out = runner.adb_shell(serial, "wm size", timeout=10.0, check=False)
    m = re.search(r"Override size:\s*(\d+)x(\d+)", out) or re.search(r"Physical size:\s*(\d+)x(\d+)", out)
    size = (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)
    with _SCREEN_SIZE_LOCK:
        _SCREEN_SIZE_CACHE[serial] = size
    return size


def scroll_down_screen(runner: Runner, serial: str, start_y: int = 1750, end_y: int = 800) -> None:
    w, h = get_screen_size(runner, serial)
    cx = w // 2
    sy = max(1, min(h - 1, int(start_y * h / 2400)))
    ey = max(1, min(h - 1, int(end_y * h / 2400)))
    runner.adb_shell(serial, f"input swipe {cx} {sy} {cx} {ey} 400", timeout=10.0, check=False)
    time.sleep(0.45)


def scroll_up_screen(runner: Runner, serial: str, start_y: int = 800, end_y: int = 1750) -> None:
    w, h = get_screen_size(runner, serial)
    cx = w // 2
    sy = max(1, min(h - 1, int(start_y * h / 2400)))
    ey = max(1, min(h - 1, int(end_y * h / 2400)))
    runner.adb_shell(serial, f"input swipe {cx} {sy} {cx} {ey} 400", timeout=10.0, check=False)
    time.sleep(0.45)


def confirm_delete_dialog(
    runner: Runner,
    serial: str,
    step_timeout: float,
    *,
    expected_title: Optional[str] = None,
    confirm_label: str = "Delete",
) -> None:
    """Wait for a confirmation AlertDialog (Cancel + Delete co-present) before tapping confirm."""
    deadline = time.monotonic() + step_timeout
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        last_nodes = nodes
        cancel_btn = find_node(nodes, text="Cancel")
        del_btns = find_all_nodes(nodes, text=confirm_label)
        title_ok = expected_title is None or find_node(nodes, text=expected_title) is not None
        if cancel_btn is not None and del_btns and title_ok:
            aligned = [d for d in del_btns if abs(d.cy - cancel_btn.cy) <= 120]
            target = aligned[0] if aligned else max(del_btns, key=lambda n: n.bounds[1])
            tap_node(runner, serial, target)
            if expected_title is not None:
                wait_until_absent(runner, serial, step_timeout, f"{expected_title!r} dialog dismissed", text=expected_title)
            else:
                wait_until_absent(runner, serial, step_timeout, "delete confirmation dialog dismissed", text="Cancel")
            return
        time.sleep(0.3)
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(
        f"{serial}: timed out waiting for delete confirmation dialog (title={expected_title!r}); visible=[{sample}]"
    )


def decode_qr_from_screenshot(
    runner: Runner,
    serial: str,
    temp_dir: Path,
    filename: str,
    expected_prefix: str,
) -> str:
    """Capture screen and decode a rendered QR code with zbarimg (cropping center via magick if needed)."""
    zbar_bin = shutil.which("zbarimg")
    if not zbar_bin:
        raise QaError("zbarimg is required to decode rendered Venue Check-In QR codes")
    png_path = temp_dir / filename
    capture_screen(runner, serial, png_path)

    def _run_zbar(path: Path) -> Optional[str]:
        proc = subprocess.run(
            [zbar_bin, "--raw", "-q", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15.0,
            check=False,
        )
        for line in (proc.stdout or "").splitlines():
            cand = line.strip()
            if cand.startswith(expected_prefix):
                return cand
        return None

    decoded = _run_zbar(png_path)
    if decoded:
        return decoded
    magick_bin = shutil.which("magick") or shutil.which("convert")
    if magick_bin:
        cropped = temp_dir / f"crop_{filename}"
        subprocess.run(
            [magick_bin, str(png_path), "-gravity", "center", "-crop", "80%x55%+0+0", "+repage", str(cropped)],
            check=False,
            timeout=15.0,
        )
        if cropped.is_file():
            decoded = _run_zbar(cropped)
            if decoded:
                return decoded
    raise QaError(f"{serial}: failed to decode QR with prefix {expected_prefix!r} from {png_path}")


def generate_test_png(path: Path, width: int = 160, height: int = 160) -> None:
    """Generate a valid RGB PNG using Python stdlib only."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)  # filter type 0
        for x in range(width):
            r = int(20 + (x * 90) / width)
            g = int(125 + (y * 100) / height)
            b = int(220 - (x * 55) / width)
            rows.extend((r, g, b))

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b"")
    path.write_bytes(png)


def push_test_image(runner: Runner, serial: str, temp_dir: Path, filename: str = "mycelium_qa_test.png") -> str:
    local_png = temp_dir / filename
    if not local_png.is_file():
        generate_test_png(local_png)
    remote = f"/sdcard/Pictures/{filename}"
    runner.adb_shell(serial, "mkdir -p /sdcard/Pictures", check=False)
    runner.adb(serial, "push", str(local_png), remote, timeout=20.0)
    runner.adb_shell(
        serial,
        f"content call --uri content://media --method scan_file --arg {shlex.quote(remote)}",
        timeout=15.0,
        check=False,
    )
    runner.adb_shell(
        serial,
        f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{shlex.quote(remote)}",
        timeout=15.0,
        check=False,
    )
    time.sleep(0.8)
    return remote


def _serial_root_lock(serial: str) -> threading.Lock:
    with _ROOTED_SERIALS_LOCK:
        lock = _ROOTED_SERIAL_LOCKS.get(serial)
        if lock is None:
            lock = threading.Lock()
            _ROOTED_SERIAL_LOCKS[serial] = lock
        return lock


def ensure_adb_root(runner: Runner, serial: str, timeout: float = 15.0) -> None:
    """Switch adbd to root on userdebug AVDs and wait up to `timeout`s for uid=0."""
    with _serial_root_lock(serial):
        with _ROOTED_SERIALS_LOCK:
            if serial in _ROOTED_SERIALS:
                return
        root_proc = runner.adb(serial, "root", timeout=timeout, check=False)
        root_out = f"{root_proc.stdout or ''} {root_proc.stderr or ''}".strip()
        if "cannot run as root" in root_out.lower():
            raise QaError(
                f"{serial}: adb root failed ({root_out}); release APK inspection requires a userdebug/google_apis AVD"
            )
        deadline = time.monotonic() + timeout
        last_id = ""
        while time.monotonic() < deadline:
            remaining = max(1.0, deadline - time.monotonic())
            try:
                runner.adb(serial, "wait-for-device", timeout=min(remaining, 10.0), check=False)
                id_proc = runner.adb(serial, "shell", "id", timeout=min(remaining, 5.0), check=False)
                last_id = (id_proc.stdout or "").strip()
                if "uid=0" in last_id:
                    with _ROOTED_SERIALS_LOCK:
                        _ROOTED_SERIALS.add(serial)
                    return
            except (QaError, subprocess.TimeoutExpired):
                pass
            time.sleep(0.5)
        raise QaError(
            f"{serial}: timed out waiting for adb root (uid=0); root_out={root_out!r}, last_id={last_id!r}"
        )


def app_data_shell(
    runner: Runner,
    serial: str,
    cmd: str,
    timeout: float = 15.0,
    check: bool = True,
) -> str:
    """Run a shell command inside APP_ID's data directory via run-as or adb root fallback."""
    with _ROOTED_SERIALS_LOCK:
        already_rooted = serial in _ROOTED_SERIALS
    if already_rooted:
        return runner.adb_shell(
            serial,
            f"cd /data/data/{APP_ID} && sh -c {shlex.quote(cmd)}",
            timeout=timeout,
            check=check,
        )
    proc = runner.adb(
        serial,
        "shell",
        f"run-as {APP_ID} sh -c {shlex.quote(cmd)}",
        timeout=timeout,
        check=False,
    )
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    if proc.returncode == 0 and "not debuggable" not in combined.lower():
        return proc.stdout or ""
    if "not debuggable" in combined.lower():
        ensure_adb_root(runner, serial, timeout=15.0)
        return runner.adb_shell(
            serial,
            f"cd /data/data/{APP_ID} && sh -c {shlex.quote(cmd)}",
            timeout=timeout,
            check=check,
        )
    if check and proc.returncode != 0:
        detail = combined.strip()[-600:] or f"exit {proc.returncode}"
        raise QaError(f"{serial}: app_data_shell failed: {detail}")
    return proc.stdout or ""


def list_vault_files(runner: Runner, serial: str) -> list[str]:
    out = app_data_shell(
        runner,
        serial,
        "if [ -d files/mycelium_node ]; then ls -A files/mycelium_node; fi",
        timeout=15.0,
        check=False,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def read_vault_magic(runner: Runner, serial: str, filename: str) -> bytes:
    out = app_data_shell(
        runner,
        serial,
        f"head -c 4 files/mycelium_node/{shlex.quote(filename)} 2>/dev/null || true",
        timeout=15.0,
        check=False,
    )
    return out.encode("utf-8", errors="replace")[:4]


def audit_shared_prefs_hygiene(runner: Runner, serial: str, secrets_to_forbid: list[str]) -> list[str]:
    listing = app_data_shell(
        runner,
        serial,
        "if [ -d shared_prefs ]; then ls -A shared_prefs; fi",
        timeout=15.0,
        check=False,
    )
    files = [line.strip() for line in listing.splitlines() if line.strip()]
    leaks: list[str] = []
    for fname in files:
        content = app_data_shell(
            runner,
            serial,
            f"cat shared_prefs/{shlex.quote(fname)}",
            timeout=15.0,
            check=False,
        )
        for sec in secrets_to_forbid:
            if sec and sec.lower() in content.lower():
                leaks.append(f"{fname} contains forbidden secret token {sec[:6]}...")
        if RECOVERY_KEY_RE.search(content):
            leaks.append(f"{fname} contains plaintext MYC-* recovery key")
    return leaks


def assert_consumer_friendly_error(msg: str) -> None:
    if not msg.strip():
        raise QaError("recovery error banner text is empty")
    for pat in JARGON_PATTERNS:
        m = pat.search(msg)
        if m:
            raise QaError(f"recovery error contains internal jargon ({m.group(0)!r}): {msg!r}")


def assert_no_forbidden_jargon_in_nodes(nodes: list[UiNode], context_label: str) -> None:
    """Assert visible text and content-desc labels on a screen/sheet contain zero forbidden internal jargon."""
    for n in nodes:
        for raw in (n.text, n.content_desc):
            clean = (raw or "").strip()
            if not clean or clean.startswith("MYC-") or clean.startswith("myc://"):
                continue
            for pat in JARGON_PATTERNS:
                m = pat.search(clean)
                if m:
                    raise QaError(
                        f"{context_label} leaked forbidden internal jargon ({m.group(0)!r}) in {clean!r}"
                    )


def open_post_menu_action_on_home(
    runner: Runner,
    serial: str,
    post_text: str,
    menu_text: str,
    step_timeout: float,
    net_timeout: float,
    *,
    self_name: str = "",
) -> None:
    """Locate `post_text` on Home -> Following, open its 'Post options' overflow menu, and tap `menu_text`.

    Prefers original non-repost post cards over pure-repost rows (since self-authored pure reposts
    have `isFromMe == true` and omit non-self actions like 'Report…'), scrolling down past reposts
    automatically when needed.
    """
    wait_for_post_on_home(runner, serial, post_text, "Following", step_timeout, net_timeout)
    deadline = time.monotonic() + step_timeout
    scroll_step = 0
    menu_markers = ("Edit", "Delete", "Mute", "Unmute", "Block", "Block & hide", "Report…", "Add context note")
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        accidental_close = find_node(nodes, desc="Close sheet")
        if accidental_close is not None and find_node(nodes, text="New Post") is not None:
            tap_node(runner, serial, accidental_close)
            time.sleep(0.4)
            nodes = dump_ui(runner, serial, retries=2)
        post_fab = find_node(
            nodes,
            predicate=lambda n: (n.text == "Post" or "New post" in n.content_desc) and n.bounds[1] >= 1600,
        )

        def _clear_of_fab(o: UiNode) -> bool:
            ocx, ocy = o.center
            if not (200 <= ocy <= 1700):
                return False
            if post_fab is not None:
                fx1, fy1, fx2, fy2 = post_fab.bounds
                if (fx1 - 36) <= ocx <= (fx2 + 36) and (fy1 - 36) <= ocy <= (fy2 + 36):
                    return False
            return True

        p_nodes = [n for n in find_all_nodes(nodes, text=post_text) if 240 <= n.bounds[1] <= 1980]
        all_opt_btns = [o for o in find_all_nodes(nodes, desc="Post options") if 180 <= o.cy <= 2140]
        opt_btns = [o for o in all_opt_btns if _clear_of_fab(o)]
        if p_nodes and not opt_btns and any(o.cy > 1700 for o in all_opt_btns):
            scroll_down_screen(runner, serial, 1550, 1020)
            continue
        repost_hdrs = find_all_nodes(nodes, text_contains=" reposted")
        candidates: list[tuple[int, UiNode]] = []
        for p_node in p_nodes:
            near_opts = [
                o
                for o in opt_btns
                if (p_node.bounds[1] - 280) <= o.bounds[1] <= (p_node.bounds[1] + 30)
            ]
            if not near_opts:
                continue
            opt = find_nearest_node(p_node, near_opts)
            above_reposts = [
                r for r in repost_hdrs if 0 <= (opt.bounds[1] - r.bounds[1]) <= 185
            ]
            is_self_repost = bool(
                self_name and any(r.text.strip() == f"{self_name} reposted" for r in above_reposts)
            )
            if is_self_repost and menu_text in ("Report…", "Mute", "Unmute", "Block", "Block & hide"):
                continue
            # Priority 0: original post card (no 'X reposted' banner above); Priority 1: non-self repost; Priority 2: self repost.
            prio = 0 if not above_reposts else (2 if is_self_repost else 1)
            # On the first 3 scroll passes, prefer original post cards if we haven't scrolled down to them yet.
            if prio > 0 and scroll_step < 2:
                continue
            candidates.append((prio, opt))

        candidates.sort(key=lambda item: (item[0], item[1].bounds[1]))
        for _, opt in candidates:
            tap_node(runner, serial, opt)
            menu_dl = time.monotonic() + 2.4
            opened_any = False
            while time.monotonic() < menu_dl:
                time.sleep(0.25)
                m_nodes = dump_ui(runner, serial, retries=2)
                hit = find_node(m_nodes, text=menu_text)
                if hit is not None:
                    tap_node(runner, serial, hit)
                    time.sleep(0.45)
                    after_tap = dump_ui(runner, serial, retries=2)
                    if menu_text != "Add context note" and find_node(after_tap, text="Publish Note") is not None:
                        close_cn = find_node(after_tap, desc="Close sheet")
                        if close_cn is not None:
                            tap_node(runner, serial, close_cn)
                        else:
                            press_back(runner, serial)
                        time.sleep(0.4)
                        break
                    if find_node(after_tap, text=menu_text) is not None:
                        tap_node(runner, serial, find_node(after_tap, text=menu_text))
                        time.sleep(0.45)
                    return
                if find_node(m_nodes, text="New Post") is not None:
                    close_np = find_node(m_nodes, desc="Close sheet")
                    if close_np is not None:
                        tap_node(runner, serial, close_np)
                    else:
                        press_back(runner, serial)
                    time.sleep(0.35)
                    break
                if any(find_node(m_nodes, text=mk) is not None for mk in menu_markers):
                    opened_any = True
            if opened_any:
                press_back(runner, serial)

        if (scroll_step % 8) < 4:
            scroll_down_screen(runner, serial, 1650, 900)
        else:
            scroll_up_screen(runner, serial, 900, 1700)
        scroll_step += 1

    sample = ", ".join(repr(n.label) for n in dump_ui(runner, serial, retries=2)[:28] if n.label)
    raise QaError(
        f"{serial}: could not open 'Post options' -> {menu_text!r} on post {post_text!r}; visible=[{sample}]"
    )


def find_bottom_tab(nodes: list[UiNode], tab_label: str, screen_h: int = 2400) -> Optional[UiNode]:
    y_min = int(screen_h * 0.75)
    hit = find_node(nodes, desc=tab_label, predicate=lambda n: n.bounds[1] >= y_min)
    if hit is not None:
        return hit
    hit = find_node(nodes, text=tab_label, predicate=lambda n: n.bounds[1] >= y_min)
    if hit is not None:
        return hit
    return find_node(nodes, desc=tab_label)


def select_tab(runner: Runner, serial: str, tab_label: str, step_timeout: float) -> None:
    timeout = min(step_timeout, 45.0)
    deadline = time.monotonic() + timeout
    last_nodes: list[UiNode] = []
    back_attempts = 0
    _, screen_h = get_screen_size(runner, serial)
    bottom_y_min = int(screen_h * 0.75)
    top_hdr_y_max = int(screen_h * 0.20)
    while time.monotonic() < deadline:
        hide_keyboard_if_shown(runner, serial)
        try:
            nodes = dump_ui(runner, serial, retries=2)
            last_nodes = nodes
        except QaError:
            time.sleep(0.5)
            continue
        if dismiss_permission_dialog_if_present(runner, serial, nodes):
            continue
        hit = find_bottom_tab(nodes, tab_label, screen_h)
        if hit is not None:
            tap_node(runner, serial, hit)
            time.sleep(0.45)
            return
        # If any bottom-bar tab is visible, we are already on a root screen — never press BACK (would exit app).
        has_any_bottom_tab = any(
            find_node(nodes, desc=lbl, predicate=lambda n: n.bounds[1] >= bottom_y_min) is not None
            for lbl in ("Home", "Friends", "Messages", "Events", "Profile")
        )
        if has_any_bottom_tab:
            time.sleep(0.4)
            continue
        # Bottom bar is hidden inside ChatThread / PostThread / modal sheets; only press BACK when genuinely
        # inside a subscreen/dialog (never on bare "Post" FAB or top-level Home/Profile screens).
        is_post_thread = (
            find_node(nodes, predicate=lambda n: n.text == "Post" and n.bounds[1] < top_hdr_y_max) is not None
            and (
                find_node(nodes, desc_contains="Back") is not None
                or find_node(nodes, text="Add a reply...") is not None
            )
        )
        is_settings_sheet = find_node(nodes, text="Settings") is not None and (
            find_node(nodes, text="Automatic backup active.") is not None
            or find_node(nodes, text="Linked Devices") is not None
            or find_node(nodes, text="Advanced connection") is not None
            or find_node(nodes, text="Home Relay") is not None
            or find_node(nodes, text="App Updates") is not None
        )
        in_subscreen = (
            is_post_thread
            or is_settings_sheet
            or find_node(nodes, text="Write a message...") is not None
            or find_node(nodes, desc_contains="Back to") is not None
            or find_node(nodes, desc="Exit search") is not None
            or find_node(nodes, text="Delivery info") is not None
            or find_node(nodes, text="Group Feed") is not None
            or find_node(nodes, text="Create Group") is not None
            or find_node(nodes, text="Add context note") is not None
            or find_node(nodes, text="Report post") is not None
            or find_node(nodes, text="Report account") is not None
            or find_node(nodes, text="Report message") is not None
            or find_node(nodes, text="988 Suicide & Crisis Lifeline") is not None
            or find_node(nodes, desc="Close review inbox") is not None
            or find_node(nodes, text="Muted Accounts") is not None
            or find_node(nodes, text="Add a Friend") is not None
            or find_node(nodes, text="Say hello") is not None
            or find_node(nodes, text_contains="connected!") is not None
            or find_node(nodes, text="AirShare") is not None
            or find_node(nodes, text="New Post") is not None
            or find_node(nodes, text="Create Event") is not None
            or find_node(nodes, text="Introduce Two Friends") is not None
            or find_node(nodes, text="Venue Check-In QR") is not None
            or find_node(nodes, text="Edit Post") is not None
            or find_node(nodes, text="Delete post?") is not None
            or find_node(nodes, text="Delete message?") is not None
            or find_node(nodes, text="Copy Recovery Key") is not None
        )
        if in_subscreen and back_attempts < 4:
            back_attempts += 1
            press_back(runner, serial)
            continue
        # Guard: if Mycelium was ever backgrounded, bring it back instead of pressing BACK.
        focus_out = runner.adb_shell(
            serial, "dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' || true", timeout=10.0, check=False
        )
        if focus_out.strip() and APP_ID not in focus_out:
            runner.adb_shell(serial, f"am start -n {MAIN_ACTIVITY}", timeout=15.0, check=False)
            time.sleep(0.8)
            continue
        time.sleep(0.6)
    ime_state = runner.adb_shell(
        serial, "dumpsys input_method | grep mInputShown || true", timeout=10.0, check=False
    ).strip()
    tail_labels = ", ".join(repr(n.label) for n in last_nodes[-25:] if n.label)
    raise QaError(f"{serial}: timed out waiting for {tab_label} tab (ime={ime_state}); tail=[{tail_labels}]")


def test_failed_recovery_zero_files(
    runner: Runner,
    serial: str,
    step_timeout: float,
) -> str:
    print(f"[{serial}] AUTH_GUARD: testing failed recovery zero-file guarantee...", flush=True)
    sign_in_tab, _ = wait_for_node(runner, serial, step_timeout, "Sign In tab", text="Sign In")
    tap_node(runner, serial, sign_in_tab)
    _, sign_in_nodes = wait_for_node(runner, serial, step_timeout, "Sign In header", text="Sign In to Mycelium")

    # Verify v1.0.3 portable encrypted backup (MYCBAK01) Import Backup File entry is present on Sign In screen.
    import_btn_seen = find_node(sign_in_nodes, text="Import Backup File") is not None
    last_si_nodes = sign_in_nodes
    if not import_btn_seen:
        for _ in range(4):
            last_si_nodes = dump_ui(runner, serial, retries=2)
            if find_node(last_si_nodes, text="Welcome to Mycelium") is not None:
                si_tab = find_node(last_si_nodes, text="Sign In")
                if si_tab is not None:
                    tap_node(runner, serial, si_tab)
                    time.sleep(0.4)
                    last_si_nodes = dump_ui(runner, serial, retries=2)
            if find_node(last_si_nodes, text="Import Backup File") is not None:
                import_btn_seen = True
                break
            scroll_down_screen(runner, serial, 1700, 1100)
        scroll_up_screen(runner, serial, 1100, 1700)
    if not import_btn_seen:
        sample = ", ".join(repr(n.label) for n in last_si_nodes[:28] if n.label)
        raise QaError(f"{serial}: 'Import Backup File' button missing on Onboarding Sign In screen; visible=[{sample}]")

    fill_edit_by_index_verified(
        runner,
        serial,
        0,
        "MYC-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ",
        "Sign In invalid Recovery Key",
        chunk_size=64,
    )
    hide_keyboard_if_shown(runner, serial)

    sign_in_nodes = find_all_nodes(dump_ui(runner, serial), text="Sign In")
    if len(sign_in_nodes) < 2:
        raise QaError(f"{serial}: expected 2 'Sign In' controls (tab + submit), found {len(sign_in_nodes)}")
    sign_in_btn = max(sign_in_nodes, key=lambda n: n.bounds[1])
    tap_node(runner, serial, sign_in_btn)

    deadline = time.monotonic() + step_timeout
    err_text = ""
    last_texts: list[str] = []
    known_labels = {
        "New Account",
        "Sign In",
        "Sign In to Mycelium",
        "Enter your Recovery Key to sign in on this phone and sync your messages and friends.",
        "Recovery Key",
        "Paste",
        "Device Name (Optional)",
        "Advanced connection",
        "Custom relay (optional)",
        "Import Backup File",
        "Leave blank to use the standard relay.",
    }
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        last_texts = [n.text.strip() for n in nodes if n.clazz == "android.widget.TextView" and n.text.strip()]
        for t in last_texts:
            if t in known_labels or t.startswith("MYC-") or "Android" in t or "sdk_" in t:
                continue
            if any(w in t.lower() for w in ("could", "couldn't", "invalid", "not found", "check", "key", "restore", "sign in", "recover", "try again", "format", "account", "no backup", "reach", "relay", "connection", "doesn't", "does not", "recognize", "match", "code")):
                err_text = t
                break
        if err_text:
            break
        time.sleep(0.6)
    if not err_text:
        raise QaError(f"{serial}: did not observe recovery failure message banner; texts={last_texts[:20]}")
    assert_consumer_friendly_error(err_text)

    vault_files = list_vault_files(runner, serial)
    forbidden = [f for f in vault_files if f in ("bridges.mycenc", "local_identity.mycenc", "endpoints.mycenc", "recovery_secret.key")]
    if vault_files or forbidden:
        raise QaError(f"{serial}: expected 0 files under files/mycelium_node after failed recovery, found {vault_files}")

    # Return to New Account tab for onboarding.
    new_acct, _ = wait_for_node(runner, serial, step_timeout, "New Account tab", text="New Account")
    tap_node(runner, serial, new_acct)
    wait_for_node(runner, serial, step_timeout, "Your Name field", text="Your Name")
    return err_text


def extract_recovery_code_from_nodes(nodes: list[UiNode]) -> Optional[str]:
    for n in nodes:
        if n.text:
            m = RECOVERY_KEY_RE.search(n.text.strip())
            if m:
                return m.group(0)
    return None


def onboard_user(
    runner: Runner,
    serial: str,
    display_name: str,
    handle: str,
    step_timeout: float,
    capture_recovery_code: bool = False,
) -> Optional[str]:
    print(f"[{serial}] Onboarding {display_name} (@{handle}.myc)...", flush=True)
    _, nodes = wait_for_node(runner, serial, step_timeout, "onboarding Your Name", text="Your Name")
    edits = sorted([n for n in nodes if n.clazz == "android.widget.EditText"], key=lambda n: n.bounds[1])
    if not edits:
        raise QaError(f"{serial}: no EditText fields found on onboarding screen")
    fill_edit_by_index_verified(runner, serial, 0, display_name, "onboarding Display Name")
    fill_edit_by_index_verified(
        runner,
        serial,
        1,
        handle,
        "onboarding Handle",
        case_insensitive=True,
        force_clear=True,
    )

    hide_keyboard_if_shown(runner, serial)
    time.sleep(0.35)
    review_lbl: Optional[UiNode] = None
    seen_review_hdr = False
    seen_review_explain = False
    for _ in range(5):
        cur_onb = dump_ui(runner, serial, retries=2)
        assert_no_forbidden_jargon_in_nodes(cur_onb, f"{serial} Onboarding Community Review card")
        if find_node(cur_onb, text="Community Review") is not None:
            seen_review_hdr = True
        if find_node(cur_onb, text_contains="How it works:") is not None:
            seen_review_explain = True
        review_lbl = find_node(cur_onb, text="Help review community reports")
        if review_lbl is not None:
            review_sw = find_switch_near(cur_onb, review_lbl)
            if not review_sw.checked:
                raise QaError(f"{serial}: expected onboarding 'Help review community reports' switch ON by default")
            if seen_review_hdr and seen_review_explain:
                break
        scroll_down_screen(runner, serial, 1750, 1050)
        time.sleep(0.35)
    if review_lbl is None:
        raise QaError(f"{serial}: onboarding 'Help review community reports' toggle missing")
    if not (seen_review_hdr and seen_review_explain):
        raise QaError(
            f"{serial}: onboarding Community Review explanation card incomplete "
            f"(header={seen_review_hdr}, explain={seen_review_explain})"
        )

    rec_deadline = time.monotonic() + step_timeout
    save_row: Optional[UiNode] = None
    rec_nodes: list[UiNode] = []
    last_onb_nodes: list[UiNode] = []
    while time.monotonic() < rec_deadline:
        hide_keyboard_if_shown(runner, serial)
        cur_onb = dump_ui(runner, serial, retries=2)
        last_onb_nodes = cur_onb
        if dismiss_permission_dialog_if_present(runner, serial, cur_onb):
            continue
        cand_save = find_node(cur_onb, text_contains="saved my recovery key")
        if cand_save is not None:
            save_row = cand_save
            rec_nodes = cur_onb
            break
        cand_cont = find_node(cur_onb, text="Continue")
        if cand_cont is not None:
            if cand_cont.cy > 2180:
                scroll_down_screen(runner, serial, 1750, 1000)
                cur_onb = dump_ui(runner, serial, retries=2)
                cand_cont = find_node(cur_onb, text="Continue") or cand_cont
            tap_node(runner, serial, cand_cont)
            time.sleep(1.1)
            continue
        cur_review = find_node(cur_onb, text="Help review community reports")
        if cur_review is None or cur_review.cy > 1880:
            scroll_down_screen(runner, serial, 1750, 1000)
            time.sleep(0.35)
        else:
            # `isCreatingProfile` spinner is actively running in place of "Continue".
            time.sleep(0.5)
    if save_row is None:
        sample = ", ".join(repr(n.label) for n in last_onb_nodes[:28] if n.label)
        raise QaError(
            f"{serial}: timed out waiting for Recovery Key confirmation checkbox; visible=[{sample}]"
        )

    rec_code: Optional[str] = None
    if capture_recovery_code:
        rec_code = extract_recovery_code_from_nodes(rec_nodes)
        if not rec_code:
            # Fallback: copy recovery key button, read later from Settings -> Recovery Key if needed.
            copy_btn = find_node(rec_nodes, text="Copy Recovery Key")
            if copy_btn is not None:
                tap_node(runner, serial, copy_btn)
                time.sleep(0.3)

    home_deadline = time.monotonic() + step_timeout
    reached_home = False
    last_rec_nodes: list[UiNode] = rec_nodes
    while time.monotonic() < home_deadline:
        cur_rec = dump_ui(runner, serial, retries=2)
        last_rec_nodes = cur_rec
        if dismiss_permission_dialog_if_present(runner, serial, cur_rec):
            continue
        if find_node(cur_rec, desc="Settings") is not None:
            reached_home = True
            break
        cur_save = find_node(cur_rec, text_contains="saved my recovery key")
        cur_cb = find_node(cur_rec, clazz="android.widget.CheckBox")
        if cur_save is not None and (cur_cb is None or not cur_cb.checked):
            tap_node(runner, serial, cur_cb if cur_cb is not None else cur_save)
            time.sleep(0.35)
            continue
        done_btn = find_node(cur_rec, text="Continue to Mycelium")
        if done_btn is not None:
            if done_btn.cy > 2180:
                scroll_down_screen(runner, serial, 1750, 1050)
                cur_rec = dump_ui(runner, serial, retries=2)
                done_btn = find_node(cur_rec, text="Continue to Mycelium") or done_btn
            tap_node(runner, serial, done_btn)
            time.sleep(0.9)
            continue
        time.sleep(0.4)
    if not reached_home:
        sample = ", ".join(repr(n.label) for n in last_rec_nodes[:28] if n.label)
        raise QaError(f"{serial}: timed out waiting for main app Settings icon; visible=[{sample}]")
    try:
        dismiss_permission_dialog_if_present(runner, serial, dump_ui(runner, serial, retries=2))
    except QaError:
        pass
    return rec_code


def open_settings_sheet(runner: Runner, serial: str, step_timeout: float) -> list[UiNode]:
    """Open the Settings modal bottom sheet reliably, retrying tap if Home was still settling."""
    deadline = time.monotonic() + step_timeout
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        hide_keyboard_if_shown(runner, serial)
        nodes = dump_ui(runner, serial, retries=2)
        last_nodes = nodes
        if dismiss_permission_dialog_if_present(runner, serial, nodes):
            continue
        if (
            find_node(nodes, text="Settings") is not None
            and (
                find_node(nodes, text="Linked Devices") is not None
                or find_node(nodes, text="Recovery Key") is not None
                or find_node(nodes, text="Appearance") is not None
                or find_node(nodes, text="Emoji Reactions") is not None
                or find_node(nodes, text="Advanced connection") is not None
                or find_node(nodes, text="Home Relay") is not None
            )
        ):
            return nodes
        settings_btn = find_node(nodes, desc="Settings")
        if settings_btn is not None:
            tap_node(runner, serial, settings_btn)
            time.sleep(0.75)
        else:
            back_btn = (
                find_node(nodes, desc_contains="Back to")
                or find_node(nodes, desc="Exit search")
                or find_node(nodes, desc="Close")
            )
            if back_btn is not None:
                tap_node(runner, serial, back_btn)
                time.sleep(0.6)
            else:
                select_tab(runner, serial, "Home", min(15.0, step_timeout))
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(f"{serial}: timed out opening Settings sheet; visible=[{sample}]")


def configure_home_relay(
    runner: Runner,
    serial: str,
    relay_spec: str,
    step_timeout: float,
) -> None:
    print(f"[{serial}] Configuring Home Relay {relay_spec}...", flush=True)
    open_settings_sheet(runner, serial, step_timeout)

    relay_edit: Optional[UiNode] = None
    save_btn: Optional[UiNode] = None
    for _ in range(12):
        nodes = dump_ui(runner, serial)
        expand_btn = find_node(nodes, desc="Expand advanced connection")
        if expand_btn is not None:
            if expand_btn.cy > 2180:
                scroll_down_screen(runner, serial, 1750, 1080)
                nodes = dump_ui(runner, serial)
                expand_btn = find_node(nodes, desc="Expand advanced connection") or expand_btn
            tap_node(runner, serial, expand_btn)
            time.sleep(0.35)
            nodes = dump_ui(runner, serial)
        relay_hdr = find_node(nodes, text="Home Relay")
        if relay_hdr is not None:
            cand_edit = find_edit_below_label(nodes, "Home Relay")
            cand_save = find_node(
                nodes,
                text="Save",
                predicate=lambda n, y=relay_hdr.bounds[1]: n.bounds[1] >= y,
            )
            if cand_edit is not None and cand_save is not None:
                if cand_save.bounds[3] > 2180 or cand_edit.bounds[3] > 2150:
                    scroll_down_screen(runner, serial, 1750, 1050)
                    nodes = dump_ui(runner, serial)
                    relay_hdr2 = find_node(nodes, text="Home Relay") or relay_hdr
                    cand_edit = find_edit_below_label(nodes, "Home Relay") or cand_edit
                    cand_save = (
                        find_node(nodes, text="Save", predicate=lambda n, y=relay_hdr2.bounds[1]: n.bounds[1] >= y)
                        or cand_save
                    )
                relay_edit = cand_edit
                save_btn = cand_save
                break
        scroll_down_screen(runner, serial, 1800, 900)
    if relay_edit is None or save_btn is None:
        raise QaError(f"{serial}: could not locate Home Relay input and Save button in Settings")

    for attempt in range(2):
        tap_node(runner, serial, relay_edit)
        time.sleep(0.25)
        clear_focused_text(runner, serial)
        input_text_chunked(runner, serial, relay_spec)
        time.sleep(0.25)
        hide_keyboard_if_shown(runner, serial)

        save_btn = None
        typed_ok = False
        for _ in range(8):
            nodes = dump_ui(runner, serial)
            expand_btn = find_node(nodes, desc="Expand advanced connection")
            if expand_btn is not None:
                if expand_btn.cy > 2180:
                    scroll_down_screen(runner, serial, 1750, 1080)
                    nodes = dump_ui(runner, serial)
                    expand_btn = find_node(nodes, desc="Expand advanced connection") or expand_btn
                tap_node(runner, serial, expand_btn)
                time.sleep(0.35)
                nodes = dump_ui(runner, serial)
            relay_hdr = find_node(nodes, text="Home Relay")
            if relay_hdr is not None:
                ed = find_edit_below_label(nodes, "Home Relay")
                if ed is not None and relay_spec in ed.text:
                    typed_ok = True
                cand_save = find_node(
                    nodes,
                    text="Save",
                    predicate=lambda n, y=relay_hdr.bounds[1]: n.bounds[1] >= y,
                )
                if cand_save is not None and ed is not None:
                    if cand_save.bounds[3] > 2180:
                        scroll_down_screen(runner, serial, 1750, 1050)
                        nodes = dump_ui(runner, serial)
                        relay_hdr2 = find_node(nodes, text="Home Relay") or relay_hdr
                        ed = find_edit_below_label(nodes, "Home Relay") or ed
                        if ed is not None and relay_spec in ed.text:
                            typed_ok = True
                        cand_save = (
                            find_node(nodes, text="Save", predicate=lambda n, y=relay_hdr2.bounds[1]: n.bounds[1] >= y)
                            or cand_save
                        )
                    # Wait for any residual IME/ModalBottomSheet inset reflow to settle so Save bounds are stationary.
                    time.sleep(0.2)
                    settled_nodes = dump_ui(runner, serial, retries=2)
                    settled_hdr = find_node(settled_nodes, text="Home Relay") or relay_hdr
                    cand_save = (
                        find_node(
                            settled_nodes,
                            text="Save",
                            predicate=lambda n, y=settled_hdr.bounds[1]: n.bounds[1] >= y,
                        )
                        or cand_save
                    )
                    ed = find_edit_below_label(settled_nodes, "Home Relay") or ed
                    if ed is not None and relay_spec in ed.text:
                        typed_ok = True
                    relay_edit = ed
                    save_btn = cand_save
                    break
            scroll_down_screen(runner, serial, 1800, 900)
        if typed_ok and save_btn is not None:
            break
    if save_btn is None:
        raise QaError(f"{serial}: Save button missing under Home Relay (typed_ok={typed_ok})")
    if not typed_ok:
        raise QaError(f"{serial}: Home Relay EditText does not contain {relay_spec!r}")
    tap_node(runner, serial, save_btn)

    deadline = time.monotonic() + step_timeout
    poll_idx = 0
    last_retap_poll = 0
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        if find_node(nodes, text="Clear") is not None:
            break
        poll_idx += 1
        expand_btn = find_node(nodes, desc="Expand advanced connection")
        if expand_btn is not None:
            if expand_btn.cy > 2180:
                scroll_down_screen(runner, serial, 1750, 1080)
                nodes = dump_ui(runner, serial, retries=2)
                expand_btn = find_node(nodes, desc="Expand advanced connection") or expand_btn
            tap_node(runner, serial, expand_btn)
            time.sleep(0.35)
            continue
        relay_hdr = find_node(nodes, text="Home Relay")
        if relay_hdr is None or relay_hdr.bounds[1] > 1650:
            scroll_down_screen(runner, serial, 1800, 950)
            continue
        ed = find_edit_below_label(nodes, "Home Relay")
        if ed is not None and relay_spec not in ed.text:
            tap_node(runner, serial, ed)
            time.sleep(0.2)
            clear_focused_text(runner, serial)
            input_text_chunked(runner, serial, relay_spec)
            time.sleep(0.2)
            hide_keyboard_if_shown(runner, serial)
            continue
        if poll_idx >= 3 and (poll_idx - last_retap_poll) >= 4:
            retry_save = find_node(
                nodes,
                text="Save",
                predicate=lambda n, y=relay_hdr.bounds[1]: n.bounds[1] >= y,
            )
            if retry_save is not None and retry_save.bounds[3] > 2180:
                scroll_down_screen(runner, serial, 1750, 1080)
                nodes = dump_ui(runner, serial, retries=2)
                relay_hdr2 = find_node(nodes, text="Home Relay") or relay_hdr
                retry_save = find_node(
                    nodes,
                    text="Save",
                    predicate=lambda n, y=relay_hdr2.bounds[1]: n.bounds[1] >= y,
                )
            if retry_save is not None and is_button_enabled(nodes, retry_save):
                tap_node(runner, serial, retry_save)
                last_retap_poll = poll_idx
        time.sleep(0.5)
    else:
        meaningful = [
            n.text or n.content_desc or n.resource_id
            for n in dump_ui(runner, serial)
            if (n.text or n.content_desc or n.resource_id)
        ]
        sample = ", ".join(repr(s) for s in meaningful[:40])
        raise QaError(f"{serial}: timed out waiting for Home Relay Clear button; visible=[{sample}]")
    hide_keyboard_if_shown(runner, serial)
    press_back(runner, serial)
    wait_for_node(runner, serial, step_timeout, "Settings icon after closing Settings", desc="Settings")


def verify_home_relay_persisted(
    runner: Runner,
    serial: str,
    relay_spec: str,
    step_timeout: float,
    *,
    expected_version_name: Optional[str] = None,
    verify_settings_cards: bool = False,
) -> dict[str, str]:
    """Verify Home Relay persisted across relaunch, and optionally audit Settings cards in the same open sheet."""
    open_settings_sheet(runner, serial, step_timeout)
    details: dict[str, str] = {}

    if verify_settings_cards:
        # 1. Verify Export Backup File opens BackupPassphraseDialog and validates min-8-char passphrase.
        export_row: Optional[UiNode] = None
        for _ in range(4):
            s_nodes = dump_ui(runner, serial, retries=2)
            export_row = find_node(s_nodes, text="Export Backup File")
            if export_row is not None:
                break
            scroll_down_screen(runner, serial, 1650, 1050)
        if export_row is None:
            raise QaError(f"{serial}: 'Export Backup File' row not found in Settings")
        tap_node(runner, serial, export_row)
        wait_for_node(runner, serial, step_timeout, "Export Backup File dialog", text="Password (min 8 characters)")
        wait_for_node(runner, serial, step_timeout, "Confirm password field", text="Confirm password")
        pass_ed = find_edit_below_label(dump_ui(runner, serial, retries=2), "Password (min 8 characters)")
        if pass_ed is None:
            raise QaError(f"{serial}: Export Backup File password EditText not found")
        tap_node(runner, serial, pass_ed)
        time.sleep(0.2)
        input_text_chunked(runner, serial, "short")
        hide_keyboard_if_shown(runner, serial)
        _, b_nodes = wait_for_node(
            runner, serial, step_timeout, "min 8 char password validation", text="Use at least 8 characters."
        )
        exp_btn = find_node(b_nodes, text="Export")
        if exp_btn is None or is_button_enabled(b_nodes, exp_btn):
            raise QaError(f"{serial}: Export button should be disabled for <8-char passphrase")
        cancel_exp, _ = wait_for_node(runner, serial, step_timeout, "Cancel Export Backup dialog", text="Cancel")
        tap_node(runner, serial, cancel_exp)
        wait_until_absent(runner, serial, step_timeout, "Export Backup dialog closed", text="Password (min 8 characters)")
        details["backup_export_dialog"] = "ok"

        # 2. Verify Appearance options (System / Light / Dark).
        seen_appearance = False
        for _ in range(5):
            s_nodes = dump_ui(runner, serial, retries=2)
            if find_node(s_nodes, text="Appearance") is not None:
                if (
                    find_node(s_nodes, text="System") is not None
                    and find_node(s_nodes, text="Light") is not None
                    and find_node(s_nodes, text="Dark") is not None
                ):
                    seen_appearance = True
                    break
            scroll_down_screen(runner, serial, 1650, 1050)
        if not seen_appearance:
            raise QaError(f"{serial}: Settings 'Appearance' options (System/Light/Dark) missing")
        details["appearance"] = "System/Light/Dark"

        # 3. Verify Emoji Reactions card: Sex -> "Prefer Not To Say" and Emoji skin tone selection.
        emoji_hdr: Optional[UiNode] = None
        for _ in range(5):
            s_nodes = dump_ui(runner, serial, retries=2)
            emoji_hdr = find_node(s_nodes, text="Emoji Reactions")
            if emoji_hdr is not None and find_node(s_nodes, text="Emoji skin tone") is not None:
                break
            scroll_down_screen(runner, serial, 1650, 1050)
        if emoji_hdr is None:
            raise QaError(f"{serial}: Settings 'Emoji Reactions' card not found")
        s_nodes = dump_ui(runner, serial, retries=2)
        sex_btn = (
            find_node(s_nodes, desc="Select sex")
            or find_node(s_nodes, text="Prefer Not To Say")
            or find_node(s_nodes, text="Male")
            or find_node(s_nodes, text="Female")
        )
        if sex_btn is None:
            raise QaError(f"{serial}: Sex selector missing inside Emoji Reactions card")
        tap_node(runner, serial, sex_btn)
        pnts_opt, _ = wait_for_node(
            runner, serial, step_timeout, "'Prefer Not To Say' option in Sex menu", text="Prefer Not To Say"
        )
        tap_node(runner, serial, pnts_opt)
        time.sleep(0.3)
        wait_for_node(
            runner, serial, step_timeout, "'Prefer Not To Say' active on Sex dropdown", text="Prefer Not To Say"
        )
        tone4: Optional[UiNode] = None
        for _ in range(3):
            s_nodes = dump_ui(runner, serial, retries=2)
            tone4 = find_node(s_nodes, desc="Emoji skin tone 4")
            if tone4 is not None and tone4.cy <= 2160:
                break
            scroll_down_screen(runner, serial, 1650, 1150)
        if tone4 is None:
            raise QaError(f"{serial}: 'Emoji skin tone 4' option missing in Emoji Reactions card")
        tap_node(runner, serial, tone4)
        time.sleep(0.25)
        details["emoji_reactions"] = "Sex=Prefer Not To Say, tone=4"

    # 4. Verify Home Relay persisted + App Updates Version card at bottom of Settings.
    found_relay = False
    found_version = not bool(verify_settings_cards and expected_version_name)
    for _ in range(14):
        nodes = dump_ui(runner, serial, retries=2)
        if not found_relay:
            expand_btn = find_node(nodes, desc="Expand advanced connection")
            if expand_btn is not None:
                if expand_btn.cy > 2180:
                    scroll_down_screen(runner, serial, 1750, 1080)
                    nodes = dump_ui(runner, serial, retries=2)
                    expand_btn = find_node(nodes, desc="Expand advanced connection") or expand_btn
                tap_node(runner, serial, expand_btn)
                time.sleep(0.35)
                nodes = dump_ui(runner, serial, retries=2)
        if not found_relay and find_node(nodes, text="Home Relay") is not None and find_node(nodes, text="Clear") is not None:
            ed = find_edit_below_label(nodes, "Home Relay")
            if ed is not None and relay_spec in ed.text:
                found_relay = True
        if not found_version and expected_version_name:
            if find_node(nodes, text=f"Version {expected_version_name}") is not None:
                found_version = True
                details["app_version"] = f"Version {expected_version_name}"
        if found_relay and found_version:
            break
        scroll_down_screen(runner, serial)
    press_back(runner, serial)
    wait_for_node(runner, serial, step_timeout, "Settings icon after verifying relay", desc="Settings")
    if not found_relay:
        raise QaError(f"{serial}: Home Relay {relay_spec} did not persist across cold force-stop")
    if not found_version:
        raise QaError(f"{serial}: Settings App Updates card missing 'Version {expected_version_name}'")
    return details


def extract_recovery_code_via_settings(runner: Runner, serial: str, step_timeout: float) -> str:
    open_settings_sheet(runner, serial, step_timeout)
    row, _ = wait_for_node(runner, serial, step_timeout, "Recovery Key row in Settings", text="Recovery Key")
    tap_node(runner, serial, row)
    _, nodes = wait_for_node(runner, serial, step_timeout, "Copy Recovery Key button", text="Copy Recovery Key")
    code = extract_recovery_code_from_nodes(nodes)
    done_btn: Optional[UiNode] = None
    for _ in range(4):
        cur = dump_ui(runner, serial, retries=2)
        if not code:
            code = extract_recovery_code_from_nodes(cur)
        done_btn = find_node(cur, text="Done")
        if done_btn is not None:
            break
        scroll_down_screen(runner, serial, 1650, 1050)
    if done_btn is None:
        raise QaError(f"{serial}: 'Done' button not found inside Recovery Key dialog")
    tap_node(runner, serial, done_btn)
    wait_until_absent(runner, serial, step_timeout, "Recovery Key dialog dismissed", text="Copy Recovery Key")
    press_back(runner, serial)
    wait_for_node(runner, serial, step_timeout, "Settings icon", desc="Settings")
    if not code:
        raise QaError(f"{serial}: could not read MYC-* recovery key from Recovery Key dialog")
    return code


def tap_copy_my_invite_link_button(runner: Runner, serial: str, step_timeout: float) -> None:
    """Query fresh 'Copy My Invite Link' bounds inside CLIPBOARD_LOCK and recover if system Share Sheet intercepted."""
    time.sleep(0.15)
    deadline = time.monotonic() + step_timeout
    last_visible: list[str] = []
    for attempt in range(3):
        rem = max(3.0, deadline - time.monotonic())
        copy_btn, _ = wait_for_node(
            runner,
            serial,
            rem,
            "Copy My Invite Link button",
            text_contains="Copy My Invite Link",
        )
        tap_node(runner, serial, copy_btn)
        poll_dl = min(deadline, time.monotonic() + max(4.0, step_timeout / 2.0))
        while time.monotonic() < poll_dl:
            nodes = dump_ui(runner, serial, retries=2)
            last_visible = [
                n.text or n.content_desc or n.resource_id
                for n in nodes
                if (n.text or n.content_desc or n.resource_id)
            ]
            if find_node(nodes, text="Invite Link Copied") is not None:
                return
            if any(
                n.resource_id.startswith("com.android.intentresolver")
                or n.resource_id.startswith("android:id/chooser")
                or n.text == "Sharing text"
                for n in nodes
            ):
                press_back(runner, serial)
                time.sleep(0.45)
                break
            time.sleep(0.3)
        if time.monotonic() >= deadline:
            break
    raise QaError(f"{serial}: timed out waiting for Invite Link Copied feedback; visible={last_visible[:30]}")


def extract_invite_link_via_paste_field(runner: Runner, serial: str, step_timeout: float) -> str:
    if find_node(dump_ui(runner, serial, retries=2), desc="Add friend with QR") is None:
        select_tab(runner, serial, "Home", step_timeout)
    qr_btn, _ = wait_for_node(runner, serial, step_timeout, "Add friend with QR button", desc="Add friend with QR")
    tap_node(runner, serial, qr_btn)
    wait_for_node(runner, serial, step_timeout, "Add a Friend dialog", text="Add a Friend")

    link_tab, _ = wait_for_node(runner, serial, step_timeout, "Link tab", text="Link")
    tap_node(runner, serial, link_tab)
    wait_for_node(
        runner,
        serial,
        step_timeout,
        "Copy My Invite Link button",
        text_contains="Copy My Invite Link",
    )
    with CLIPBOARD_LOCK:
        tap_copy_my_invite_link_button(runner, serial, step_timeout)

        edit_node, _ = wait_for_node(runner, serial, step_timeout, "Invite link EditText", clazz="android.widget.EditText")
        tap_node(runner, serial, edit_node)
        time.sleep(0.25)
        clear_focused_text(runner, serial)
        runner.adb_shell(serial, "input keyevent 279", timeout=10.0)  # KEYCODE_PASTE
        time.sleep(0.45)
        hide_keyboard_if_shown(runner, serial)

        deadline = time.monotonic() + 10.0
        uri = ""
        while time.monotonic() < deadline:
            ed = find_node(dump_ui(runner, serial), clazz="android.widget.EditText")
            if ed is not None:
                cand = ed.text.strip()
                if cand.startswith("myc://pair/") and not cand.endswith("...") and len(cand) > 30:
                    uri = cand
                    break
            time.sleep(0.4)
    if not uri.startswith("myc://pair/") or uri.endswith("..."):
        raise QaError(f"{serial}: failed to extract myc://pair/ invite URI (got {uri!r})")

    close_btn = find_node(dump_ui(runner, serial), desc="Close")
    if close_btn is not None:
        tap_node(runner, serial, close_btn)
        time.sleep(0.4)
    else:
        press_back(runner, serial)
    return uri


def redeem_invite_link(
    runner: Runner,
    serial: str,
    invite_uri: str,
    step_timeout: float,
    *,
    use_view_intent: bool = False,
) -> None:
    t0 = time.monotonic()
    err_banner_re = re.compile(
        r"could not connect|couldn't|invalid|expired|revoked|not a mycelium|already|failed",
        re.I,
    )
    static_link_labels = {
        "Add a Friend",
        "Pair",
        "AirShare",
        "QR",
        "Sound",
        "Link",
        "Connect from Anywhere",
        "Copy My Invite Link",
        "Invite Link Copied",
        "Rotate Code",
        "Connect",
        "Paste",
        "Paste invite link...",
        "Connecting with your friend...",
        "Done",
        "Say hello",
    }

    def _pair_dialog_open(ui_nodes: list[UiNode]) -> bool:
        return find_node(ui_nodes, text="Add a Friend") is not None and (
            find_node(ui_nodes, text="Pair") is not None
            or find_node(ui_nodes, text="AirShare") is not None
            or find_node(ui_nodes, text="Connect from Anywhere") is not None
            or find_node(ui_nodes, desc="Close") is not None
        )

    def _celebration_open(ui_nodes: list[UiNode]) -> bool:
        return (
            find_node(ui_nodes, text="Say hello") is not None
            or find_node(ui_nodes, text_contains="connected!") is not None
            or (
                find_node(ui_nodes, text="Done") is not None
                and find_node(ui_nodes, text_contains="\u2713") is not None
            )
        )

    def _dismiss_pair_or_celebration(ui_nodes: list[UiNode]) -> None:
        if not (_pair_dialog_open(ui_nodes) or _celebration_open(ui_nodes)):
            return
        dismiss_btn = find_node(ui_nodes, text="Done") or find_node(ui_nodes, desc="Close")
        if dismiss_btn is not None:
            tap_node(runner, serial, dismiss_btn)
        else:
            press_back(runner, serial)
        close_dl = time.monotonic() + step_timeout
        while time.monotonic() < close_dl:
            cur = dump_ui(runner, serial, retries=2)
            if not (_pair_dialog_open(cur) or _celebration_open(cur)):
                return
            nxt_btn = find_node(cur, text="Done") or find_node(cur, desc="Close")
            if nxt_btn is not None:
                tap_node(runner, serial, nxt_btn)
            time.sleep(0.25)
        raise QaError(f"{serial}: pairing / celebration dialog failed to close after redeem")

    if use_view_intent:
        dispatch_view_uri_intent(runner, serial, invite_uri)
        t_fill = time.monotonic()
        t_connect = t_fill
        time.sleep(0.25)
        deadline = time.monotonic() + min(step_timeout, 15.0)
        while time.monotonic() < deadline:
            nodes = dump_ui(runner, serial, retries=2)
            if _celebration_open(nodes) or find_node(nodes, text_contains="\u2713") is not None:
                break
            if find_node(nodes, text_contains="Friend request sent") is not None:
                break
            if find_node(nodes, text="Connecting with your friend...") is None:
                for n in nodes:
                    if n.clazz == "android.widget.EditText":
                        continue
                    clean = (n.text or "").strip()
                    if not clean or clean in static_link_labels or clean.startswith("myc://"):
                        continue
                    if err_banner_re.search(clean):
                        raise QaError(f"{serial}: ACTION_VIEW redeem_invite_link failed with error banner: {clean!r}")
                if not _pair_dialog_open(nodes) and (time.monotonic() - t_connect) >= 3.0:
                    break
            time.sleep(0.22)
        t_wait = time.monotonic()
        _dismiss_pair_or_celebration(dump_ui(runner, serial, retries=2))
        print(
            f"[TIMING] {serial} ACTION_VIEW redeem uri_len={len(invite_uri)}: intent={t_fill - t0:.2f}s "
            f"wait={t_wait - t_connect:.2f}s close={time.monotonic() - t_wait:.2f}s",
            flush=True,
        )
        return

    if find_node(dump_ui(runner, serial, retries=2), desc="Add friend with QR") is None:
        select_tab(runner, serial, "Home", step_timeout)
    qr_btn, _ = wait_for_node(runner, serial, step_timeout, "Add friend with QR button", desc="Add friend with QR")
    tap_node(runner, serial, qr_btn)
    wait_for_node(runner, serial, step_timeout, "Add a Friend dialog", text="Add a Friend")

    link_tab, _ = wait_for_node(runner, serial, step_timeout, "Link tab", text="Link")
    tap_node(runner, serial, link_tab)
    edit_node, link_nodes = wait_for_node(
        runner, serial, step_timeout, "Invite link EditText", clazz="android.widget.EditText"
    )
    t_fill = time.monotonic()
    pasted_ok = False
    with CLIPBOARD_LOCK:
        runner.adb_shell(serial, f"cmd clipboard set-text {shlex.quote(invite_uri)}", timeout=10.0, check=False)
        paste_btn = find_node(link_nodes, text="Paste")
        if paste_btn is not None:
            tap_node(runner, serial, paste_btn)
            time.sleep(0.25)
        ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")
        if ed is not None and ed.text.strip() == invite_uri:
            pasted_ok = True
        else:
            tap_node(runner, serial, edit_node)
            time.sleep(0.18)
            clear_focused_text(runner, serial)
            runner.adb_shell(serial, "input keyevent 279", timeout=10.0)
            time.sleep(0.3)
            hide_keyboard_if_shown(runner, serial)
            ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")
            if ed is not None and ed.text.strip() == invite_uri:
                pasted_ok = True

    if not pasted_ok:
        cur_ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText") or edit_node
        tap_node(runner, serial, cur_ed)
        time.sleep(0.2)
        clear_focused_text(runner, serial)
        input_text_chunked(runner, serial, invite_uri, chunk_size=64)
        time.sleep(0.2)
        hide_keyboard_if_shown(runner, serial)

    ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")
    if ed is None or ed.text.strip() != invite_uri:
        got = ed.text.strip() if ed else ""
        raise QaError(f"{serial}: invite URI mismatch (got len={len(got)}, expected len={len(invite_uri)})")

    connect_btn, _ = wait_for_node(runner, serial, step_timeout, "Connect button", text="Connect")
    tap_node(runner, serial, connect_btn)
    t_connect = time.monotonic()

    deadline = time.monotonic() + step_timeout
    redeemed_ok = False
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        if not _pair_dialog_open(nodes) or _celebration_open(nodes) or find_node(nodes, text_contains="\u2713") is not None:
            redeemed_ok = True
            break
        if find_node(nodes, text="Connecting with your friend...") is None:
            for n in nodes:
                if n.clazz == "android.widget.EditText":
                    continue
                clean = (n.text or "").strip()
                if not clean or clean in static_link_labels or clean.startswith("myc://"):
                    continue
                if err_banner_re.search(clean):
                    raise QaError(f"{serial}: redeem_invite_link failed with error banner: {clean!r}")
        time.sleep(0.35)
    t_wait = time.monotonic()
    if not redeemed_ok:
        sample = ", ".join(repr(n.label) for n in dump_ui(runner, serial, retries=2)[:28] if n.label)
        raise QaError(f"{serial}: redeem_invite_link timed out without closing Add a Friend dialog; visible=[{sample}]")
    _dismiss_pair_or_celebration(dump_ui(runner, serial, retries=2))
    print(
        f"[TIMING] {serial} redeem uri_len={len(invite_uri)} (paste={pasted_ok}): open={t_fill - t0:.1f}s "
        f"fill={t_connect - t_fill:.1f}s connect_wait={t_wait - t_connect:.1f}s close={time.monotonic() - t_wait:.1f}s",
        flush=True,
    )


def ensure_friends_subtab(
    runner: Runner,
    serial: str,
    subtab: str,
    step_timeout: float,
) -> list[UiNode]:
    """Navigate to Friends tab and ensure either the 'friends' or 'groups' segmented sub-tab is active."""
    select_tab(runner, serial, "Friends", step_timeout)
    if subtab == "groups":
        nodes = dump_ui(runner, serial, retries=2)
        if find_node(nodes, text="New Group") is not None:
            return nodes
        grp_pill, _ = wait_for_node(
            runner,
            serial,
            step_timeout,
            "Groups sub-tab pill",
            predicate=lambda n: (n.text == "Groups" or n.text.startswith("Groups (")) and n.bounds[1] < 900,
        )
        tap_node(runner, serial, grp_pill)
        _, nodes = wait_for_node(runner, serial, step_timeout, "New Group button", text="New Group")
        return nodes
    nodes = dump_ui(runner, serial, retries=2)
    if find_node(nodes, text="New Group") is not None:
        fr_pill, _ = wait_for_node(
            runner,
            serial,
            step_timeout,
            "Friends sub-tab pill",
            predicate=lambda n: n.text == "Friends" and n.bounds[1] < 900,
        )
        tap_node(runner, serial, fr_pill)
        nodes = wait_until_absent(runner, serial, step_timeout, "Groups sub-tab exited", text="New Group")
    return nodes


def find_switch_near(nodes: list[UiNode], anchor: UiNode, max_dy: int = 220) -> UiNode:
    """Find the Switch/checkable toggle closest vertically to an anchor label."""
    switches = [
        n
        for n in nodes
        if (n.clazz == "android.widget.Switch" or n.checkable)
        and abs(n.cy - anchor.cy) <= max_dy
    ]
    if not switches:
        switches = find_all_nodes(nodes, clazz="android.widget.Switch") or find_all_nodes(
            nodes, predicate=lambda n: n.checkable
        )
    if not switches:
        raise QaError(f"no Switch/checkable node found near {anchor.label!r}")
    return find_nearest_node(anchor, switches)


def set_local_board_opt_in(
    runner: Runner,
    serial: str,
    enabled: bool,
    step_timeout: float,
    *,
    verify_default_pseudo_on: bool = False,
) -> None:
    """Open Settings, toggle 'Show Local board' to `enabled`, and close Settings."""
    open_settings_sheet(runner, serial, step_timeout)
    local_lbl: Optional[UiNode] = None
    for _ in range(8):
        s_nodes = dump_ui(runner, serial)
        cand = find_node(s_nodes, text="Show Local board")
        if cand is not None and cand.bounds[3] <= 2150:
            local_lbl = cand
            break
        scroll_down_screen(runner, serial, 1750, 900)
    if local_lbl is None:
        raise QaError(f"{serial}: 'Show Local board' toggle not found in Settings")
    s_nodes = dump_ui(runner, serial)
    local_lbl = find_node(s_nodes, text="Show Local board") or local_lbl
    local_sw = find_switch_near(s_nodes, local_lbl)
    if local_sw.checked != enabled:
        tap_node(runner, serial, local_sw)
        deadline = time.monotonic() + step_timeout
        while time.monotonic() < deadline:
            time.sleep(0.4)
            s_nodes = dump_ui(runner, serial, retries=2)
            lbl_now = find_node(s_nodes, text="Show Local board")
            if lbl_now is not None:
                sw_now = find_switch_near(s_nodes, lbl_now)
                if sw_now.checked == enabled:
                    break
        else:
            raise QaError(f"{serial}: 'Show Local board' switch did not transition to checked={enabled}")
    if enabled and verify_default_pseudo_on:
        pseudo_lbl: Optional[UiNode] = None
        for _ in range(3):
            s_nodes = dump_ui(runner, serial)
            pseudo_lbl = find_node(s_nodes, text="Post pseudonymously by default")
            if pseudo_lbl is not None and pseudo_lbl.bounds[3] <= 2150:
                break
            scroll_down_screen(runner, serial, 1700, 1100)
        if pseudo_lbl is None:
            raise QaError(f"{serial}: 'Post pseudonymously by default' row not visible after opting in")
        s_nodes = dump_ui(runner, serial)
        pseudo_sw = find_switch_near(s_nodes, pseudo_lbl)
        if not pseudo_sw.checked:
            raise QaError(f"{serial}: expected 'Post pseudonymously by default' to be ON by default")
    press_back(runner, serial)
    wait_for_node(runner, serial, step_timeout, "Settings icon after closing Settings", desc="Settings")


def close_dialog_if_open(runner: Runner, serial: str, step_timeout: float) -> None:
    for _ in range(3):
        nodes = dump_ui(runner, serial, retries=2)
        if find_node(nodes, desc="Settings") is not None:
            return
        close_btn = find_node(nodes, desc="Close")
        if close_btn is not None:
            tap_node(runner, serial, close_btn)
        else:
            press_back(runner, serial)
        time.sleep(0.6)
        if find_node(dump_ui(runner, serial, retries=2), desc="Settings") is not None:
            return
    press_back(runner, serial)
    wait_for_node(runner, serial, step_timeout, "top bar Settings icon after closing dialog", desc="Settings")


def open_airshare_tab(runner: Runner, serial: str, step_timeout: float) -> list[UiNode]:
    """Open Top-Bar QR dialog and switch to the AirShare tab."""
    nodes = dump_ui(runner, serial, retries=2)
    if find_node(nodes, text="Receive Nearby") is not None:
        return nodes
    if find_node(nodes, desc="Add friend with QR") is None:
        select_tab(runner, serial, "Home", step_timeout)
    qr_btn, _ = wait_for_node(runner, serial, step_timeout, "Add friend with QR button", desc="Add friend with QR")
    tap_node(runner, serial, qr_btn)
    as_tab, _ = wait_for_node(runner, serial, step_timeout, "AirShare tab", text="AirShare")
    tap_node(runner, serial, as_tab)
    _, as_nodes = wait_for_node(runner, serial, step_timeout, "Receive Nearby label", text="Receive Nearby")
    return as_nodes


def force_app_foreground_refresh(runner: Runner, serial: str) -> None:
    """Cycle the activity through stop/start so onStart refreshes UI state from native."""
    runner.adb_shell(serial, "input keyevent 3", timeout=10.0, check=False)
    time.sleep(0.6)
    runner.adb_shell(serial, f"am start -n {MAIN_ACTIVITY}", timeout=15.0, check=False)
    time.sleep(1.2)


def wait_for_friend_visible(
    runner: Runner,
    serial: str,
    friend_name: str,
    timeout: float,
    step_timeout: float = 45.0,
) -> UiNode:
    ensure_friends_subtab(runner, serial, "friends", step_timeout)
    deadline = time.monotonic() + timeout
    refreshed = False
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        try:
            nodes = dump_ui(runner, serial, retries=2)
            last_nodes = nodes
            hit = find_node(nodes, desc=f"Message {friend_name}")
            if hit is not None:
                return hit
        except QaError:
            pass
        if not refreshed and deadline - time.monotonic() < timeout - 10.0:
            refreshed = True
            force_app_foreground_refresh(runner, serial)
            ensure_friends_subtab(runner, serial, "friends", step_timeout)
            continue
        time.sleep(0.6)
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(
        f"{serial}: timed out waiting for accepted friend {friend_name} on Friends tab; visible=[{sample}]"
    )


def wait_for_friend_request_visible(
    runner: Runner,
    serial: str,
    friend_name: str,
    timeout: float,
    step_timeout: float = 45.0,
) -> UiNode:
    """Wait for a pending friend-request card (inbound or outbound) for `friend_name`."""
    ensure_friends_subtab(runner, serial, "friends", step_timeout)
    node, _ = wait_for_node(
        runner,
        serial,
        timeout,
        f"friend request card for {friend_name} on Friends tab",
        text=friend_name,
    )
    return node


def accept_inbound_friend_request(
    runner: Runner,
    serial: str,
    friend_name: str,
    timeout: float,
    step_timeout: float = 45.0,
) -> None:
    """Accept an inbound bilateral friend invite for `friend_name` (scoped away from group inductions)."""
    ensure_friends_subtab(runner, serial, "friends", step_timeout)
    deadline = time.monotonic() + timeout
    tapped = False
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        if find_node(nodes, desc=f"Message {friend_name}") is not None:
            return
        # Ensure we are strictly on the Friends sub-tab, never matching a Group Invites card.
        if (
            find_node(nodes, text="Group Invites") is not None
            or find_node(nodes, text="Pending Group Invitations") is not None
            or find_node(nodes, text="Pending Group Inductions") is not None
            or find_node(nodes, text="New Group") is not None
        ):
            ensure_friends_subtab(runner, serial, "friends", step_timeout)
            continue
        name_nodes = [n for n in find_all_nodes(nodes, text=friend_name) if n.bounds[1] >= 260]
        accept_nodes = find_all_nodes(nodes, text="Accept")
        wants_nodes = find_all_nodes(nodes, text="Wants to connect")
        if name_nodes and accept_nodes:
            # Anchor Accept strictly below the friend's display-name card (and below "Wants to connect" if present).
            candidates: list[tuple[int, int, UiNode]] = []
            for n in name_nodes:
                for a in accept_nodes:
                    dy = a.cy - n.cy
                    if 0 <= dy <= 400:
                        has_wants = any(n.bounds[1] - 20 <= w.cy <= a.bounds[1] + 20 for w in wants_nodes)
                        candidates.append((0 if has_wants else 1, dy, a))
            if candidates:
                candidates.sort(key=lambda item: (item[0], item[1]))
                tap_node(runner, serial, candidates[0][2])
                tapped = True
                break
        time.sleep(0.5)
    if not tapped:
        raise QaError(f"{serial}: no Accept button found for inbound friend request from {friend_name}")
    wait_for_friend_visible(runner, serial, friend_name, timeout, step_timeout)


def accept_pending_group_induction(
    runner: Runner,
    serial: str,
    grp_title: str,
    timeout: float,
    step_timeout: float = 45.0,
) -> None:
    """Accept a pending group induction anchored specifically to `grp_title`."""
    ensure_friends_subtab(runner, serial, "groups", step_timeout)
    deadline = time.monotonic() + timeout
    tapped = False
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        last_nodes = nodes
        title_nodes = [n for n in find_all_nodes(nodes, text=grp_title) if n.bounds[1] >= 260]
        accept_nodes = find_all_nodes(nodes, text="Accept")
        if title_nodes and accept_nodes:
            candidates = [
                (a.cy - t.cy, a)
                for t in title_nodes
                for a in accept_nodes
                if 0 <= (a.cy - t.cy) <= 440
            ]
            if candidates:
                candidates.sort(key=lambda item: item[0])
                tap_node(runner, serial, candidates[0][1])
                tapped = True
                break
        time.sleep(0.5)
    if not tapped:
        sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
        raise QaError(
            f"{serial}: timed out waiting for anchored group induction Accept for {grp_title!r}; visible=[{sample}]"
        )
    wait_for_node(runner, serial, timeout, f"group {grp_title!r} active after accepting induction", text=grp_title)


def wait_for_chat_composer(runner: Runner, serial: str, timeout: float) -> None:
    wait_for_node(
        runner,
        serial,
        timeout,
        "message composer",
        predicate=lambda n: (
            n.content_desc == "Attach photo, video, or file"
            or n.text == "Attach photo, video, or file"
            or n.text == "Write a message..."
        ),
    )


def open_new_dm(runner: Runner, serial: str, friend_name: str, step_timeout: float) -> None:
    select_tab(runner, serial, "Messages", step_timeout)
    new_btn, _ = wait_for_node(runner, serial, step_timeout, "New Message button", text="New Message")
    tap_node(runner, serial, new_btn)
    friend_row, _ = wait_for_node(
        runner,
        serial,
        step_timeout,
        f"friend row {friend_name} in New Message sheet",
        text=friend_name,
    )
    tap_node(runner, serial, friend_row)
    time.sleep(0.25)
    start_btn, _ = wait_for_node(runner, serial, step_timeout, "Start chat button", text="Start")
    tap_node(runner, serial, start_btn)
    wait_until_absent(runner, serial, step_timeout, "New Message sheet closed", text="Start")
    wait_for_chat_composer(runner, serial, step_timeout)


def open_conversation_row(
    runner: Runner,
    serial: str,
    title: str,
    timeout: float,
    *,
    channel_filter: Optional[str] = "All",
) -> None:
    select_tab(runner, serial, "Messages", timeout)
    if channel_filter is not None:
        chip = find_node(dump_ui(runner, serial, retries=2), text=channel_filter, predicate=lambda n: n.bounds[1] < 700)
        if chip is not None:
            tap_node(runner, serial, chip)
            time.sleep(0.3)
    row, _ = wait_for_node(
        runner,
        serial,
        timeout,
        f"conversation row {title}",
        predicate=lambda n: n.text == title and n.bounds[1] >= 285,
    )
    tap_node(runner, serial, row)
    wait_for_chat_composer(runner, serial, timeout)


def send_chat_message(runner: Runner, serial: str, body: str, step_timeout: float) -> None:
    composer, _ = wait_for_node(runner, serial, step_timeout, "message EditText", clazz="android.widget.EditText")
    filled = False
    for attempt in range(3):
        tap_node(runner, serial, composer)
        time.sleep(0.25)
        if attempt > 0:
            clear_focused_text(runner, serial)
            time.sleep(0.15)
        input_text_chunked(runner, serial, body)
        time.sleep(0.25)
        cur_ed = find_node(dump_ui(runner, serial, retries=2), clazz="android.widget.EditText")
        if cur_ed is not None and body in cur_ed.text:
            filled = True
            break
        if cur_ed is not None:
            composer = cur_ed
    if not filled:
        dbg_nodes = dump_ui(runner, serial, retries=2)
        eds = [(n.text, n.bounds, n.focused) for n in dbg_nodes if n.clazz == "android.widget.EditText"]
        raise QaError(f"{serial}: chat composer EditText did not retain {body!r}; edits={eds!r}")
    send_btn, _ = wait_for_node(runner, serial, step_timeout, "Send button", desc="Send")
    tap_node(runner, serial, send_btn)
    time.sleep(0.2)
    hide_keyboard_if_shown(runner, serial)
    wait_for_node(
        runner,
        serial,
        step_timeout,
        f"sent message {body!r}",
        predicate=lambda n: n.text == body and n.clazz != "android.widget.EditText",
    )


def wait_for_receipt(
    runner: Runner,
    serial: str,
    accepted: tuple[str, ...],
    timeout: float,
    *,
    ensure_in_thread: Optional[Callable[[], None]] = None,
) -> str:
    deadline = time.monotonic() + timeout
    last_nodes: list[UiNode] = []
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial)
        last_nodes = nodes
        for status in accepted:
            if find_node(nodes, desc=status) is not None:
                return status
        if (
            ensure_in_thread is not None
            and find_node(nodes, desc="Attach photo, video, or file") is None
            and find_node(nodes, text="Write a message...") is None
        ):
            ensure_in_thread()
            continue
        time.sleep(0.65)
    descs = [n.content_desc for n in last_nodes if n.content_desc]
    sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
    raise QaError(f"{serial}: timed out waiting for receipt in {accepted}; descs={descs}; visible=[{sample}]")


def find_nearest_node(target: UiNode, candidates: list[UiNode]) -> UiNode:
    if not candidates:
        raise QaError(f"no candidate nodes near {target.label!r}")
    return min(candidates, key=lambda n: abs(n.cy - target.cy))


def find_row_option(
    nodes: list[UiNode],
    row_label: str,
    option_desc: str,
    max_dy: int = 120,
) -> Optional[tuple[UiNode, UiNode]]:
    """Pair a row text label with its vertically aligned row option button."""
    labels = find_all_nodes(nodes, text=row_label)
    options = find_all_nodes(nodes, desc=option_desc)
    best: Optional[tuple[int, UiNode, UiNode]] = None
    for lbl in labels:
        for opt in options:
            dy = abs(opt.cy - lbl.cy)
            if dy <= max_dy and (best is None or dy < best[0]):
                best = (dy, lbl, opt)
    return (best[1], best[2]) if best is not None else None


def capture_screen(runner: Runner, serial: str, out_path: Path) -> None:
    proc = subprocess.run(
        [runner.adb_bin, "-s", serial, "exec-out", "screencap", "-p"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=runner.base_env(),
        timeout=20.0,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.startswith(b"\x89PNG"):
        raise QaError(f"{serial}: screencap failed (rc={proc.returncode})")
    out_path.write_bytes(proc.stdout)


def _discover_host_ttf() -> Optional[Path]:
    for cand in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    ):
        p = Path(cand)
        if p.is_file():
            return p
    fonts_root = Path("/usr/share/fonts")
    if fonts_root.is_dir():
        for p in sorted(fonts_root.rglob("*.ttf")):
            if p.is_file():
                return p
    return None


def compose_collage(
    panels: list[tuple[Path, str]],
    out_path: Path,
    font_path: Optional[Path] = None,
) -> str:
    usable = [(p, t) for p, t in panels if p.is_file()]
    if not usable:
        return "none (no panels captured)"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    magick_bin = shutil.which("magick") or shutil.which("convert")
    if not magick_bin:
        shutil.copy2(usable[0][0], out_path)
        return "single-panel (magick unavailable)"
    resolved_font = font_path if (font_path is not None and font_path.is_file()) else _discover_host_ttf()
    with tempfile.TemporaryDirectory(prefix="myc_collage_") as td:
        labeled: list[str] = []
        for idx, (src, title) in enumerate(usable):
            dst = Path(td) / f"panel_{idx}.png"
            annotated = False
            if resolved_font is not None:
                ann_proc = subprocess.run(
                    [
                        magick_bin,
                        str(src),
                        "-resize",
                        "540x",
                        "-background",
                        "#11161d",
                        "-fill",
                        "#f3f6fa",
                        "-font",
                        str(resolved_font),
                        "-gravity",
                        "north",
                        "-pointsize",
                        "18",
                        "-splice",
                        "0x44",
                        "-annotate",
                        "+0+11",
                        title,
                        str(dst),
                    ],
                    check=False,
                    timeout=30.0,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                annotated = ann_proc.returncode == 0 and dst.is_file()
            if not annotated:
                subprocess.run(
                    [
                        magick_bin,
                        str(src),
                        "-resize",
                        "540x",
                        str(dst),
                    ],
                    check=True,
                    timeout=30.0,
                )
            labeled.append(str(dst))
        if len(labeled) == 4:
            row1 = Path(td) / "row1.png"
            row2 = Path(td) / "row2.png"
            subprocess.run([magick_bin, labeled[0], labeled[1], "+append", str(row1)], check=True, timeout=30.0)
            subprocess.run([magick_bin, labeled[2], labeled[3], "+append", str(row2)], check=True, timeout=30.0)
            subprocess.run([magick_bin, str(row1), str(row2), "-append", str(out_path)], check=True, timeout=30.0)
        else:
            subprocess.run([magick_bin, *labeled, "+append", str(out_path)], check=True, timeout=30.0)
    return f"{len(labeled)}-panel collage (magick)"


_PROM_AUTH_DROP_RE = re.compile(
    r'^mycelium_relay_auth_drops_total\{reason="([^"]+)"\}\s+(\d+)\s*$',
    re.MULTILINE,
)
_PROM_SCALAR_RE = re.compile(
    r"^(mycelium_relay_[a-z0-9_]+(?:\{[^}]+\})?)\s+(\d+)\s*$",
    re.MULTILINE,
)


def analyze_relay_log(relay_log_path: Path, metrics_url: Optional[str] = None) -> dict[str, int]:
    text = relay_log_path.read_text("utf-8", errors="replace") if relay_log_path.is_file() else ""
    counts: dict[str, int] = {}
    for reason in RELAY_DROP_REASONS:
        counts[f"reason={reason}"] = len(re.findall(rf"reason={re.escape(reason)}\b", text))
    counts["dropped_packet"] = text.count("dropped packet")
    counts["panic"] = len(re.findall(r"panicked at", text, re.IGNORECASE))
    if metrics_url:
        try:
            with urllib.request.urlopen(metrics_url, timeout=3.0) as resp:
                prom_body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200 or "mycelium_relay_auth_drops_total" not in prom_body:
                counts["metrics_scrape_failed"] = 1
            else:
                counts["metrics_scrape_failed"] = 0
                for reason, raw_val in _PROM_AUTH_DROP_RE.findall(prom_body):
                    key = f"reason={reason}"
                    if key in counts:
                        counts[key] = max(counts[key], int(raw_val))
                counts["dropped_packet"] = sum(counts[f"reason={r}"] for r in RELAY_DROP_REASONS)
                scalars = {m: int(v) for m, v in _PROM_SCALAR_RE.findall(prom_body)}
                if "mycelium_relay_udp_authenticated_packets_total" in scalars:
                    counts["authed_rx"] = scalars["mycelium_relay_udp_authenticated_packets_total"]
                if 'mycelium_relay_social_packets_total{outcome="forwarded"}' in scalars:
                    counts["forwarded"] = scalars['mycelium_relay_social_packets_total{outcome="forwarded"}']
        except (urllib.error.URLError, OSError, ValueError):
            counts["metrics_scrape_failed"] = 1
    return counts


def analyze_logcat(runner: Runner, serial: str) -> tuple[dict[str, int], list[str], int]:
    pid_out = runner.adb_shell(serial, f"pidof {APP_ID}", timeout=10.0, check=False).strip()
    pids = set(pid_out.split())
    proc = runner.adb(serial, "logcat", "-d", "-v", "threadtime", timeout=30.0, check=False)
    counts = {name: 0 for name, _ in FATAL_LOG_PATTERNS}
    counts["ANY_DEAD_OBJ"] = 0
    hits: list[str] = []
    warn_err_count = 0
    for line in (proc.stdout or "").splitlines():
        belongs = APP_ID in line or "mycelium" in line.lower() or "bleproximity" in line.lower()
        if not belongs and pids:
            parts = line.split()
            if len(parts) >= 3 and parts[2] in pids:
                belongs = True
        if not belongs:
            continue
        matched_fatal = False
        for name, pat in FATAL_LOG_PATTERNS:
            if pat.search(line):
                counts[name] += 1
                hits.append(f"[{name}] {line}")
                matched_fatal = True
        if "DeadObjectException" in line:
            counts["ANY_DEAD_OBJ"] += 1
            if not matched_fatal:
                hits.append(f"[ANY_DEAD_OBJ] {line}")
        elif not matched_fatal and re.search(r"\s[WE]\s", line):
            warn_err_count += 1
    return counts, hits, warn_err_count


def _confirm_photo_picker_if_needed(runner: Runner, serial: str) -> None:
    post_nodes = dump_ui(runner, serial, retries=2)
    for confirm in ("Add", "Done", "Select"):
        btn = find_node(post_nodes, text=confirm)
        if btn is None:
            btn = find_node(post_nodes, text_contains=f"{confirm} (")
        if btn is not None and find_node(post_nodes, text="Photo attached") is None:
            tap_node(runner, serial, btn)
            time.sleep(0.5)
            return


def attach_image_in_picker(runner: Runner, serial: str, step_timeout: float) -> None:
    deadline = time.monotonic() + step_timeout
    while time.monotonic() < deadline:
        nodes = dump_ui(runner, serial, retries=2)
        # Skip if still on Mycelium sheet.
        if find_node(nodes, text="Add Photo or Video") is not None:
            time.sleep(0.5)
            continue
        # Look for image thumbnail inside system Photo Picker.
        img_candidates = [
            n
            for n in nodes
            if (
                "Photo taken" in n.content_desc
                or "mycelium_qa_test" in n.content_desc
                or "mycelium_qa_test" in n.text
                or (
                    "media" in n.resource_id.lower()
                    and n.clickable
                    and n.bounds[3] - n.bounds[1] >= 120
                    and n.bounds[2] - n.bounds[0] >= 120
                    and n.bounds[1] >= 250
                )
            )
        ]
        if img_candidates:
            img_candidates.sort(key=lambda n: (n.bounds[1], n.bounds[0]))
            tap_node(runner, serial, img_candidates[0])
            time.sleep(0.6)
            _confirm_photo_picker_if_needed(runner, serial)
            return
        # Generic fallback: clickable thumbnail below header tabs in picker grid.
        generic_thumbs = [
            n
            for n in nodes
            if n.clazz in ("android.widget.ImageView", "android.view.View", "android.widget.FrameLayout", "android.view.ViewGroup")
            and n.clickable
            and 140 <= (n.bounds[2] - n.bounds[0]) <= 560
            and 140 <= (n.bounds[3] - n.bounds[1]) <= 560
            and n.bounds[1] >= 350
        ]
        if generic_thumbs:
            generic_thumbs.sort(key=lambda n: (n.bounds[1], n.bounds[0]))
            tap_node(runner, serial, generic_thumbs[0])
            time.sleep(0.6)
            _confirm_photo_picker_if_needed(runner, serial)
            return
        time.sleep(0.6)
    raise QaError(f"{serial}: timed out picking image in Photo Picker")


def interact_with_post_on_feed(
    runner: Runner,
    serial: str,
    post_body: str,
    comment_body: str,
    step_timeout: float,
    net_timeout: float,
) -> None:
    select_tab(runner, serial, "Home", step_timeout)
    post_node, nodes = wait_for_node(runner, serial, net_timeout, f"post {post_body!r} on Home", text=post_body)

    # Like nearest to post body.
    like_btns = find_all_nodes(nodes, desc="Like", predicate=lambda n: n.bounds[1] > post_node.bounds[1])
    if not like_btns:
        scroll_down_screen(runner, serial, 1500, 1000)
        post_node, nodes = wait_for_node(runner, serial, step_timeout, f"post {post_body!r}", text=post_body)
        like_btns = find_all_nodes(nodes, desc="Like", predicate=lambda n: n.bounds[1] > post_node.bounds[1])
    if not like_btns:
        raise QaError(f"{serial}: Like button not found under post {post_body!r}")
    like_btn = find_nearest_node(post_node, like_btns)
    tap_node(runner, serial, like_btn)
    wait_for_node(
        runner,
        serial,
        step_timeout,
        "Unlike state after liking post",
        desc="Unlike",
        predicate=lambda n: n.bounds[1] > post_node.bounds[1] - 40,
    )

    # Repost nearest to post body.
    nodes = dump_ui(runner, serial)
    post_node = find_node(nodes, text=post_body) or post_node
    repost_btns = find_all_nodes(nodes, desc="Repost", predicate=lambda n: n.bounds[1] > post_node.bounds[1])
    if not repost_btns:
        raise QaError(f"{serial}: Repost button not found under post {post_body!r}")
    tap_node(runner, serial, find_nearest_node(post_node, repost_btns))
    repost_opt, _ = wait_for_node(
        runner,
        serial,
        step_timeout,
        "Repost option in sheet",
        text="Share immediately with your friends",
    )
    tap_node(runner, serial, repost_opt)
    time.sleep(0.6)

    # Open thread and comment.
    nodes = dump_ui(runner, serial)
    post_node = find_node(nodes, text=post_body) or post_node
    tap_node(runner, serial, post_node)
    wait_for_node(runner, serial, step_timeout, "Post thread sheet", text="Post")
    reply_edit, _ = wait_for_node(runner, serial, step_timeout, "thread reply EditText", clazz="android.widget.EditText")
    tap_node(runner, serial, reply_edit)
    time.sleep(0.2)
    input_text_chunked(runner, serial, comment_body)
    hide_keyboard_if_shown(runner, serial)
    reply_btn, _ = wait_for_node(runner, serial, step_timeout, "thread Reply button", text="Reply")
    tap_node(runner, serial, reply_btn)
    time.sleep(0.5)
    for _ in range(3):
        if find_node(dump_ui(runner, serial), text=comment_body) is not None:
            break
        scroll_down_screen(runner, serial, 1600, 900)
    wait_for_node(runner, serial, step_timeout, f"comment {comment_body!r}", text=comment_body)
    press_back(runner, serial)
    wait_for_node(
        runner,
        serial,
        step_timeout,
        "Home tab after closing thread",
        predicate=lambda n: n.content_desc == "Home" or (n.text == "Home" and n.bounds[1] >= 1800),
    )


def parse_post_action_counts(nodes: list[UiNode], post_node: UiNode) -> tuple[int, int, int]:
    """Return (reply_count, repost_count, like_count) from numeric labels on the action bar row."""
    row_y_min = post_node.bounds[3]
    likes = find_all_nodes(nodes, predicate=lambda n: n.content_desc in ("Like", "Unlike") and n.bounds[1] >= row_y_min)
    if not likes:
        return (0, 0, 0)
    anchor = find_nearest_node(post_node, likes)
    bar_cy = anchor.cy
    repost = find_node(nodes, desc="Repost", predicate=lambda n: abs(n.cy - bar_cy) <= 45)
    reply = find_node(nodes, desc="Reply", predicate=lambda n: abs(n.cy - bar_cy) <= 45)

    def count_for(icon: Optional[UiNode]) -> int:
        if icon is None:
            return 0
        if icon.text.strip().isdigit():
            return int(icon.text.strip())
        nums = [
            n
            for n in nodes
            if n.text.strip().isdigit()
            and abs(n.cy - bar_cy) <= 45
            and (
                (icon.bounds[0] <= n.bounds[0] and n.bounds[2] <= icon.bounds[2] + 130)
                or (icon.bounds[2] - 8 <= n.bounds[0] <= icon.bounds[2] + 130)
            )
        ]
        if not nums:
            return 0
        nums.sort(key=lambda n: n.bounds[0])
        return int(nums[0].text.strip())

    return (count_for(reply), count_for(repost), count_for(anchor))


def test_events_past_guard_and_create(
    runner: Runner,
    serial: str,
    title: str,
    venue: str,
    details: str,
    invitee_names: list[str],
    step_timeout: float,
    *,
    enable_checkin: bool = False,
) -> str:
    select_tab(runner, serial, "Events", step_timeout)
    create_btn, _ = wait_for_node(runner, serial, step_timeout, "Create Event button", text="Create Event")
    tap_node(runner, serial, create_btn)
    wait_for_node(runner, serial, step_timeout, "Create Event sheet", text="Event title")

    # 1. Verify DatePicker disables past dates (checks direct disabled day cells, disabled ancestor containers,
    #    and behavioral rejection when tapping a past day).
    date_btn, _ = wait_for_node(runner, serial, step_timeout, "Select date button", desc="Select date")
    tap_node(runner, serial, date_btn)
    wait_for_node(runner, serial, step_timeout, "DatePicker Cancel button", text="Cancel")

    def _find_disabled_day_nodes(ui_nodes: list[UiNode]) -> list[UiNode]:
        hits: list[UiNode] = []
        for n in ui_nodes:
            combined = f"{n.text} {n.content_desc}".strip()
            is_day_label = (
                (n.text.strip().isdigit() and 1 <= int(n.text.strip()) <= 31)
                or "not available" in combined.lower()
                or bool(re.search(r"\b(?:19|20)\d\d\b", combined))
            )
            if not is_day_label:
                continue
            if not n.enabled:
                hits.append(n)
                continue
            # Material3 Compose DatePicker may mark the parent cell View enabled=false while child Text is enabled=true.
            cx, cy = n.center
            for anc in ui_nodes:
                if (
                    not anc.enabled
                    and anc is not n
                    and anc.bounds[0] <= cx <= anc.bounds[2]
                    and anc.bounds[1] <= cy <= anc.bounds[3]
                    and (anc.bounds[2] - anc.bounds[0]) <= 260
                    and (anc.bounds[3] - anc.bounds[1]) <= 260
                ):
                    hits.append(n)
                    break
        return hits

    nodes = dump_ui(runner, serial)
    disabled_days = _find_disabled_day_nodes(nodes)
    if not disabled_days:
        # On the 1st of a month (or if calendar opened on next month), flip to previous month.
        prev_btn = (
            find_node(nodes, desc_contains="previous month")
            or find_node(nodes, desc_contains="Previous month")
            or find_node(nodes, desc_contains="Change to previous month")
        )
        if prev_btn is not None:
            tap_node(runner, serial, prev_btn)
            time.sleep(0.45)
            nodes = dump_ui(runner, serial)
            disabled_days = _find_disabled_day_nodes(nodes)
    past_guard_desc = f"past_dates_disabled={len(disabled_days)}"
    if not disabled_days:
        # Behavioral fallback: tap day "1" and verify DatePicker selected header does NOT change to day 1.
        before_header = [n.text for n in nodes if re.search(r"[A-Z][a-z]{2}\s+\d{1,2},\s+20\d\d", n.text)]
        day1 = find_node(nodes, text="1", predicate=lambda n: n.bounds[1] >= 700)
        if day1 is not None and (not before_header or not re.search(r"\b1,\s+20\d\d", before_header[0])):
            tap_node(runner, serial, day1)
            time.sleep(0.35)
            after_nodes = dump_ui(runner, serial)
            after_header = [n.text for n in after_nodes if re.search(r"[A-Z][a-z]{2}\s+\d{1,2},\s+20\d\d", n.text)]
            if before_header and after_header == before_header:
                disabled_days = [day1]
                past_guard_desc = f"past_date_tap_blocked({before_header[0]})"
    cancel_dp, _ = wait_for_node(runner, serial, step_timeout, "DatePicker Cancel", text="Cancel")
    tap_node(runner, serial, cancel_dp)
    if not disabled_days:
        raise QaError(f"{serial}: DatePicker did not block past dates")

    # 2. Fill event title, address, details (verified against dropped keystrokes).
    fill_labeled_edit_verified(runner, serial, "Event title", title, step_timeout)
    fill_labeled_edit_verified(runner, serial, "Address", venue, step_timeout)
    fill_labeled_edit_verified(runner, serial, "Details", details, step_timeout)

    # 3. Expand RSVP deadline and verify 48h before (always in past for default tomorrow 19:00) is disabled.
    dl_hdr: Optional[UiNode] = None
    for _ in range(4):
        nodes = dump_ui(runner, serial)
        dl_hdr = find_node(nodes, text="RSVP deadline")
        if dl_hdr is not None:
            if dl_hdr.cy > 2220:
                scroll_down_screen(runner, serial, 1650, 1100)
                dl_hdr = find_node(dump_ui(runner, serial), text="RSVP deadline") or dl_hdr
            break
        scroll_down_screen(runner, serial)
    if dl_hdr is None:
        raise QaError(f"{serial}: RSVP deadline section not found")
    tap_node(runner, serial, dl_hdr)
    chip_48h: Optional[UiNode] = None
    for _ in range(4):
        nodes = dump_ui(runner, serial)
        chip_48h = find_node(nodes, text="48h before")
        if chip_48h is not None:
            break
        scroll_down_screen(runner, serial)
    if chip_48h is None:
        chip_48h, _ = wait_for_node(runner, serial, step_timeout, "48h before deadline chip", text="48h before")
    if is_button_enabled(dump_ui(runner, serial), chip_48h):
        raise QaError(f"{serial}: expected '48h before' RSVP deadline preset to be disabled")

    # 3b. Optional Venue QR Check-In toggle (v1.0.3).
    if enable_checkin:
        ci_lbl: Optional[UiNode] = None
        for _ in range(5):
            ci_nodes = dump_ui(runner, serial, retries=2)
            ci_lbl = find_node(ci_nodes, text="Enable venue QR check-in")
            if ci_lbl is not None and ci_lbl.cy <= 2160:
                break
            scroll_down_screen(runner, serial, 1650, 1050)
        if ci_lbl is None:
            raise QaError(f"{serial}: 'Enable venue QR check-in' toggle not found in Create Event sheet")
        ci_nodes = dump_ui(runner, serial, retries=2)
        ci_lbl = find_node(ci_nodes, text="Enable venue QR check-in") or ci_lbl
        ci_sw = find_switch_near(ci_nodes, ci_lbl)
        if not ci_sw.checked:
            tap_node(runner, serial, ci_sw)
            time.sleep(0.3)
            after_ci = dump_ui(runner, serial, retries=2)
            lbl_after = find_node(after_ci, text="Enable venue QR check-in") or ci_lbl
            if not find_switch_near(after_ci, lbl_after).checked:
                raise QaError(f"{serial}: 'Enable venue QR check-in' switch did not turn ON")

    # 4. Scroll down, select invitees, publish.
    selected_invitees: set[str] = set()
    for _ in range(8):
        if len(selected_invitees) >= len(invitee_names):
            break
        scroll_down_screen(runner, serial)
        for name in invitee_names:
            if name in selected_invitees:
                continue
            nodes = dump_ui(runner, serial)
            row = find_node(nodes, text=name)
            if row is not None:
                cbs = [c for c in find_all_nodes(nodes, clazz="android.widget.CheckBox") if abs(c.cy - row.cy) <= 130]
                if cbs:
                    cb = find_nearest_node(row, cbs)
                    if not cb.checked:
                        tap_node(runner, serial, cb)
                        time.sleep(0.25)
                else:
                    tap_node(runner, serial, row)
                    time.sleep(0.25)
                selected_invitees.add(name)
    publish_event_sheet_verified(runner, serial, step_timeout, label="Create Event")

    _, nodes = wait_for_event_on_events_tab(runner, serial, title, "Following", step_timeout, step_timeout)
    if find_node(nodes, text_contains="1 going") is None:
        raise QaError(f"{serial}: host should be auto-Going ('1 going' missing)")
    for forbidden_rsvp in ("Going", "Maybe", "Not going"):
        if find_node(nodes, text=forbidden_rsvp) is not None:
            raise QaError(f"{serial}: host must not see {forbidden_rsvp!r} RSVP button")
    return f"{past_guard_desc}, 48h_preset_blocked=True, host_auto_going=True"


def parse_args() -> argparse.Namespace:
    repo_root = Path(__file__).resolve().parents[2]
    default_vname, default_vcode = read_gradle_version(
        repo_root / "apps" / "android" / "app" / "build.gradle.kts"
    )
    parser = argparse.ArgumentParser(description="Mycelium exhaustive 3-emulator Android QA sweep")
    parser.add_argument("--skip-build", action="store_true", help="Reuse existing mycelium binary and APK")
    parser.add_argument(
        "--release-apk",
        action="store_true",
        help="Build and test the R8/ProGuard-minified release APK (uses adb root when run-as is unavailable)",
    )
    parser.add_argument("--keep-emulators", action="store_true", help="Leave booted emulators running on exit")
    parser.add_argument("--keep-relay-log", action="store_true", help="Keep relay log file after inspection")
    parser.add_argument("--headless", action="store_true", help="Launch emulators with -no-window")
    parser.add_argument(
        "--out-screenshot",
        type=Path,
        default=Path("/tmp/mycelium_3emu_qa_verified.png"),
        help="Output PNG path for proof collage",
    )
    parser.add_argument("--avd-a", default=DEFAULT_AVD_A, help="AVD name for Alice")
    parser.add_argument("--avd-b", default=DEFAULT_AVD_B, help="AVD name for Bob")
    parser.add_argument("--avd-c", default=DEFAULT_AVD_C, help="AVD name for Carol / Alice-Device2")
    parser.add_argument("--port-a", type=int, default=5554, help="Console port for emulator A")
    parser.add_argument("--port-b", type=int, default=5556, help="Console port for emulator B")
    parser.add_argument("--port-c", type=int, default=5558, help="Console port for emulator C")
    parser.add_argument("--memory-mb", type=int, default=DEFAULT_MEMORY_MB, help="RAM per emulator (MiB)")
    parser.add_argument("--relay-host", help="Host LAN IPv4 for keyed relay (auto-detected if omitted)")
    parser.add_argument("--relay-port", type=int, default=0, help="UDP port for keyed relay (0 = auto)")
    parser.add_argument("--relay-health-port", type=int, default=0, help="TCP port for /readyz (0 = auto)")
    parser.add_argument("--relay-key", default=DEFAULT_RELAY_KEY, help="Keyed relay PSK secret")
    parser.add_argument(
        "--relay-log",
        type=Path,
        default=Path("/tmp/mycelium_3emu_qa_relay.log"),
        help="Path for relay stdout/stderr capture",
    )
    parser.add_argument(
        "--stages",
        default=",".join(DEFAULT_STAGES),
        help="Comma-separated stages subset (default: PROBE,AUTH_GUARD,STORAGE,SOCIAL,MULTIDEVICE,AUDIT)",
    )
    parser.add_argument(
        "--tests",
        default="",
        help="Comma-separated fine-grained DAG step names (auto-includes causal prerequisites)",
    )
    parser.add_argument(
        "--list-tests",
        "--dry-run-schedule",
        dest="list_tests",
        action="store_true",
        help="Print all fine-grained DAG steps with devices, deps, critical-path weights, and simulated makespan, then exit",
    )
    parser.add_argument("--expected-version-name", default=default_vname or "1.0.4")
    parser.add_argument("--expected-version-code", type=int, default=default_vcode or 5)
    parser.add_argument("--step-timeout", type=float, default=45.0)
    parser.add_argument("--net-timeout", type=float, default=120.0)
    parser.add_argument("--boot-timeout", type=float, default=240.0)
    parser.add_argument("--sdk-root", default=DEFAULT_SDK_ROOT)
    parser.add_argument("--java-home", default=DEFAULT_JAVA_HOME)
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args()


def main() -> int:
    t_start = time.monotonic()
    args = parse_args()
    stages = set(parse_stages(args.stages))
    repo_root = Path(__file__).resolve().parents[2]
    runner = Runner(repo_root, args.sdk_root, args.java_home, args.verbose)
    reporter = QaReporter()
    target_dir = cargo_target_dir(repo_root)
    jni_dest = (
        repo_root / "apps" / "android" / "app" / "src" / "main" / "jniLibs" / "x86_64" / "libmycelium_android.so"
    )
    copied_new_jni = False
    relay_proc: Optional[subprocess.Popen[bytes]] = None
    relay_log_file = None
    relay_data_dir: Optional[Path] = None
    emu_procs: list[tuple[str, subprocess.Popen[bytes]]] = []

    def _sigterm_handler(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt("terminated")

    signal.signal(signal.SIGTERM, _sigterm_handler)

    if args.list_tests:
        scenarios = build_declarative_scenarios(None)
        compiled_steps = compile_scenarios_to_dag(scenarios, stages)
        sel = {t.strip() for t in args.tests.split(",") if t.strip()} if args.tests.strip() else None
        sched = EmulatorDagScheduler(compiled_steps, selected_names=sel)
        sim = simulate_dag_schedule(sched)
        print(
            f"Declarative 3-emulator DAG ({len(sched.steps)} steps across {len(scenarios)} scenarios, sorted by critical-path weight):"
        )
        for name, st in sorted(sched.steps.items(), key=lambda kv: sched.cp_weight[kv[0]], reverse=True):
            deps_s = ",".join(sorted(st.deps)) or "-"
            print(f"  {name:36s} dev={st.device:4s} stage={st.stage} cp={sched.cp_weight[name]:5.1f}s deps=[{deps_s}]")
        print(
            f"\nDry-run schedule verified (single-source declarative table, 0 cycles, 0 missing deps): "
            f"steps={int(sim['steps'])}, cp_lower_bound={sim['cp_bound_s']:.1f}s, "
            f"estimated_makespan={sim['makespan_s']:.1f}s, "
            f"active(A={sim['active_a_s']:.1f}s B={sim['active_b_s']:.1f}s C={sim['active_c_s']:.1f}s HOST={sim['active_host_s']:.1f}s), "
            f"parallelism={sim['parallelism']:.2f}x"
        )
        return 0

    temp_dir = Path(tempfile.mkdtemp(prefix="mycelium_3emu_qa_"))

    need_emulators = any(s in stages for s in ("AUTH_GUARD", "STORAGE", "SOCIAL", "MULTIDEVICE", "AUDIT"))
    need_relay = any(s in stages for s in ("PROBE", "STORAGE", "SOCIAL", "MULTIDEVICE", "AUDIT"))

    alice_name, alice_handle = "Alice", "alice"
    bob_name, bob_handle = "Bob", "bob"
    carol_name, carol_handle = "Carol", "carol"
    run_tag = str(int(time.time()))[-6:]
    shot_alice = temp_dir / "alice.png"
    shot_bob = temp_dir / "bob.png"
    shot_carol = temp_dir / "carol.png"
    shot_alice2 = temp_dir / "alice2.png"
    health_port: Optional[int] = None

    try:
        # Build / locate binaries.
        if args.skip_build:
            mycelium_bin = target_dir / "debug" / "mycelium"
            apk_rel = (
                Path("release") / "app-release.apk"
                if args.release_apk
                else Path("debug") / "app-debug.apk"
            )
            apk_path = repo_root / "apps" / "android" / "app" / "build" / "outputs" / "apk" / apk_rel
            if not mycelium_bin.is_file() or (need_emulators and not apk_path.is_file()):
                raise QaError(f"--skip-build specified but missing {mycelium_bin} or {apk_path}")
            reporter.record("BUILD", "Artifacts", True, f"skipped (reusing {mycelium_bin.name} + {apk_path.name})")
        else:
            mycelium_bin, apk_path, copied_new_jni = build_artifacts(
                runner,
                repo_root,
                target_dir,
                jni_dest,
                temp_dir,
                release_apk=args.release_apk,
            )
            reporter.record("BUILD", "Artifacts", True, f"mycelium + x86_64 JNI + {apk_path.name} built")

        detected_ip = args.relay_host or detect_lan_ip()
        # Android Emulator `netsimd` reserves 10.0.2.0/24 inside every guest (`10.0.2.2` -> host
        # `127.0.0.1`). When the host sits on a 10.0.2.0/24 subnet (e.g. Kubernetes node `k3`
        # PodCIDR) and `ACCESS_LOCAL_NETWORK` is granted on API 37+, `10.0.2.2:<port>` routes
        # cleanly to the host relay without colliding with guest on-link ARP for 10.0.2.x.
        relay_host = "10.0.2.2" if (not args.relay_host and detected_ip.startswith("10.0.2.")) else detected_ip
        relay_port = args.relay_port or pick_free_udp_port()
        if args.relay_port:
            assert_udp_port_free(relay_port)
        health_port = args.relay_health_port or pick_free_tcp_port()
        relay_spec = f"{relay_host}:{relay_port}#{args.relay_key}"

        # PROBE: Bounded UDP probe & keyed relay.
        if "PROBE" in stages:
            dead_ms = probe_dead_udp_port(runner, mycelium_bin)
            reporter.record("PROBE", "Dead-Port Bounded Probe", True, f"finished in {dead_ms:.0f} ms (< 2000 ms)")
        if need_relay:
            relay_data_dir = Path(tempfile.mkdtemp(prefix="mycelium_3emu_relay_"))
            relay_proc, relay_log_file = start_relay(
                runner,
                mycelium_bin,
                relay_host,
                relay_port,
                health_port,
                args.relay_key,
                args.relay_log,
                relay_data_dir,
            )
            reporter.record("PROBE", "Keyed Relay Ready", True, f"{relay_spec} (/readyz=200, probe-udp ok=true)")

        if not need_emulators:
            return 0 if reporter.all_passed else 1

        # Boot 3 emulators in parallel (staggered to avoid netsim startup race).
        avds = (args.avd_a, args.avd_b, args.avd_c)
        ports = (args.port_a, args.port_b, args.port_c)
        validate_avds(runner, avds)
        emu_lock = threading.Lock()

        def _record_started(ser: str, prc: subprocess.Popen[bytes]) -> None:
            with emu_lock:
                emu_procs.append((ser, prc))

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futs = [
                pool.submit(
                    boot_emulator,
                    runner,
                    avd,
                    port,
                    args.memory_mb,
                    args.boot_timeout,
                    args.headless,
                    temp_dir,
                    idx * 1.0,
                    _record_started,
                )
                for idx, (avd, port) in enumerate(zip(avds, ports))
            ]
            booted = [f.result() for f in futs]
        serial_a, serial_b, serial_c = (b[0] for b in booted)
        reporter.record("BOOT", "3 Emulators Booted", True, f"A={serial_a}, B={serial_b}, C={serial_c} ({args.memory_mb} MiB each)")

        # For non-debuggable release APKs, switch adbd to root up front while all 3 emulators are
        # quiescent when any active stage/step inspects `/data/data/com.mycelium.app`.
        selected_tests_early: Optional[set[str]] = (
            {t.strip() for t in args.tests.split(",") if t.strip()} if args.tests.strip() else None
        )
        needs_app_data_root = (
            "AUTH_GUARD" in stages
            or "STORAGE" in stages
            or (
                "SOCIAL" in stages
                and (
                    selected_tests_early is None
                    or bool(selected_tests_early & {"pair_verify_vaults", "intro_b_send", "intro_a_accept", "intro_c_promoted", "intro_a_send_dm", "intro_c_recv_dm"})
                )
            )
        )
        if args.release_apk and needs_app_data_root:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                rfuts = [
                    pool.submit(ensure_adb_root, runner, ser, 15.0)
                    for ser in (serial_a, serial_b, serial_c)
                ]
                for f in rfuts:
                    f.result()

        # Install & verify APK version across all 3 emulators (serialized in CI so 3 concurrent
        # 32 MB first-boot package installs + dex2oat bursts don't starve system_server).
        install_workers = 1 if os.environ.get("CI") else 3
        with concurrent.futures.ThreadPoolExecutor(max_workers=install_workers) as pool:
            vfuts = [
                pool.submit(
                    install_and_verify_app,
                    runner,
                    ser,
                    apk_path,
                    args.expected_version_name,
                    args.expected_version_code,
                )
                for ser in (serial_a, serial_b, serial_c)
            ]
            vers = [f.result() for f in vfuts]
        reporter.record(
            "BOOT",
            "Install & Version Check",
            True,
            f"A={vers[0][0]}({vers[0][1]}), B={vers[1][0]}({vers[1][1]}), C={vers[2][0]}({vers[2][1]})",
        )

        # -------------------------------------------------------------------
        # Fine-Grained Partial-Order DAG (1-emulator action nodes across A, B, C)
        # Critical-path list scheduler braids independent actions freely across
        # all 3 emulators with zero coarse multi-emulator stalls.
        # -------------------------------------------------------------------
        selected_tests: Optional[set[str]] = (
            {t.strip() for t in args.tests.split(",") if t.strip()} if args.tests.strip() else None
        )
        shared_state: dict[str, object] = {
            "alice_recovery_code": None,
            "carol_recovery_code": None,
            "inv_a": "",
            "inv_b": "",
            "evt_detail": "",
            "evt_checkin_uri": "",
            "dm_pre_receipt": "",
            "linked_count": 0,
            "airshare_b_qr_uri": "",
            "airshare_b_sas": "",
            "airshare_drop_text": "",
            "local_pseudo_author_a": "",
            "local_pseudo_author_b": "",
        }
        post_body = f"QA photo post {run_tag}"
        edit_post_orig = f"Draft post {run_tag}"
        edit_post_new = f"Edited post {run_tag}"
        wall_note = f"Wall note {run_tag}"
        dm_body = f"hi ping {run_tag}"
        dm_edit_orig = f"edit me {run_tag}"
        dm_edit_new = f"edited ok {run_tag}"
        dm_del_body = f"delete me {run_tag}"
        reply_body = f"reply ok {run_tag}"
        intro_dm = f"intro ping {run_tag}"
        solo_evt_title = f"Solo Focus {run_tag}"
        evt_title = f"QA Summit {run_tag}"
        evt_venue = "742 Evergreen Terrace"
        evt_msg_b = f"On my way {run_tag}"
        evt_msg_a = f"See you soon {run_tag}"
        md_msg = f"sync multi {run_tag}"
        grp_title = f"QA Guild {run_tag}"
        grp_post_body = f"Guild note {run_tag}"
        grp_chat_body = f"Guild chat {run_tag}"
        grp_evt_title = f"Guild Meet {run_tag}"
        grp_evt_venue = "123 Cedar Ln"
        grp_pcs_secret = f"Guild PCS secret {run_tag}"
        local_post_alice = f"Local alert A {run_tag}"
        local_post_body = f"Local alert B {run_tag}"
        local_evt_title = f"Local Alert Meet {run_tag}"
        local_evt_venue = "500 Oak Ave"
        airshare_drop_text = f"AirShare live drop {run_tag}"
        cn_body = f"Verified context {run_tag}"
        cn_url = "https://example.org/ctx"

        def _ensure_in_chat(serial: str, peer_name: str, expected_msg: str) -> None:
            if find_node(dump_ui(runner, serial, retries=2), text=expected_msg) is None:
                open_conversation_row(runner, serial, peer_name, args.step_timeout)
                wait_for_node(runner, serial, args.net_timeout, f"chat msg {expected_msg!r}", text=expected_msg)

        def _ensure_in_event_chat(serial: str, via_messages_first: bool = False) -> None:
            nodes = dump_ui(runner, serial, retries=2)
            if find_node(nodes, desc="Attach photo, video, or file") is not None and find_node(nodes, text=evt_title) is not None:
                return
            if via_messages_first:
                select_tab(runner, serial, "Messages", args.step_timeout)
            wait_for_event_on_events_tab(
                runner, serial, evt_title, "Following", args.step_timeout, args.net_timeout
            )
            chat_btn: Optional[UiNode] = None
            last_cur: list[UiNode] = []
            for _ in range(8):
                cur = dump_ui(runner, serial, retries=2)
                last_cur = cur
                t_now = find_node(cur, text=evt_title)
                if t_now is not None:
                    cands = find_all_nodes(
                        cur,
                        text="Event Chat",
                        predicate=lambda n, ty=t_now.bounds[1]: n.bounds[1] >= ty and n.cy <= 2160,
                    )
                    if cands:
                        chat_btn = find_nearest_node(t_now, cands)
                        break
                else:
                    # evt_title just scrolled past the top edge; the top-most visible Event Chat button belongs to it.
                    cands = find_all_nodes(
                        cur,
                        text="Event Chat",
                        predicate=lambda n: 200 <= n.cy <= 2160,
                    )
                    if cands:
                        chat_btn = min(cands, key=lambda n: n.bounds[1])
                        break
                scroll_down_screen(runner, serial, 1500, 1050)
                time.sleep(0.25)
            if chat_btn is None:
                sample = ", ".join(repr(n.label) for n in last_cur[:28] if n.label)
                raise QaError(f"{serial}: 'Event Chat' button not found on {evt_title!r}; visible=[{sample}]")
            tap_node(runner, serial, chat_btn)
            wait_for_chat_composer(runner, serial, args.step_timeout)
            wait_for_node(runner, serial, args.step_timeout, f"event chat header {evt_title!r}", text=evt_title)

        live_fns: dict[str, Callable[[], None]] = {}

        if "AUTH_GUARD" in stages:
            def _auth_failed_recovery() -> None:
                err_msg = test_failed_recovery_zero_files(runner, serial_c, args.step_timeout)
                reporter.record("AUTH_GUARD", "Failed Recovery Zero-File", True, f"0 vault files; msg={err_msg!r}")

            live_fns["auth_failed_recovery"] = _auth_failed_recovery

        if any(s in stages for s in ("STORAGE", "SOCIAL", "MULTIDEVICE")):
            def _a_onboard_relay() -> None:
                rec = onboard_user(
                    runner, serial_a, alice_name, alice_handle, args.step_timeout, capture_recovery_code=True
                )
                if not rec and "MULTIDEVICE" in stages:
                    rec = extract_recovery_code_via_settings(runner, serial_a, args.step_timeout)
                shared_state["alice_recovery_code"] = rec
                configure_home_relay(runner, serial_a, relay_spec, args.step_timeout)
                if "SOCIAL" in stages:
                    push_test_image(runner, serial_a, temp_dir)

            def _b_onboard_relay() -> None:
                onboard_user(runner, serial_b, bob_name, bob_handle, args.step_timeout, capture_recovery_code=False)
                configure_home_relay(runner, serial_b, relay_spec, args.step_timeout)

            def _c_onboard_relay() -> None:
                rec_c = onboard_user(
                    runner, serial_c, carol_name, carol_handle, args.step_timeout, capture_recovery_code=True
                )
                shared_state["carol_recovery_code"] = rec_c
                configure_home_relay(runner, serial_c, relay_spec, args.step_timeout)

            live_fns["a_onboard_relay"] = _a_onboard_relay
            live_fns["b_onboard_relay"] = _b_onboard_relay
            live_fns["c_onboard_relay"] = _c_onboard_relay

            if "STORAGE" in stages:
                def _storage_disk_relaunch() -> None:
                    magic = read_vault_magic(runner, serial_c, "bridges.mycenc")
                    if magic != b"MYCE":
                        raise QaError(f"{serial_c}: bridges.mycenc magic mismatch (got {magic!r}, expected b'MYCE')")
                    rec_c = str(shared_state["carol_recovery_code"] or "")
                    leaks = audit_shared_prefs_hygiene(
                        runner,
                        serial_c,
                        [args.relay_key, f"@{carol_handle}", f"{carol_handle}.myc", rec_c],
                    )
                    if leaks:
                        raise QaError(f"{serial_c}: shared_prefs plaintext leaks: {leaks}")
                    force_stop_and_relaunch(runner, serial_c)
                    settings_details = verify_home_relay_persisted(
                        runner,
                        serial_c,
                        relay_spec,
                        args.step_timeout,
                        expected_version_name=args.expected_version_name,
                        verify_settings_cards=True,
                    )
                    reporter.record(
                        "STORAGE",
                        "Relay Onboard & Disk Hygiene",
                        True,
                        "bridges.mycenc=MYCE, shared_prefs_leaks=0, cold relaunch persisted",
                    )
                    reporter.record(
                        "STORAGE",
                        "Settings Surface (Version, Appearance, Emoji, Backup)",
                        True,
                        ", ".join(f"{k}={v}" for k, v in settings_details.items()),
                    )

                live_fns["storage_disk_relaunch"] = _storage_disk_relaunch

        if "SOCIAL" in stages:
            def _local_b_default_opted_in() -> None:
                select_tab(runner, serial_b, "Home", args.step_timeout)
                wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Local scope pill visible by default on Bob Home",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 500,
                )
                select_tab(runner, serial_b, "Events", args.step_timeout)
                wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Local scope chip visible by default on Bob Events",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )
                open_settings_sheet(runner, serial_b, args.step_timeout)
                local_lbl: Optional[UiNode] = None
                for _ in range(8):
                    s_nodes = dump_ui(runner, serial_b, retries=2)
                    cand = find_node(s_nodes, text="Show Local board")
                    if cand is not None and cand.bounds[3] <= 2150:
                        local_lbl = cand
                        break
                    scroll_down_screen(runner, serial_b, 1750, 900)
                if local_lbl is None:
                    raise QaError(f"{serial_b}: 'Show Local board' toggle not found in Settings")
                s_nodes = dump_ui(runner, serial_b, retries=2)
                local_lbl = find_node(s_nodes, text="Show Local board") or local_lbl
                local_sw = find_switch_near(s_nodes, local_lbl)
                if not local_sw.checked:
                    raise QaError(f"{serial_b}: expected 'Show Local board' Switch to be ON (checked=True) by default")

                pseudo_lbl: Optional[UiNode] = None
                for _ in range(4):
                    s_nodes = dump_ui(runner, serial_b, retries=2)
                    cand_p = find_node(s_nodes, text="Post pseudonymously by default")
                    if cand_p is not None and cand_p.bounds[3] <= 2150:
                        pseudo_lbl = cand_p
                        break
                    scroll_down_screen(runner, serial_b, 1700, 1100)
                if pseudo_lbl is None:
                    raise QaError(f"{serial_b}: 'Post pseudonymously by default' row not visible by default in Settings")
                s_nodes = dump_ui(runner, serial_b, retries=2)
                pseudo_lbl = find_node(s_nodes, text="Post pseudonymously by default") or pseudo_lbl
                pseudo_sw = find_switch_near(s_nodes, pseudo_lbl)
                if not pseudo_sw.checked:
                    raise QaError(
                        f"{serial_b}: expected 'Post pseudonymously by default' Switch to be ON (checked=True) by default"
                    )
                press_back(runner, serial_b)
                wait_for_node(runner, serial_b, args.step_timeout, "Settings icon after closing Settings", desc="Settings")

            def _pair_a_mint() -> None:
                shared_state["inv_a"] = extract_invite_link_via_paste_field(runner, serial_a, args.step_timeout)

            def _pair_b_mint() -> None:
                shared_state["inv_b"] = extract_invite_link_via_paste_field(runner, serial_b, args.step_timeout)

            def _pair_c_redeem_b() -> None:
                t_redeem = time.monotonic()
                redeem_invite_link(
                    runner, serial_c, str(shared_state["inv_b"]), args.step_timeout, use_view_intent=True
                )
                t_wait = time.monotonic()
                wait_for_friend_request_visible(runner, serial_c, bob_name, args.net_timeout, args.step_timeout)
                print(f"[TIMING] C pair_redeem: redeem={t_wait - t_redeem:.1f}s pending_visible={time.monotonic() - t_wait:.1f}s", flush=True)

            def _pair_b_redeem_a() -> None:
                t_redeem = time.monotonic()
                redeem_invite_link(runner, serial_b, str(shared_state["inv_a"]), args.step_timeout)
                t_wait = time.monotonic()
                wait_for_friend_request_visible(runner, serial_b, alice_name, args.net_timeout, args.step_timeout)
                print(f"[TIMING] B pair_redeem: redeem={t_wait - t_redeem:.1f}s pending_visible={time.monotonic() - t_wait:.1f}s", flush=True)

            def _pair_a_see_b() -> None:
                accept_inbound_friend_request(runner, serial_a, bob_name, args.net_timeout, args.step_timeout)
                # Verify display-name priority ("Bob" shown as primary label, not raw @bob#code).
                f_nodes = dump_ui(runner, serial_a, retries=2)
                if find_node(f_nodes, text=bob_name) is None:
                    raise QaError(f"{serial_a}: expected displayName {bob_name!r} on accepted friend row")

                # Verify cryptographic invite code rotation keeps standing friend Bob connected.
                qr_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Add friend with QR button", desc="Add friend with QR")
                tap_node(runner, serial_a, qr_btn)
                wait_for_node(runner, serial_a, args.step_timeout, "Add a Friend dialog for Rotate Code", text="Add a Friend")
                link_tab, _ = wait_for_node(runner, serial_a, args.step_timeout, "Link tab", text="Link")
                tap_node(runner, serial_a, link_tab)
                rot_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Rotate Code button", text="Rotate Code")
                tap_node(runner, serial_a, rot_btn)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "New invite code generated banner",
                    text_contains="New invite code generated",
                )
                wait_for_node(
                    runner, serial_a, args.step_timeout, "Copy My Invite Link after rotate", text="Copy My Invite Link"
                )
                with CLIPBOARD_LOCK:
                    tap_copy_my_invite_link_button(runner, serial_a, args.step_timeout)
                    ed_node, _ = wait_for_node(runner, serial_a, args.step_timeout, "Invite link EditText", clazz="android.widget.EditText")
                    tap_node(runner, serial_a, ed_node)
                    time.sleep(0.2)
                    clear_focused_text(runner, serial_a)
                    runner.adb_shell(serial_a, "input keyevent 279", timeout=10.0)
                    time.sleep(0.4)
                    hide_keyboard_if_shown(runner, serial_a)
                    rotated_uri = ""
                    rot_dl = time.monotonic() + 8.0
                    while time.monotonic() < rot_dl:
                        ed = find_node(dump_ui(runner, serial_a, retries=2), clazz="android.widget.EditText")
                        if ed is not None and ed.text.strip().startswith("myc://pair/") and not ed.text.strip().endswith("..."):
                            rotated_uri = ed.text.strip()
                            break
                        time.sleep(0.35)
                close_dialog_if_open(runner, serial_a, args.step_timeout)
                old_uri = str(shared_state["inv_a"])
                if not rotated_uri.startswith("myc://pair/") or rotated_uri == old_uri:
                    raise QaError(f"{serial_a}: Rotate Code did not mint a distinct myc://pair/ URI")
                wait_for_friend_visible(runner, serial_a, bob_name, args.step_timeout, args.step_timeout)

                # v1.0.4: Verify cold-boot friend hydration — standing friend Bob stays immediately visible after force-stop.
                force_stop_and_relaunch(runner, serial_a)
                wait_for_friend_visible(runner, serial_a, bob_name, args.step_timeout, args.step_timeout)
                reporter.record(
                    "SOCIAL",
                    "Invite Code Rotation & Cold-Boot Friend Hydration",
                    True,
                    "Rotate Code minted distinct URI while Bob stayed connected; cold force-stop hydrated Bob immediately",
                )

            def _pair_b_see_c() -> None:
                accept_inbound_friend_request(runner, serial_b, carol_name, args.net_timeout, args.step_timeout)
                wait_for_friend_visible(runner, serial_b, alice_name, args.net_timeout, args.step_timeout)

            def _pair_verify_vaults() -> None:
                ep_magic_a = read_vault_magic(runner, serial_a, "endpoints.mycenc")
                ep_magic_b = read_vault_magic(runner, serial_b, "endpoints.mycenc")
                if ep_magic_a != b"MYCE" or ep_magic_b != b"MYCE":
                    raise QaError(f"endpoints.mycenc missing or bad magic (A={ep_magic_a!r}, B={ep_magic_b!r})")
                wait_for_friend_visible(runner, serial_c, bob_name, args.net_timeout, args.step_timeout)
                reporter.record("SOCIAL", "3-Peer Pairing & endpoints.mycenc", True, "A<->B, B<->C; endpoints.mycenc=MYCE")

            live_fns.update({
                "local_b_default_opted_in": _local_b_default_opted_in,
                "pair_a_mint": _pair_a_mint,
                "pair_b_mint": _pair_b_mint,
                "pair_c_redeem_b": _pair_c_redeem_b,
                "pair_b_redeem_a": _pair_b_redeem_a,
                "pair_a_see_b": _pair_a_see_b,
                "pair_b_see_c": _pair_b_see_c,
                "pair_verify_vaults": _pair_verify_vaults,
            })

            def _dm_a_send() -> None:
                open_new_dm(runner, serial_a, bob_name, args.step_timeout)
                send_chat_message(runner, serial_a, dm_body, args.step_timeout)
                # v1.0.4 UI-render-gated READ receipts: Bob is NOT in this DM thread yet, so Alice must see
                # Delivered (and MUST NOT see Read) until Bob opens and renders the thread.
                pre = wait_for_receipt(
                    runner,
                    serial_a,
                    ("Delivered",),
                    args.net_timeout,
                    ensure_in_thread=lambda: _ensure_in_chat(serial_a, bob_name, dm_body),
                )
                time.sleep(0.4)
                if find_node(dump_ui(runner, serial_a, retries=2), desc="Read") is not None:
                    raise QaError(f"{serial_a}: premature Read receipt appeared before Bob opened DM thread")
                shared_state["dm_pre_receipt"] = pre

            def _dm_b_open_and_read() -> None:
                open_conversation_row(runner, serial_b, alice_name, args.net_timeout)
                wait_for_node(runner, serial_b, args.net_timeout, "Alice DM bubble on Bob", text=dm_body)

            def _dm_a_read_and_sheet() -> None:
                _ensure_in_chat(serial_a, bob_name, dm_body)
                read_receipt = wait_for_receipt(runner, serial_a, ("Read",), args.net_timeout)
                reporter.record(
                    "SOCIAL",
                    "DM Delivered -> Read (UI-Render-Gated)",
                    True,
                    f"{dm_body!r}: {shared_state['dm_pre_receipt']} (0 premature Read while B off-thread) -> {read_receipt}",
                )
                dm_on_alice, _ = wait_for_node(runner, serial_a, args.step_timeout, "Alice outgoing bubble", text=dm_body)
                long_press_node(runner, serial_a, dm_on_alice)
                _, bar_nodes = wait_for_node(runner, serial_a, args.step_timeout, "Alice bubble action bar Reply", text="Reply")
                if find_node(bar_nodes, text="Edit") is None or find_node(bar_nodes, text="Delete") is None:
                    raise QaError("Alice bubble action bar missing Edit or Delete")
                if find_node(bar_nodes, text="Delivery info") is not None:
                    raise QaError("Long-pressing Alice 1-line bubble opened Delivery info sheet instead of action bar")
                tap_node(runner, serial_a, dm_on_alice)
                time.sleep(0.35)
                receipt_node, _ = wait_for_node(runner, serial_a, args.step_timeout, "Read receipt icon", desc="Read")
                tap_node(runner, serial_a, receipt_node)
                wait_for_node(runner, serial_a, args.step_timeout, "Delivery info sheet", text="Delivery info")
                press_back(runner, serial_a)
                wait_until_absent(runner, serial_a, args.step_timeout, "Delivery info sheet dismissed", text="Delivery info")
                wait_for_chat_composer(runner, serial_a, args.step_timeout)
                reporter.record("SOCIAL", "Action Bar & Delivery Info Back", True, "bar=Reply/Edit/Delete, receipt->sheet, Back ok")

                # Edit message + Sender-side Delete message (partner sync verified in dm_b_react_and_reply).
                send_chat_message(runner, serial_a, dm_edit_orig, args.step_timeout)
                ed_bubble, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "outgoing message to edit",
                    predicate=lambda n: n.text == dm_edit_orig and n.clazz != "android.widget.EditText",
                )
                long_press_node(runner, serial_a, ed_bubble)
                edit_act, _ = wait_for_node(runner, serial_a, args.step_timeout, "Edit action in DM bar", text="Edit")
                tap_node(runner, serial_a, edit_act)
                wait_for_node(runner, serial_a, args.step_timeout, "Editing message banner", text="Editing message")
                composer, _ = wait_for_node(runner, serial_a, args.step_timeout, "edit message EditText", clazz="android.widget.EditText")
                tap_node(runner, serial_a, composer)
                time.sleep(0.2)
                clear_focused_text(runner, serial_a)
                input_text_chunked(runner, serial_a, dm_edit_new)
                time.sleep(0.2)
                save_edit_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Save edit button", desc="Save edit")
                tap_node(runner, serial_a, save_edit_btn)
                hide_keyboard_if_shown(runner, serial_a)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    f"edited DM {dm_edit_new!r} on Alice",
                    predicate=lambda n: n.text == dm_edit_new and n.clazz != "android.widget.EditText",
                )

                send_chat_message(runner, serial_a, dm_del_body, args.step_timeout)
                del_bubble, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "outgoing message to delete",
                    predicate=lambda n: n.text == dm_del_body and n.clazz != "android.widget.EditText",
                )
                long_press_node(runner, serial_a, del_bubble)
                del_act, _ = wait_for_node(runner, serial_a, args.step_timeout, "Delete action in DM bar", text="Delete")
                tap_node(runner, serial_a, del_act)
                confirm_delete_dialog(runner, serial_a, args.step_timeout, expected_title="Delete message?")
                wait_until_absent(
                    runner,
                    serial_a,
                    args.step_timeout,
                    f"deleted DM {dm_del_body!r} removed on Alice",
                    predicate=lambda n: n.text == dm_del_body and n.clazz != "android.widget.EditText",
                )

            def _dm_b_react_and_reply() -> None:
                _ensure_in_chat(serial_b, alice_name, dm_body)
                # Verify partner sees both Alice's message edit and Alice's sender-side deletion.
                wait_for_node(
                    runner,
                    serial_b,
                    args.net_timeout,
                    f"edited DM {dm_edit_new!r} synced on Bob",
                    predicate=lambda n: n.text == dm_edit_new and n.clazz != "android.widget.EditText",
                )
                wait_until_absent(
                    runner,
                    serial_b,
                    args.net_timeout,
                    f"deleted DM {dm_del_body!r} absent on Bob",
                    predicate=lambda n: n.text == dm_del_body and n.clazz != "android.widget.EditText",
                )
                b_chat_nodes = dump_ui(runner, serial_b, retries=2)
                if find_node(b_chat_nodes, predicate=lambda n: n.text == dm_edit_orig and n.clazz != "android.widget.EditText") is not None:
                    raise QaError(f"{serial_b}: stale pre-edit message {dm_edit_orig!r} still visible on Bob")
                reporter.record(
                    "SOCIAL",
                    "DM Edit & Sender-Side Delete Sync",
                    True,
                    f"edit={dm_edit_new!r} & sender-side delete synced to Bob",
                )

                dm_on_bob, _ = wait_for_node(runner, serial_b, args.step_timeout, "Alice DM bubble on Bob", text=dm_body)
                tap_node(runner, serial_b, dm_on_bob)
                heart_btn, _ = wait_for_node(runner, serial_b, args.step_timeout, "heart quick reaction", text_contains=HEART_BASE)
                tap_node(runner, serial_b, heart_btn)
                wait_until_absent(runner, serial_b, args.step_timeout, "reaction picker dismissed", text="Reply")
                wait_for_node(runner, serial_b, args.step_timeout, "heart pill on Bob", text_contains=HEART_BASE)
                dm_on_bob, _ = wait_for_node(runner, serial_b, args.step_timeout, "Alice DM bubble on Bob", text=dm_body)
                long_press_node(runner, serial_b, dm_on_bob)
                reply_act, guard_nodes = wait_for_node(runner, serial_b, args.step_timeout, "Bob Reply action", text="Reply")
                if find_node(guard_nodes, text="Delete") is not None or find_node(guard_nodes, text="Edit") is not None:
                    raise QaError("Bob saw Delete/Edit on Alice's message (sender-only guard violated)")
                tap_node(runner, serial_b, reply_act)
                wait_for_node(runner, serial_b, args.step_timeout, "Replying preview", text_contains="Replying to")
                send_chat_message(runner, serial_b, reply_body, args.step_timeout)
                capture_screen(runner, serial_b, shot_bob)

            def _dm_a_verify_rx_reply() -> None:
                _ensure_in_chat(serial_a, bob_name, dm_body)
                wait_for_node(runner, serial_a, args.net_timeout, "heart pill on Alice", text_contains=HEART_BASE)
                wait_for_node(runner, serial_a, args.net_timeout, "quote-reply on Alice", text=reply_body)
                capture_screen(runner, serial_a, shot_alice)
                reporter.record("SOCIAL", "Heart Reaction, Quote-Reply & Delete Guard", True, f"{HEART_EMOJI} synced, reply={reply_body!r}, Delete hidden")

            live_fns.update({
                "dm_a_send": _dm_a_send,
                "dm_b_open_and_read": _dm_b_open_and_read,
                "dm_a_read_and_sheet": _dm_a_read_and_sheet,
                "dm_b_react_and_reply": _dm_b_react_and_reply,
                "dm_a_verify_rx_reply": _dm_a_verify_rx_reply,
            })

            def _intro_b_send() -> None:
                for attempt in range(2):
                    ensure_friends_subtab(runner, serial_b, "friends", args.step_timeout)
                    intro_btn, _ = wait_for_node(runner, serial_b, args.step_timeout, "Introduce button on Bob", text="Introduce")
                    tap_node(runner, serial_b, intro_btn)
                    try:
                        wait_for_node(runner, serial_b, 8.0 if attempt == 0 else args.step_timeout, "Introduce Two Friends sheet", text="Introduce Two Friends")
                        break
                    except QaError:
                        if attempt == 1:
                            raise
                nodes = dump_ui(runner, serial_b)
                if find_node(nodes, text=alice_name) is None or find_node(nodes, text=carol_name) is None:
                    raise QaError(f"{serial_b}: expected {alice_name} and {carol_name} preselected in Introduce sheet")
                note_field = find_node(nodes, clazz="android.widget.EditText")
                if note_field is not None:
                    tap_node(runner, serial_b, note_field)
                    time.sleep(0.2)
                    input_text_chunked(runner, serial_b, f"Meet each other {run_tag}")
                    hide_keyboard_if_shown(runner, serial_b)
                send_intro, _ = wait_for_node(runner, serial_b, args.step_timeout, "Send Introduction button", text="Send Introduction")
                tap_node(runner, serial_b, send_intro)
                wait_until_absent(runner, serial_b, args.step_timeout, "Introduce sheet close", text="Introduce Two Friends")

            def _intro_a_accept() -> None:
                ensure_friends_subtab(runner, serial_a, "friends", args.step_timeout)
                hit, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.net_timeout,
                    f"Introduction Add Friend or auto-promoted friend for {carol_name}",
                    predicate=lambda n: n.text == "Add Friend" or n.content_desc == f"Message {carol_name}",
                )
                if hit.text == "Add Friend":
                    tap_node(runner, serial_a, hit)
                    time.sleep(0.6)
                    wait_for_node(runner, serial_a, args.net_timeout, f"friend {carol_name} on Friends tab", desc=f"Message {carol_name}")

            def _intro_c_promoted() -> None:
                ensure_friends_subtab(runner, serial_c, "friends", args.step_timeout)
                hit, _ = wait_for_node(
                    runner,
                    serial_c,
                    args.net_timeout,
                    f"bilateral auto-promoted friend {alice_name} on Carol",
                    predicate=lambda n: n.content_desc == f"Message {alice_name}" or n.text == "Add Friend",
                )
                if hit.text == "Add Friend":
                    tap_node(runner, serial_c, hit)
                    time.sleep(0.6)
                    wait_for_node(runner, serial_c, args.net_timeout, f"friend {alice_name} on Friends tab", desc=f"Message {alice_name}")

            def _intro_a_send_dm() -> None:
                open_new_dm(runner, serial_a, carol_name, args.step_timeout)
                send_chat_message(runner, serial_a, intro_dm, args.step_timeout)

            def _intro_c_recv_dm() -> None:
                open_conversation_row(runner, serial_c, alice_name, args.net_timeout)
                wait_for_node(runner, serial_c, args.net_timeout, "introduced direct DM on Carol", text=intro_dm)
                reporter.record("SOCIAL", "Friend Introduction & Direct DM", True, "B introduced A & C -> auto-friends -> direct DM ok")

            live_fns.update({
                "intro_b_send": _intro_b_send,
                "intro_a_accept": _intro_a_accept,
                "intro_c_promoted": _intro_c_promoted,
                "intro_a_send_dm": _intro_a_send_dm,
                "intro_c_recv_dm": _intro_c_recv_dm,
            })

            def _feed_a_publish() -> None:
                select_tab(runner, serial_a, "Home", args.step_timeout)
                fab, _ = wait_for_node(runner, serial_a, args.step_timeout, "New post FAB", desc="New post")
                tap_node(runner, serial_a, fab)

                def _attach_feed_photo() -> None:
                    attach_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Add Photo or Video", text="Add Photo or Video")
                    tap_node(runner, serial_a, attach_btn)
                    attach_image_in_picker(runner, serial_a, args.step_timeout)
                    wait_for_node(runner, serial_a, args.step_timeout, "Photo attached confirmation", text="Photo attached")

                submit_new_post_sheet_verified(
                    runner,
                    serial_a,
                    post_body,
                    args.step_timeout,
                    label="Feed Photo Post",
                    before_share=_attach_feed_photo,
                )
                wait_for_post_on_home(
                    runner,
                    serial_a,
                    post_body,
                    "Following",
                    args.step_timeout,
                    args.step_timeout,
                )
                # Verify Friends scope tab on Alice Home shows her post.
                wait_for_post_on_home(
                    runner,
                    serial_a,
                    post_body,
                    "Friends",
                    args.step_timeout,
                    args.step_timeout,
                )
                # Publish a text post and edit it via Post options -> Edit -> Save.
                fab2, _ = wait_for_node(runner, serial_a, args.step_timeout, "New post FAB for Edit Post", desc="New post")
                tap_node(runner, serial_a, fab2)
                submit_new_post_sheet_verified(
                    runner,
                    serial_a,
                    edit_post_orig,
                    args.step_timeout,
                    label="Editable Feed Post",
                )
                open_post_menu_action_on_home(
                    runner,
                    serial_a,
                    edit_post_orig,
                    "Edit",
                    args.step_timeout,
                    args.step_timeout,
                    self_name=alice_name,
                )
                wait_for_node(runner, serial_a, args.step_timeout, "Edit Post dialog", text="Edit Post")
                ed_post_field, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Edit Post EditText", clazz="android.widget.EditText"
                )
                tap_node(runner, serial_a, ed_post_field)
                time.sleep(0.2)
                clear_focused_text(runner, serial_a)
                input_text_chunked(runner, serial_a, edit_post_new)
                hide_keyboard_if_shown(runner, serial_a)
                save_post_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Save edited post button", text="Save")
                tap_node(runner, serial_a, save_post_btn)
                wait_until_absent(runner, serial_a, args.step_timeout, "Edit Post dialog dismissed", text="Edit Post")
                _, ep_nodes = wait_for_post_on_home(
                    runner,
                    serial_a,
                    edit_post_new,
                    "Following",
                    args.step_timeout,
                    args.step_timeout,
                )
                if find_node(ep_nodes, text_contains="· Edited") is None:
                    raise QaError(f"{serial_a}: edited post {edit_post_new!r} missing '· Edited' indicator")

            def _feed_b_interact() -> None:
                # Verify Friends scope tab + cross-peer Edit Post sync on Bob Home.
                wait_for_post_on_home(
                    runner,
                    serial_b,
                    edit_post_new,
                    "Friends",
                    args.step_timeout,
                    args.net_timeout,
                )
                reporter.record(
                    "SOCIAL",
                    "Feed Friends Scope & Edit Post Sync",
                    True,
                    f"Friends tab verified on A & B; edited post {edit_post_new!r} synced",
                )
                interact_with_post_on_feed(runner, serial_b, post_body, f"Nice pic from Bob {run_tag}", args.step_timeout, args.net_timeout)

            def _feed_c_interact() -> None:
                interact_with_post_on_feed(runner, serial_c, post_body, f"Great shot from Carol {run_tag}", args.step_timeout, args.net_timeout)

            def _feed_a_verify_counts() -> None:
                select_tab(runner, serial_a, "Home", args.step_timeout)
                fol_tab = find_node(dump_ui(runner, serial_a, retries=2), text="Following", predicate=lambda n: n.bounds[1] < 500)
                if fol_tab is not None:
                    tap_node(runner, serial_a, fol_tab)
                    time.sleep(0.3)
                deadline = time.monotonic() + args.net_timeout
                counts = (0, 0, 0)
                scroll_toggle = 0
                while time.monotonic() < deadline:
                    nodes = dump_ui(runner, serial_a)
                    matches = find_all_nodes(nodes, text=post_body)
                    if not matches:
                        if scroll_toggle < 8:
                            scroll_down_screen(runner, serial_a, 1650, 900)
                            scroll_toggle += 1
                            continue
                        for _ in range(4):
                            scroll_up_screen(runner, serial_a, 900, 1750)
                        scroll_toggle = 0
                        time.sleep(0.8)
                        continue
                    saw_action_bar = False
                    for p_node in matches:
                        likes = find_all_nodes(
                            nodes,
                            predicate=lambda n, ym=p_node.bounds[3]: n.content_desc in ("Like", "Unlike") and n.bounds[1] >= ym,
                        )
                        if likes:
                            saw_action_bar = True
                        cand = parse_post_action_counts(nodes, p_node)
                        counts = (max(counts[0], cand[0]), max(counts[1], cand[1]), max(counts[2], cand[2]))
                    if counts[0] >= 2 and counts[1] >= 2 and counts[2] >= 2:
                        break
                    if not saw_action_bar:
                        # Image sits between post_body and its action bar; scroll down so Reply/Repost/Like bar is visible.
                        scroll_down_screen(runner, serial_a, 1550, 950)
                        scroll_toggle += 1
                        continue
                    time.sleep(1.0)
                if not (counts[0] >= 2 and counts[1] >= 2 and counts[2] >= 2):
                    raise QaError(f"Alice post counts did not converge to >=2/2/2: got replies={counts[0]}, reposts={counts[1]}, likes={counts[2]}")
                reporter.record("SOCIAL", "Feed Image Post & Social Counts", True, f"replies={counts[0]}, reposts={counts[1]}, likes={counts[2]}")

            live_fns.update({
                "feed_a_publish": _feed_a_publish,
                "feed_b_interact": _feed_b_interact,
                "feed_c_interact": _feed_c_interact,
                "feed_a_verify_counts": _feed_a_verify_counts,
            })

            def _events_a_create() -> None:
                # v1.0.3 Party-of-One privacy: create event with 0 invitees and assert it stays host-only (0 invited).
                select_tab(runner, serial_a, "Events", args.step_timeout)
                create_solo, _ = wait_for_node(runner, serial_a, args.step_timeout, "Create Event button (Solo)", text="Create Event")
                tap_node(runner, serial_a, create_solo)
                wait_for_node(runner, serial_a, args.step_timeout, "Create Solo Event sheet", text="Event title")
                fill_labeled_edit_verified(runner, serial_a, "Event title", solo_evt_title, args.step_timeout)
                fill_labeled_edit_verified(runner, serial_a, "Address", "Private Study Room", args.step_timeout)
                publish_event_sheet_verified(runner, serial_a, args.step_timeout, label="Create Party-of-One Event")
                solo_node, solo_nodes = wait_for_event_on_events_tab(
                    runner, serial_a, solo_evt_title, "Following", args.step_timeout, args.step_timeout
                )
                if solo_node.bounds[1] > 1300:
                    scroll_down_screen(runner, serial_a, 1650, 950)
                    time.sleep(0.3)
                    solo_nodes = dump_ui(runner, serial_a, retries=2)
                    solo_node = find_node(solo_nodes, text=solo_evt_title) or solo_node
                near_solo = [
                    n.text for n in solo_nodes if solo_node.bounds[1] - 40 <= n.cy <= solo_node.bounds[3] + 220 and n.text
                ]
                if not any("1 going" in t for t in near_solo):
                    raise QaError(f"{serial_a}: Party-of-One event missing '1 going'; near={near_solo!r}")
                if any("invited" in t.lower() for t in near_solo):
                    raise QaError(f"{serial_a}: Party-of-One event auto-invited friends! near={near_solo!r}")

                # Main event with past-date/48h-deadline guards + Venue QR Check-In enabled + Bob & Carol invited.
                shared_state["evt_detail"] = test_events_past_guard_and_create(
                    runner,
                    serial_a,
                    evt_title,
                    evt_venue,
                    f"Bring snacks {run_tag}",
                    [bob_name, carol_name],
                    args.step_timeout,
                    enable_checkin=True,
                )
                # Open host "Check-In QR" dialog, verify rendered QR matrix, decode myc://checkin/v1/... via zbarimg.
                evt_node, ev_nodes = wait_for_event_on_events_tab(
                    runner, serial_a, evt_title, "Following", args.step_timeout, args.step_timeout
                )
                qr_ci_btn: Optional[UiNode] = None
                for _ in range(4):
                    ev_nodes = dump_ui(runner, serial_a, retries=2)
                    evt_node = find_node(ev_nodes, text=evt_title) or evt_node
                    cands = find_all_nodes(
                        ev_nodes,
                        text_contains="Check-In QR",
                        predicate=lambda n, ty=evt_node.bounds[1]: n.bounds[1] >= ty,
                    )
                    if cands:
                        qr_ci_btn = find_nearest_node(evt_node, cands)
                        if qr_ci_btn.cy <= 2160:
                            break
                    scroll_down_screen(runner, serial_a, 1650, 1050)
                if qr_ci_btn is None:
                    raise QaError(f"{serial_a}: 'Check-In QR' button not found on {evt_title!r}")
                tap_node(runner, serial_a, qr_ci_btn)
                wait_for_node(runner, serial_a, args.step_timeout, "Venue Check-In QR dialog", text="Venue Check-In QR")
                wait_for_node(runner, serial_a, args.step_timeout, "Print QR button (QR matrix ready)", text="Print QR")
                time.sleep(0.35)
                checkin_uri = decode_qr_from_screenshot(
                    runner, serial_a, temp_dir, "event_checkin_qr.png", "myc://checkin/v1/"
                )
                shared_state["evt_checkin_uri"] = checkin_uri
                done_ci, _ = wait_for_node(runner, serial_a, args.step_timeout, "Done button on Venue Check-In QR", text="Done")
                tap_node(runner, serial_a, done_ci)
                wait_until_absent(runner, serial_a, args.step_timeout, "Venue Check-In QR dialog closed", text="Venue Check-In QR")

            def _events_b_chat_send() -> None:
                select_tab(runner, serial_b, "Messages", args.step_timeout)
                title_node, b_ev_nodes = wait_for_event_on_events_tab(
                    runner, serial_b, evt_title, "Following", args.step_timeout, args.net_timeout
                )
                # Causal Party-of-One privacy check: evt_title arrived, so solo_evt_title MUST NOT be visible on Bob.
                if find_node(b_ev_nodes, text=solo_evt_title) is not None:
                    raise QaError(f"{serial_b}: Party-of-One event {solo_evt_title!r} leaked to uninvited friend Bob!")
                # Bring evt_title near the top of the viewport so its RSVP buttons & venue aren't confused with grp_evt_title.
                for _ in range(3):
                    cur = dump_ui(runner, serial_b, retries=2)
                    t_now = find_node(cur, text=evt_title)
                    if t_now is None:
                        break
                    title_node = t_now
                    if title_node.bounds[1] <= 900:
                        break
                    scroll_down_screen(runner, serial_b, 1650, 950)
                    time.sleep(0.25)

                def _find_on_evt_card(
                    *,
                    text: Optional[str] = None,
                    text_contains: Optional[str] = None,
                    desc: Optional[str] = None,
                    timeout: float = args.step_timeout,
                    label: str = "",
                ) -> UiNode:
                    dl = time.monotonic() + timeout
                    last_ns: list[UiNode] = []
                    while time.monotonic() < dl:
                        ns = dump_ui(runner, serial_b, retries=2)
                        last_ns = ns
                        t = find_node(ns, text=evt_title)
                        if t is not None:
                            cands = find_all_nodes(
                                ns,
                                text=text,
                                text_contains=text_contains,
                                desc=desc,
                                predicate=lambda n, ty=t.bounds[1]: n.bounds[1] >= ty,
                            )
                            if cands:
                                return find_nearest_node(t, cands)
                        time.sleep(0.45)
                    sample = ", ".join(repr(n.label) for n in last_ns[:28] if n.label)
                    raise QaError(f"{serial_b}: timed out waiting for {label} on {evt_title!r}; visible=[{sample}]")

                _find_on_evt_card(text_contains='RSVP "Going" to see', label="venue locked before Going")

                # Verify Maybe RSVP state before switching to Going (venue stays locked, count updates to 1 maybe).
                b_maybe = _find_on_evt_card(text="Maybe", label="Bob Maybe button")
                tap_node(runner, serial_b, b_maybe)
                _find_on_evt_card(text_contains="1 maybe", label="1 maybe count on Bob")
                _find_on_evt_card(text_contains='RSVP "Going" to see', label="venue stays locked under Maybe")

                b_going = _find_on_evt_card(text="Going", label="Bob Going button")
                tap_node(runner, serial_b, b_going)
                wait_for_node(runner, serial_b, args.net_timeout, "unlocked venue on Bob", text=evt_venue)
                _find_on_evt_card(desc="Open in Maps", label="Open in Maps icon")

                # v1.0.3 Venue QR Check-In: Bob taps Check In, submits Alice's decoded myc://checkin/v1/... code.
                checkin_uri = str(shared_state["evt_checkin_uri"])
                if not checkin_uri.startswith("myc://checkin/v1/"):
                    raise QaError("Alice's Venue Check-In URI was not captured")
                ci_btn: Optional[UiNode] = None
                for _ in range(4):
                    cur = dump_ui(runner, serial_b, retries=2)
                    t = find_node(cur, text=evt_title)
                    if t is not None:
                        cands = find_all_nodes(
                            cur,
                            text="Check In",
                            predicate=lambda n, ty=t.bounds[1]: n.bounds[1] >= ty and n.cy <= 2160,
                        )
                        if cands:
                            ci_btn = find_nearest_node(t, cands)
                            break
                    else:
                        ci_btn = find_node(cur, text="Check In", predicate=lambda n: n.cy <= 2160)
                        if ci_btn is not None:
                            break
                    scroll_down_screen(runner, serial_b, 1650, 1050)
                if ci_btn is None:
                    raise QaError(f"{serial_b}: 'Check In' button not found on {evt_title!r}")
                tap_node(runner, serial_b, ci_btn)
                wait_for_node(runner, serial_b, args.step_timeout, "Check In paste field", text="Or paste check-in code")
                fill_labeled_edit_verified(runner, serial_b, "Or paste check-in code", checkin_uri, args.step_timeout)
                ci_confirm_nodes = find_all_nodes(dump_ui(runner, serial_b, retries=2), text="Check In")
                if not ci_confirm_nodes:
                    raise QaError(f"{serial_b}: Check In confirm button missing in Check In dialog")
                tap_node(runner, serial_b, max(ci_confirm_nodes, key=lambda n: n.bounds[1]))
                wait_until_absent(runner, serial_b, args.step_timeout, "Check In dialog dismissed", text="Or paste check-in code")
                wait_for_node(runner, serial_b, args.step_timeout, "Checked in badge on Bob", text_contains="Checked in")

                if find_node(dump_ui(runner, serial_b), text="Add to Calendar") is None:
                    scroll_down_screen(runner, serial_b, 1600, 1000)
                wait_for_node(runner, serial_b, args.step_timeout, "Add to Calendar action", text="Add to Calendar")
                if find_node(dump_ui(runner, serial_b), text="Event Chat") is None:
                    scroll_up_screen(runner, serial_b, 900, 1600)
                b_chat = _find_on_evt_card(text="Event Chat", label="Bob Event Chat button")
                tap_node(runner, serial_b, b_chat)
                send_chat_message(runner, serial_b, evt_msg_b, args.step_timeout)

            def _events_c_decline() -> None:
                title_node, _ = wait_for_event_on_events_tab(
                    runner, serial_c, evt_title, "Following", args.step_timeout, args.net_timeout
                )
                for _ in range(3):
                    cur = dump_ui(runner, serial_c, retries=2)
                    t_now = find_node(cur, text=evt_title)
                    if t_now is None:
                        break
                    title_node = t_now
                    if title_node.bounds[1] <= 900:
                        break
                    scroll_down_screen(runner, serial_c, 1650, 950)
                    time.sleep(0.25)
                c_nodes = dump_ui(runner, serial_c, retries=2)
                c_no_cands = find_all_nodes(
                    c_nodes,
                    text="Not going",
                    predicate=lambda n, ty=title_node.bounds[1]: n.bounds[1] >= ty,
                )
                if not c_no_cands:
                    c_no, _ = wait_for_node(runner, serial_c, args.step_timeout, "Carol Not going button", text="Not going")
                else:
                    c_no = find_nearest_node(title_node, c_no_cands)
                tap_node(runner, serial_c, c_no)
                wait_for_node(runner, serial_c, args.step_timeout, "Carol collapsed declined event", desc="Expand declined event")
                capture_screen(runner, serial_c, shot_carol)

            def _events_a_chat_reply() -> None:
                select_tab(runner, serial_a, "Events", args.step_timeout)
                wait_for_event_on_events_tab(runner, serial_a, evt_title, "Following", args.step_timeout, args.step_timeout)
                wait_for_node(
                    runner,
                    serial_a,
                    args.net_timeout,
                    "Bob's Venue QR check-in synced on Alice ('1 checked in')",
                    text_contains="1 checked in",
                )
                reporter.record(
                    "SOCIAL",
                    "Events Party-of-One, Maybe RSVP & Venue QR Check-In",
                    True,
                    f"solo={solo_evt_title!r} private, Maybe->Going ok, QR decoded & Bob checked in -> '1 checked in' synced",
                )
                _ensure_in_event_chat(serial_a)
                wait_for_node(runner, serial_a, args.net_timeout, "Bob Event Chat msg on Alice", text=evt_msg_b)
                send_chat_message(runner, serial_a, evt_msg_a, args.step_timeout)
                press_back(runner, serial_a)
                wait_for_node(runner, serial_a, args.step_timeout, "Alice back on Events", text="Upcoming Events")

            def _events_b_verify_back() -> None:
                _ensure_in_event_chat(serial_b, via_messages_first=True)
                wait_for_node(runner, serial_b, args.net_timeout, "Alice Event Chat reply on Bob", text=evt_msg_a)
                # Verify 1-tap Event Chat header -> Event Focus navigation ('Event' pill or 1-tap title; zero toast gate).
                chat_nodes = dump_ui(runner, serial_b, retries=2)
                evt_hdr_jump = (
                    find_node(
                        chat_nodes,
                        predicate=lambda n: n.text == "Event" and n.bounds[1] < 420,
                    )
                    or find_node(
                        chat_nodes,
                        predicate=lambda n: (
                            n.bounds[1] < 420
                            and "event" in (n.content_desc or "").lower()
                            and "back" not in (n.content_desc or "").lower()
                        ),
                    )
                    or find_node(
                        chat_nodes,
                        predicate=lambda n: n.text == evt_title and n.bounds[1] < 420,
                    )
                )
                if evt_hdr_jump is None:
                    raise QaError(f"{serial_b}: Event Chat header 'Event' pill / title missing on {evt_title!r}")
                tap_node(runner, serial_b, evt_hdr_jump)
                wait_until_absent(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "1-tap Event Chat header jumps out of ChatThread to Event Focus",
                    desc="Attach photo, video, or file",
                )
                _, focus_nodes = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    f"focused Event card {evt_title!r} on Events",
                    predicate=lambda n: n.text in (evt_title, evt_venue, "Upcoming Events"),
                )
                # Re-enter Event Chat directly from focused card and verify Back -> Events reversibility.
                reopen_chat = find_node(focus_nodes, text="Event Chat")
                if reopen_chat is None:
                    _ensure_in_event_chat(serial_b, via_messages_first=False)
                else:
                    tap_node(runner, serial_b, reopen_chat)
                    wait_for_chat_composer(runner, serial_b, args.step_timeout)
                press_back(runner, serial_b)
                after_back = wait_until_absent(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Back from Event Chat exits ChatThread",
                    desc="Attach photo, video, or file",
                )
                if find_node(after_back, text="Upcoming Events") is None:
                    clear_focus = (
                        find_node(after_back, desc_contains="Back")
                        or find_node(after_back, text_contains="all events")
                        or find_node(after_back, text_contains="All events")
                    )
                    if clear_focus is not None:
                        tap_node(runner, serial_b, clear_focus)
                    wait_for_node(
                        runner, serial_b, args.step_timeout, "Back from Event Chat lands on Events", text="Upcoming Events"
                    )
                reporter.record(
                    "SOCIAL",
                    "Events Full Lifecycle & Back->Events",
                    True,
                    f"{shared_state['evt_detail']}; Maybe->Going venue unlocked; QR check-in; Carol collapsed; 1-tap Event Focus + Back->Events ok",
                )

            live_fns.update({
                "events_a_create": _events_a_create,
                "events_b_chat_send": _events_b_chat_send,
                "events_c_decline": _events_c_decline,
                "events_a_chat_reply": _events_a_chat_reply,
                "events_b_verify_back": _events_b_verify_back,
            })

            def _wall_b_post() -> None:
                wait_for_friend_visible(runner, serial_b, alice_name, args.step_timeout)
                a_card, _ = wait_for_node(runner, serial_b, args.step_timeout, "Alice card on Bob Friends", text=alice_name)
                tap_node(runner, serial_b, a_card)
                wait_for_node(runner, serial_b, args.step_timeout, "Alice profile on Bob", text=alice_name)
                wall_ed: Optional[UiNode] = None
                for _ in range(6):
                    nodes = dump_ui(runner, serial_b)
                    if find_node(nodes, text="Profile Wall") is not None:
                        wall_ed = find_edit_below_label(nodes, "Profile Wall")
                        if wall_ed is not None:
                            break
                    scroll_down_screen(runner, serial_b)
                if wall_ed is None:
                    raise QaError("Bob could not find Profile Wall composer on Alice's profile")
                tap_node(runner, serial_b, wall_ed)
                time.sleep(0.2)
                input_text_chunked(runner, serial_b, wall_note)
                hide_keyboard_if_shown(runner, serial_b)
                post_wall_btn, _ = wait_for_node(runner, serial_b, args.step_timeout, "Wall Post button", text="Post")
                tap_node(runner, serial_b, post_wall_btn)
                wait_for_node(runner, serial_b, args.step_timeout, "Bob wall note posted", text=wall_note)

            def _wall_a_interact() -> None:
                select_tab(runner, serial_a, "Profile", args.step_timeout)
                a_wall_node: Optional[UiNode] = None
                for _ in range(6):
                    nodes = dump_ui(runner, serial_a)
                    hit = find_node(nodes, text=wall_note)
                    if hit is not None:
                        a_wall_node = hit
                        break
                    scroll_down_screen(runner, serial_a)
                if a_wall_node is None:
                    a_wall_node, _ = wait_for_node(runner, serial_a, args.net_timeout, "Bob wall note on Alice Profile", text=wall_note)
                a_nodes = dump_ui(runner, serial_a)
                w_like_btns = find_all_nodes(a_nodes, desc="Like", predicate=lambda n: n.bounds[1] >= a_wall_node.bounds[1])
                if not w_like_btns:
                    scroll_down_screen(runner, serial_a, 1400, 1000)
                    a_nodes = dump_ui(runner, serial_a)
                    a_wall_node = find_node(a_nodes, text=wall_note) or a_wall_node
                    w_like_btns = find_all_nodes(a_nodes, desc="Like", predicate=lambda n: n.bounds[1] >= a_wall_node.bounds[1])
                if not w_like_btns:
                    raise QaError("Alice could not find Like button on Bob's wall note")
                tap_node(runner, serial_a, find_nearest_node(a_wall_node, w_like_btns))
                wait_for_node(runner, serial_a, args.step_timeout, "Unlike on wall note", desc="Unlike")
                tap_node(runner, serial_a, a_wall_node)
                wait_for_node(runner, serial_a, args.step_timeout, "wall note thread", text="Post")
                w_reply_ed, _ = wait_for_node(runner, serial_a, args.step_timeout, "wall reply EditText", clazz="android.widget.EditText")
                tap_node(runner, serial_a, w_reply_ed)
                time.sleep(0.2)
                input_text_chunked(runner, serial_a, f"Thanks Bob {run_tag}")
                hide_keyboard_if_shown(runner, serial_a)
                w_reply_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "wall Reply button", text="Reply")
                tap_node(runner, serial_a, w_reply_btn)
                wait_for_node(runner, serial_a, args.step_timeout, "Alice wall reply", text=f"Thanks Bob {run_tag}")
                press_back(runner, serial_a)
                reporter.record("SOCIAL", "Profile Wall Note & Interaction", True, f"note={wall_note!r}, Alice liked + replied")

            live_fns.update({
                "wall_b_post": _wall_b_post,
                "wall_a_interact": _wall_a_interact,
            })

            # ---------------------------------------------------------------
            # Groups 3-Peer WoT Lifecycle (10 fine-grained steps)
            # ---------------------------------------------------------------
            def _open_group_card(serial: str, timeout: float, label: str) -> None:
                """Open the actual Group card (ignoring any Group Invites card with the same title)."""
                deadline = time.monotonic() + timeout
                last_nodes: list[UiNode] = []
                while time.monotonic() < deadline:
                    nodes = dump_ui(runner, serial, retries=2)
                    last_nodes = nodes
                    matches = find_all_nodes(nodes, text=grp_title)
                    non_pending: list[UiNode] = []
                    for m in matches:
                        is_pending_card = any(
                            0 <= (o.bounds[1] - m.bounds[1]) <= 180
                            and (
                                "Group Invites" in (o.text or "")
                                or "Pending" in (o.text or "")
                                or "Invited " in (o.text or "")
                                or "invited you" in (o.text or "").lower()
                            )
                            for o in nodes
                        )
                        if not is_pending_card:
                            non_pending.append(m)
                    if non_pending:
                        tap_node(runner, serial, max(non_pending, key=lambda n: n.bounds[1]))
                        return
                    time.sleep(0.45)
                sample = ", ".join(repr(n.label) for n in last_nodes[:28] if n.label)
                raise QaError(f"{serial}: timed out waiting for {label}; visible=[{sample}]")

            def _grp_a_create() -> None:
                ensure_friends_subtab(runner, serial_a, "groups", args.step_timeout)
                new_grp, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "New Group button on Alice",
                    predicate=lambda n: n.text in ("New Group", "Create Group"),
                )
                tap_node(runner, serial_a, new_grp)
                wait_for_node(runner, serial_a, args.step_timeout, "Create Group dialog", text="Create Group")
                title_ed, _ = wait_for_node(runner, serial_a, args.step_timeout, "Group name EditText", clazz="android.widget.EditText")
                tap_node(runner, serial_a, title_ed)
                time.sleep(0.2)
                input_text_chunked(runner, serial_a, grp_title)
                hide_keyboard_if_shown(runner, serial_a)

                # Select "Members can invite" so Bob has WoT vouch permission to add Carol.
                vouch_chip, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Members can invite policy chip",
                    text="Members can invite",
                )
                tap_node(runner, serial_a, vouch_chip)
                time.sleep(0.25)

                # Verify "Enable group chat" switch is ON.
                chat_lbl, dlg_nodes = wait_for_node(runner, serial_a, args.step_timeout, "Enable group chat row", text="Enable group chat")
                chat_sw = find_switch_near(dlg_nodes, chat_lbl)
                if not chat_sw.checked:
                    tap_node(runner, serial_a, chat_sw)
                    time.sleep(0.25)

                # Select Bob under Add friends.
                bob_row: Optional[UiNode] = None
                for _ in range(4):
                    dlg_nodes = dump_ui(runner, serial_a)
                    bob_row = find_node(dlg_nodes, text=bob_name)
                    if bob_row is not None:
                        break
                    scroll_down_screen(runner, serial_a, 1550, 950)
                if bob_row is None:
                    raise QaError(f"{serial_a}: Bob not found in Create Group friend picker")
                tap_node(runner, serial_a, bob_row)
                wait_for_node(runner, serial_a, args.step_timeout, "Add friends (1) counter", text="Add friends (1)")

                create_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Create button", text="Create")
                tap_node(runner, serial_a, create_btn)

                # Create Group Event BEFORE Carol is vouched so we prove late-joiner propagation upon induction!
                _open_group_card(serial_a, args.step_timeout, f"created group {grp_title!r}")
                ev_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Create Group Event button", text="Create Group Event")
                tap_node(runner, serial_a, ev_btn)
                wait_for_node(runner, serial_a, args.step_timeout, "Create Group Event sheet", text="Event title")
                fill_labeled_edit_verified(runner, serial_a, "Event title", grp_evt_title, args.step_timeout)
                fill_labeled_edit_verified(runner, serial_a, "Address", grp_evt_venue, args.step_timeout)
                if find_edit_below_label(dump_ui(runner, serial_a, retries=2), "Details") is not None:
                    fill_labeled_edit_verified(runner, serial_a, "Details", f"Guild gathering {run_tag}", args.step_timeout)
                publish_event_sheet_verified(runner, serial_a, args.step_timeout, label="Create Group Event")
                wait_for_event_on_events_tab(
                    runner, serial_a, grp_evt_title, "Following", args.step_timeout, args.step_timeout
                )

            def _grp_b_verify_and_vouch_c() -> None:
                accept_pending_group_induction(runner, serial_b, grp_title, args.net_timeout, args.step_timeout)
                # Ensure pre-existing Group Event propagated from Alice -> Bob before Bob vouches Carol,
                # so Bob's induction reconciliation forwards the Group Event to late-joiner Carol.
                wait_for_event_on_events_tab(
                    runner, serial_b, grp_evt_title, "Following", args.step_timeout, args.net_timeout
                )
                ensure_friends_subtab(runner, serial_b, "groups", args.step_timeout)
                _open_group_card(serial_b, args.net_timeout, f"group {grp_title!r} synced on Bob")
                induct_btn, _ = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Invite Friend button on Bob",
                    predicate=lambda n: n.text in ("Invite Friend", "Induct Friend"),
                )
                tap_node(runner, serial_b, induct_btn)
                wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Invite Friend picker header",
                    predicate=lambda n: "Invite a friend to" in n.text or "Induct a friend into" in n.text,
                )
                carol_opt, _ = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Carol option in induct picker",
                    predicate=lambda n: n.text == carol_name and n.bounds[1] >= 400,
                )
                tap_node(runner, serial_b, carol_opt)
                time.sleep(0.5)
                press_back(runner, serial_b)
                wait_for_node(runner, serial_b, args.step_timeout, "Bob Groups list after induct", text="New Group")

            def _grp_c_verify_vouched() -> None:
                accept_pending_group_induction(runner, serial_c, grp_title, args.net_timeout, args.step_timeout)
                # Verify pre-existing Group Event propagated to late-joiner Carol upon induction!
                wait_for_event_on_events_tab(
                    runner, serial_c, grp_evt_title, "Following", args.step_timeout, args.net_timeout
                )

            def _submit_group_post_from_sheet(serial: str, body_text: str, label: str) -> None:
                submit_new_post_sheet_verified(runner, serial, body_text, args.step_timeout, label=label)

            def _grp_a_post() -> None:
                ensure_friends_subtab(runner, serial_a, "groups", args.step_timeout)
                _open_group_card(serial_a, args.step_timeout, f"group {grp_title!r} on Alice")
                post_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Post to Group button", text="Post to Group")
                tap_node(runner, serial_a, post_btn)
                _submit_group_post_from_sheet(serial_a, grp_post_body, "Group Post")
                wait_for_post_on_home(
                    runner,
                    serial_a,
                    grp_post_body,
                    "Following",
                    args.step_timeout,
                    args.step_timeout,
                )

            def _grp_b_verify_post_and_chat() -> None:
                _, h_nodes = wait_for_post_on_home(
                    runner,
                    serial_b,
                    grp_post_body,
                    "Following",
                    args.step_timeout,
                    args.net_timeout,
                )
                if find_node(h_nodes, text=grp_title) is None:
                    raise QaError(f"{serial_b}: group chip {grp_title!r} missing on group post {grp_post_body!r}")
                open_conversation_row(runner, serial_b, grp_title, args.net_timeout, channel_filter="Groups")
                send_chat_message(runner, serial_b, grp_chat_body, args.step_timeout)

            def _wait_chat_bubble(serial: str, text_val: str, timeout_s: float, label_desc: str) -> UiNode:
                dl = time.monotonic() + timeout_s
                last_nodes: list[UiNode] = []
                while time.monotonic() < dl:
                    nodes = dump_ui(runner, serial, retries=2)
                    last_nodes = nodes
                    hdr_bottoms = [
                        h.bounds[3]
                        for h in nodes
                        if h.content_desc
                        in ("Back to Messages", "Conversation options", "Expand participants", "Collapse participants")
                    ]
                    min_y = max(hdr_bottoms) if hdr_bottoms else 285
                    hit = find_node(
                        nodes,
                        text=text_val,
                        predicate=lambda n, my=min_y: n.bounds[1] >= my and n.clazz != "android.widget.EditText",
                    )
                    if hit is not None:
                        return hit
                    time.sleep(0.4)
                sample = ", ".join(repr(n.label) for n in last_nodes[:36] if n.label)
                raise QaError(f"{serial}: timed out waiting for {label_desc}; visible=[{sample}]")

            def _grp_c_verify_chat_and_react() -> None:
                open_conversation_row(runner, serial_c, grp_title, args.net_timeout, channel_filter="Groups")
                msg_node = _wait_chat_bubble(
                    serial_c, grp_chat_body, args.net_timeout, f"group chat {grp_chat_body!r} on Carol"
                )
                tap_node(runner, serial_c, msg_node)
                heart_btn, _ = wait_for_node(runner, serial_c, args.step_timeout, "heart quick reaction in Group Chat", text_contains=HEART_BASE)
                tap_node(runner, serial_c, heart_btn)
                wait_until_absent(runner, serial_c, args.step_timeout, "Group Chat reaction picker dismissed", text="Reply")
                wait_for_node(runner, serial_c, args.step_timeout, "heart pill in Group Chat on Carol", text_contains=HEART_BASE)

                msg_node = _wait_chat_bubble(
                    serial_c, grp_chat_body, args.step_timeout, f"group chat bubble {grp_chat_body!r}"
                )
                long_press_node(runner, serial_c, msg_node)
                _, guard_nodes = wait_for_node(runner, serial_c, args.step_timeout, "Carol Group Chat Reply action", text="Reply")
                if find_node(guard_nodes, text="Delete") is not None or find_node(guard_nodes, text="Edit") is not None:
                    raise QaError("Carol saw Delete/Edit on Bob's Group Chat message (sender-only guard violated)")
                tap_node(runner, serial_c, msg_node)
                time.sleep(0.3)

            def _grp_a_verify_chat_and_create_event() -> None:
                open_conversation_row(runner, serial_a, grp_title, args.net_timeout, channel_filter="Groups")
                _wait_chat_bubble(
                    serial_a, grp_chat_body, args.net_timeout, f"group chat {grp_chat_body!r} on Alice"
                )
                wait_for_node(runner, serial_a, args.net_timeout, "heart reaction in Group Chat on Alice", text_contains=HEART_BASE)

            def _grp_b_verify_group_event_unlock() -> None:
                title_node, ev_nodes = wait_for_event_on_events_tab(
                    runner,
                    serial_b,
                    grp_evt_title,
                    "Following",
                    args.step_timeout,
                    args.net_timeout,
                )
                # Bring card near top half so chip, locked notice, and Going button are all visible.
                if title_node.bounds[1] > 1100:
                    scroll_down_screen(runner, serial_b, 1650, 900)
                    ev_nodes = dump_ui(runner, serial_b)
                    title_node = find_node(ev_nodes, text=grp_evt_title) or title_node
                if find_node(ev_nodes, text=grp_title) is None:
                    raise QaError(f"{serial_b}: group event {grp_evt_title!r} missing {grp_title!r} badge")
                lock_notices = find_all_nodes(
                    ev_nodes,
                    text_contains='RSVP "Going" to see',
                    predicate=lambda n, ty=title_node.bounds[1]: n.bounds[1] >= ty,
                )
                if not lock_notices:
                    scroll_down_screen(runner, serial_b, 1500, 1000)
                    ev_nodes = dump_ui(runner, serial_b)
                    title_node = find_node(ev_nodes, text=grp_evt_title) or title_node
                    lock_notices = find_all_nodes(
                        ev_nodes,
                        text_contains='RSVP "Going" to see',
                        predicate=lambda n, ty=title_node.bounds[1]: n.bounds[1] >= ty,
                    )
                if not lock_notices:
                    raise QaError(f"{serial_b}: group event {grp_evt_title!r} venue was not locked before Going")
                going_btns = find_all_nodes(
                    ev_nodes,
                    text="Going",
                    predicate=lambda n, ty=title_node.bounds[1]: n.bounds[1] >= ty,
                )
                if not going_btns:
                    raise QaError(f"{serial_b}: Going button not found on group event {grp_evt_title!r}")
                tap_node(runner, serial_b, find_nearest_node(title_node, going_btns))
                wait_for_node(runner, serial_b, args.net_timeout, f"unlocked group event venue {grp_evt_venue!r}", text=grp_evt_venue)

            def _grp_a_evict_branch() -> None:
                ensure_friends_subtab(runner, serial_a, "groups", args.step_timeout)
                _open_group_card(serial_a, args.step_timeout, f"group {grp_title!r} on Alice")
                wait_for_node(runner, serial_a, args.step_timeout, "Group Detail sheet", text="Group Feed")
                wait_for_node(
                    runner,
                    serial_a,
                    args.net_timeout,
                    "group shows all 3 members before branch eviction",
                    predicate=lambda n: n.text == "Members (3)" or n.text.startswith("3 members"),
                )

                _, screen_h = get_screen_size(runner, serial_a)
                max_tap_cy = int(screen_h * 0.93)
                bob_opt: Optional[UiNode] = None
                row_dl = time.monotonic() + args.net_timeout
                last_nodes: list[UiNode] = []
                scroll_steps = 0
                while time.monotonic() < row_dl:
                    g_nodes = dump_ui(runner, serial_a, retries=2)
                    last_nodes = g_nodes
                    if find_node(g_nodes, text="Group Feed") is None and find_node(g_nodes, text_contains="Members (") is None:
                        _open_group_card(serial_a, args.step_timeout, f"reopen group {grp_title!r} on Alice")
                        wait_for_node(runner, serial_a, args.step_timeout, "Group Detail sheet", text="Group Feed")
                        scroll_steps = 0
                        continue
                    mem_hdr = find_node(g_nodes, text_contains="Members (")
                    sub_nodes = [n for n in g_nodes if n.bounds[1] >= mem_hdr.bounds[1]] if mem_hdr is not None else g_nodes
                    row_hit = find_row_option(sub_nodes, bob_name, "Member options", max_dy=180)
                    if row_hit is not None:
                        _, opt = row_hit
                        # ModalBottomSheet floats above the app bottom bar and often fits on screen with
                        # scrollState.maxValue == 0 (where the 3rd member card sits at cy ~2190..2250).
                        # Nudge at most once and break — never `continue` on a stationary non-scrolling sheet.
                        if opt.cy > max_tap_cy:
                            scroll_down_screen(runner, serial_a, 1800, 1200)
                            g_nodes2 = dump_ui(runner, serial_a, retries=2)
                            mem_hdr2 = find_node(g_nodes2, text_contains="Members (")
                            sub2 = [n for n in g_nodes2 if n.bounds[1] >= mem_hdr2.bounds[1]] if mem_hdr2 is not None else g_nodes2
                            hit2 = find_row_option(sub2, bob_name, "Member options", max_dy=180)
                            bob_opt = hit2[1] if hit2 is not None else opt
                            break
                        if opt.cy < 280:
                            scroll_up_screen(runner, serial_a, 1150, 1500)
                            g_nodes2 = dump_ui(runner, serial_a, retries=2)
                            mem_hdr2 = find_node(g_nodes2, text_contains="Members (")
                            sub2 = [n for n in g_nodes2 if n.bounds[1] >= mem_hdr2.bounds[1]] if mem_hdr2 is not None else g_nodes2
                            hit2 = find_row_option(sub2, bob_name, "Member options", max_dy=180)
                            bob_opt = hit2[1] if hit2 is not None else opt
                            break
                        bob_opt = opt
                        break
                    if scroll_steps < 5:
                        scroll_down_screen(runner, serial_a, 1800, 1050)
                        scroll_steps += 1
                    else:
                        # Reset sheet scroll deterministically without multi-swipe downward drag-dismissal.
                        if find_node(g_nodes, text="Group Feed") is not None or find_node(g_nodes, text_contains="Members (") is not None:
                            press_back(runner, serial_a)
                        _open_group_card(serial_a, args.step_timeout, f"reopen group {grp_title!r} on Alice")
                        wait_for_node(runner, serial_a, args.step_timeout, "Group Detail sheet", text="Group Feed")
                        scroll_steps = 0
                    time.sleep(0.3)
                if bob_opt is None:
                    named = [repr(n.label) for n in last_nodes if n.text or n.content_desc]
                    sample = ", ".join(named[:40])
                    raise QaError(f"{serial_a}: Bob member row/options not found in {grp_title!r}; visible=[{sample}]")
                tap_node(runner, serial_a, bob_opt)
                evict_item, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Remove & invited guests menu item",
                    text="Remove & invited guests",
                )
                tap_node(runner, serial_a, evict_item)
                confirm_delete_dialog(
                    runner,
                    serial_a,
                    args.step_timeout,
                    expected_title=f"Remove {bob_name} & invited guests?",
                    confirm_label="Remove",
                )

                # Confirm BOTH Bob and Carol evicted in one branch commit -> Members (1).
                wait_for_node(runner, serial_a, args.step_timeout, "Members (1) after branch eviction", text="Members (1)")

                # Scroll back up gently in Group Detail (re-opening card if sheet drag-dismissed) and publish post-eviction PCS secret post.
                post_btn: Optional[UiNode] = None
                for _ in range(5):
                    g_nodes = dump_ui(runner, serial_a)
                    post_btn = find_node(g_nodes, text="Post to Group")
                    if post_btn is not None:
                        break
                    if find_node(g_nodes, text="Group Feed") is None:
                        _open_group_card(serial_a, args.step_timeout, f"reopen group {grp_title!r} after eviction")
                        time.sleep(0.4)
                        continue
                    scroll_up_screen(runner, serial_a, 1150, 1500)
                if post_btn is None:
                    raise QaError(f"{serial_a}: Post to Group button not found after branch eviction")
                tap_node(runner, serial_a, post_btn)
                _submit_group_post_from_sheet(serial_a, grp_pcs_secret, "PCS Group Post")
                wait_for_post_on_home(
                    runner,
                    serial_a,
                    grp_pcs_secret,
                    "Following",
                    args.step_timeout,
                    args.step_timeout,
                )

            def _grp_c_verify_evicted() -> None:
                # Poll briefly for mesh gossip, asserting evicted Carol CANNOT decrypt post-eviction PCS post.
                select_tab(runner, serial_c, "Home", args.step_timeout)
                pcs_poll_dl = time.monotonic() + 0.8
                while time.monotonic() < pcs_poll_dl:
                    if find_node(dump_ui(runner, serial_c, retries=2), text=grp_pcs_secret) is not None:
                        raise QaError(
                            f"{serial_c}: evicted Carol decrypted post-eviction group post {grp_pcs_secret!r} (PCS violated!)"
                        )
                    time.sleep(0.25)
                # Also check Groups tab and leave locally if cached so Carol's Groups list is clean.
                ensure_friends_subtab(runner, serial_c, "groups", args.step_timeout)
                cached_card = find_node(dump_ui(runner, serial_c), text=grp_title)
                evict_mode = "removed_from_list"
                if cached_card is not None:
                    evict_mode = "pcs_locked_left_cleanly"
                    tap_node(runner, serial_c, cached_card)
                    wait_for_node(runner, serial_c, args.step_timeout, "Group Detail on Carol", text="Group Feed")
                    if find_node(dump_ui(runner, serial_c), text=grp_pcs_secret) is not None:
                        raise QaError(f"{serial_c}: evicted Carol saw PCS secret inside Group Detail!")
                    leave_btn: Optional[UiNode] = None
                    for _ in range(5):
                        leave_btn = find_node(dump_ui(runner, serial_c), text="Leave Group")
                        if leave_btn is not None:
                            if leave_btn.cy > 2220:
                                scroll_down_screen(runner, serial_c, 1650, 1050)
                                leave_btn = find_node(dump_ui(runner, serial_c), text="Leave Group") or leave_btn
                            break
                        scroll_down_screen(runner, serial_c, 1650, 950)
                    if leave_btn is not None:
                        tap_node(runner, serial_c, leave_btn)
                        confirm_leave, _ = wait_for_node(runner, serial_c, args.step_timeout, "Leave confirm button", text="Leave")
                        tap_node(runner, serial_c, confirm_leave)
                        wait_until_absent(runner, serial_c, args.step_timeout, f"{grp_title!r} removed after Leave", text=grp_title)
                    elif find_node(dump_ui(runner, serial_c, retries=2), text="Group Feed") is not None:
                        press_back(runner, serial_c)
                reporter.record(
                    "SOCIAL",
                    "Groups 3-Peer WoT Lifecycle & Branch Eviction",
                    True,
                    f"group={grp_title!r}, induction_only=True, late_joiner_event=True, Bob vouched Carol, post+chat+{HEART_EMOJI}+event unlock, branch eviction PCS ok ({evict_mode})",
                )

            live_fns.update({
                "grp_a_create": _grp_a_create,
                "grp_b_verify_and_vouch_c": _grp_b_verify_and_vouch_c,
                "grp_c_verify_vouched": _grp_c_verify_vouched,
                "grp_a_post": _grp_a_post,
                "grp_b_verify_post_and_chat": _grp_b_verify_post_and_chat,
                "grp_c_verify_chat_and_react": _grp_c_verify_chat_and_react,
                "grp_a_verify_chat_and_create_event": _grp_a_verify_chat_and_create_event,
                "grp_b_verify_group_event_unlock": _grp_b_verify_group_event_unlock,
                "grp_a_evict_branch": _grp_a_evict_branch,
                "grp_c_verify_evicted": _grp_c_verify_evicted,
            })

            # ---------------------------------------------------------------
            # Messages Filter Chips Parity (1 step)
            # ---------------------------------------------------------------
            def _msg_a_filter_chips() -> None:
                select_tab(runner, serial_a, "Messages", args.step_timeout)
                # DMs filter
                dms_chip, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "DMs filter chip",
                    text="DMs", predicate=lambda n: n.bounds[1] < 650,
                )
                tap_node(runner, serial_a, dms_chip)
                time.sleep(0.4)
                _, dm_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "Bob DM under DMs filter",
                    predicate=lambda n: n.text == bob_name and n.bounds[1] >= 285,
                )
                if find_node(dm_nodes, text=grp_title, predicate=lambda n: n.bounds[1] >= 285) is not None:
                    raise QaError("Messages 'DMs' filter leaked group conversation")
                if find_node(dm_nodes, text=evt_title, predicate=lambda n: n.bounds[1] >= 285) is not None:
                    raise QaError("Messages 'DMs' filter leaked event conversation")

                # Groups filter
                grps_chip, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Groups filter chip",
                    text="Groups", predicate=lambda n: n.bounds[1] < 650,
                )
                tap_node(runner, serial_a, grps_chip)
                time.sleep(0.4)
                _, grp_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, f"{grp_title!r} under Groups filter",
                    predicate=lambda n: n.text == grp_title and n.bounds[1] >= 285,
                )
                if find_node(grp_nodes, text=bob_name, predicate=lambda n: n.bounds[1] >= 285) is not None:
                    raise QaError("Messages 'Groups' filter leaked DM conversation")

                # Events filter
                evts_chip, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Events filter chip",
                    text="Events", predicate=lambda n: n.bounds[1] < 650,
                )
                tap_node(runner, serial_a, evts_chip)
                time.sleep(0.4)
                _, evt_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "event chat under Events filter",
                    predicate=lambda n: n.text in (evt_title, grp_evt_title) and n.bounds[1] >= 285,
                )
                if find_node(evt_nodes, text=bob_name, predicate=lambda n: n.bounds[1] >= 285) is not None:
                    raise QaError("Messages 'Events' filter leaked DM conversation")

                # All filter
                all_chip, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "All filter chip",
                    text="All", predicate=lambda n: n.bounds[1] < 650,
                )
                tap_node(runner, serial_a, all_chip)
                time.sleep(0.4)
                found_bob_all = False
                for _ in range(3):
                    if find_node(dump_ui(runner, serial_a, retries=2), predicate=lambda n: n.text == bob_name and n.bounds[1] >= 285) is not None:
                        found_bob_all = True
                        break
                    scroll_down_screen(runner, serial_a, 1650, 950)
                if not found_bob_all:
                    wait_for_node(
                        runner, serial_a, args.step_timeout, "Bob DM under All filter",
                        predicate=lambda n: n.text == bob_name and n.bounds[1] >= 285,
                    )
                reporter.record("SOCIAL", "Messages Filter Chips (All/DMs/Groups/Events)", True, "DMs, Groups, Events, and All filters isolated cleanly")

                # Universal Search overlay: query known friend & event, verify matches, close cleanly.
                search_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Top bar Search button", desc="Search")
                tap_node(runner, serial_a, search_btn)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Universal Search empty prompt",
                    text="Search friends, messages, events, or posts",
                )
                wait_for_node(runner, serial_a, args.step_timeout, "Universal Search EditText", clazz="android.widget.EditText")
                fill_edit_by_index_verified(runner, serial_a, 0, bob_name, "Universal Search friend query")
                hide_keyboard_if_shown(runner, serial_a)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Friends section in Search results",
                    predicate=lambda n: n.text == "Friends" and n.bounds[1] < 1800,
                )
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    f"Search match for {bob_name!r}",
                    predicate=lambda n: n.text == bob_name and n.clazz != "android.widget.EditText",
                )
                clear_search, _ = wait_for_node(runner, serial_a, args.step_timeout, "Clear search button", desc="Clear search")
                tap_node(runner, serial_a, clear_search)
                time.sleep(0.25)
                wait_for_node(runner, serial_a, args.step_timeout, "Universal Search EditText (event query)", clazz="android.widget.EditText")
                fill_edit_by_index_verified(runner, serial_a, 0, evt_title, "Universal Search event query")
                hide_keyboard_if_shown(runner, serial_a)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Events section in Search results",
                    predicate=lambda n: n.text == "Events" and n.bounds[1] < 1800,
                )
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    f"Search match for event {evt_title!r}",
                    predicate=lambda n: n.text == evt_title and n.clazz != "android.widget.EditText",
                )
                cur_search_nodes = dump_ui(runner, serial_a, retries=2)
                exit_search = find_node(cur_search_nodes, desc="Exit search") or find_node(
                    cur_search_nodes, desc="Close search"
                )
                if exit_search is None:
                    raise QaError(f"{serial_a}: Exit/Close search button not found")
                tap_node(runner, serial_a, exit_search)
                wait_until_absent(runner, serial_a, args.step_timeout, "Universal Search closed", desc="Exit search")
                reporter.record(
                    "SOCIAL",
                    "Universal Search Overlay",
                    True,
                    f"queried friend={bob_name!r} & event={evt_title!r}, closed cleanly",
                )

            live_fns["msg_a_filter_chips"] = _msg_a_filter_chips

            # ---------------------------------------------------------------
            # Local Proximity Board Default Opt-In & Accountable Pseudonymity (3 more steps; local_b_default_opted_in above)
            # ---------------------------------------------------------------
            def _local_b_opt_in_and_post_pseudo() -> None:
                set_local_board_opt_in(runner, serial_b, True, args.step_timeout, verify_default_pseudo_on=True)
                select_tab(runner, serial_b, "Home", args.step_timeout)
                wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Local scope pill on Home",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 500,
                )

                fab, _ = wait_for_node(runner, serial_b, args.step_timeout, "New post FAB on Bob", desc="New post")
                tap_node(runner, serial_b, fab)

                def _select_local_and_check_pseudo() -> None:
                    local_chip: Optional[UiNode] = None
                    for _ in range(3):
                        cur_nodes = dump_ui(runner, serial_b)
                        local_chip = (
                            find_node(cur_nodes, text="Local", predicate=lambda n: n.bounds[1] >= 500)
                            or find_node(cur_nodes, text="Local")
                        )
                        if local_chip is not None:
                            break
                        scroll_down_screen(runner, serial_b, 1650, 1050)
                    if local_chip is None:
                        raise QaError(f"{serial_b}: Local audience chip missing in New Post sheet")
                    tap_node(runner, serial_b, local_chip)
                    time.sleep(0.35)

                    pseudo_lbl: Optional[UiNode] = None
                    for _ in range(3):
                        p_nodes = dump_ui(runner, serial_b)
                        pseudo_lbl = find_node(p_nodes, text="Post pseudonymously")
                        if pseudo_lbl is not None:
                            break
                        scroll_down_screen(runner, serial_b, 1650, 1050)
                    if pseudo_lbl is None:
                        raise QaError(f"{serial_b}: 'Post pseudonymously' toggle missing when Local selected")
                    p_nodes = dump_ui(runner, serial_b)
                    pseudo_sw = find_switch_near(p_nodes, pseudo_lbl)
                    if not pseudo_sw.checked:
                        raise QaError(f"{serial_b}: 'Post pseudonymously' was NOT ON by default in New Post sheet")

                submit_new_post_sheet_verified(
                    runner,
                    serial_b,
                    local_post_body,
                    args.step_timeout,
                    label="Local Pseudonymous Post",
                    before_share=_select_local_and_check_pseudo,
                )

                # Switch to Local pill on Home and verify pseudonym + zero @bob.myc leak!
                post_node, lp_nodes = wait_for_post_on_home(
                    runner,
                    serial_b,
                    local_post_body,
                    "Local",
                    args.step_timeout,
                    args.step_timeout,
                )
                neighbor_node = find_node(lp_nodes, text_contains="Nearby neighbor · ")
                if neighbor_node is None:
                    raise QaError(f"{serial_b}: Local post {local_post_body!r} did not render under 'Nearby neighbor · '")
                # Check zero @bob.myc leak on the Local tab!
                for n in lp_nodes:
                    if n.bounds[1] >= 400 and (
                        f"@{bob_handle}" in (n.text or "").lower()
                        or f"{bob_handle}.myc" in (n.text or "").lower()
                    ):
                        raise QaError(f"{serial_b}: Local pseudonymous post leaked handle {bob_handle!r}: {n.text!r}")
                shared_state["local_pseudo_author_b"] = neighbor_node.text

            def _local_b_block_purge_and_opt_out() -> None:
                # 1. Verify cross-peer Local delivery: Bob sees Alice's pseudonymous Local post with zero @alice leak,
                #    and runs Post options -> 'Block & hide' on Alice's Local post (no self-delete fallback!).
                alice_lp_node, lp_nodes = wait_for_post_on_home(
                    runner,
                    serial_b,
                    local_post_alice,
                    "Local",
                    args.step_timeout,
                    args.net_timeout,
                )
                for n in lp_nodes:
                    if n.bounds[1] >= 400 and (
                        f"@{alice_handle}" in (n.text or "").lower()
                        or f"{alice_handle}.myc" in (n.text or "").lower()
                    ):
                        raise QaError(
                            f"{serial_b}: Alice's cross-peer Local pseudonymous post leaked handle {alice_handle!r}: {n.text!r}"
                        )
                if alice_lp_node.bounds[1] > 1550:
                    scroll_down_screen(runner, serial_b, 1650, 1000)
                    lp_nodes = dump_ui(runner, serial_b, retries=2)
                    alice_lp_node = find_node(lp_nodes, text=local_post_alice) or alice_lp_node
                near_opts = [
                    o
                    for o in find_all_nodes(lp_nodes, desc="Post options")
                    if (alice_lp_node.bounds[1] - 280) <= o.bounds[1] <= (alice_lp_node.bounds[1] + 80)
                ] or find_all_nodes(lp_nodes, desc="Post options")
                if not near_opts:
                    raise QaError(
                        f"{serial_b}: expected 'Post options' overflow button on Alice's Local post {local_post_alice!r}"
                    )
                tap_node(runner, serial_b, find_nearest_node(alice_lp_node, near_opts))
                bh_item, _ = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "'Block & hide' menu item on Alice's cross-peer Local post",
                    text="Block & hide",
                )
                tap_node(runner, serial_b, bh_item)
                wait_until_absent(
                    runner,
                    serial_b,
                    args.step_timeout,
                    f"Alice Local post {local_post_alice!r} hidden immediately via Block & hide",
                    text=local_post_alice,
                )

                # 2. Delete Bob's own Local post via Post options -> Delete -> ConfirmDeleteDialog.
                post_node, lp_nodes = wait_for_post_on_home(
                    runner, serial_b, local_post_body, "Local", args.step_timeout, args.step_timeout
                )
                if post_node.bounds[1] > 1650:
                    scroll_down_screen(runner, serial_b, 1650, 1000)
                    lp_nodes = dump_ui(runner, serial_b, retries=2)
                    post_node = find_node(lp_nodes, text=local_post_body) or post_node
                opts = find_all_nodes(lp_nodes, desc="Post options")
                if not opts:
                    raise QaError(f"{serial_b}: Post options not found on Bob's own Local post")
                tap_node(runner, serial_b, find_nearest_node(post_node, opts))
                del_item, _ = wait_for_node(runner, serial_b, args.step_timeout, "Delete menu item on Local post", text="Delete")
                tap_node(runner, serial_b, del_item)
                confirm_delete_dialog(runner, serial_b, args.step_timeout, expected_title="Delete post?")
                wait_until_absent(runner, serial_b, args.step_timeout, "Bob Local post deleted", text=local_post_body)

                # 3. Opt back out -> Local top-bar tab disappears from BOTH Home and Events (scoped to top bar).
                set_local_board_opt_in(runner, serial_b, False, args.step_timeout)
                select_tab(runner, serial_b, "Home", args.step_timeout)
                wait_until_absent(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Local pill hidden on Home top bar after opt-out",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )
                select_tab(runner, serial_b, "Events", args.step_timeout)
                wait_until_absent(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Local chip hidden on Events top bar after opt-out",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )
                reporter.record(
                    "SOCIAL",
                    "Local Board Cross-Peer Delivery, Block & Hide & Opt-Out (B)",
                    True,
                    f"Bob saw Alice Local post (0 @alice leak) -> Block & hide removed it; Bob self-post author={shared_state['local_pseudo_author_b']!r} deleted; opt-out hid Local tab",
                )

            def _local_a_post_and_event() -> None:
                # 1. Alice publishes a pseudonymous Local post so Bob can verify cross-peer Local delivery & Block & purge.
                select_tab(runner, serial_a, "Home", args.step_timeout)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Local scope pill visible by default on Alice Home",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )
                fab, _ = wait_for_node(runner, serial_a, args.step_timeout, "New post FAB on Alice (Local)", desc="New post")
                tap_node(runner, serial_a, fab)

                def _select_local_a_and_check_pseudo() -> None:
                    local_chip: Optional[UiNode] = None
                    for _ in range(3):
                        cur_nodes = dump_ui(runner, serial_a)
                        local_chip = (
                            find_node(cur_nodes, text="Local", predicate=lambda n: n.bounds[1] >= 500)
                            or find_node(cur_nodes, text="Local")
                        )
                        if local_chip is not None:
                            break
                        scroll_down_screen(runner, serial_a, 1650, 1050)
                    if local_chip is None:
                        raise QaError(f"{serial_a}: Local audience chip missing in Alice New Post sheet")
                    tap_node(runner, serial_a, local_chip)
                    time.sleep(0.35)
                    pseudo_lbl: Optional[UiNode] = None
                    for _ in range(3):
                        p_nodes = dump_ui(runner, serial_a)
                        pseudo_lbl = find_node(p_nodes, text="Post pseudonymously")
                        if pseudo_lbl is not None:
                            break
                        scroll_down_screen(runner, serial_a, 1650, 1050)
                    if pseudo_lbl is None:
                        raise QaError(f"{serial_a}: 'Post pseudonymously' toggle missing on Alice New Post")
                    p_nodes = dump_ui(runner, serial_a)
                    if not find_switch_near(p_nodes, pseudo_lbl).checked:
                        raise QaError(f"{serial_a}: 'Post pseudonymously' was NOT ON by default on Alice")

                submit_new_post_sheet_verified(
                    runner,
                    serial_a,
                    local_post_alice,
                    args.step_timeout,
                    label="Alice Local Pseudonymous Post",
                    before_share=_select_local_a_and_check_pseudo,
                )
                _, lp_a_nodes = wait_for_post_on_home(
                    runner, serial_a, local_post_alice, "Local", args.step_timeout, args.step_timeout
                )
                nb_a = find_node(lp_a_nodes, text_contains="Nearby neighbor · ")
                if nb_a is None:
                    raise QaError(f"{serial_a}: Alice Local post {local_post_alice!r} did not render under 'Nearby neighbor · '")
                shared_state["local_pseudo_author_a"] = nb_a.text

                # 2. Alice creates a Local event (verifying Invite Friends hides under Local audience).
                select_tab(runner, serial_a, "Events", args.step_timeout)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Local scope chip visible by default on Alice Events",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )

                create_btn, _ = wait_for_node(runner, serial_a, args.step_timeout, "Create Event button on Alice", text="Create Event")
                tap_node(runner, serial_a, create_btn)
                wait_for_node(runner, serial_a, args.step_timeout, "Create Event sheet", text="Event title")

                fill_labeled_edit_verified(runner, serial_a, "Event title", local_evt_title, args.step_timeout)
                fill_labeled_edit_verified(runner, serial_a, "Address", local_evt_venue, args.step_timeout)

                local_aud: Optional[UiNode] = None
                for _ in range(5):
                    nodes = dump_ui(runner, serial_a)
                    if find_node(nodes, text="Audience") is not None:
                        local_aud = (
                            find_node(nodes, text="Local", predicate=lambda n: n.bounds[1] >= 500)
                            or find_node(nodes, text="Local")
                        )
                        if local_aud is not None:
                            if local_aud.cy > 2220:
                                scroll_down_screen(runner, serial_a, 1650, 1050)
                                after_sc = dump_ui(runner, serial_a)
                                local_aud = (
                                    find_node(after_sc, text="Local", predicate=lambda n: n.bounds[1] >= 500)
                                    or find_node(after_sc, text="Local")
                                    or local_aud
                                )
                            break
                    scroll_down_screen(runner, serial_a, 1650, 1050)
                if local_aud is None:
                    raise QaError(f"{serial_a}: Local audience chip missing in Create Event sheet")
                tap_node(runner, serial_a, local_aud)
                time.sleep(0.35)
                if find_node(dump_ui(runner, serial_a), text_contains="Invite Friends") is not None:
                    raise QaError(f"{serial_a}: Invite Friends section should hide when Local event audience is selected")

                publish_event_sheet_verified(runner, serial_a, args.step_timeout, label="Create Local Event")
                wait_for_event_on_events_tab(
                    runner,
                    serial_a,
                    local_evt_title,
                    "Local",
                    args.step_timeout,
                    args.step_timeout,
                )

            def _local_a_opt_out() -> None:
                set_local_board_opt_in(runner, serial_a, False, args.step_timeout)
                select_tab(runner, serial_a, "Events", args.step_timeout)
                wait_until_absent(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Local chip hidden on Alice Events top bar",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )
                select_tab(runner, serial_a, "Home", args.step_timeout)
                wait_until_absent(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Local pill hidden on Alice Home top bar",
                    predicate=lambda n: n.text == "Local" and n.bounds[1] < 550,
                )
                reporter.record(
                    "SOCIAL",
                    "Local Post, Event Audience & Opt-Out (A)",
                    True,
                    f"default=on, post={shared_state['local_pseudo_author_a']!r}, event={local_evt_title!r}, opt-out hid Local tab on Events+Home",
                )

            live_fns.update({
                "local_b_opt_in_and_post_pseudo": _local_b_opt_in_and_post_pseudo,
                "local_b_block_purge_and_opt_out": _local_b_block_purge_and_opt_out,
                "local_a_post_and_event": _local_a_post_and_event,
                "local_a_opt_out": _local_a_opt_out,
            })

            # ---------------------------------------------------------------
            # Live 2-Emulator AirShare File Delivery (4 fine-grained steps)
            # ---------------------------------------------------------------
            def _airshare_b_receive_start() -> None:
                runner.adb_shell(serial_b, "rm -f '/sdcard/Download/note*.txt' /sdcard/Download/note*.txt", timeout=10.0, check=False)
                as_nodes = open_airshare_tab(runner, serial_b, args.step_timeout)
                rx_lbl = find_node(as_nodes, text="Receive Nearby")
                if rx_lbl is None:
                    raise QaError(f"{serial_b}: Receive Nearby label missing in AirShare tab")
                rx_sw = find_switch_near(as_nodes, rx_lbl)
                if not rx_sw.checked:
                    tap_node(runner, serial_b, rx_sw)
                sas_node, active_nodes = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "AirShare rotating SAS verification code (· NNNN)",
                    predicate=lambda n: bool(re.search(r"·\s*\d{4}\b", n.text)),
                )
                cd_node1, _ = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "AirShare listening countdown (M:SS)",
                    predicate=lambda n: bool(re.search(r"Listening\.\.\.\s*\d+:\d{2}", n.text)),
                )
                m_cd1 = re.search(r"Listening\.\.\.\s*(\d+):(\d{2})", cd_node1.text)
                t1_secs = int(m_cd1.group(1)) * 60 + int(m_cd1.group(2)) if m_cd1 else -1
                t2_secs = -1
                cd_text2 = ""
                cd_dl = time.monotonic() + 4.0
                while time.monotonic() < cd_dl:
                    time.sleep(0.25)
                    cd_cand = find_node(
                        dump_ui(runner, serial_b, retries=2),
                        predicate=lambda n: bool(re.search(r"Listening\.\.\.\s*\d+:\d{2}", n.text)),
                    )
                    if cd_cand is not None:
                        cd_text2 = cd_cand.text
                        m_cd2 = re.search(r"Listening\.\.\.\s*(\d+):(\d{2})", cd_text2)
                        if m_cd2:
                            t2_secs = int(m_cd2.group(1)) * 60 + int(m_cd2.group(2))
                            if 0 <= t2_secs < t1_secs:
                                break
                if t1_secs <= 0 or t2_secs < 0 or t2_secs >= t1_secs:
                    raise QaError(
                        f"{serial_b}: AirShare 'Listening... M:SS' countdown did not decrement "
                        f"(read1={cd_node1.text!r}, read2={cd_text2!r})"
                    )
                for n in active_nodes:
                    txt_l = (n.text or "").lower()
                    dsc_l = (n.content_desc or "").lower()
                    if (
                        f"@{bob_handle}" in txt_l
                        or f"{bob_handle}.myc" in txt_l
                        or re.search(rf"\b{re.escape(bob_handle)}\b", txt_l)
                        or f"@{bob_handle}" in dsc_l
                    ):
                        raise QaError(
                            f"AirShare receive window leaked handle {bob_handle!r}: text={n.text!r} desc={n.content_desc!r}"
                        )

                # Assert compact PQ QR code actually rendered (and zero stuck ProgressBar spinner).
                _, qr_nodes = wait_for_node(
                    runner,
                    serial_b,
                    min(args.step_timeout, 15.0),
                    "rendered AirShare QR code canvas (contentDescription='AirShare QR code')",
                    desc="AirShare QR code",
                )
                if find_node(qr_nodes, clazz="android.widget.ProgressBar") is not None:
                    raise QaError(f"{serial_b}: stuck ProgressBar spinner visible inside AirShare Receive Nearby card")

                # Copy Receive Link and extract exact myc://airshare/v1/... URI via Send Nearby paste field.
                # Guard with CLIPBOARD_LOCK so concurrent emulators don't race on the shared host X11 clipboard.
                copy_btn: Optional[UiNode] = None
                for _ in range(4):
                    copy_btn = find_node(dump_ui(runner, serial_b), text="Copy Receive Link")
                    if copy_btn is not None:
                        if copy_btn.cy > 2180:
                            scroll_down_screen(runner, serial_b, 1650, 1100)
                            copy_btn = find_node(dump_ui(runner, serial_b), text="Copy Receive Link") or copy_btn
                        break
                    scroll_down_screen(runner, serial_b, 1650, 950)
                if copy_btn is None:
                    raise QaError(f"{serial_b}: Copy Receive Link button not found in AirShare receive card")
                with CLIPBOARD_LOCK:
                    tap_node(runner, serial_b, copy_btn)
                    wait_for_node(runner, serial_b, args.step_timeout, "Share Link Copied feedback", text="Share Link Copied")

                    uri_ed: Optional[UiNode] = None
                    for _ in range(5):
                        cur = dump_ui(runner, serial_b)
                        send_hdr = find_node(cur, text="Send Nearby")
                        if send_hdr is not None:
                            eds = sorted(
                                [n for n in cur if n.clazz == "android.widget.EditText" and n.bounds[1] >= send_hdr.bounds[1]],
                                key=lambda n: n.bounds[1],
                            )
                            if eds:
                                uri_ed = eds[0]
                                break
                        scroll_down_screen(runner, serial_b, 1650, 950)
                    if uri_ed is None:
                        raise QaError(f"{serial_b}: Send Nearby URI EditText not found for clipboard extraction")
                    tap_node(runner, serial_b, uri_ed)
                    time.sleep(0.25)
                    clear_focused_text(runner, serial_b)
                    runner.adb_shell(serial_b, "input keyevent 279", timeout=10.0)
                    time.sleep(0.45)
                    hide_keyboard_if_shown(runner, serial_b)

                    qr_uri = ""
                    for _ in range(10):
                        cur = dump_ui(runner, serial_b, retries=2)
                        for ed in find_all_nodes(cur, clazz="android.widget.EditText"):
                            cand = ed.text.strip()
                            if cand.startswith("myc://airshare/v1/") and not cand.endswith("...") and len(cand) > 30:
                                qr_uri = cand
                                break
                        if qr_uri:
                            break
                        time.sleep(0.35)
                # Clear paste field cleanly before closing dialog (5-minute receive window stays active in Rust background).
                cur = dump_ui(runner, serial_b, retries=2)
                for ed in find_all_nodes(cur, clazz="android.widget.EditText"):
                    if ed.text.strip().startswith("myc://airshare/v1/"):
                        tap_node(runner, serial_b, ed)
                        time.sleep(0.15)
                        clear_focused_text(runner, serial_b)
                        hide_keyboard_if_shown(runner, serial_b)
                        break
                close_dialog_if_open(runner, serial_b, args.step_timeout)
                if not qr_uri.startswith("myc://airshare/v1/"):
                    raise QaError(f"{serial_b}: failed to extract myc://airshare/v1/... URI (got {qr_uri!r})")
                if len(qr_uri) > 380:
                    raise QaError(
                        f"{serial_b}: AirShare QR URI exceeded compact 380-char PQ bound (len={len(qr_uri)}): {qr_uri!r}"
                    )
                shared_state["airshare_b_qr_uri"] = qr_uri
                shared_state["airshare_b_sas"] = sas_node.text

            def _airshare_a_send_offer() -> None:
                qr_uri = str(shared_state["airshare_b_qr_uri"])
                if not qr_uri.startswith("myc://airshare/v1/"):
                    raise QaError("AirShare receiver URI from Bob was not captured")
                drop_text = airshare_drop_text
                shared_state["airshare_drop_text"] = drop_text

                # Dispatch ACTION_VIEW deep-link intent to pre-fill AirShare receiver URI (~0.4s vs chunked typing).
                dispatch_view_uri_intent(runner, serial_a, qr_uri)
                time.sleep(0.35)
                cur = dump_ui(runner, serial_a, retries=2)
                if find_node(cur, text="Receive Nearby") is None and find_node(cur, text="Send Nearby") is None:
                    open_airshare_tab(runner, serial_a, args.step_timeout)

                uri_ed: Optional[UiNode] = None
                uri_filled = False
                for _ in range(5):
                    cur = dump_ui(runner, serial_a, retries=2)
                    if any(ed.text.strip() == qr_uri for ed in find_all_nodes(cur, clazz="android.widget.EditText")):
                        uri_filled = True
                        break
                    send_hdr = find_node(cur, text="Send Nearby")
                    if send_hdr is not None:
                        eds = sorted(
                            [n for n in cur if n.clazz == "android.widget.EditText" and n.bounds[1] >= send_hdr.bounds[1]],
                            key=lambda n: n.bounds[1],
                        )
                        if eds:
                            uri_ed = eds[0]
                            if uri_ed.text.strip() == qr_uri:
                                uri_filled = True
                            break
                    scroll_down_screen(runner, serial_a, 1650, 950)
                if not uri_filled:
                    if uri_ed is None:
                        raise QaError(f"{serial_a}: Send Nearby receiver URI EditText not found")
                    with CLIPBOARD_LOCK:
                        runner.adb_shell(serial_a, f"cmd clipboard set-text {shlex.quote(qr_uri)}", timeout=10.0, check=False)
                        tap_node(runner, serial_a, uri_ed)
                        time.sleep(0.18)
                        clear_focused_text(runner, serial_a)
                        runner.adb_shell(serial_a, "input keyevent 279", timeout=10.0)
                        time.sleep(0.3)
                        hide_keyboard_if_shown(runner, serial_a)
                    cur = dump_ui(runner, serial_a, retries=2)
                    if any(ed.text.strip() == qr_uri for ed in find_all_nodes(cur, clazz="android.widget.EditText")):
                        uri_filled = True
                if not uri_filled and uri_ed is not None:
                    for _ in range(2):
                        tap_node(runner, serial_a, uri_ed)
                        time.sleep(0.2)
                        clear_focused_text(runner, serial_a)
                        input_text_chunked(runner, serial_a, qr_uri, chunk_size=64)
                        time.sleep(0.2)
                        hide_keyboard_if_shown(runner, serial_a)
                        cur = dump_ui(runner, serial_a, retries=2)
                        if any(ed.text.strip() == qr_uri for ed in find_all_nodes(cur, clazz="android.widget.EditText")):
                            uri_filled = True
                            break
                        send_hdr = find_node(cur, text="Send Nearby")
                        if send_hdr is not None:
                            eds = sorted(
                                [n for n in cur if n.clazz == "android.widget.EditText" and n.bounds[1] >= send_hdr.bounds[1]],
                                key=lambda n: n.bounds[1],
                            )
                            if eds:
                                uri_ed = eds[0]
                if not uri_filled:
                    got_eds = [e.text.strip() for e in find_all_nodes(dump_ui(runner, serial_a, retries=2), clazz="android.widget.EditText")]
                    raise QaError(f"{serial_a}: Send Nearby receiver URI EditText did not retain full qr_uri; got={got_eds!r}")

                note_ed: Optional[UiNode] = None
                for _ in range(4):
                    cur = dump_ui(runner, serial_a)
                    note_ed = find_edit_below_label(cur, "Add a text note (optional)")
                    if note_ed is None:
                        eds = sorted(find_all_nodes(cur, clazz="android.widget.EditText"), key=lambda n: n.bounds[1])
                        if len(eds) >= 2:
                            note_ed = eds[-1]
                    if note_ed is not None:
                        if note_ed.cy > 2180:
                            scroll_down_screen(runner, serial_a, 1650, 1050)
                            cur2 = dump_ui(runner, serial_a)
                            eds2 = sorted(find_all_nodes(cur2, clazz="android.widget.EditText"), key=lambda n: n.bounds[1])
                            if len(eds2) >= 2:
                                note_ed = eds2[-1]
                        break
                    scroll_down_screen(runner, serial_a, 1650, 1000)
                if note_ed is None:
                    raise QaError(f"{serial_a}: Send Nearby 'Add a text note (optional)' EditText not found")
                note_filled = False
                for attempt in range(2):
                    tap_node(runner, serial_a, note_ed)
                    time.sleep(0.2)
                    if attempt > 0:
                        clear_focused_text(runner, serial_a)
                    input_text_chunked(runner, serial_a, drop_text)
                    time.sleep(0.2)
                    hide_keyboard_if_shown(runner, serial_a)
                    cur = dump_ui(runner, serial_a, retries=2)
                    if any(drop_text in ed.text for ed in find_all_nodes(cur, clazz="android.widget.EditText")):
                        note_filled = True
                        break
                    eds = sorted(find_all_nodes(cur, clazz="android.widget.EditText"), key=lambda n: n.bounds[1])
                    if len(eds) >= 2:
                        note_ed = eds[-1]
                if not note_filled:
                    raise QaError(f"{serial_a}: Send Nearby note EditText did not retain {drop_text!r}")

                send_btn: Optional[UiNode] = None
                cur_nodes: list[UiNode] = []
                for _ in range(4):
                    cur_nodes = dump_ui(runner, serial_a, retries=2)
                    s_nodes = find_all_nodes(cur_nodes, text="Send Nearby")
                    if len(s_nodes) >= 2:
                        send_btn = max(s_nodes, key=lambda n: n.bounds[1])
                        if send_btn.cy > 2180:
                            scroll_down_screen(runner, serial_a, 1650, 1080)
                            cur_nodes = dump_ui(runner, serial_a, retries=2)
                            s_nodes2 = find_all_nodes(cur_nodes, text="Send Nearby")
                            if s_nodes2:
                                send_btn = max(s_nodes2, key=lambda n: n.bounds[1])
                        break
                    scroll_down_screen(runner, serial_a, 1650, 1000)
                if send_btn is None:
                    cur_nodes = dump_ui(runner, serial_a, retries=2)
                    s_nodes = find_all_nodes(cur_nodes, text="Send Nearby")
                    if s_nodes:
                        send_btn = max(s_nodes, key=lambda n: n.bounds[1])
                if send_btn is None or not is_button_enabled(cur_nodes, send_btn):
                    raise QaError(f"{serial_a}: Send Nearby submit button missing or disabled")
                tap_node(runner, serial_a, send_btn)

                # Wait for live offer transmission confirmation; fail immediately on any AirShare status banner error.
                err_re = re.compile(r"\b(?:failed|unreachable|invalid|expired)\b|couldn't", re.I)
                static_airshare_labels = {
                    "AirShare",
                    "Pair",
                    "Receive Nearby",
                    "Send Nearby",
                    "Choose Photos or Files",
                    "Add a text note (optional)",
                    "Paste share link...",
                    "Transfers",
                    "Incoming Offers",
                    "Received Items",
                }
                deadline = time.monotonic() + args.step_timeout
                offer_ok = False
                poll_idx = 0
                while time.monotonic() < deadline:
                    time.sleep(0.5)
                    cur = dump_ui(runner, serial_a, retries=2)
                    as_hdr = find_node(cur, text="AirShare")
                    rx_hdr = find_node(cur, text="Receive Nearby")
                    banner_top = as_hdr.bounds[3] if as_hdr is not None else 0
                    banner_bot = rx_hdr.bounds[1] if rx_hdr is not None else 9999
                    for n in cur:
                        if n.clazz == "android.widget.EditText":
                            continue
                        clean = (n.text or "").strip()
                        if not clean or clean in static_airshare_labels or clean.startswith("myc://"):
                            continue
                        # Scope to AirShare status banner (above Receive Nearby) or bottom snackbar area.
                        in_status_banner = (banner_top <= n.cy <= banner_bot) or (n.cy >= 1900)
                        if in_status_banner and err_re.search(clean):
                            raise QaError(f"{serial_a}: AirShare Send Nearby reported transmission error: {clean!r}")
                    eds_now = find_all_nodes(cur, clazz="android.widget.EditText")
                    note_cleared = bool(eds_now) and all(drop_text not in e.text for e in eds_now)
                    if (
                        find_node(cur, text="Transfers") is not None
                        or find_node(cur, text_contains="Sending · ") is not None
                        or find_node(cur, text_contains="AirShare offer") is not None
                        or find_node(cur, text_contains="Offer sent") is not None
                        or find_node(cur, predicate=lambda n: bool(re.search(r"·\s*\d{4}\b", n.text))) is not None
                        or (poll_idx >= 2 and note_cleared)
                    ):
                        offer_ok = True
                        break
                    scroll_up_screen(runner, serial_a, 1050, 1650)
                    poll_idx += 1
                close_dialog_if_open(runner, serial_a, args.step_timeout)
                if not offer_ok:
                    raise QaError(f"{serial_a}: AirShare offer did not confirm transmission after tapping Send Nearby")

            def _airshare_a_close_and_zero_friends() -> None:
                f_nodes = ensure_friends_subtab(runner, serial_a, "friends", args.step_timeout)
                for n in f_nodes:
                    if "nearby neighbor" in (n.text or "").lower() or "airshare" in (n.text or "").lower():
                        raise QaError(f"{serial_a}: AirShare created spurious stranger friend {n.text!r}")
                msg_descs = [n.content_desc for n in f_nodes if n.content_desc.startswith("Message ")]
                allowed = {f"Message {bob_name}", f"Message {carol_name}"}
                unexpected = [d for d in msg_descs if d not in allowed]
                if unexpected:
                    raise QaError(f"{serial_a}: unexpected friend(s) on Alice after AirShare: {unexpected}")
                select_tab(runner, serial_a, "Messages", args.step_timeout)
                for n in dump_ui(runner, serial_a, retries=2):
                    tl = (n.text or "").lower()
                    if "nearby neighbor" in tl or "airshare" in tl:
                        raise QaError(f"{serial_a}: AirShare created spurious DM thread {n.text!r}")

            def _airshare_b_stop_and_zero_friends() -> None:
                drop_text = str(shared_state["airshare_drop_text"] or airshare_drop_text)
                open_airshare_tab(runner, serial_b, args.step_timeout)

                # 1. Locate live incoming offer ("Accept" + "Decline") and tap "Accept".
                accept_deadline = time.monotonic() + max(args.step_timeout, 60.0)
                accept_btn: Optional[UiNode] = None
                poll_idx = 0
                while time.monotonic() < accept_deadline:
                    cur = dump_ui(runner, serial_b, retries=2)
                    cand = find_node(cur, text="Accept")
                    if cand is not None:
                        if cand.cy > 2150:
                            scroll_down_screen(runner, serial_b, 1600, 1100)
                            cur = dump_ui(runner, serial_b, retries=2)
                            cand = find_node(cur, text="Accept") or cand
                        if find_node(cur, text="Decline") is None:
                            raise QaError(f"{serial_b}: incoming AirShare offer missing 'Decline' button alongside 'Accept'")
                        accept_btn = cand
                        break
                    if (poll_idx % 6) in (0, 1, 2):
                        scroll_down_screen(runner, serial_b, 1600, 1000)
                    else:
                        scroll_up_screen(runner, serial_b, 1000, 1600)
                        if (poll_idx % 6) == 5:
                            top_cur = dump_ui(runner, serial_b, retries=2)
                            pair_tab = find_node(top_cur, text="Pair")
                            as_tab = find_node(top_cur, text="AirShare")
                            if pair_tab is not None and as_tab is not None:
                                tap_node(runner, serial_b, pair_tab)
                                time.sleep(0.25)
                                tap_node(runner, serial_b, as_tab)
                    poll_idx += 1
                    time.sleep(0.4)
                if accept_btn is None:
                    sample = ", ".join(repr(n.label) for n in dump_ui(runner, serial_b, retries=2)[:28] if n.label)
                    raise QaError(f"{serial_b}: timed out waiting for incoming AirShare offer ('Accept'); visible=[{sample}]")
                tap_node(runner, serial_b, accept_btn)

                # 2. Wait for completed delivery ("Received Items", exact stripped drop_text preview, and "Save"/"Share"/"Copy").
                rx_deadline = time.monotonic() + max(args.step_timeout, 60.0)
                save_btn: Optional[UiNode] = None
                copy_item_btn: Optional[UiNode] = None
                seen_received_hdr = False
                seen_drop_preview = False
                seen_share_btn = False
                seen_copy_btn = False
                rx_poll = 0
                while time.monotonic() < rx_deadline:
                    time.sleep(0.45)
                    cur = dump_ui(runner, serial_b, retries=2)
                    if find_node(cur, text="Received Items") is not None:
                        seen_received_hdr = True
                    if find_node(cur, predicate=lambda n: n.clazz != "android.widget.EditText" and (n.text or "").strip() == drop_text) is not None:
                        seen_drop_preview = True
                    if find_node(cur, text="Share") is not None:
                        seen_share_btn = True
                    cand_copy = find_node(cur, text="Copy")
                    if cand_copy is not None:
                        seen_copy_btn = True
                        copy_item_btn = cand_copy
                    cand_save = find_node(cur, text="Save")
                    if cand_save is not None:
                        if cand_save.cy > 2150:
                            scroll_down_screen(runner, serial_b, 1600, 1100)
                            cur = dump_ui(runner, serial_b, retries=2)
                            cand_save = find_node(cur, text="Save") or cand_save
                            seen_received_hdr = seen_received_hdr or (find_node(cur, text="Received Items") is not None)
                            seen_drop_preview = seen_drop_preview or (
                                find_node(cur, predicate=lambda n: n.clazz != "android.widget.EditText" and (n.text or "").strip() == drop_text) is not None
                            )
                            seen_share_btn = seen_share_btn or (find_node(cur, text="Share") is not None)
                            cand_copy = find_node(cur, text="Copy")
                            if cand_copy is not None:
                                seen_copy_btn = True
                                copy_item_btn = cand_copy
                        save_btn = cand_save
                        break
                    if (rx_poll % 6) in (0, 1, 2):
                        scroll_down_screen(runner, serial_b, 1600, 1000)
                    else:
                        scroll_up_screen(runner, serial_b, 1000, 1600)
                        if (rx_poll % 6) == 5:
                            top_cur = dump_ui(runner, serial_b, retries=2)
                            pair_tab = find_node(top_cur, text="Pair")
                            as_tab = find_node(top_cur, text="AirShare")
                            if pair_tab is not None and as_tab is not None:
                                tap_node(runner, serial_b, pair_tab)
                                time.sleep(0.25)
                                tap_node(runner, serial_b, as_tab)
                    rx_poll += 1
                if save_btn is None:
                    sample = ", ".join(repr(n.label) for n in dump_ui(runner, serial_b, retries=2)[:28] if n.label)
                    raise QaError(
                        f"{serial_b}: timed out waiting for completed AirShare 'Received Items' / 'Save' button; visible=[{sample}]"
                    )
                if not (seen_received_hdr and seen_drop_preview):
                    scroll_up_screen(runner, serial_b, 1150, 1550)
                    peek = dump_ui(runner, serial_b, retries=2)
                    seen_received_hdr = seen_received_hdr or (find_node(peek, text="Received Items") is not None)
                    seen_drop_preview = seen_drop_preview or (
                        find_node(peek, predicate=lambda n: n.clazz != "android.widget.EditText" and (n.text or "").strip() == drop_text) is not None
                    )
                    seen_share_btn = seen_share_btn or (find_node(peek, text="Share") is not None)
                    cand_copy = find_node(peek, text="Copy")
                    if cand_copy is not None:
                        seen_copy_btn = True
                        copy_item_btn = cand_copy
                    cand_save2 = find_node(peek, text="Save")
                    if cand_save2 is None or cand_save2.cy > 2150:
                        scroll_down_screen(runner, serial_b, 1550, 1150)
                        peek2 = dump_ui(runner, serial_b, retries=2)
                        seen_share_btn = seen_share_btn or (find_node(peek2, text="Share") is not None)
                        cand_copy2 = find_node(peek2, text="Copy")
                        if cand_copy2 is not None:
                            seen_copy_btn = True
                            copy_item_btn = cand_copy2
                        save_btn = find_node(peek2, text="Save") or save_btn
                    else:
                        save_btn = cand_save2
                if not seen_received_hdr:
                    raise QaError(f"{serial_b}: 'Received Items' header missing on completed AirShare item")
                if not seen_drop_preview:
                    raise QaError(f"{serial_b}: exact inline textPreview {drop_text!r} missing under Received Items")
                if not (seen_share_btn and seen_copy_btn):
                    raise QaError(
                        f"{serial_b}: expected 'Share' and 'Copy' buttons alongside 'Save' (share={seen_share_btn}, copy={seen_copy_btn})"
                    )

                # 3. Tap "Save" and verify exact stripped byte-for-byte export to MediaStore.Downloads (/sdcard/Download/note*.txt).
                cur_save = find_node(dump_ui(runner, serial_b, retries=2), text="Save") or save_btn
                tap_node(runner, serial_b, cur_save)
                dl_deadline = time.monotonic() + 10.0
                downloaded_content = ""
                while time.monotonic() < dl_deadline:
                    downloaded_content = runner.adb_shell(
                        serial_b,
                        "cat /sdcard/Download/note*.txt 2>/dev/null || true",
                        timeout=10.0,
                        check=False,
                    )
                    if downloaded_content.strip() == drop_text:
                        break
                    time.sleep(0.5)
                if downloaded_content.strip() != drop_text:
                    ls_dl = runner.adb_shell(serial_b, "ls -la /sdcard/Download 2>&1 || true", timeout=10.0, check=False).strip()
                    raise QaError(
                        f"{serial_b}: /sdcard/Download/note*.txt exact match failed for {drop_text!r}; got={downloaded_content.strip()!r}, ls={ls_dl!r}"
                    )

                # 3b. Tap "Copy" on the received item, then scroll back to the top of AirShare to verify
                # the "Copied to clipboard" status banner (rendered above "Receive Nearby") and stop Receive Nearby.
                copied_tapped = False
                if copy_item_btn is not None:
                    with CLIPBOARD_LOCK:
                        cur_cp = find_node(dump_ui(runner, serial_b, retries=2), text="Copy") or copy_item_btn
                        tap_node(runner, serial_b, cur_cp)
                        copied_tapped = True
                        time.sleep(0.5)

                # 4. Scroll back up, verify "Copied to clipboard" banner, toggle "Receive Nearby" Switch OFF, and close dialog.
                rx_lbl: Optional[UiNode] = None
                as_nodes: list[UiNode] = []
                seen_copied_banner = False
                for _ in range(6):
                    as_nodes = dump_ui(runner, serial_b, retries=2)
                    if find_node(as_nodes, text="Copied to clipboard") is not None:
                        seen_copied_banner = True
                    rx_lbl = find_node(as_nodes, text="Receive Nearby")
                    if rx_lbl is not None and rx_lbl.bounds[1] >= 140 and (not copied_tapped or seen_copied_banner):
                        break
                    scroll_up_screen(runner, serial_b, 950, 1650)
                if copied_tapped and not seen_copied_banner:
                    wait_for_node(
                        runner,
                        serial_b,
                        args.step_timeout,
                        "AirShare Copy confirmation ('Copied to clipboard')",
                        text="Copied to clipboard",
                    )
                if rx_lbl is None:
                    as_nodes = open_airshare_tab(runner, serial_b, args.step_timeout)
                    rx_lbl = find_node(as_nodes, text="Receive Nearby")
                if rx_lbl is None:
                    raise QaError(f"{serial_b}: Receive Nearby label missing when stopping AirShare")
                rx_sw = find_switch_near(as_nodes, rx_lbl)
                if rx_sw.checked:
                    tap_node(runner, serial_b, rx_sw)
                    sw_off_dl = time.monotonic() + args.step_timeout
                    while time.monotonic() < sw_off_dl:
                        time.sleep(0.4)
                        cur_nodes = dump_ui(runner, serial_b, retries=2)
                        lbl_now = find_node(cur_nodes, text="Receive Nearby")
                        if lbl_now is not None and not find_switch_near(cur_nodes, lbl_now).checked:
                            break
                    else:
                        raise QaError(f"{serial_b}: Receive Nearby switch did not turn OFF")
                close_dialog_if_open(runner, serial_b, args.step_timeout)

                # 5. Verify zero unexpected stranger friends on Bob.
                f_nodes = ensure_friends_subtab(runner, serial_b, "friends", args.step_timeout)
                msg_descs = [n.content_desc for n in f_nodes if n.content_desc.startswith("Message ")]
                allowed = {f"Message {alice_name}", f"Message {carol_name}"}
                unexpected = [d for d in msg_descs if d not in allowed]
                if unexpected:
                    raise QaError(f"{serial_b}: unexpected friend(s) on Bob after AirShare: {unexpected}")
                qr_len = len(str(shared_state["airshare_b_qr_uri"]))
                reporter.record(
                    "SOCIAL",
                    "AirShare Live 2-Peer Delivery & Zero-Friend Isolation",
                    True,
                    f"B SAS={shared_state['airshare_b_sas']!r} (countdown decremented, 0 handle leak, QR len={qr_len}<=380), Accept->Received Items->Copy+Save exact match {drop_text!r} in /sdcard/Download/note*.txt, stopped cleanly, 0 stranger friends",
                )

            live_fns.update({
                "airshare_b_receive_start": _airshare_b_receive_start,
                "airshare_a_send_offer": _airshare_a_send_offer,
                "airshare_a_close_and_zero_friends": _airshare_a_close_and_zero_friends,
                "airshare_b_stop_and_zero_friends": _airshare_b_stop_and_zero_friends,
            })

            # ---------------------------------------------------------------
            # Community Notes Cross-Peer Bridging (3 braided steps: B -> C -> A)
            # ---------------------------------------------------------------
            def _notes_b_propose() -> None:
                open_post_menu_action_on_home(
                    runner,
                    serial_b,
                    post_body,
                    "Add context note",
                    args.step_timeout,
                    args.net_timeout,
                    self_name=bob_name,
                )
                _, sheet_nodes = wait_for_node(
                    runner, serial_b, args.step_timeout, "Add context note sheet", text="Add context note"
                )
                assert_no_forbidden_jargon_in_nodes(sheet_nodes, "AddContextNoteSheet")
                fill_labeled_edit_verified(runner, serial_b, "Context note", cn_body, args.step_timeout)
                fill_labeled_edit_verified(runner, serial_b, "Source link (optional)", cn_url, args.step_timeout)

                pub_btn: Optional[UiNode] = None
                cur_nodes: list[UiNode] = []
                for _ in range(4):
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    pub_btn = find_node(cur_nodes, text="Publish Note")
                    if pub_btn is not None:
                        if pub_btn.cy > 2180:
                            scroll_down_screen(runner, serial_b, 1700, 1080)
                            cur_nodes = dump_ui(runner, serial_b, retries=2)
                            pub_btn = find_node(cur_nodes, text="Publish Note") or pub_btn
                        break
                    scroll_down_screen(runner, serial_b, 1700, 1080)
                if pub_btn is None:
                    raise QaError(f"{serial_b}: 'Publish Note' button not found in Add context note sheet")
                if not is_button_enabled(cur_nodes, pub_btn):
                    raise QaError(f"{serial_b}: 'Publish Note' button disabled after filling note + https URL")
                tap_node(runner, serial_b, pub_btn)
                wait_until_absent(
                    runner, serial_b, args.step_timeout, "Add context note sheet dismissed", text="Add context note"
                )

            def _notes_c_rate_helpful() -> None:
                wait_for_post_on_home(
                    runner, serial_c, post_body, "Following", args.step_timeout, args.net_timeout
                )
                deadline = time.monotonic() + args.net_timeout
                scroll_idx = 0
                ctx_hdr: Optional[UiNode] = None
                cur_nodes: list[UiNode] = []
                while time.monotonic() < deadline:
                    cur_nodes = dump_ui(runner, serial_c, retries=2)
                    ctx_hdr = find_node(cur_nodes, text="Readers added context") or find_node(
                        cur_nodes, text_contains="Proposed context"
                    )
                    if ctx_hdr is not None:
                        break
                    if (scroll_idx % 8) < 4:
                        scroll_down_screen(runner, serial_c, 1650, 950)
                    else:
                        scroll_up_screen(runner, serial_c, 950, 1650)
                    scroll_idx += 1
                    time.sleep(0.35)
                if ctx_hdr is None:
                    sample = ", ".join(repr(n.label) for n in cur_nodes[:28] if n.label)
                    raise QaError(
                        f"{serial_c}: timed out waiting for Proposed/Readers context note on Carol Home; visible=[{sample}]"
                    )

                if ctx_hdr.cy > 1650:
                    scroll_down_screen(runner, serial_c, 1600, 1050)
                    cur_nodes = dump_ui(runner, serial_c, retries=2)
                    ctx_hdr = (
                        find_node(cur_nodes, text="Readers added context")
                        or find_node(cur_nodes, text_contains="Proposed context")
                        or ctx_hdr
                    )

                # Expand collapsed "Proposed context (N)" accordion via left-aligned title (clear of right-hand Post FAB).
                helpful_chip: Optional[UiNode] = None
                for _ in range(6):
                    cur_nodes = dump_ui(runner, serial_c, retries=2)
                    if find_node(cur_nodes, text="New Post") is not None:
                        close_np = find_node(cur_nodes, desc="Close sheet")
                        if close_np is not None:
                            tap_node(runner, serial_c, close_np)
                        else:
                            press_back(runner, serial_c)
                        time.sleep(0.35)
                        cur_nodes = dump_ui(runner, serial_c, retries=2)
                    helpful_chip = find_node(
                        cur_nodes,
                        predicate=lambda n: n.text == "Helpful" or n.text.startswith("Helpful ("),
                    )
                    if helpful_chip is not None:
                        if helpful_chip.cy > 1750:
                            scroll_down_screen(runner, serial_c, 1550, 1150)
                            cur_nodes = dump_ui(runner, serial_c, retries=2)
                            helpful_chip = (
                                find_node(
                                    cur_nodes,
                                    predicate=lambda n: n.text == "Helpful" or n.text.startswith("Helpful ("),
                                )
                                or helpful_chip
                            )
                        break
                    prop_lbl = find_node(cur_nodes, text_contains="Proposed context")
                    if find_node(cur_nodes, desc="Expand proposed context") is not None and prop_lbl is not None:
                        if prop_lbl.cy > 1650:
                            scroll_down_screen(runner, serial_c, 1600, 1080)
                            cur_nodes = dump_ui(runner, serial_c, retries=2)
                            prop_lbl = find_node(cur_nodes, text_contains="Proposed context") or prop_lbl
                        tap_node(runner, serial_c, prop_lbl)
                        time.sleep(0.5)
                        continue
                    scroll_down_screen(runner, serial_c, 1550, 1180)
                if helpful_chip is None:
                    raise QaError(f"{serial_c}: 'Helpful' rating chip not found in context note card")
                assert_no_forbidden_jargon_in_nodes(cur_nodes, "Carol ContextNoteCard")
                if find_node(cur_nodes, text=cn_body) is None and find_node(cur_nodes, text=cn_url) is None:
                    raise QaError(f"{serial_c}: expected Bob context note {cn_body!r} inside expanded card")

                m_cnt = re.search(r"Helpful\s*\((\d+)\)", helpful_chip.text)
                before_cnt = int(m_cnt.group(1)) if m_cnt else 0
                tap_node(runner, serial_c, helpful_chip)

                rate_dl = time.monotonic() + args.step_timeout
                bridged_on_c = False
                r_nodes: list[UiNode] = []
                while time.monotonic() < rate_dl:
                    time.sleep(0.35)
                    r_nodes = dump_ui(runner, serial_c, retries=2)
                    if find_node(r_nodes, text="Readers added context") is not None:
                        bridged_on_c = True
                        break
                    chip_now = find_node(
                        r_nodes,
                        predicate=lambda n: n.text == "Helpful" or n.text.startswith("Helpful ("),
                    )
                    if chip_now is not None:
                        m_now = re.search(r"Helpful\s*\((\d+)\)", chip_now.text)
                        now_cnt = int(m_now.group(1)) if m_now else 0
                        if (chip_now.checked or now_cnt > before_cnt) and find_node(
                            r_nodes, text="Readers added context"
                        ) is not None:
                            bridged_on_c = True
                            break
                if not bridged_on_c:
                    sample = ", ".join(repr(n.label) for n in r_nodes[:28] if n.label)
                    raise QaError(
                        f"{serial_c}: Carol Helpful rating (distinct QR cluster from Bob) did not promote card to 'Readers added context'; visible=[{sample}]"
                    )

            def _notes_a_verify_bridged() -> None:
                wait_for_post_on_home(
                    runner, serial_a, post_body, "Following", args.step_timeout, args.step_timeout
                )
                # Carol entered Alice's graph via Bob's introduction (`introduced_by_root == Some(Bob)`),
                # so Bob + Carol share one provenance cluster `{Bob}` from Alice's perspective:
                # verify Alice initially sees unbridged `"Proposed context (1)"` (never unilaterally bridged!),
                # expands it, rates `"Helpful"` (`{Alice, Bob}` = 2 independent clusters), and promotes it
                # to `"Readers added context"`.
                deadline = time.monotonic() + args.net_timeout
                scroll_idx = 0
                ctx_hdr: Optional[UiNode] = None
                cur_nodes: list[UiNode] = []
                while time.monotonic() < deadline:
                    cur_nodes = dump_ui(runner, serial_a, retries=2)
                    if find_node(cur_nodes, text="Readers added context") is not None:
                        raise QaError(
                            f"{serial_a}: Bob + Bob-introduced Carol must NOT unilaterally bridge onto Alice before an independent second cluster rates!"
                        )
                    ctx_hdr = find_node(cur_nodes, text_contains="Proposed context") or find_node(
                        cur_nodes, desc="Expand proposed context"
                    )
                    if ctx_hdr is not None:
                        break
                    if (scroll_idx % 8) < 4:
                        scroll_down_screen(runner, serial_a, 1650, 950)
                    else:
                        scroll_up_screen(runner, serial_a, 950, 1650)
                    scroll_idx += 1
                    time.sleep(0.35)
                if ctx_hdr is None:
                    sample = ", ".join(repr(n.label) for n in cur_nodes[:28] if n.label)
                    raise QaError(
                        f"{serial_a}: timed out waiting for 'Proposed context' accordion on Alice Home; visible=[{sample}]"
                    )

                if ctx_hdr.cy > 1650:
                    scroll_down_screen(runner, serial_a, 1600, 1050)
                    cur_nodes = dump_ui(runner, serial_a, retries=2)
                    ctx_hdr = (
                        find_node(cur_nodes, text_contains="Proposed context")
                        or find_node(cur_nodes, desc="Expand proposed context")
                        or ctx_hdr
                    )

                helpful_chip: Optional[UiNode] = None
                for _ in range(6):
                    cur_nodes = dump_ui(runner, serial_a, retries=2)
                    if find_node(cur_nodes, text="New Post") is not None:
                        close_np = find_node(cur_nodes, desc="Close sheet")
                        if close_np is not None:
                            tap_node(runner, serial_a, close_np)
                        else:
                            press_back(runner, serial_a)
                        time.sleep(0.35)
                        cur_nodes = dump_ui(runner, serial_a, retries=2)
                    helpful_chip = find_node(
                        cur_nodes,
                        predicate=lambda n: n.text == "Helpful" or n.text.startswith("Helpful ("),
                    )
                    if helpful_chip is not None:
                        if helpful_chip.cy > 1750:
                            scroll_down_screen(runner, serial_a, 1550, 1150)
                            cur_nodes = dump_ui(runner, serial_a, retries=2)
                            helpful_chip = (
                                find_node(
                                    cur_nodes,
                                    predicate=lambda n: n.text == "Helpful" or n.text.startswith("Helpful ("),
                                )
                                or helpful_chip
                            )
                        break
                    prop_lbl = find_node(cur_nodes, text_contains="Proposed context")
                    if find_node(cur_nodes, desc="Expand proposed context") is not None and prop_lbl is not None:
                        if prop_lbl.cy > 1650:
                            scroll_down_screen(runner, serial_a, 1600, 1080)
                            cur_nodes = dump_ui(runner, serial_a, retries=2)
                            prop_lbl = find_node(cur_nodes, text_contains="Proposed context") or prop_lbl
                        tap_node(runner, serial_a, prop_lbl)
                        time.sleep(0.5)
                        continue
                    scroll_down_screen(runner, serial_a, 1550, 1180)
                if helpful_chip is None:
                    raise QaError(f"{serial_a}: 'Helpful' rating chip not found inside Alice Proposed context card")
                if find_node(cur_nodes, text=cn_body) is None and find_node(cur_nodes, text=cn_url) is None:
                    raise QaError(f"{serial_a}: expected Bob context note {cn_body!r} inside expanded Proposed context card")

                tap_node(runner, serial_a, helpful_chip)

                promote_dl = time.monotonic() + args.step_timeout
                bridged_ok = False
                while time.monotonic() < promote_dl:
                    time.sleep(0.35)
                    cur_nodes = dump_ui(runner, serial_a, retries=2)
                    hdr = find_node(cur_nodes, text="Readers added context")
                    if hdr is not None:
                        if hdr.cy > 1950:
                            scroll_down_screen(runner, serial_a, 1650, 1080)
                            cur_nodes = dump_ui(runner, serial_a, retries=2)
                        if find_node(cur_nodes, text=cn_body) is not None:
                            bridged_ok = True
                            break
                if not bridged_ok:
                    sample = ", ".join(repr(n.label) for n in cur_nodes[:28] if n.label)
                    raise QaError(
                        f"{serial_a}: bridged 'Readers added context' card with {cn_body!r} did not surface on Alice Home after second-cluster Helpful rating; visible=[{sample}]"
                    )
                assert_no_forbidden_jargon_in_nodes(cur_nodes, "Alice Bridged ContextNoteCard")
                reporter.record(
                    "SOCIAL",
                    "Community Notes Cross-Peer Bridging",
                    True,
                    f"Bob proposed {cn_body!r} ({cn_url}) -> Carol bridged on C; stayed Proposed on A (same Bob intro cluster) until A rated Helpful -> 'Readers added context'",
                )

            live_fns.update({
                "notes_b_propose": _notes_b_propose,
                "notes_c_rate_helpful": _notes_c_rate_helpful,
                "notes_a_verify_bridged": _notes_a_verify_bridged,
            })

            # ---------------------------------------------------------------
            # 5-Rung Negative Trust: Unfollow, Mute/Muted Accounts & Non-Destructive Unfriend
            # ---------------------------------------------------------------
            def _trust_a_unfollow_and_refollow_c() -> None:
                f_nodes = ensure_friends_subtab(runner, serial_a, "friends", args.step_timeout)
                carol_lbl, f_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "Carol row on Alice Friends", text=carol_name
                )
                opt_btns = find_all_nodes(f_nodes, desc="Friend options")
                tap_node(runner, serial_a, find_nearest_node(carol_lbl, opt_btns))
                unfollow_item, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Unfollow menu item", text="Unfollow"
                )
                tap_node(runner, serial_a, unfollow_item)

                # Verify Carol remains an active friend (`Unfollow != Unfriend`) with ' · Unfollowed' indicator.
                _, uf_nodes = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Carol Unfollowed suffix on Friends row",
                    text_contains="· Unfollowed",
                )
                if (
                    find_node(uf_nodes, text=carol_name) is None
                    or find_node(uf_nodes, desc=f"Message {carol_name}") is None
                ):
                    raise QaError(f"{serial_a}: Unfollow removed Carol from active Friends list (Unfollow != Unfriend)")

                # Restore Following via 'Friend options' -> 'Follow'.
                carol_lbl, uf_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "Carol row while unfollowed", text=carol_name
                )
                opt_btns = find_all_nodes(uf_nodes, desc="Friend options")
                tap_node(runner, serial_a, find_nearest_node(carol_lbl, opt_btns))
                follow_item, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Follow menu item", text="Follow"
                )
                tap_node(runner, serial_a, follow_item)
                wait_until_absent(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Unfollowed suffix cleared after Follow",
                    text_contains="· Unfollowed",
                )

            def _trust_a_mute_and_settings_unmute_c() -> None:
                ensure_friends_subtab(runner, serial_a, "friends", args.step_timeout)
                carol_lbl, f_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "Carol row on Alice Friends", text=carol_name
                )
                opt_btns = find_all_nodes(f_nodes, desc="Friend options")
                tap_node(runner, serial_a, find_nearest_node(carol_lbl, opt_btns))
                mute_item, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Mute menu item", text="Mute"
                )
                tap_node(runner, serial_a, mute_item)
                wait_for_node(runner, serial_a, args.step_timeout, "Carol '· Muted' badge on Friends", text="· Muted")

                # Open Settings -> Muted Accounts -> verify Carol resolved via mutedRootIds -> Unmute.
                open_settings_sheet(runner, serial_a, args.step_timeout)
                muted_row: Optional[UiNode] = None
                for _ in range(10):
                    s_nodes = dump_ui(runner, serial_a, retries=2)
                    muted_row = find_node(s_nodes, text="Muted Accounts")
                    if muted_row is not None:
                        if muted_row.cy > 2180:
                            scroll_down_screen(runner, serial_a, 1700, 1080)
                            s_nodes = dump_ui(runner, serial_a, retries=2)
                            muted_row = find_node(s_nodes, text="Muted Accounts") or muted_row
                        break
                    scroll_down_screen(runner, serial_a, 1750, 950)
                if muted_row is None:
                    raise QaError(f"{serial_a}: 'Muted Accounts' row not found in Settings")
                tap_node(runner, serial_a, muted_row)

                _, dlg_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "Carol listed in Muted Accounts dialog", text=carol_name
                )
                assert_no_forbidden_jargon_in_nodes(dlg_nodes, "Muted Accounts dialog")
                unmute_btn, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Unmute button in Muted Accounts", text="Unmute"
                )
                tap_node(runner, serial_a, unmute_btn)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Empty Muted Accounts state after Unmute",
                    text="You haven't muted any accounts.",
                )
                done_btn, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Done button in Muted Accounts", text="Done"
                )
                tap_node(runner, serial_a, done_btn)
                time.sleep(0.3)
                close_dialog_if_open(runner, serial_a, args.step_timeout)
                wait_until_absent(
                    runner, serial_a, args.step_timeout, "Muted badge cleared on Carol row", text="· Muted"
                )
                reporter.record(
                    "SOCIAL",
                    "5-Rung Unfollow, Mute & Muted Accounts",
                    True,
                    "Unfollow->Follow kept Carol in Friends; Mute->Settings Muted Accounts resolved Carol->Unmute ok",
                )

            def _unfriend_a_remove_c() -> None:
                ensure_friends_subtab(runner, serial_a, "friends", args.step_timeout)
                carol_lbl, f_nodes = wait_for_node(runner, serial_a, args.step_timeout, "Carol row on Alice Friends", text=carol_name)
                opt_btns = find_all_nodes(f_nodes, desc="Friend options")
                tap_node(runner, serial_a, find_nearest_node(carol_lbl, opt_btns))
                rm_item, _ = wait_for_node(runner, serial_a, args.step_timeout, "Remove friend menu item", text="Remove friend")
                tap_node(runner, serial_a, rm_item)
                wait_for_node(runner, serial_a, args.step_timeout, "Remove Carol dialog title", text=f"Remove {carol_name}?")
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "non-destructive Remove Friend dialog copy",
                    text_contains="Past messages, replies, and shared groups will stay visible.",
                )
                rm_confirm, _ = wait_for_node(runner, serial_a, args.step_timeout, "Remove confirmation button", text="Remove")
                tap_node(runner, serial_a, rm_confirm)
                wait_until_absent(runner, serial_a, args.step_timeout, "Carol removed from Alice active Friends", desc=f"Message {carol_name}")
                wait_until_absent(runner, serial_a, args.step_timeout, "Carol row removed from Alice Friends", text=carol_name)

                # Rung 3: Unfriend != Block — prior 1:1 DM history with Carol MUST stay visible!
                open_conversation_row(runner, serial_a, carol_name, args.step_timeout, channel_filter="DMs")
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    f"preserved prior 1:1 DM {intro_dm!r} after unfriend",
                    text=intro_dm,
                )
                press_back(runner, serial_a)
                all_chip = find_node(
                    dump_ui(runner, serial_a, retries=2),
                    text="All",
                    predicate=lambda n: n.bounds[1] < 600,
                )
                if all_chip is not None:
                    tap_node(runner, serial_a, all_chip)
                    time.sleep(0.25)

            def _unfriend_c_verify() -> None:
                ensure_friends_subtab(runner, serial_c, "friends", args.step_timeout)
                wait_until_absent(runner, serial_c, args.net_timeout, "Alice symmetrically removed from Carol active Friends", desc=f"Message {alice_name}")
                wait_until_absent(runner, serial_c, args.step_timeout, "Alice row removed from Carol Friends", text=alice_name)
                reporter.record(
                    "SOCIAL",
                    "Non-Destructive Symmetric Unfriend",
                    True,
                    f"Alice & Carol dropped from active Friends; prior 1:1 DM {intro_dm!r} preserved",
                )

            # ---------------------------------------------------------------
            # 4-Track Report Sheet, Context-Note Redirect, 988 Crisis Card & Mature Media Blur Gate
            # ---------------------------------------------------------------
            def _report_b_redirect_to_context_note() -> None:
                open_post_menu_action_on_home(
                    runner,
                    serial_b,
                    post_body,
                    "Report…",
                    args.step_timeout,
                    args.net_timeout,
                    self_name=bob_name,
                )
                wait_for_node(runner, serial_b, args.step_timeout, "Report post sheet header", text="Report post")
                redirect_link, r_nodes = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Non-punitive context note redirect banner",
                    text="Disagree with a claim? Add a context note",
                )
                assert_no_forbidden_jargon_in_nodes(r_nodes, "ReportBottomSheet redirect check")
                tap_node(runner, serial_b, redirect_link)
                wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Add context note sheet opened from Report redirect",
                    text="Add context note",
                )
                wait_for_node(runner, serial_b, args.step_timeout, "Publish Note button", text="Publish Note")
                press_back(runner, serial_b)
                wait_until_absent(
                    runner, serial_b, args.step_timeout, "Add context note sheet closed", text="Add context note"
                )

            def _report_b_four_track_and_988_card() -> None:
                open_post_menu_action_on_home(
                    runner,
                    serial_b,
                    post_body,
                    "Report…",
                    args.step_timeout,
                    args.net_timeout,
                    self_name=bob_name,
                )
                _, top_nodes = wait_for_node(
                    runner, serial_b, args.step_timeout, "Report post sheet header", text="Report post"
                )
                wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Disagree with a claim? Add a context note link",
                    text="Disagree with a claim? Add a context note",
                )

                expected_groups = {
                    "Safety & severe harm",
                    "Privacy & personal safety",
                    "Content labels & spam",
                    "Abuse & impersonation",
                }
                expected_options = {
                    "Child safety",
                    "Extreme violence or gore",
                    "Private or intimate images",
                    "Personal info shared",
                    "Self-harm or suicide",
                    "Untagged adult media",
                    "Spam or automated flood",
                    "Scam or fraud",
                    "Impersonation",
                    "Automated impersonator",
                    "Harassment, hate, or threats",
                    "Illegal activity",
                    "Encouraging self-harm",
                }
                seen_texts: set[str] = set()

                def _harvest_report_nodes(ui_nodes: list[UiNode]) -> None:
                    assert_no_forbidden_jargon_in_nodes(ui_nodes, "ReportBottomSheet")
                    for n in ui_nodes:
                        t = (n.text or "").strip()
                        if t:
                            if t.lower() == "misinformation":
                                raise QaError("Misinformation must not appear as a punitive report category")
                            seen_texts.add(t)

                _harvest_report_nodes(top_nodes)

                # Select 'Self-harm or suicide' while in the upper half, then scroll down across all 4 tracks to Submit Report.
                sh_opt: Optional[UiNode] = None
                for _ in range(4):
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    _harvest_report_nodes(cur_nodes)
                    sh_opt = find_node(cur_nodes, text="Self-harm or suicide")
                    if sh_opt is not None:
                        if sh_opt.cy > 2180:
                            scroll_down_screen(runner, serial_b, 1700, 1100)
                            cur_nodes = dump_ui(runner, serial_b, retries=2)
                            _harvest_report_nodes(cur_nodes)
                            sh_opt = find_node(cur_nodes, text="Self-harm or suicide") or sh_opt
                        break
                    scroll_down_screen(runner, serial_b, 1700, 1100)
                if sh_opt is None:
                    raise QaError(f"{serial_b}: 'Self-harm or suicide' option not found in Report post sheet")
                tap_node(runner, serial_b, sh_opt)
                time.sleep(0.35)

                submit_btn: Optional[UiNode] = None
                cur_nodes = []
                for _ in range(7):
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    _harvest_report_nodes(cur_nodes)
                    submit_btn = find_node(cur_nodes, text="Submit Report")
                    if submit_btn is not None and expected_groups.issubset(seen_texts):
                        if submit_btn.cy > 2180:
                            scroll_down_screen(runner, serial_b, 1700, 1080)
                            cur_nodes = dump_ui(runner, serial_b, retries=2)
                            _harvest_report_nodes(cur_nodes)
                            submit_btn = find_node(cur_nodes, text="Submit Report") or submit_btn
                        break
                    scroll_down_screen(runner, serial_b, 1700, 1080)

                missing_groups = sorted(expected_groups - seen_texts)
                missing_opts = sorted(expected_options - seen_texts)
                if missing_groups or missing_opts:
                    raise QaError(
                        f"{serial_b}: Report sheet missing groups={missing_groups} or options={missing_opts}"
                    )
                if submit_btn is None or not is_button_enabled(cur_nodes, submit_btn):
                    raise QaError(f"{serial_b}: 'Submit Report' button missing or disabled")
                tap_node(runner, serial_b, submit_btn)

                # Verify calm private 988 crisis dialog appears with zero punitive ban.
                _, crisis_nodes = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "988 Suicide & Crisis Lifeline dialog",
                    text="988 Suicide & Crisis Lifeline",
                )
                assert_no_forbidden_jargon_in_nodes(crisis_nodes, "CrisisSupport988Dialog")
                wait_for_node(runner, serial_b, args.step_timeout, "Call 988 button", text="Call 988")
                close_988, _ = wait_for_node(
                    runner, serial_b, args.step_timeout, "Close 988 dialog button", text="Close"
                )
                tap_node(runner, serial_b, close_988)
                wait_until_absent(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "988 Crisis dialog dismissed",
                    text="988 Suicide & Crisis Lifeline",
                )
                # Confirm non-punitive: Alice's post remains visible on Bob's Home (zero automatic block).
                wait_for_post_on_home(
                    runner, serial_b, post_body, "Following", args.step_timeout, args.step_timeout
                )
                reporter.record(
                    "SOCIAL",
                    "4-Track Report & Private 988 Crisis Card",
                    True,
                    "context-note redirect + all 4 tracks/13 options verified (0 jargon), self-harm -> calm 988 dialog (0 punitive block)",
                )

            def _report_b_flag_mature_media() -> None:
                open_post_menu_action_on_home(
                    runner,
                    serial_b,
                    post_body,
                    "Report…",
                    args.step_timeout,
                    args.net_timeout,
                    self_name=bob_name,
                )
                wait_for_node(runner, serial_b, args.step_timeout, "Report post sheet header", text="Report post")

                adult_opt: Optional[UiNode] = None
                for _ in range(5):
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    adult_opt = find_node(cur_nodes, text="Untagged adult media")
                    if adult_opt is not None:
                        if adult_opt.cy > 2180:
                            scroll_down_screen(runner, serial_b, 1700, 1080)
                            cur_nodes = dump_ui(runner, serial_b, retries=2)
                            adult_opt = find_node(cur_nodes, text="Untagged adult media") or adult_opt
                        break
                    scroll_down_screen(runner, serial_b, 1700, 1080)
                if adult_opt is None:
                    raise QaError(f"{serial_b}: 'Untagged adult media' option not found in Report post sheet")
                tap_node(runner, serial_b, adult_opt)
                time.sleep(0.3)

                submit_btn: Optional[UiNode] = None
                cur_nodes: list[UiNode] = []
                for _ in range(6):
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    submit_btn = find_node(cur_nodes, text="Submit Report")
                    if submit_btn is not None:
                        if submit_btn.cy > 2180:
                            scroll_down_screen(runner, serial_b, 1700, 1080)
                            cur_nodes = dump_ui(runner, serial_b, retries=2)
                            submit_btn = find_node(cur_nodes, text="Submit Report") or submit_btn
                        break
                    scroll_down_screen(runner, serial_b, 1700, 1080)
                if submit_btn is None or not is_button_enabled(cur_nodes, submit_btn):
                    raise QaError(f"{serial_b}: 'Submit Report' button missing or disabled for Untagged adult media")
                tap_node(runner, serial_b, submit_btn)
                wait_until_absent(runner, serial_b, args.step_timeout, "Report post sheet dismissed", text="Report post")

                # Wait for 'Sensitive media · Hold to view' blur gate over Alice's photo on reporting device B itself
                # (local_viewer_tagged == true blurs immediately on B, while 2-cluster quorum prevents single-reporter
                # global censorship on A/C).
                deadline = time.monotonic() + args.step_timeout
                blur_pill: Optional[UiNode] = None
                scroll_idx = 0
                while time.monotonic() < deadline:
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    blur_pill = find_node(cur_nodes, text="Sensitive media · Hold to view")
                    if blur_pill is not None:
                        break
                    if (scroll_idx % 6) < 3:
                        scroll_down_screen(runner, serial_b, 1650, 1000)
                    else:
                        scroll_up_screen(runner, serial_b, 1000, 1650)
                    scroll_idx += 1
                    time.sleep(0.35)
                if blur_pill is None:
                    sample = ", ".join(repr(n.label) for n in dump_ui(runner, serial_b, retries=2)[:28] if n.label)
                    raise QaError(
                        f"{serial_b}: 'Sensitive media · Hold to view' blur gate did not appear after flagging Untagged adult media; visible=[{sample}]"
                    )
                if blur_pill.cy > 1700:
                    scroll_down_screen(runner, serial_b, 1650, 1050)
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    blur_pill = find_node(cur_nodes, text="Sensitive media · Hold to view") or blur_pill
                elif blur_pill.cy < 360:
                    scroll_up_screen(runner, serial_b, 1050, 1550)
                    cur_nodes = dump_ui(runner, serial_b, retries=2)
                    blur_pill = find_node(cur_nodes, text="Sensitive media · Hold to view") or blur_pill

                # Deterministic verification matching ImagePickerUtil.kt detectTapGestures:
                # 1. Short tap (<240ms) MUST toggle-reveal ('Hide sensitive media' appears, blur pill hides).
                tap_node(runner, serial_b, blur_pill)
                hide_pill, _ = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Hide sensitive media button after short-tap reveal",
                    predicate=lambda n: n.content_desc == "Hide sensitive media" or n.text == "Hide",
                )
                if find_node(dump_ui(runner, serial_b, retries=2), text="Sensitive media · Hold to view") is not None:
                    raise QaError(f"{serial_b}: blur pill remained visible after short-tap reveal")
                # 2. Tapping Hide MUST re-engage the blur gate.
                tap_node(runner, serial_b, hide_pill)
                blur_again, _ = wait_for_node(
                    runner,
                    serial_b,
                    args.step_timeout,
                    "Sensitive media blur gate re-engaged after Hide",
                    text="Sensitive media · Hold to view",
                )
                # 3. Long press (>=240ms) peeks while held and MUST re-blur upon release (toggleRevealed stays false).
                long_press_node(runner, serial_b, blur_again, ms=500)
                time.sleep(0.35)
                after_hold = dump_ui(runner, serial_b, retries=2)
                if find_node(after_hold, text="Sensitive media · Hold to view") is None:
                    raise QaError(f"{serial_b}: blur gate did not re-engage after >=500ms hold-to-peek release")
                if find_node(after_hold, desc="Hide sensitive media") is not None:
                    raise QaError(f"{serial_b}: hold-to-peek unexpectedly latched toggleRevealed=true")
                reporter.record(
                    "SOCIAL",
                    "Mature Media Blur Gate",
                    True,
                    "'Untagged adult media' -> short-tap reveal -> Hide re-blur -> 500ms hold-to-peek re-blurs on release",
                )

            live_fns.update({
                "trust_a_unfollow_and_refollow_c": _trust_a_unfollow_and_refollow_c,
                "trust_a_mute_and_settings_unmute_c": _trust_a_mute_and_settings_unmute_c,
                "unfriend_a_remove_c": _unfriend_a_remove_c,
                "unfriend_c_verify": _unfriend_c_verify,
                "report_b_redirect_to_context_note": _report_b_redirect_to_context_note,
                "report_b_four_track_and_988_card": _report_b_four_track_and_988_card,
                "report_b_flag_mature_media": _report_b_flag_mature_media,
            })

        if "MULTIDEVICE" in stages:
            def _multidevice_c_recover() -> None:
                rec_code = shared_state["alice_recovery_code"]
                if not rec_code:
                    raise QaError("Alice recovery key was not captured before MULTIDEVICE")
                clear_and_launch_app(runner, serial_c, clear_logcat=False)
                sign_in_tab, _ = wait_for_node(runner, serial_c, args.step_timeout, "Sign In tab on Emulator C", text="Sign In")
                tap_node(runner, serial_c, sign_in_tab)
                wait_for_node(runner, serial_c, args.step_timeout, "Sign In header", text="Sign In to Mycelium")

                fill_edit_by_index_verified(
                    runner, serial_c, 0, str(rec_code), "Multi-device Recovery Key", chunk_size=64
                )
                hide_keyboard_if_shown(runner, serial_c)

                edits = sorted(find_all_nodes(dump_ui(runner, serial_c), clazz="android.widget.EditText"), key=lambda n: n.bounds[1])
                if len(edits) >= 2:
                    fill_edit_by_index_verified(
                        runner, serial_c, 1, "Alice-Device2", "Multi-device Device Label", force_clear=True
                    )
                    hide_keyboard_if_shown(runner, serial_c)

                custom_toggle: Optional[UiNode] = None
                for _ in range(4):
                    si_nodes = dump_ui(runner, serial_c, retries=2)
                    custom_toggle = find_node(
                        si_nodes,
                        predicate=lambda n: n.text in ("Advanced connection", "Custom relay (optional)"),
                    )
                    if custom_toggle is not None:
                        if custom_toggle.cy > 2180:
                            scroll_down_screen(runner, serial_c, 1650, 1080)
                            custom_toggle = (
                                find_node(
                                    dump_ui(runner, serial_c, retries=2),
                                    predicate=lambda n: n.text in ("Advanced connection", "Custom relay (optional)"),
                                )
                                or custom_toggle
                            )
                        break
                    scroll_down_screen(runner, serial_c, 1650, 1080)
                if custom_toggle is None:
                    custom_toggle, _ = wait_for_node(
                        runner,
                        serial_c,
                        args.step_timeout,
                        "Advanced connection / Custom relay toggle",
                        predicate=lambda n: n.text in ("Advanced connection", "Custom relay (optional)"),
                    )
                tap_node(runner, serial_c, custom_toggle)
                time.sleep(0.35)
                edits = sorted(find_all_nodes(dump_ui(runner, serial_c), clazz="android.widget.EditText"), key=lambda n: n.bounds[1])
                if len(edits) < 3:
                    scroll_down_screen(runner, serial_c)
                    edits = sorted(find_all_nodes(dump_ui(runner, serial_c), clazz="android.widget.EditText"), key=lambda n: n.bounds[1])
                if len(edits) < 3:
                    raise QaError(f"{serial_c}: Custom relay EditText did not appear")
                fill_edit_by_index_verified(
                    runner, serial_c, 2, relay_spec, "Multi-device Custom Relay", chunk_size=72
                )
                hide_keyboard_if_shown(runner, serial_c)

                sign_in_nodes = find_all_nodes(dump_ui(runner, serial_c), text="Sign In")
                if len(sign_in_nodes) < 2 or max(sign_in_nodes, key=lambda n: n.bounds[1]).cy > 2220:
                    scroll_down_screen(runner, serial_c, 1650, 1050)
                    sign_in_nodes = find_all_nodes(dump_ui(runner, serial_c), text="Sign In")
                if not sign_in_nodes:
                    raise QaError(f"{serial_c}: Sign In submit button not found")
                sign_in_btn = max(sign_in_nodes, key=lambda n: n.bounds[1])
                tap_node(runner, serial_c, sign_in_btn)
                wait_for_node(runner, serial_c, args.net_timeout, "Alice-Device2 main screen", desc="Settings")

                open_settings_sheet(runner, serial_c, args.step_timeout)
                for _ in range(4):
                    ld_probe = find_node(dump_ui(runner, serial_c), text="Linked Devices")
                    if ld_probe is not None and ld_probe.bounds[1] <= 1800:
                        break
                    scroll_down_screen(runner, serial_c, 1600, 1100)
                wait_for_node(runner, serial_c, args.step_timeout, "Linked Devices section", text="Linked Devices")
                deadline = time.monotonic() + args.net_timeout
                lcount = 0
                while time.monotonic() < deadline:
                    s_nodes = dump_ui(runner, serial_c, retries=2)
                    ld_hdr = find_node(s_nodes, text="Linked Devices")
                    next_hdr = find_node(s_nodes, text="Appearance") or find_node(s_nodes, text="Emoji Reactions")
                    if ld_hdr is not None:
                        y_min = ld_hdr.bounds[1]
                        y_max = next_hdr.bounds[1] if next_hdr is not None and next_hdr.bounds[1] > y_min else 99999
                        pills = find_all_nodes(
                            s_nodes,
                            predicate=lambda n, lo=y_min, hi=y_max: (
                                n.text in ("This device", "Online", "Offline") and lo <= n.cy <= hi
                            ),
                        )
                        lcount = len(pills)
                        if lcount >= 2:
                            break
                    time.sleep(0.4)
                press_back(runner, serial_c)
                wait_for_node(runner, serial_c, args.step_timeout, "Settings icon after Linked Devices", desc="Settings")
                if lcount < 2:
                    raise QaError(f"Alice-Device2 expected 2 Linked Devices, saw {lcount}")
                shared_state["linked_count"] = lcount
                wait_for_friend_visible(runner, serial_c, bob_name, args.net_timeout)

            def _multidevice_c_verify_synced() -> None:
                if "SOCIAL" in stages:
                    select_tab(runner, serial_c, "Home", args.step_timeout)
                    deadline = time.monotonic() + args.net_timeout
                    found_post = False
                    scroll_cnt = 0
                    while time.monotonic() < deadline:
                        if find_node(dump_ui(runner, serial_c, retries=2), text=post_body) is not None:
                            found_post = True
                            break
                        if scroll_cnt < 4:
                            scroll_down_screen(runner, serial_c, 1650, 950)
                            scroll_cnt += 1
                        elif scroll_cnt < 8:
                            scroll_up_screen(runner, serial_c, 950, 1650)
                            scroll_cnt += 1
                        else:
                            scroll_cnt = 0
                            time.sleep(0.8)
                    if not found_post:
                        raise QaError(f"{serial_c}: synced post {post_body!r} not found on Alice-Device2 Home")
                    select_tab(runner, serial_c, "Profile", args.step_timeout)
                    wall_deadline = time.monotonic() + args.net_timeout
                    found_wall = False
                    wall_scroll_cnt = 0
                    while time.monotonic() < wall_deadline:
                        if find_node(dump_ui(runner, serial_c, retries=2), text=wall_note) is not None:
                            found_wall = True
                            break
                        if wall_scroll_cnt < 4:
                            scroll_down_screen(runner, serial_c, 1650, 950)
                            wall_scroll_cnt += 1
                        elif wall_scroll_cnt < 8:
                            scroll_up_screen(runner, serial_c, 950, 1650)
                            wall_scroll_cnt += 1
                        else:
                            wall_scroll_cnt = 0
                            time.sleep(0.8)
                    if not found_wall:
                        raise QaError(f"{serial_c}: synced wall note {wall_note!r} not found on Alice-Device2 Profile")

            def _multidevice_b_send_dm() -> None:
                open_conversation_row(runner, serial_b, alice_name, args.step_timeout)
                send_chat_message(runner, serial_b, md_msg, args.step_timeout)

            def _multidevice_a_verify_dm() -> None:
                open_conversation_row(runner, serial_a, bob_name, args.step_timeout)
                wait_for_node(runner, serial_a, args.net_timeout, "multi-device DM on Alice-Device1", text=md_msg)

            def _multidevice_c_verify_and_relaunch() -> None:
                open_conversation_row(runner, serial_c, bob_name, args.step_timeout)
                wait_for_node(runner, serial_c, args.net_timeout, "multi-device DM on Alice-Device2", text=md_msg)
                capture_screen(runner, serial_c, shot_alice2)
                force_stop_and_relaunch(runner, serial_c)
                # v1.0.4 cold-boot friend hydration on Device2 as well as DM persistence.
                wait_for_friend_visible(runner, serial_c, bob_name, args.step_timeout, args.step_timeout)
                open_conversation_row(runner, serial_c, bob_name, args.step_timeout)
                wait_for_node(runner, serial_c, args.step_timeout, "multi-device DM persisted after cold relaunch", text=md_msg)

            def _multidevice_record_pass() -> None:
                reporter.record(
                    "MULTIDEVICE",
                    "Multi-Device Recovery & Sync",
                    True,
                    f"linked={shared_state['linked_count']}, friends/posts/wall/DM synced & persisted",
                )

            live_fns.update({
                "multidevice_c_recover": _multidevice_c_recover,
                "multidevice_c_verify_synced": _multidevice_c_verify_synced,
                "multidevice_b_send_dm": _multidevice_b_send_dm,
                "multidevice_a_verify_dm": _multidevice_a_verify_dm,
                "multidevice_c_verify_and_relaunch": _multidevice_c_verify_and_relaunch,
                "multidevice_record_pass": _multidevice_record_pass,
            })

        if "SOCIAL" in stages:
            # ---------------------------------------------------------------
            # Terminal Blind Community Review Opt-In/Inbox & Block / 48h Re-Block Cooldown
            # (Runs AFTER MULTIDEVICE pairing & DM sync so multi-device verification stays 100% undisturbed)
            # ---------------------------------------------------------------
            def _verify_community_review_settings_and_inbox(
                serial: str,
                *,
                toggle_on: bool,
            ) -> None:
                open_settings_sheet(runner, serial, args.step_timeout)
                rev_lbl: Optional[UiNode] = None
                for _ in range(12):
                    s_nodes = dump_ui(runner, serial, retries=2)
                    rev_lbl = find_node(s_nodes, text="Help review community reports")
                    if rev_lbl is not None:
                        if rev_lbl.cy > 2160:
                            scroll_down_screen(runner, serial, 1750, 1050)
                            s_nodes = dump_ui(runner, serial, retries=2)
                            rev_lbl = find_node(s_nodes, text="Help review community reports") or rev_lbl
                        break
                    scroll_down_screen(runner, serial, 1750, 950)
                if rev_lbl is None:
                    raise QaError(f"{serial}: 'Help review community reports' row not found under Community Review")
                s_nodes = dump_ui(runner, serial, retries=2)
                assert_no_forbidden_jargon_in_nodes(s_nodes, f"{serial} Community Review Settings")
                rev_lbl = find_node(s_nodes, text="Help review community reports") or rev_lbl
                rev_sw = find_switch_near(s_nodes, rev_lbl)

                def _set_review_switch(target: bool) -> None:
                    cur_nodes = dump_ui(runner, serial, retries=2)
                    cur_lbl = find_node(cur_nodes, text="Help review community reports")
                    if cur_lbl is None:
                        raise QaError(f"{serial}: 'Help review community reports' disappeared while toggling")
                    cur_sw = find_switch_near(cur_nodes, cur_lbl)
                    if cur_sw.checked == target:
                        return
                    tap_node(runner, serial, cur_sw)
                    sw_dl = time.monotonic() + args.step_timeout
                    while time.monotonic() < sw_dl:
                        time.sleep(0.35)
                        cur_s = dump_ui(runner, serial, retries=2)
                        lbl_now = find_node(cur_s, text="Help review community reports")
                        if lbl_now is not None and find_switch_near(cur_s, lbl_now).checked == target:
                            return
                    raise QaError(f"{serial}: 'Help review community reports' switch did not transition to {target}")

                if toggle_on:
                    # Exercise Settings OFF -> ON transition cleanly (onboarding presets it ON).
                    if rev_sw.checked:
                        _set_review_switch(False)
                    _set_review_switch(True)
                else:
                    _set_review_switch(False)

                inbox_row: Optional[UiNode] = None
                for _ in range(4):
                    s_nodes = dump_ui(runner, serial, retries=2)
                    inbox_row = find_node(s_nodes, text="Open Review Inbox")
                    if inbox_row is not None:
                        if inbox_row.cy > 2180:
                            scroll_down_screen(runner, serial, 1700, 1080)
                            s_nodes = dump_ui(runner, serial, retries=2)
                            inbox_row = find_node(s_nodes, text="Open Review Inbox") or inbox_row
                        break
                    scroll_down_screen(runner, serial, 1700, 1080)
                if inbox_row is None:
                    raise QaError(f"{serial}: 'Open Review Inbox' row not found in Settings")
                tap_node(runner, serial, inbox_row)

                _, inbox_nodes = wait_for_node(
                    runner,
                    serial,
                    args.step_timeout,
                    "Notices about your account header in Community Review",
                    text="Notices about your account",
                )
                assert_no_forbidden_jargon_in_nodes(inbox_nodes, f"{serial} CommunityReviewSheet")
                if find_node(inbox_nodes, text="Pending reviews") is None:
                    for _ in range(3):
                        scroll_down_screen(runner, serial, 1700, 1050)
                        if find_node(dump_ui(runner, serial, retries=2), text="Pending reviews") is not None:
                            break
                wait_for_node(
                    runner,
                    serial,
                    args.step_timeout,
                    "Pending reviews header in Community Review",
                    text="Pending reviews",
                )
                inbox_nodes = dump_ui(runner, serial, retries=2)
                assert_no_forbidden_jargon_in_nodes(inbox_nodes, f"{serial} CommunityReviewSheet")
                # §3.2 Full Discovery Without Biasing Rhetoric: zero respondent free-text EditText!
                reply_edits = find_all_nodes(inbox_nodes, clazz="android.widget.EditText")
                if reply_edits:
                    raise QaError(
                        f"{serial}: CommunityReviewSheet must have 0 free-text EditText inputs, found {[e.label for e in reply_edits]}"
                    )
                if not toggle_on:
                    if find_node(inbox_nodes, text_contains="Community review is off in Settings.") is None:
                        scroll_down_screen(runner, serial, 1700, 1100)
                    wait_for_node(
                        runner,
                        serial,
                        args.step_timeout,
                        "status text when reviewOptedIn is OFF",
                        text_contains="Community review is off in Settings.",
                    )

                close_rev, _ = wait_for_node(
                    runner, serial, args.step_timeout, "Close review inbox button", desc="Close review inbox"
                )
                tap_node(runner, serial, close_rev)
                wait_until_absent(
                    runner, serial, args.step_timeout, "Community Review inbox closed", desc="Close review inbox"
                )
                close_dialog_if_open(runner, serial, args.step_timeout)

            def _tribunal_b_opt_in_and_inbox() -> None:
                _verify_community_review_settings_and_inbox(serial_b, toggle_on=True)
                reporter.record(
                    "SOCIAL",
                    "Blind Community Review Opt-In & Discovery Hygiene",
                    True,
                    "Settings OFF->ON verified on Bob, 'Notices about your account' (0 EditText) + 'Pending reviews' rendered (0 jargon)",
                )

            def _tribunal_c_default_off_inbox() -> None:
                _verify_community_review_settings_and_inbox(serial_c, toggle_on=False)

            def _block_a_block_b_and_hide() -> None:
                ensure_friends_subtab(runner, serial_a, "friends", args.step_timeout)
                bob_lbl, f_nodes = wait_for_node(
                    runner, serial_a, args.step_timeout, "Bob row on Alice Friends", text=bob_name
                )
                row_hit = find_row_option(f_nodes, bob_name, "Friend options")
                if row_hit is None:
                    raise QaError(f"{serial_a}: Bob row option button not found on Friends")
                tap_node(runner, serial_a, row_hit[1])
                blk_item, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Block menu item on Friend options", text="Block"
                )
                tap_node(runner, serial_a, blk_item)

                wait_for_node(
                    runner, serial_a, args.step_timeout, "ConfirmBlockAccountDialog title", text=f"Block {bob_name}?"
                )
                _, dlg_nodes = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "48-hour re-block warning in ConfirmBlockAccountDialog",
                    text_contains="48 hours",
                )
                assert_no_forbidden_jargon_in_nodes(dlg_nodes, "ConfirmBlockAccountDialog")
                blk_confirm, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Confirm Block button", text="Block"
                )
                tap_node(runner, serial_a, blk_confirm)

                wait_until_absent(
                    runner, serial_a, args.step_timeout, "Bob hidden from Alice Friends after Block", text=bob_name
                )
                wait_until_absent(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Message Bob action hidden after Block",
                    desc=f"Message {bob_name}",
                )

                # Verify Bob's 1:1 DM is hidden on Messages (while unfriended Carol's DM remains!).
                select_tab(runner, serial_a, "Messages", args.step_timeout)
                dms_chip, _ = wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "DMs filter chip on Alice Messages",
                    text="DMs",
                    predicate=lambda n: n.bounds[1] < 600,
                )
                tap_node(runner, serial_a, dms_chip)
                time.sleep(0.4)
                wait_until_absent(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Bob 1:1 DM hidden under DMs filter while blocked",
                    predicate=lambda n: n.text == bob_name and n.bounds[1] >= 285,
                )
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Unfriended Carol 1:1 DM still visible while Bob is blocked",
                    predicate=lambda n: n.text == carol_name and n.bounds[1] >= 285,
                )
                all_chip = find_node(
                    dump_ui(runner, serial_a, retries=2),
                    text="All",
                    predicate=lambda n: n.bounds[1] < 600,
                )
                if all_chip is not None:
                    tap_node(runner, serial_a, all_chip)
                    time.sleep(0.25)

            def _block_a_unblock_and_48h_cooldown() -> None:
                open_settings_sheet(runner, serial_a, args.step_timeout)
                unblock_btn: Optional[UiNode] = None
                s_nodes: list[UiNode] = []
                for _ in range(12):
                    s_nodes = dump_ui(runner, serial_a, retries=2)
                    if find_node(s_nodes, text="Blocked Accounts") is not None:
                        unblock_btn = find_node(s_nodes, text="Unblock")
                        if unblock_btn is not None:
                            if unblock_btn.cy > 2180:
                                scroll_down_screen(runner, serial_a, 1700, 1080)
                                s_nodes = dump_ui(runner, serial_a, retries=2)
                                unblock_btn = find_node(s_nodes, text="Unblock") or unblock_btn
                            break
                    scroll_down_screen(runner, serial_a, 1750, 950)
                if unblock_btn is None:
                    raise QaError(f"{serial_a}: Bob 'Unblock' button not found under Settings -> Blocked Accounts")
                assert_no_forbidden_jargon_in_nodes(s_nodes, "Blocked Accounts active block")
                if find_node(s_nodes, text=bob_name) is None:
                    raise QaError(f"{serial_a}: expected {bob_name!r} listed under Blocked Accounts")
                tap_node(runner, serial_a, unblock_btn)
                after_unblock_nodes = wait_until_absent(
                    runner, serial_a, args.step_timeout, "Unblock button cleared after unblocking Bob", text="Unblock"
                )
                assert_no_forbidden_jargon_in_nodes(after_unblock_nodes, "Blocked Accounts post-unblock cooldown")
                cooldown_settings_node = find_node(
                    after_unblock_nodes, text_contains="Can block again in"
                ) or find_node(after_unblock_nodes, text_contains="Re-block cooldown")
                cooldown_settings_text = cooldown_settings_node.text if cooldown_settings_node is not None else ""
                close_dialog_if_open(runner, serial_a, args.step_timeout)

                # Historical 1:1 DM with Bob must unhide (Block hides, never deletes), and immediate re-block must fail 48h cooldown.
                expected_bob_dm = md_msg if "MULTIDEVICE" in stages else reply_body
                open_conversation_row(runner, serial_a, bob_name, args.net_timeout, channel_filter="DMs")
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    f"Bob historical DM {expected_bob_dm!r} restored after Unblock",
                    text=expected_bob_dm,
                )

                # Attempt immediate re-block from Bob's DM thread header -> verify 48h re-block cooldown blocks it!
                conv_opts, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Conversation options in Bob DM", desc="Conversation options"
                )
                tap_node(runner, serial_a, conv_opts)
                reblk_item, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Block option in Conversation options", text="Block"
                )
                tap_node(runner, serial_a, reblk_item)
                wait_for_node(
                    runner, serial_a, args.step_timeout, "ConfirmBlockAccountDialog on re-block", text=f"Block {bob_name}?"
                )
                reblk_confirm, _ = wait_for_node(
                    runner, serial_a, args.step_timeout, "Confirm Block button on re-block", text="Block"
                )
                tap_node(runner, serial_a, reblk_confirm)

                cooldown_snack = ""
                snack_dl = time.monotonic() + 5.0
                cooldown_phrases = (
                    "block this account again in",
                    "can block again in",
                    "re-block cooldown",
                    "wait before blocking",
                )
                while time.monotonic() < snack_dl:
                    cur = dump_ui(runner, serial_a, retries=2)
                    assert_no_forbidden_jargon_in_nodes(cur, "48h Re-Block Cooldown Toast")
                    for n in cur:
                        if n.clazz == "android.widget.EditText":
                            continue
                        t = (n.text or "").strip()
                        tl = t.lower()
                        if t and t != expected_bob_dm and any(kw in tl for kw in cooldown_phrases):
                            cooldown_snack = t
                            break
                    if cooldown_snack:
                        break
                    time.sleep(0.3)

                # Confirm immediate re-block was rejected: Bob's DM stays open and visible in Messages!
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Bob DM remains open (48h cooldown prevented immediate re-block)",
                    text=expected_bob_dm,
                )
                press_back(runner, serial_a)
                wait_for_node(
                    runner,
                    serial_a,
                    args.step_timeout,
                    "Bob DM row still visible in Messages after rejected re-block",
                    predicate=lambda n: n.text == bob_name and n.bounds[1] >= 285,
                )
                all_chip = find_node(
                    dump_ui(runner, serial_a, retries=2),
                    text="All",
                    predicate=lambda n: n.bounds[1] < 600,
                )
                if all_chip is not None:
                    tap_node(runner, serial_a, all_chip)
                    time.sleep(0.25)

                if not cooldown_settings_text and not cooldown_snack:
                    raise QaError(
                        f"{serial_a}: expected 48h cooldown indicator in Blocked Accounts or snackbar on immediate re-block"
                    )
                cooldown_evidence = cooldown_snack or cooldown_settings_text
                reporter.record(
                    "SOCIAL",
                    "Block, Blocked Accounts & 48h Cooldown",
                    True,
                    f"Blocked Bob (hid Friends+DM) -> Unblocked in Settings (restored DM) -> 48h cooldown enforced ({cooldown_evidence!r})",
                )

            def _safety_final_gate() -> None:
                return None

            live_fns.update({
                "tribunal_b_opt_in_and_inbox": _tribunal_b_opt_in_and_inbox,
                "tribunal_c_default_off_inbox": _tribunal_c_default_off_inbox,
                "block_a_block_b_and_hide": _block_a_block_b_and_hide,
                "block_a_unblock_and_48h_cooldown": _block_a_unblock_and_48h_cooldown,
                "safety_final_gate": _safety_final_gate,
            })

        scenarios = build_declarative_scenarios(live_fns)
        dag_steps = compile_scenarios_to_dag(scenarios, stages, live_fns=live_fns)
        if dag_steps:
            scheduler = EmulatorDagScheduler(dag_steps, selected_names=selected_tests)
            dag_stats = scheduler.run()
            reporter.record(
                "DAG",
                "Braided 3-Emulator Schedule",
                True,
                f"makespan={dag_stats['makespan_s']:.1f}s, active(A={dag_stats['active_a_s']:.0f}s B={dag_stats['active_b_s']:.0f}s C={dag_stats['active_c_s']:.0f}s), parallelism={dag_stats['parallelism']:.2f}x",
            )

        if "AUDIT" in stages:
            # Relay Prometheus `/metrics` + log panic audit (verify atomic auth drop counters + zero panics).
            if relay_log_file is not None:
                relay_log_file.flush()
            metrics_url = (
                f"http://127.0.0.1:{health_port}/metrics"
                if (relay_proc is not None and relay_proc.poll() is None and health_port is not None)
                else None
            )
            relay_counts = analyze_relay_log(args.relay_log, metrics_url=metrics_url)
            if relay_proc is not None and relay_proc.poll() is not None:
                relay_counts["panic"] = max(relay_counts.get("panic", 0), 1)
            relay_fail_total = sum(relay_counts.get(k, 0) for k in RELAY_FAIL_KEYS)
            summary = ", ".join(f"{k}={v}" for k, v in relay_counts.items())
            reporter.record("AUDIT", "Relay Auth & Replay Audit", relay_fail_total == 0, summary)

            # Logcat audit across all 3 emulators IN PARALLEL.
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                lc_futs = [
                    (label, ser, pool.submit(analyze_logcat, runner, ser))
                    for label, ser in (("A", serial_a), ("B", serial_b), ("C", serial_c))
                ]
                total_fatal = 0
                per_emu_details: list[str] = []
                for label, ser, fut in lc_futs:
                    cnts, hits, warn_err = fut.result()
                    emu_fatal = sum(cnts.values())
                    total_fatal += emu_fatal
                    if hits:
                        for h in hits[:8]:
                            print(f"LOGCAT [{label}/{ser}]: {h}", flush=True)
                    per_emu_details.append(f"{label}:fatal={emu_fatal},ble_dead={cnts['BLE_DEAD_OBJ']},we={warn_err}")
            reporter.record("AUDIT", "Logcat Audit (3 Emulators)", total_fatal == 0, "; ".join(per_emu_details))

            # Proof collage via magick (only include Alice-Device2 panel if MULTIDEVICE actually captured it).
            if not shot_alice.is_file():
                capture_screen(runner, serial_a, shot_alice)
            if not shot_bob.is_file():
                capture_screen(runner, serial_b, shot_bob)
            if not shot_carol.is_file():
                capture_screen(runner, serial_c, shot_carol)
            panels = [
                (shot_alice, f"Alice v{args.expected_version_name} · Read + Heart + Reply"),
                (shot_bob, f"Bob v{args.expected_version_name} · DM + Reactions"),
                (shot_carol, f"Carol v{args.expected_version_name} · Declined Collapsed"),
            ]
            if shot_alice2.is_file():
                panels.append((shot_alice2, f"Alice-Device2 v{args.expected_version_name} · Multi-Device Sync"))
            elif "MULTIDEVICE" in stages:
                capture_screen(runner, serial_c, shot_alice2)
                panels.append((shot_alice2, f"Emulator C v{args.expected_version_name} · Final State"))
            collage_font = _discover_host_ttf()
            if collage_font is None:
                pulled_roboto = temp_dir / "Roboto-Regular.ttf"
                runner.adb(serial_a, "pull", "/system/fonts/Roboto-Regular.ttf", str(pulled_roboto), timeout=15.0, check=False)
                if pulled_roboto.is_file():
                    collage_font = pulled_roboto
            collage_mode = compose_collage(panels, args.out_screenshot, font_path=collage_font)
            reporter.record("AUDIT", "Proof Collage", args.out_screenshot.is_file(), f"{args.out_screenshot} ({collage_mode})")

    except Exception as exc:
        reporter.record("RUN", "Execution Error", False, str(exc))
        for ser, _ in emu_procs:
            crash_tail = runner.adb_shell(
                ser, "logcat -d -b crash | tail -n 25", timeout=10.0, check=False
            ).strip()
            if crash_tail:
                print(f"[CRASH-LOGCAT {ser}]\n{crash_tail}", flush=True)
            port_s = ser.split("-")[-1]
            emu_log = temp_dir / f"emu_{port_s}.log"
            if emu_log.is_file():
                emu_tail = "\n".join(emu_log.read_text("utf-8", errors="replace").splitlines()[-20:]).strip()
                if emu_tail:
                    print(f"[EMU-HOST-LOG {ser}]\n{emu_tail}", flush=True)
    finally:
        teardown_errors: list[str] = []
        if not args.keep_emulators and emu_procs:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(emu_procs)) as tpool:
                tfuts = [(ser, tpool.submit(kill_emulator, runner, ser, prc)) for ser, prc in reversed(emu_procs)]
                for ser, fut in tfuts:
                    try:
                        fut.result()
                    except Exception as exc:
                        teardown_errors.append(f"emulator {ser}: {exc}")
        pre_teardown_relay_counts: Optional[dict[str, int]] = None
        if (
            not args.keep_relay_log
            and not reporter.has_check("Relay Auth & Replay Audit")
            and relay_proc is not None
            and relay_proc.poll() is None
            and health_port is not None
        ):
            if relay_log_file is not None:
                try:
                    relay_log_file.flush()
                except OSError:
                    pass
            pre_teardown_relay_counts = analyze_relay_log(
                args.relay_log,
                metrics_url=f"http://127.0.0.1:{health_port}/metrics",
            )
        if relay_proc is not None and relay_proc.poll() is None:
            relay_proc.terminate()
            try:
                relay_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                relay_proc.kill()
        if relay_log_file is not None:
            try:
                relay_log_file.close()
            except OSError:
                pass
        if relay_data_dir is not None:
            shutil.rmtree(relay_data_dir, ignore_errors=True)
        if not args.keep_relay_log and args.relay_log.exists():
            try:
                if not reporter.has_check("Relay Auth & Replay Audit"):
                    diag_counts = pre_teardown_relay_counts or analyze_relay_log(args.relay_log)
                    print(f"[INFO] relay counts before cleanup: {diag_counts}", flush=True)
                args.relay_log.unlink()
            except OSError as exc:
                teardown_errors.append(f"relay log cleanup: {exc}")
        shutil.rmtree(temp_dir, ignore_errors=True)
        if copied_new_jni and jni_dest.exists():
            try:
                jni_dest.unlink()
            except OSError as exc:
                teardown_errors.append(f"jni cleanup: {exc}")
        if not args.keep_emulators:
            remaining = [s for s in connected_serials(runner) if s.startswith("emulator-")]
            if remaining:
                teardown_errors.append(f"emulators still attached: {remaining}")
        reporter.record("CLEANUP", "Teardown", not teardown_errors, "clean" if not teardown_errors else "; ".join(teardown_errors))

    elapsed = time.monotonic() - t_start
    reporter.print_table(elapsed)
    return 0 if reporter.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
