"""
Software simulation of the Smart Access Control System (ESP32 + RC522 + PIR + reed switch).

The class AccessController reproduces the firmware logic described in the first project:
    DISARMED --valid card (hold 3 s) / arm command--> EXIT_DELAY (20 s) --> ARMED
    ARMED --door opened / motion--> ENTRY_DELAY (15 s)
    ENTRY_DELAY --valid card--> DISARMED,   ENTRY_DELAY --15 s, no card--> ALARM (siren + Telegram)
    ALARM --valid card / disarm command--> DISARMED
    ARMED --valid card at the reader--> DISARMED (owner arrives)
    Unknown card in any state: access denied, event written to the log.

Every event is (1) printed as a Serial Monitor line, (2) published as an MQTT message
(queued while Wi-Fi is down) and (3) written to the event log, exactly as Node-RED would store it in SQLite.

generate_office_log() drives the controller with a realistic schedule of a small office
(employees, cleaner, couriers, false PIR triggers, Wi-Fi outages) and injects security incidents.
Every sensor event receives a ground-truth label: 1 = part of a security incident, 0 = normal.

ALL DATA PRODUCED BY THIS MODULE IS SIMULATED.
"""
import json
import numpy as np
import pandas as pd
from datetime import datetime, timedelta

EXIT_DELAY = 20.0      # s
ENTRY_DELAY = 15.0     # s
UNLOCK_TIME = 5.0      # s, servo keeps the latch open

AUTHORIZED = {          # UID -> card holder (stored in ESP32 flash)
    "04A1B2C3": "Manager",
    "04B7C8D9": "Employee 1",
    "04C2D3E4": "Employee 2",
    "04D5E6F7": "Employee 3",
    "04E8F9A0": "Employee 4",
    "04F1A2B3": "Employee 5",
    "05A9B8C7": "Cleaner",
}
EMPLOYEES = [u for u, n in AUTHORIZED.items() if n.startswith(("Manager", "Employee"))]
CLEANER = "05A9B8C7"
MANAGER = "04A1B2C3"


class AccessController:
    """Event-driven model of the ESP32 firmware."""

    def __init__(self, start, rng, state="ARMED", verbose_serial=True):
        self.t0 = start
        self.rng = rng
        self.state = state
        self.exit_deadline = None
        self.entry_deadline = None
        self.door_open_since = None
        self.wifi = True
        self.mqtt_queue = []
        self.events, self.serial, self.mqtt, self.telegram = [], [], [], []
        self.verbose_serial = verbose_serial
        self.ctx = {"label": 0, "anomaly_type": "normal", "incident": -1}
        self.timer_ctx = dict(self.ctx)

    # ---------- helpers ----------
    def ts(self, t):
        return self.t0 + timedelta(seconds=t)

    def _serial(self, t, msg):
        if self.verbose_serial:
            self.serial.append(f"[{self.ts(t):%Y-%m-%d %H:%M:%S}.{int((t % 1) * 1000):03d}] {msg}")

    def _publish(self, t, topic, payload):
        msg = {"t": t, "topic": topic, "payload": payload}
        if self.wifi:
            latency = float(self.rng.lognormal(np.log(0.08), 0.5))      # broker round trip
            msg.update(sent=t, delivered=t + latency, queued=False)
            self.mqtt.append(msg)
        else:
            msg.update(queued=True)
            self.mqtt_queue.append(msg)

    def _log(self, t, event, uid="", result="", extra=None):
        row = {"timestamp": self.ts(t), "t": t, "event": event, "uid": uid, "result": result,
               "system_state": self.state, "door_open_duration": 0.0}
        if extra:
            row.update(extra)
        row.update(self.ctx)
        self.events.append(row)
        return row

    def _set_state(self, t, new, reason):
        old, self.state = self.state, new
        self._log(t, "state_change", extra={"from_state": old, "to_state": new, "reason": reason})
        self._serial(t, f"STATE {old} -> {new} ({reason})")
        led = {"DISARMED": "GREEN", "ARMED": "RED", "ALARM": "RED blink + BUZZER ON"}.get(new, "YELLOW blink")
        self._serial(t, f"LED {led}")
        topic_state = {"DISARMED": "disarmed", "ARMED": "armed", "ALARM": "triggered",
                       "EXIT_DELAY": "exit_delay", "ENTRY_DELAY": "entry_delay"}[new]
        self._publish(t, "home/alarm/state", topic_state)

    # ---------- timers ----------
    def advance(self, t):
        # timer events are attributed to the action that started the timer
        cur = self.ctx
        if self.state == "EXIT_DELAY" and self.exit_deadline is not None and t >= self.exit_deadline:
            te = self.exit_deadline; self.exit_deadline = None
            self.ctx = self.timer_ctx
            self._set_state(te, "ARMED", "exit delay elapsed")
        if self.state == "ENTRY_DELAY" and self.entry_deadline is not None and t >= self.entry_deadline:
            te = self.entry_deadline; self.entry_deadline = None
            self.ctx = self.timer_ctx
            self._set_state(te, "ALARM", "entry delay elapsed, no valid card")
            self._serial(te, "BUZZER ON, Telegram alert requested")
            self._alert(te)
        self.ctx = cur

    def _start_timer(self, kind, deadline):
        self.timer_ctx = dict(self.ctx)
        if kind == "exit":
            self.exit_deadline = deadline
        else:
            self.entry_deadline = deadline

    def _alert(self, t):
        text = f"ALARM! Unauthorized entry at {self.ts(t):%H:%M:%S}"
        if self.wifi:
            delay = float(self.rng.lognormal(np.log(0.9), 0.35))       # Node-RED + Telegram API
            self.telegram.append({"t_alarm": t, "t_sent": t + delay, "latency_s": delay, "queued": False, "text": text})
        else:
            self.telegram.append({"t_alarm": t, "t_sent": None, "latency_s": None, "queued": True, "text": text})

    # ---------- inputs ----------
    def card(self, t, uid, hold=False):
        self.advance(t)
        if uid in AUTHORIZED:
            self._log(t, "card_scan", uid, "granted")
            self._serial(t, f"RFID UID={uid} -> GRANTED ({AUTHORIZED[uid]})")
            self._publish(t, "home/access/log",
                          json.dumps({"uid": uid, "result": "granted", "ts": f"{self.ts(t):%Y-%m-%dT%H:%M:%S}"}))
            if self.state in ("ARMED", "ENTRY_DELAY", "ALARM"):
                self.entry_deadline = None
                was_alarm = self.state == "ALARM"
                self._set_state(t, "DISARMED", "valid card")
                if was_alarm:
                    self._serial(t, "BUZZER OFF")
                self._unlock(t)
            elif self.state == "DISARMED" and hold:
                self._start_timer("exit", t + EXIT_DELAY)
                self._set_state(t, "EXIT_DELAY", "card held 3 s (arm request)")
            else:
                self._unlock(t)
        else:
            self._log(t, "card_scan", uid, "denied")
            self._serial(t, f"RFID UID={uid} -> DENIED (unknown card)")
            self._publish(t, "home/access/log",
                          json.dumps({"uid": uid, "result": "denied", "ts": f"{self.ts(t):%Y-%m-%dT%H:%M:%S}"}))

    def _unlock(self, t):
        self._serial(t, f"SERVO unlock ({UNLOCK_TIME:.0f} s)")

    def door(self, t, is_open):
        self.advance(t)
        if is_open:
            self.door_open_since = t
            self._log(t, "door_open")
            self._serial(t, "REED door OPEN")
            self._publish(t, "home/door/state", "open")
            if self.state == "ARMED":
                self._start_timer("entry", t + ENTRY_DELAY)
                self._set_state(t, "ENTRY_DELAY", "door opened while armed")
        else:
            dur = 0.0 if self.door_open_since is None else t - self.door_open_since
            self.door_open_since = None
            self._log(t, "door_close", extra={"door_open_duration": dur})
            self._serial(t, f"REED door CLOSED (open {dur:.1f} s)")
            self._publish(t, "home/door/state", "closed")

    def motion(self, t):
        self.advance(t)
        self._log(t, "motion")
        self._serial(t, "PIR motion DETECTED")
        self._publish(t, "home/motion", "detected")
        if self.state == "ARMED":
            self._start_timer("entry", t + ENTRY_DELAY)
            self._set_state(t, "ENTRY_DELAY", "motion while armed")

    def command(self, t, cmd):
        self.advance(t)
        self._log(t, "mqtt_cmd", result=cmd)
        self._serial(t, f"MQTT cmd home/alarm/cmd = {cmd}")
        if cmd == "arm" and self.state == "DISARMED":
            self._start_timer("exit", t + EXIT_DELAY)
            self._set_state(t, "EXIT_DELAY", "arm command")
        elif cmd == "disarm" and self.state != "DISARMED":
            self.entry_deadline = self.exit_deadline = None
            self._set_state(t, "DISARMED", "disarm command")
        elif cmd == "unlock":
            self._unlock(t)

    def set_wifi(self, t, up):
        self.advance(t)
        self.wifi = up
        self._log(t, "wifi", result="up" if up else "down")
        if up:
            self._serial(t, f"WiFi reconnected, MQTT session restored, flushing {len(self.mqtt_queue)} queued messages")
            for m in self.mqtt_queue:
                m.update(sent=t, delivered=t + 0.05)
                self.mqtt.append(m)
            self.mqtt_queue = []
            for a in self.telegram:
                if a["queued"] and a["t_sent"] is None:
                    a["t_sent"] = t + 0.9; a["latency_s"] = a["t_sent"] - a["t_alarm"]
            self._publish(t, "home/device/status", "online")
        else:
            self._serial(t, "WiFi lost -> working autonomously (lock and siren are local)")
            self.mqtt.append({"t": t, "topic": "home/device/status", "payload": "offline (Last Will)",
                              "sent": t, "delivered": t + 1.5, "queued": False})

    def finish(self, t):
        self.advance(t)


# =====================================================================
#                 Office schedule + injected incidents
# =====================================================================
def _clip(x, lo, hi):
    return float(min(max(x, lo), hi))


def generate_office_log(days=365, start="2026-09-01", seed=7):
    rng = np.random.default_rng(seed)
    start_dt = datetime.fromisoformat(start)
    ctl = AccessController(start_dt, rng, state="ARMED")
    actions = []                       # (t, order, kind, args, label, anomaly_type, incident)
    inc = [0]

    def add(t, kind, args=(), label=0, atype="normal", incident=-1):
        actions.append((t, len(actions), kind, args, label, atype, incident))

    def new_incident():
        inc[0] += 1
        return inc[0]

    def unknown_uid():
        return "".join(rng.choice(list("0123456789ABCDEF"), 8))

    def door_pass(t, label=0, atype="normal", incident=-1, dur=None):
        d = dur if dur is not None else float(rng.uniform(3, 12))
        add(t, "door", (True,), label, atype, incident)
        add(t + d, "door", (False,), label, atype, incident)
        return t + d

    def motions(t1, t2, rate_per_h, label=0, atype="normal", incident=-1):
        t = t1
        while True:
            t += float(rng.exponential(3600 / rate_per_h))
            if t >= t2:
                break
            add(t, "motion", (), label, atype, incident)

    for d in range(days):
        day0 = d * 86400.0
        wd = (start_dt + timedelta(days=d)).weekday()

        # ----- who is in the office today: (uid, arrive, leave, lunch) -----
        people = []
        if wd < 5:
            for uid in EMPLOYEES:
                if rng.random() < 0.06:                  # day off / sick
                    continue
                arr = _clip(rng.normal(9.0, 0.35), 7.6, 10.5)
                if uid == MANAGER:
                    arr -= 0.4
                dep = _clip(rng.normal(18.1, 0.45), 16.5, 20.0)
                lunch = None
                if rng.random() < 0.5:
                    ls = _clip(rng.normal(13.0, 0.4), 12.0, 14.2)
                    lunch = (ls, ls + float(rng.uniform(0.4, 1.0)))
                people.append((uid, arr, dep, lunch))
            if wd in (0, 2, 4):                          # cleaner Mon/Wed/Fri
                arr = float(rng.uniform(19.2, 19.8))
                people.append((CLEANER, arr, arr + float(rng.uniform(0.6, 1.1)), None))
        elif wd == 5 and rng.random() < 0.2:             # manager sometimes works on Saturday
            arr = float(rng.uniform(10, 11))
            people.append((MANAGER, arr, arr + float(rng.uniform(2, 4)), None))

        # ----- presence changes, arming/disarming decided by occupancy -----
        moves = []                                        # (hour, +1 in / -1 out, uid)
        for uid, arr, dep, lunch in people:
            moves.append((arr, +1, uid)); moves.append((dep, -1, uid))
            if lunch:
                moves.append((lunch[0], -1, uid)); moves.append((lunch[1], +1, uid))
        moves.sort()
        inside = 0
        occupied_intervals, occ_start = [], None
        for h, delta, uid in moves:
            t = day0 + h * 3600
            if delta > 0:
                if inside == 0 and rng.random() < 0.08:   # owner opens the door first, taps card inside
                    slow = rng.random() < 0.12             # too slow -> false alarm, then card
                    add(t, "door", (True,))
                    add(t + (float(rng.uniform(16, 30)) if slow else float(rng.uniform(3, 11))), "card", (uid,))
                    add(t + float(rng.uniform(32, 40)), "door", (False,))
                else:
                    if rng.random() < 0.03:                # misread of a valid card
                        add(t - float(rng.uniform(2, 5)), "card", (unknown_uid(),))
                    add(t, "card", (uid,))
                    door_pass(t + float(rng.uniform(1, 3)))
                if inside == 0:
                    occ_start = t
                inside += 1
            else:
                inside -= 1
                if inside == 0:                           # last one out arms the system
                    add(t, "card", (uid, True))
                    door_pass(t + float(rng.uniform(4, 12)))
                    occupied_intervals.append((occ_start, t))
                else:
                    door_pass(t)                          # exit button, no card

        for a, b in occupied_intervals:
            motions(a + 20, b - 5, rate_per_h=5)

        # ----- normal irregular events -----
        if wd < 5 and occupied_intervals:
            a, b = occupied_intervals[0][0], occupied_intervals[-1][1]
            if rng.random() < 0.35:                       # courier: door held 30-120 s
                tc = float(rng.uniform(a + 3600, b - 3600)); add(tc, "card", (rng.choice(EMPLOYEES),))
                door_pass(tc + 2, dur=float(rng.uniform(30, 120)))
            if rng.random() < 0.15:                       # visitor with a wrong card, once
                add(float(rng.uniform(a + 1800, b - 1800)), "card", (unknown_uid(),))
            if rng.random() < 0.04:                       # new employee, card not registered yet
                tv = float(rng.uniform(a + 1800, b - 1800)); u = unknown_uid()
                for k in range(int(rng.integers(2, 4))):
                    add(tv + k * float(rng.uniform(4, 15)), "card", (u,))
        if rng.random() < 0.08:                           # false PIR trigger at night -> alarm -> remote disarm
            tf = day0 + float(rng.uniform(1.0, 5.0)) * 3600
            add(tf, "motion", ())
            td = tf + 15 + float(rng.uniform(60, 240))
            add(td, "cmd", ("disarm",)); add(td + float(rng.uniform(20, 90)), "cmd", ("arm",))
        if rng.random() < 0.05:                           # Wi-Fi outage
            tw = day0 + float(rng.uniform(0, 22)) * 3600
            add(tw, "wifi", (False,)); add(tw + float(rng.uniform(0.5, 2.5)) * 3600, "wifi", (True,))

        # ----- injected security incidents (label = 1) -----
        if rng.random() < 0.07:                           # misuse of a valid card at night / Sunday
            iid = new_incident(); uid = str(rng.choice(EMPLOYEES))
            h = float(rng.choice([rng.uniform(21.5, 23.9), rng.uniform(0.2, 5.0)])) if wd != 6 else float(rng.uniform(10, 17))
            t = day0 + h * 3600; stay = float(rng.uniform(8, 40)) * 60
            add(t, "card", (uid,), 1, "night_entry", iid)
            door_pass(t + 2, 1, "night_entry", iid)
            motions(t + 15, t + stay, 18, 1, "night_entry", iid)
            add(t + stay, "card", (uid, True), 1, "night_entry", iid)
            door_pass(t + stay + float(rng.uniform(4, 10)), 1, "night_entry", iid)
        if rng.random() < 0.09:                           # brute force with unknown cards
            iid = new_incident()
            h = float(rng.uniform(0, 24)) if rng.random() < 0.5 else float(rng.uniform(9, 18))
            t = day0 + h * 3600; uids = [unknown_uid() for _ in range(int(rng.integers(1, 4)))]
            for k in range(int(rng.integers(3, 9))):
                t += float(rng.uniform(4, 25))
                add(t, "card", (str(rng.choice(uids)),), 1, "brute_force", iid)
        if rng.random() < 0.045:                          # intrusion: door forced at night
            iid = new_incident()
            t = day0 + float(rng.uniform(0.5, 4.5)) * 3600; inside_s = float(rng.uniform(30, 240))
            add(t, "door", (True,), 1, "intrusion", iid)
            motions(t + 3, t + inside_s, 60, 1, "intrusion", iid)
            add(t + inside_s, "door", (False,), 1, "intrusion", iid)
            td = t + inside_s + float(rng.uniform(120, 600))
            add(td, "cmd", ("disarm",)); add(td + float(rng.uniform(60, 300)), "cmd", ("arm",))
        if wd < 5 and rng.random() < 0.10:                # door propped open during the day
            iid = new_incident()
            t = day0 + float(rng.uniform(10, 17)) * 3600
            door_pass(t, 1, "door_held", iid, dur=float(rng.uniform(180, 900)))

    # ----- feed everything to the controller in time order -----
    actions.sort(key=lambda a: (a[0], a[1]))
    for t, _, kind, args, label, atype, iid in actions:
        ctl.ctx = {"label": label, "anomaly_type": atype, "incident": iid}
        if kind == "card":
            ctl.card(t, args[0], hold=(len(args) > 1 and args[1]))
        elif kind == "door":
            ctl.door(t, args[0])
        elif kind == "motion":
            ctl.motion(t)
        elif kind == "cmd":
            ctl.command(t, args[0])
        elif kind == "wifi":
            ctl.set_wifi(t, args[0])
    ctl.ctx = {"label": 0, "anomaly_type": "normal", "incident": -1}
    ctl.finish(days * 86400.0)
    log = pd.DataFrame(ctl.events)
    return log, ctl


# =====================================================================
#                          Test scenarios
# =====================================================================
def run_test_scenarios(seed=1):
    """Scripted scenarios: expected vs. observed behaviour of the firmware model."""
    base = datetime(2026, 10, 5, 8, 0, 0)
    U, X = "04A1B2C3", "9F3E7A11"
    tests = []

    def scenario(name, start_state, steps, expected_state, check=None, expected_text=""):
        c = AccessController(base, np.random.default_rng(seed), state=start_state)
        if start_state == "ALARM":
            c.entry_deadline = None
        for st in steps:
            st(c)
        c.finish(c.events[-1]["t"] + 60 if c.events else 60)
        ok = c.state == expected_state and (check(c) if check else True)
        tests.append({"No.": len(tests) + 1, "Scenario": name, "Initial state": start_state,
                      "Expected behaviour": expected_text, "Observed final state": c.state,
                      "Telegram alerts": len(c.telegram), "Result": "PASS" if ok else "FAIL"})
        return c

    scenario("Valid card, system disarmed", "DISARMED", [lambda c: c.card(0, U)], "DISARMED",
             lambda c: any("SERVO unlock" in s for s in c.serial),
             "Access granted, servo unlocks for 5 s, event logged")
    scenario("Unknown card", "DISARMED", [lambda c: c.card(0, X)], "DISARMED",
             lambda c: c.events[-1]["result"] == "denied" and not any("SERVO" in s for s in c.serial),
             "Access denied, door stays locked, event logged")
    scenario("Arm by card hold, leave within 20 s", "DISARMED",
             [lambda c: c.card(0, U, hold=True), lambda c: c.door(8, True), lambda c: c.door(12, False)], "ARMED",
             lambda c: len(c.telegram) == 0, "Exit delay 20 s, door opening ignored, then ARMED")
    scenario("Arm command from dashboard", "DISARMED", [lambda c: c.command(0, "arm")], "ARMED", None,
             "EXIT_DELAY, ARMED after 20 s")
    scenario("Owner enters: door opened, card within 15 s", "ARMED",
             [lambda c: c.door(0, True), lambda c: c.card(9, U), lambda c: c.door(14, False)], "DISARMED",
             lambda c: len(c.telegram) == 0, "ENTRY_DELAY, disarmed by card, no alarm")
    scenario("Entry without card (intrusion)", "ARMED", [lambda c: c.door(0, True), lambda c: c.door(40, False)],
             "ALARM", lambda c: len(c.telegram) == 1, "ALARM after 15 s, siren on, Telegram alert")
    scenario("Motion while armed", "ARMED", [lambda c: c.motion(0)], "ALARM",
             lambda c: len(c.telegram) == 1, "ENTRY_DELAY, ALARM after 15 s")
    scenario("Alarm cancelled by valid card", "ALARM", [lambda c: c.card(5, U)], "DISARMED",
             lambda c: any("BUZZER OFF" in s for s in c.serial), "Siren off, DISARMED")
    scenario("Alarm cancelled by disarm command", "ALARM", [lambda c: c.command(5, "disarm")], "DISARMED", None,
             "DISARMED via MQTT command")
    scenario("Unknown card while armed", "ARMED", [lambda c: c.card(0, X)], "ARMED",
             lambda c: len(c.telegram) == 0, "Denied, stays ARMED, event logged")
    scenario("Wi-Fi lost during intrusion", "ARMED",
             [lambda c: c.set_wifi(0, False), lambda c: c.door(10, True), lambda c: c.set_wifi(300, True)], "ALARM",
             lambda c: c.telegram[0]["latency_s"] > 200 and any("WiFi lost" in s for s in c.serial),
             "Siren works offline; alert and queued MQTT messages sent after reconnect")
    return pd.DataFrame(tests)
