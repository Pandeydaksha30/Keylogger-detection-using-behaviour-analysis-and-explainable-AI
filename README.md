# Behavioral Keylogger Detection Engine

Antivirus tools mostly look for *known* malware signatures, so a new or
disguised keylogger can slip through. This detector ignores what a program
*is* and looks at how it *behaves*.

Every 3 seconds it checks every running process for 7 signals and combines
them into one risk score, with a plain-English reason for every alert:

| Signal | Why it matters | Score |
|---|---|---|
| Sudden large file writes (>2 MB in 3 s) | Keyloggers dump keystrokes to log files | 40 |
| System program name outside the Windows folder (e.g. `svchost.exe` in Temp) | Classic malware disguise | 50 |
| Runs from Temp / Downloads / Public | Malware often runs from these folders | 30 |
| Spyware-like name (`keylog`, `hook`, `spy`) | Obvious red flag | 30 |
| Outbound network connection | Sending stolen data out | 25 |
| Sudden jump in connections | Exfiltration burst | 20 |
| No terminal attached (Linux/macOS only) | Hidden background program | 10 |

A process is shown on the dashboard at score 40+, as medium at 50+ and as
high at 90+.

## Run it

```
pip install psutil flask
python key.py          # dashboard at http://127.0.0.1:5000
python demo.py         # in a second terminal: a harmless simulated keylogger
```

To trust a program that keeps getting flagged, put its full executable path
on its own line in `allowlist.txt`.

## Measure it

```
python evaluate.py
```

Takes about a minute. It scans your normal system 10 times (false positives,
scan time, CPU use), then starts 5 harmless simulated keyloggers and reports
which ones were caught. Results are saved to `eval_results.md`.

The fifth simulator writes only ~10 KB/s and is *expected* to be missed: it
shows the limit of a threshold-based detector.

## What changed in this version

- **Thread-safe:** the monitor thread and the web server share data through a
  lock. Before, the dashboard could crash with "dictionary changed size during
  iteration".
- **Works on Windows:** `proc.terminal()` only exists on Linux/macOS. On
  Windows it raised an error that was silently swallowed, so *no process was
  ever flagged*. That check now runs only where it exists.
- **Fewer false positives:** real `svchost.exe` and `taskmgr.exe` used to be
  flagged as suspicious, and so was almost every app in AppData. Now system
  program names are flagged only when they run *outside* the Windows folder,
  only real temp/download folders count, and weak signals alone (score
  under 40) are not reported. An allowlist covers anything else.
- **One error no longer hides everything:** each signal is checked on its own,
  so an "access denied" on one check doesn't skip the others.
- **PID reuse handled:** baselines are keyed by PID + start time.
- **Safe dashboard:** process names are inserted as text, not HTML, so a
  process with a malicious name can't inject script into the page.
- **Updated psutil call:** uses `net_connections()` (falls back to the old
  `connections()` on older psutil).
- **Realistic demo:** `demo.py` now writes continuously, like a real
  keylogger, instead of one burst that could finish before the first scan.
