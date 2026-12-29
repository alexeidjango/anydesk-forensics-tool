# AnyDesk Forensics Tool

Remote access scams often use AnyDesk. This tool helps to answer three questions about a Windows computer: **was AnyDesk
used, when, and by which AnyDesk ID?**

It has two command-line programs, written in Python with the standard library only:

- `acquire.py` collects the traces on the Windows computer and documents every step.
- `analyze.py` runs on any system (Windows, macOS, Linux). It checks the package and writes an analysis report.

The method follows the article *Investigating remote access abuse: A forensic framework for analysing AnyDesk artefacts on
Windows OS* (Thantilage et al., Forensic Science International: Digital Investigation 58, 2026, 302174).

```
 WINDOWS COMPUTER (incident)                          ANY COMPUTER
 +-----------------------------+                    +------------------------------+
 | acquire.py                  |                    | analyze.py                   |
 |  1 case    2 system         |     package.zip    |  1 verify all hashes         |
 |  3 scope                    |  +--------------+  |  2 read the sources          |
 |  4 collect:                 |  | originals    |  |  3 choose the time anchor    |
 |     prefetch, AnyDesk logs, |->| exports      |->|  4 connect the sources       |
 |     event logs, registry,   |  | manifest     |  |  5 checks and report         |
 |     browser history         |  | log          |  |                              |
 |  5 package and hash         |  +--------------+  |  report.txt, timeline.csv    |
 |  6 handover                 |-- chain of custody ->  adds its own entries       |
 +-----------------------------+                    +------------------------------+
```

## Try it with the demo cases

Python 3.11 or newer is needed. Nothing has to be installed.

```
python3 analyze.py demo/clean
python3 analyze.py demo/wiped
```

Both cases are invented. In the second one the AnyDesk logs were emptied after the session. Every run adds a folder
`analysis-<date>` with the report, and new lines in the chain of custody.

## Acquisition

Copy the tool to a USB drive. On the examined computer right-click `run_acquire.cmd` and choose **Run as administrator**. The
program asks about the case, the user and the suspected incidents, and collects nothing before you confirm. Dates are typed as
`2026-12-20` or `2026-12-20 15:00`; press Enter to leave one end open.

**Without Python on the examined computer:** download the *Windows embeddable package* from
[python.org](https://www.python.org/downloads/windows/), unpack it into a folder named `python` next to `acquire.py`, and add a line
with two dots (`..`) to the file `python3xx._pth`. `run_acquire.cmd` then uses it, and nothing is installed.

### What is collected

| Source | Original | Readable copy |
|---|---|---|
| Prefetch files of AnyDesk | `.pf` file | decompressed `.pf` |
| AnyDesk logs and settings | file copy | (already text) |
| Event logs Security, System, Application | `.evtx` | XML of the relevant events |
| Registry: SYSTEM, SOFTWARE and the user's hives | `reg save` | JSON of the relevant keys |
| Chrome and Edge history, all profiles | SQLite copy | (read directly) |

Originals are kept so that anybody can repeat our steps or use other tools on them.

### Only AnyDesk traces

`run_acquire_anydesk_only.cmd` (or `python acquire.py --anydesk-only`) is for cases where the owner agrees only to a small
collection. It takes the prefetch files, logs and settings of AnyDesk, and the relevant registry keys. It leaves out the browser
history, the Windows event logs and the full registry hives, and the report lists them as skipped. The registry keys still
include UserAssist, a list of programs that the user started. With fewer sources, fewer things can be confirmed.

### What is not collected, and why

- **SAM and SECURITY registry hives.** They hold password hashes and stored secrets, and the SYSTEM hive holds the key to them.
  Together they would let anyone with the package attack the passwords. They do not help to answer our questions.
- **Saved passwords, cookies, AnyDesk chat and thumbnails.** Private data that is not needed here.
- **Memory (RAM).** It is outside the scope of this version.

The package still holds personal data, such as the full browser history. AnyDesk's settings files (`*.conf`) are copied whole and
can contain keys and a password hash of AnyDesk itself. Keep the package safe.

## Case folder

```
CASE-1/
  package.zip       evidence/, manifest.json, case.json, acquisition.log
  package.sha256    hash of package.zip
  custody.json      chain of custody (record of the program)
  custody.xlsx      the same for people: chain of custody, items, integrity check
```

Write the hash of `package.zip` down on paper. Somebody who changes the package can also change `package.sha256`, but not your
paper. Check it with `--hash`. To add a handover by hand, run `python3 record_custody.py CASE-1`.

## Analysis

```
python3 analyze.py CASE-1 [--mask] [--known "111222333=IT support"] [--from TIME] [--to TIME] [--hash SHA256] [--force]
```

`--mask` hides IDs, names, addresses and file names, so that the report can be shown to others. Read the masked report before you
share it: no filter is perfect.

**The time anchor.** The incident window comes from the victim's statement, so it is a claim. The anchor is the best evidence we
have for the time:

| Level | Source | What it shows |
|---|---|---|
| 1 | `ad.trace` | a session with start and end, to the second |
| 2 | connection and transfer logs | a connection, a refused request or a transfer, to the minute |
| 3 | prefetch, UserAssist, event 4688 | AnyDesk ran, but not that anybody was connected |
| 4 | installation, registry, file times | AnyDesk was present |
| 5 | nothing | only the statement |

**Several sessions.** The report lists all of them and gives details for those inside the incident windows. The tool does not
decide which session was allowed. `--known` marks an ID that the victim recognises, but a known ID can be misused too.

**Checks.** F0 package changed, F1 log missing or empty, F2 log starts late, F3 time goes backwards, F4 session only in one log,
F5 session without an end, F6 long silence in the service log, F7 Windows log cleared, F8 AnyDesk ran but its log is silent.
Every warning comes with an innocent explanation.

**Findings, explanations, conclusion.** The tool writes what the records say and offers possible explanations from a fixed
list. The conclusion is left empty, because it is written by a person.

## More than AnyDesk

The tool is built for AnyDesk, but the approach is general: collect the traces of one program, document every step, find a
time anchor, and connect the other sources around it. The code that records, packages and tracks the evidence does not depend
on AnyDesk. To support another program, for example TeamViewer, you add what to collect, a parser for its logs, and its
checks. A future version could describe the traces to collect in a structured file.

## Add your own collector

A collector is a file with one function, `collect(recorder, scope)`. `acquisition/collectors/example.py` is a small working
example that the tool does not use. Try it alone on Windows: `python -m acquisition.collectors.example`

1. Copy `example.py` in the same folder and give it a new name.
2. Change what it collects. Save files only through the recorder, so that every file is hashed, logged and listed in the
   manifest: `copy_file` for a file, `run_to_file` for a Windows tool that writes a file, `save_bytes` for data read in Python.
   If something cannot be collected, call `recorder.skip` with the reason.
3. In `acquire.py`, import the new file and add one line to `COLLECTORS`.

The new files are then in the package and in the manifest. To see them in the timeline and the findings, the analysis also needs
a parser for them (see `analysis/evidence.py`).

## Limits and ideas for further development

- **Browsers:** only Chrome and Edge. Firefox, Brave, Opera and Vivaldi are reported as "found, not collected". Brave, Opera and
  Vivaldi use the same format as Chrome, so they are a small addition. Firefox needs its own reader.
- Acquisition from a disk image, and acquisition of memory.
- Reading `.evtx` files and registry hives directly, or comparing our results with a second tool.
- `reg save` writes a new file, so it is not identical to the hive on the disk, and deleted entries may be lost.
- ShellBags are inside the saved hives but are not analysed.
- USB device history is inside the saved hives but is not analysed. File copies to or from USB drives are not detected.
- Times are shown in one UTC offset, the one at acquisition. Events from the other half of the year (daylight saving) differ by an hour.
- Other remote access programs, for example TeamViewer.
- Digital signature and encryption of the package.

## Tests

```
python3 -m unittest
```

## Licence

MIT. Use it only on computers you are authorised to examine.
