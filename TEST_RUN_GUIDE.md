# Test Run on Your PC (Do This First)

**Goal:** prove that everything works on your own computer before you rely on any result or share a report.

**Time:** about 30–45 minutes, mostly waiting.
**You need:** your laptop, an internet connection, and Chrome.
**You do NOT need:** an AWS account, a GitHub account, a real client, or a server.

---

## First, what are you actually testing?

Ciphermap has three parts. This guide tests all three, on your PC only:

| Part | Who uses it in real life | How you test it now |
|---|---|---|
| **A. Your tools**: scanners, config generator, report generator | You | The test script runs them against real public websites |
| **B. The client kit** (`collect_evidence.py`) | A client, on their own computer | **You pretend to be the client.** The script creates a fake company repo with 4 planted security problems, runs the client kit on it, then builds the report from the client's ZIP, exactly as you would for a real client |
| **C. The free web grader** (`app.py`) | Anyone on the internet, later | The script starts it on your PC, uses it, checks its safety limits, then shuts it down |

So yes: test everything. One script does almost all of it, and then you do four short manual checks with your own eyes.

---

## Step 1: Install Python (skip if you already have 3.10+)

1. Open **PowerShell**: press the Windows key, type `powershell`, press Enter.
2. Type `python --version` and press Enter.
   - If you see `Python 3.10` or higher, go to Step 2.
   - If you see an error, or the Microsoft Store opens, install Python:
     1. Go to https://www.python.org/downloads/ and download the latest **Python 3.12** or **3.13** for Windows.
     2. Run the installer. **On the first screen, tick "Add python.exe to PATH"**, then click Install Now.
     3. Close PowerShell, open a new one, and run `python --version` again.

> **On a Mac or Linux?** Use Terminal, and type `python3` wherever this guide says `python`. The few commands that differ are shown separately.

---

## Step 2: Get the code and open the folder

1. In PowerShell:
   ```powershell
   cd $HOME\Downloads
   git clone https://github.com/Kensh11n/ciphermap.git
   cd ciphermap
   dir
   ```
2. **Check:** you see files like `pqc_scan.py`, `self_test.py`, `app.py`, `TEST_RUN_GUIDE.md` and a `tests` folder.

> Mac/Linux: `cd ~/Downloads && git clone https://github.com/Kensh11n/ciphermap.git && cd ciphermap && ls`

---

## Step 3: Create a virtual environment and install the packages

A virtual environment keeps this project's packages separate from the rest of your computer.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

- **If you get a red error about "running scripts is disabled"**, run this once and then repeat the activate line:
  ```powershell
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
  ```
  (Type `Y` if it asks you to confirm.)
- **Check:** your prompt now starts with `(.venv)`.

Then install the packages:
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt pytest httpx
```
**Check:** the last line says `Successfully installed ...` and there's no red `ERROR`.

> Mac/Linux: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt pytest httpx`

**Every time you open a new PowerShell window later,** go back into the folder and activate again:
```powershell
cd $HOME\Downloads\ciphermap
.venv\Scripts\Activate.ps1
```

---

## Step 4: Run the automatic test (the main event)

```powershell
python self_test.py
```

It runs nine sections and prints `[PASS]`, `[FAIL]` or `[INFO]` for each check. **Let it finish.** The benchmark at the end takes 1–5 minutes, depending on your connection.

| Section | What it does | What a good result looks like |
|---|---|---|
| 1. Environment | Records your Python, OS and package versions | All PASS/INFO |
| 2. Unit tests | Runs the 47 automated tests | `47 passed` |
| 3. Live TLS scans | Scans cloudflare.com, google.com, github.com, example.com and wikipedia.org | cloudflare.com shows **PQ-Ready / X25519MLKEM768** |
| 4. Repo scanner | Scans the project itself and checks the CI pass/fail exit codes | All PASS |
| 5. Remediation configs | Generates the NGINX/ALB/CloudFront/Cloudflare snippets | All PASS |
| 6. AWS | Checks the read-only IAM policy (the live AWS scan is skipped) | PASS + INFO "skipped" |
| 7. Client dry run | **You as the client.** Fake repo, then client kit, then ZIP, then your report | 3 critical findings caught; cache MD5 not critical |
| 8. Web app | Starts the grader, scans cloudflare.com, tries blocked targets | All PASS |
| 9. Benchmark | Scans the 129 domains in `domains.txt` | Completes, with a summary table |

At the end you'll see:
```
PASS: xx   FAIL: x   INFO: x
Done. Send this file back: ...\ciphermap\self_test_results.zip
```

**If it fails partway through:** don't fix anything yourself. Every section is wrapped so that the run continues and records the error. Just send the ZIP.

**If your internet is slow or unreliable,** run the quick version first, then the full one later:
```powershell
python self_test.py --skip-benchmark
```

**Windows Firewall popup?** It may ask whether Python can use the network when the web app starts. Click **Allow** (private networks is enough).

---

## Step 5: Four manual checks (about 10 minutes)

The script can't judge how things *look*. These four checks need your eyes.

### Check A: the reports
Open the folder `self_test_results` and double-click each of these to open it in Chrome:
1. `client_report.html` (the report you'd send "Fake Client Inc")
2. `sample_report.html` (a demo report for a fictional company)

For each one, click **Print / Save as PDF**, choose **Save as PDF**, open **More settings**, tick **Background graphics**, then Save.
Note anything that looks wrong: cut-off text, ugly page breaks, confusing wording, anything you wouldn't want a CTO to read.

### Check B: the web grader, by hand
```powershell
uvicorn app:app
```
Open http://127.0.0.1:8000 in Chrome, then:
1. **External TLS tab:** scan `cloudflare.com`, then `github.com`, then a site of your choice.
2. **Code & Repo tab:** paste `https://github.com/pallets/flask` and scan it.
3. **Unified CBOM tab:** check that the scans you just ran are listed there.
4. Take **one screenshot** of the TLS result screen.

Then press `Ctrl + C` in PowerShell to stop the server.

### Check C: cross-check the probe against Chrome (most important)
This proves that the scanner's post-quantum verdict matches what a real browser negotiates.
1. In Chrome, open https://cloudflare.com
2. Press `F12` → click the `>>` arrows → **Security** (in newer Chrome versions the details may be under **Privacy and security**).
3. Find the **Connection** line. It should mention **X25519MLKEM768**.
4. Repeat for **two domains from your benchmark results** (open `self_test_results\benchmark.csv` in Excel): one marked PQ-Ready and one marked Upgrade Recommended.
5. Write down for each: domain, what Chrome says, and what Ciphermap says.

### Check D: one real scan in the client's shoes
Run the client kit on a real repository you own:
```powershell
python collect_evidence.py --domain github.com --repo "C:\path\to\your\repo"
```
Open `ciphermap-output\repo.json` in Notepad and skim the findings. Are any of them obviously wrong (false positives)?

---

## Step 6: Record your results

If something fails or looks wrong, open a GitHub issue with:

1. **`self_test_results.zip`** (or the failing section from it).
2. **The screenshot** from Check B, if the web grader is involved.
3. **Your answers** (copy this block and fill it in):

```
OS + laptop:               (e.g. Windows 11, Lenovo Legion)
Total PASS / FAIL / INFO:
Any section that crashed:

Check A - reports look OK?        yes / no  -> what looked wrong:
Check B - web grader worked?      yes / no  -> anything odd:
Check C - Chrome vs Ciphermap:
   cloudflare.com : Chrome says ______   Ciphermap says ______
   <domain 2>     : Chrome says ______   Ciphermap says ______
   <domain 3>     : Chrome says ______   Ciphermap says ______
Check D - false positives on your own repo? (list file:line if any)

Anything confusing in this guide:
```

> **Privacy:** the ZIP contains test outputs only: version numbers, scan results for public websites, the fake client's findings and the benchmark CSV. File paths are shortened to `.`. It does not contain anything from Check D, because that writes to a different folder.

---

## Step 7: What happens next

| Your result | Next |
|---|---|
| All PASS, and Chrome matches Ciphermap | You're ready to use the scanners, the web grader and the report |
| A few FAILs | Open an issue with the failing sections, then re-run `python self_test.py` after the fix |
| Chrome and Ciphermap disagree | Top priority: open an issue, and don't publish any benchmark numbers until they match |

---

## Quick troubleshooting

| You see | Do this |
|---|---|
| `python` opens the Microsoft Store | Python isn't installed or isn't on PATH. Redo Step 1 and tick "Add to PATH" |
| `No module named ...` | Your venv isn't active. Run `.venv\Scripts\Activate.ps1` (look for `(.venv)`) |
| `Name or service not known` / `getaddrinfo failed` | Internet or DNS problem. Try again, or use your phone's hotspot |
| Almost every site says `PQC: UNKNOWN` | Antivirus "HTTPS scanning" or a VPN is intercepting traffic. Turn it off temporarily, or use a hotspot |
| `Address already in use` when running uvicorn | Something is using port 8000. Run `uvicorn app:app --port 8010` and open http://127.0.0.1:8010 |
| The script seems stuck at section 9 | The benchmark is still running (up to 5 min). If it's past 10 min, press `Ctrl + C` and run with `--skip-benchmark` |
