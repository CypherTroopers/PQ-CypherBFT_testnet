#!/usr/bin/env bash
# Run from the repository root with bash PQ/nist_test.sh.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
umask 077
# The Python standard library handles JSON, subprocess results and Markdown.
# Keep the entire runner here so no helper installation is required.
if ! command -v python3 >/dev/null; then
    printf '# ML-DSA-44 test results\n\nFAILED on %s UTC. Python 3 is required. No tests ran.\n\n%s\n%s\n%s\n' \
        "$(date -u '+%F %T')" 'These tests use official NIST ACVP test vectors.' \
        'Passing these tests does not constitute NIST certification,' \
        'CAVP validation, or FIPS 140-3 module validation.' > PQ/NIST_TEST_RESULTS.md
    exit 1
fi
exec python3 -IB - <<'PY'
import collections
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

REPO = "https://github.com/CypherTroopers/PQ-CypherBFT_testnet"
REV = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
SOURCE = "https://github.com/usnistgov/ACVP-Server"
RAW = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REV}/gen-val/json-files"
SHA256 = {
    "keyGen": ("e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953",
               "2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85"),
    "sigGen": ("ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6",
               "17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261"),
    "sigVer": ("c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
               "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013"),
}
REPORT = Path("PQ/NIST_TEST_RESULTS.md")
NOTICE = """These tests use official NIST ACVP test vectors.
Passing these tests does not constitute NIST certification,
CAVP validation, or FIPS 140-3 module validation."""
API = """sizes restore_seed randomized_sign_matching_context context_limits wrong_context
wrong_message bad_signature zero_signature short_signature long_signature public_key_1311 public_key_1313""".split()
BFT = """wallet enroll_and_translate votes valid_qc registration_vote_contexts registration_chain_id
chain_id view committee_hash phase duplicate_member duplicate_signer below_quorum short_mask
long_mask mask_padding mask_wrong_signer mask_count tampered_qc""".split()
PROOF = ["proof_generate", "proof_verify", "proof_tamper", "proof_binding"]
SIZES = (7, 21)
COLUMNS = ["PASS", "FAIL", "SKIP", "UNSUPPORTED", "NOT RUN"]
start = time.monotonic()
def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

meta = {"Test start": utc(), "Repository": REPO}
env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GOFLAGS="-mod=readonly -buildvcs=false", GOWORK="off")
commands, checksums, errors, notes, results = [], [], [], [], []
metrics, details, vector_groups = {}, {}, {}
temp = None

def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()

def clean(s):
    # Keep compiler and test diagnostics, never URL credentials or private paths.
    text = str(s).replace(str(temp), "$RUN") if temp else str(s)
    return re.sub(r"(https?://)[^/\s@]+@", r"\1", text)

def problem(where, reason):
    msg = clean(f"{where} — {reason}")
    errors.append(msg)
    print(msg, file=sys.stderr, flush=True)

def read(*args):
    p = subprocess.run(args,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if p.returncode:
        raise RuntimeError(f"{shlex.join(args)} failed. {p.stderr.strip()[:500]}")
    return p.stdout.rstrip()

def environment():
    meta["Branch"] = read("git", "branch", "--show-current") or "(detached)"
    meta["Git commit SHA"] = read("git", "rev-parse", "HEAD")
    status = read("git", "status", "--porcelain=v1", "--untracked-files=all", "--", ".", ":!"+str(REPORT))
    meta["Working tree at start (excluding the generated report)"] = " / ".join(status.splitlines()) or "clean"
    meta["Operating system"] = platform.platform()
    if hasattr(platform, "freedesktop_os_release"):
        meta["Operating system"] = platform.freedesktop_os_release()["PRETTY_NAME"]+" / "+platform.release()
    meta["CPU architecture"] = platform.machine()
    meta["Logical CPU count"] = os.cpu_count()
    if Path("/proc/cpuinfo").exists():
        info = Path("/proc/cpuinfo").read_text().split("\n\n")
        cpus = [dict(line.split(":",1) for line in part.splitlines() if ":" in line) for part in info if part]
        cpus = [{k.strip():v.strip() for k,v in cpu.items()} for cpu in cpus]
        meta["CPU model"] = cpus[0].get("model name",cpus[0].get("Processor","unavailable"))
        cores = {(c.get("physical id","0"),c["core id"]) for c in cpus if "core id" in c}
        meta["CPU core count (OS topology)"] = len(cores) or "unavailable"
    meta["RAM"] = "%.2f GiB" % (os.sysconf("SC_PHYS_PAGES")*os.sysconf("SC_PAGE_SIZE")/2**30)
    for name in ("PQ/nist_test.sh","PQ/nist_test.go","PQ/testdata/acvp_test.go"):
        meta[name+" SHA-256"] = digest(Path(name))
    # Resolve the version selected by go.mod before isolating the module cache.
    go = json.loads(read("go","env","-json","GOROOT","GOFIPS140"))
    root = Path(go["GOROOT"])
    threads = min(6, len(os.sched_getaffinity(0)) if hasattr(os,"sched_getaffinity") else os.cpu_count() or 1)
    env.update(GOROOT=str(root), GOTOOLCHAIN="local", PATH=str(root/"bin")+os.pathsep+env["PATH"],
               GOMAXPROCS=str(threads), RAYON_NUM_THREADS=str(threads), RUST_MIN_STACK="33554432",
               CARGO_BUILD_JOBS=str(threads), CARGO_TARGET_DIR=str(temp/"target"),
               GOCACHE=str(temp/"go-cache"), TMPDIR=str(temp), ACVP_DIR=str(temp))
    meta["Go version"] = read("go","version")
    meta["Python version"] = platform.python_version()
    meta["GOFIPS140"] = go["GOFIPS140"]
    meta["Rust version"] = read("rustc","--version")
    meta["Cargo version"] = read("cargo","--version")
    meta["GOMAXPROCS / RAYON_NUM_THREADS"] = threads
    # Go restricts internal imports. Add a single external test file with the
    # overlay mechanism. Never replace production sources or write to GOROOT.
    path = root/"src/crypto/internal/fips140/mldsa/zz_cypher_acvp_test.go"
    if path.exists():
        raise RuntimeError("overlay destination must be absent")
    overlay = {"Replace":{str(path):str(Path("PQ/testdata/acvp_test.go").resolve())}}
    (temp/"overlay.json").write_text(json.dumps(overlay))

def run(label, args, *, std=False, measure=None, required=True):
    print("Running",label,flush=True)
    job = env.copy()
    if std:
        # The selected GOROOT can itself live under the default module cache.
        # Go forbids overlays inside GOMODCACHE.
        job["GOMODCACHE"] = str(temp/"std-mod")
    command = shlex.join(list(map(str,args)))
    if measure and Path("/usr/bin/time").is_file() and platform.system()=="Linux":
        args = ["/usr/bin/time","-f","%M","-o",temp/"rss",*args]
    begin = time.monotonic()
    p = subprocess.run(args,env=job,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors="replace")
    seconds = time.monotonic()-begin
    commands.append((label,p.returncode,seconds,clean(command)))
    output = p.stdout
    if measure:
        data = {k:int(v) for k,v in re.findall(r"MEASURE (\w+) (\d+)",output)}
        if (temp/"rss").exists():
            data["rss_kib"] = int((temp/"rss").read_text().splitlines()[-1])
            (temp/"rss").unlink()
        metrics[measure] = data
    if p.returncode:
        # Verbose Go output can be very long. Preserve the affected names
        # and the associated diagnostics rather than a tail full of PASS lines.
        lines = [s for s in output.splitlines() if s.strip() and
                 not re.match(r"\s*(=== |--- (PASS|SKIP):)",s)]
        clues = [s for s in lines if re.search(r"\.go:\d+:|\.rs:\d+|--- FAIL:|panic|error:",s)
                 and not re.search(r"MEASURE |ACVP_VERIFIED=|GO_FIPS_RUNTIME=|randomized signatures not supported",s)]
        diagnostics = (clues[:14] + lines[-6:]) if clues else lines[-12:]
        problem(label,f"exit {p.returncode}\n"+"\n".join(dict.fromkeys(diagnostics))[:2600])
        if required:
            raise RuntimeError(f"required preparation failed at {label}")
    return output, p.returncode

def download():
    for op, hashes in SHA256.items():
        for name,expected in zip(("prompt","expectedResults"),hashes):
            rel = f"ML-DSA-{op}-FIPS204/{name}.json"
            dst = temp/f"nist-{op}-{name}.json"
            run("Fetch "+op+" "+name,["curl","-q","--fail","--silent","--show-error","--location",
                "--proto","=https","--retry","2","--connect-timeout","15","--max-time","180",
                "--output",dst,RAW+"/"+rel])
            actual = digest(dst)
            checksums.append((rel,actual,"match" if actual==expected else "MISMATCH"))
            if actual!=expected:
                raise RuntimeError(f"SHA-256 mismatch in {rel}, expected {expected}")
        groups = json.loads((temp/f"nist-{op}-prompt.json").read_bytes())["testGroups"]
        for g in groups:
            if g["parameterSet"]!="ML-DSA-44":
                continue
            desc = g.get("preHash","")
            if g.get("signatureInterface")=="internal":
                desc = "internal mu" if g["externalMu"] else "internal message"
            if op=="sigGen":
                desc += " deterministic" if g["deterministic"] else " randomized"
            group = f"{op}/tg{g['tgId']}"
            vector_groups[group] = (desc,[f"TestCypherACVP44/{group}/tc{c['tcId']}" for c in g["tests"]])
    if sum(len(ids) for desc,ids in vector_groups.values())!=205:
        raise RuntimeError("incorrect number of ML-DSA-44 test vectors")

def tally(group, items, *, optional=False):
    counts = collections.Counter(items)
    results.append((group,counts))
    if not counts or counts["FAIL"] or counts["NOT RUN"] or (not optional and (counts["SKIP"] or counts["UNSUPPORTED"])):
        problem(group,f"incomplete or failed required checks {dict(counts)}")

def go_tests(label,args,*,std=False,measure=None):
    output,rc = run(label,args,std=std,measure=measure,required=False)
    matches = re.findall(r"^\s*--- (PASS|SKIP|FAIL): (\S+) \(",output,re.M)
    statuses = {name:status for status,name in matches}
    started = set(re.findall(r"^=== RUN\s+(\S+)",output,re.M))
    if len(matches)!=len(statuses) or not started or started!=set(statuses):
        problem(label,"missing, repeated or unfinished Go tests")
    for name in started:
        statuses.setdefault(name,"NOT RUN")
    if rc!=0 or not re.search(r"^PASS$",output,re.M) or any(v=="FAIL" for v in statuses.values()):
        problem(label,"Go test command did not complete successfully")
    # A Go subtest name may contain slashes without intermediate t.Run calls.
    parents = {name[:i] for name in statuses for i,ch in enumerate(name) if ch=="/"}
    leaves = {n:s for n,s in statuses.items() if n not in parents}
    for name in sorted(n for n,v in leaves.items() if v=="FAIL"):
        problem(label,"failed test "+name)
    return leaves,output

def check_names(label, found, expected):
    missing = set(expected)-set(found)
    extra = set(found)-set(expected)
    if missing or extra:
        problem(label,f"missing {sorted(missing)[:10]}, unexpected {sorted(extra)[:10]}")

def direct_vectors():
    cases,out = go_tests("Pinned ACVP vectors",["go","test","-count=1","-v","-overlay="+str(temp/"overlay.json"),
        "-run","^TestCypherACVP44$","crypto/internal/fips140/mldsa"],std=True)
    check_names("ACVP inputs",cases,[n for desc,ids in vector_groups.values() for n in ids])
    for key,(desc,ids) in vector_groups.items():
        tally(f"Direct • {key} {desc}".rstrip(),[cases.get(n,"NOT RUN") for n in ids])
    choices = collections.Counter(re.findall(r"ACVP_VERIFIED=(true|false)",out))
    if sum(choices.values())!=60:
        problem("Direct sigVer","missing decision logs")
    notes.append(f"Direct sigVer observed {choices['true']} acceptances and {choices['false']} rejections, including HashML-DSA.")
    runtime = re.search(r"GO_FIPS_RUNTIME=(true|false)",out)
    meta["crypto/fips140.Enabled()"] = runtime[1] if runtime else "unavailable"

def standard_tests():
    cases,_ = go_tests("Go standard crypto/mldsa",["go","test","-count=1","-v","crypto/mldsa"],std=True)
    required = ("TestGenerateKey","TestSign","TestAccumulated","TestVerifyWycheproof","TestExternalMu")
    for test in required:
        if not any(n.split("/")[0]==test and v=="PASS" for n,v in cases.items()):
            problem("crypto/mldsa",f"missing {test}")
    # Go's public Sign ignores the reader. These randomized Wycheproof
    # subtests have separate, executable counterparts in the same suite.
    for name,state in sorted(cases.items()):
        if state!="SKIP":
            continue
        alternate = name.replace("TestSignSeedWycheproof/","TestMLDSASignSeedRandomizedWycheproof/",1)
        notes.append(f"SKIP {name}. Separate case {alternate} returned {cases.get(alternate,'NOT RUN')}.")
        if not re.fullmatch(r"TestSignSeedWycheproof/mldsa_(44|65|87)_sign_seed_test\.json_#\d+_randomized_valid_signature",name) or cases.get(alternate)!="PASS":
            problem("crypto/mldsa","uncovered skip "+name)
    tally("Go standard • crypto/mldsa leaves",cases.values(),optional=True)
    cases,out = go_tests("Go standard TestACVP",["go","test","-short=false","-count=1","-v","-timeout=20m",
        "-run","^TestACVP$","crypto/internal/fips140test"],std=True)
    check_names("Go TestACVP",cases,["TestACVP"])
    tally("Go standard • TestACVP harness",[cases.get("TestACVP","NOT RUN")])
    checked = re.search(r"(\d+) ACVP tests matched expectations",out)
    if not checked or int(checked[1])<1:
        problem("Go TestACVP","missing positive ACVP summary")
    else:
        notes.append(f"Go TestACVP reported {checked[1]} checks matching expectations across its own algorithms. This counts as one Go test, not additional direct ML-DSA-44 vectors.")
    for dependency in re.findall(r"fetching (\S+@\S+)",out):
        notes.append("Go TestACVP dependency "+dependency)

def rust_test(name, *, ignored=False):
    args = ["cargo","test","--release","--locked","--manifest-path","PQ/air/Cargo.toml",
            "tests::"+name,"--","--exact"]
    if ignored:
        args.append("--ignored")
    label = "tests::"+name
    out,rc = run(label,[*args,"--nocapture","--test-threads=1"],required=False)
    ran = "test "+label+" ... " in out
    success = ran and not rc and "test result: ok. 1 passed; 0 failed; 0 ignored;" in out
    if name!="nist_sigver":
        tally(("STARK proof • " if ignored else "Rust AIR • ")+name,
              ["PASS" if success else "FAIL" if ran and rc else "NOT RUN"])
        return
    # The existing ignored Rust test prints its observed counts only after
    # checking every decision and evaluating the constraints on valid traces.
    found = re.search(r"NIST ML-DSA-44 sigVer: (\d+) valid, (\d+) invalid",out)
    if success and found:
        valid,invalid = map(int,found.groups())
        notes.append(f"Rust tests::nist_sigver observed {valid} valid and {invalid} invalid signatures ({valid+invalid} total).")
        tally("Rust AIR • accepted sigVer",["PASS"]*valid)
        tally("Rust AIR • rejected sigVer",["PASS"]*invalid)
        if (valid,invalid)!=(9,36):
            problem(label,"observed distribution differs from the pinned input")
    else:
        tally("Rust AIR • nist_sigver harness",["FAIL" if ran and rc else "NOT RUN"])
    excluded = sum(len(ids) for k,(d,ids) in vector_groups.items() if k.startswith("sigVer/") and d=="preHash")
    tally("Rust AIR • HashML-DSA outside the existing test",["UNSUPPORTED"]*excluded,optional=True)

def integration():
    hotstuff,_ = go_tests("HotStuff (7 and 21)",["go","test","-count=1","-v","-run",
        "^TestPQHotStuff$/^(7|21)$","./reconfig/hotstuff"])
    names = [f"TestPQHotStuff/{n}/dual={flag}" for n in SIZES for flag in ("true","false")]
    check_names("HotStuff",hotstuff,names)
    tally("CypherBFT • existing HotStuff tests",[hotstuff.get(k,"NOT RUN") for k in names])
    run("Build matched qc",["cargo","build","--release","--locked","--manifest-path","PQ/air/Cargo.toml"])
    binary = temp/"target/release/pq.test"
    run("Build PQ tests",["go","test","-c","-tags","nist","-o",binary,"./PQ"])
    tests = [binary,"-test.count=1","-test.timeout=6m","-test.v","-test.run"]
    api,_ = go_tests("Go ML-DSA-44 public API",[*tests,"^TestMLDSA44API$"],measure="api")
    check_names("Go public API",api,["TestMLDSA44API/"+name for name in API])
    tally("Go public ML-DSA-44 API",[api.get("TestMLDSA44API/"+name,"NOT RUN") for name in API])
    details["api"] = api
    for n in SIZES:
        label = f"CypherBFT {n} seats"
        cases,_ = go_tests(label,[*tests,f"^TestCypherBFT$/^{n}$"],measure=n)
        prefix = f"TestCypherBFT/{n}/"
        check_names(label,cases,[prefix+name for name in BFT+PROOF])
        details[n] = {name:cases.get(prefix+name,"NOT RUN") for name in BFT+PROOF}
        for flag in ("false","true"):
            details[n]["HotStuff dual="+flag] = hotstuff.get(f"TestPQHotStuff/{n}/dual={flag}","NOT RUN")
        tally(f"CypherBFT • {n} seats",[details[n][name] for name in BFT])
        tally(f"STARK proof • {n} seats",[details[n][name] for name in PROOF])

def cell(s):
    return str(s).replace("|",r"\|").replace("\n"," ")

def table(head,rows):
    line = lambda row: "| "+" | ".join(map(cell,row))+" |"
    return "\n".join([line(head),line(["---"]*len(head)),*(line(row) for row in rows)])

def timing(key,name,unit=1):
    value = metrics.get(key,{}).get(name)
    if value is None:
        return "unavailable"
    return f"{value:,}" if unit==1 else f"{value/unit:,.3f}"

def render(done):
    total = sum((counts for _,counts in results),collections.Counter())
    overall = "FAILED OR INCOMPLETE" if errors else "REQUIRED CHECKS PASSED" if done else "INCOMPLETE"
    def count_row(name,counts):
        return [name,sum(counts.values()),*(counts[col] for col in COLUMNS)]
    text = [
        "# ML-DSA-44 and Plonky3 verification report",
        f"**Overall result — {overall}**",
        NOTICE,
        "## Run information",
        table(["Field","Value"],[*meta.items(),("Report time",utc()),("Execution time",f"{time.monotonic()-start:.3f} s")]),
        "## Test results",
        table(["Suite","Total test cases","Passed","Failed","Skipped","Unsupported","Not run"],
            [count_row(name,c) for name,c in results]+[count_row("**Total**",total)]),
        "Counts use individual direct vectors, Go leaf tests, Rust sigVer decisions and other individual Rust tests. "
        "Parent test names and timings add no cases. SKIP and UNSUPPORTED contribute zero passes. "
        "Missing required cases, unexpected skips, failed commands and mismatched counts make the run unsuccessful. "
        "The Rust scope covers pure and internal signatures. The additional prehash vectors apply to the Go adapter only.",
    ]
    if errors or not done:
        text += ["## Failures and incomplete work",
            "Counts cover observed stages only. Stages without results are incomplete.",
            "```text\n"+("\n\n".join(errors) or "The run has not completed.").replace("```","'''")+"\n```"]
    text += [
        "## NIST test vector source",
        "[FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) Algorithms 1–8 and the "
        "[ACVP ML-DSA specification](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html) define the operations and inputs.",
        f"[NIST ACVP-Server at `{REV}`]({SOURCE}/tree/{REV}/gen-val/json-files). "
        "Only ML-DSA-44 groups are in scope. All six file digests must match the pinned values before use.",
        table(["Input","SHA-256","Pin"],[(f"[{rel}]({RAW}/{rel})",f"`{h}`",match) for rel,h,match in checksums]),
        "## Direct vectors and Go standard tests",
        "Each direct case matches the operation, group and case IDs. KeyGen checks both the 32-byte seed API "
        "and the 2,560-byte encoded secret key. SigGen compares the complete 2,420-byte signature. "
        "Pure SigVer calls `crypto/mldsa.Verify`, including the ACVP context. SigGen also verifies generated pure signatures through that API.",
        "The public API cannot import ACVP's encoded secret key, inject the supplied randomness into Sign, "
        "or verify a supplied mu directly. A Go test overlay adds only `PQ/testdata/acvp_test.go` to the toolchain's "
        "ML-DSA test package. The existing Go implementation's test hooks handle sk and rnd, and its internal "
        "external-mu functions handle supplied or recomputed representatives. For HashML-DSA a test adapter "
        "formats the context, digest OID and prehash under Algorithms 4 and 5. This does not add native HashML-DSA support to CypherBFT.",
        "Go's built-in suites use their own inputs and parameter sets. Intentional randomized Wycheproof "
        "skips are reported separately and require a passing counterpart in the same execution.",
        "\n".join("- "+note for note in notes),
        "### Go public API with temporary keys",
        table(["Check","Result"],[(name,details.get("api",{}).get("TestMLDSA44API/"+name,"NOT RUN")) for name in API]),
        "## CypherBFT Integration Tests",
        "Synthetic committees use disposable keys and an encrypted wallet in a temporary directory. "
        "Tests call `wallet.go`, `enrollment.go`, `consensus.go` and `audit.go`. The existing HotStuff test "
        "also exercises the production quorum calculation. These are local tests without live nodes.",
    ]
    def compare(names):
        return table(["Check","7 seats / 5 signatures","21 seats / 14 signatures"],
                     [[name,*[details.get(n,{}).get(name,"NOT RUN") for n in SIZES]] for name in names])
    text += [
        compare(BFT+["HotStuff dual=false","HotStuff dual=true"]),
        "## Rust AIR constraints and STARK proofs",
        "The existing `tests::nist_sigver` checks decoding, witness construction and AIR constraints for "
        "pure and internal signatures. Early rejection can occur before constraint evaluation. Each input "
        "is replicated across five lanes for this test only. HashML-DSA groups are UNSUPPORTED in this Rust test. "
        "No STARK proof is claimed for any individual ACVP vector.",
        "The release-only `tests::invalid_trace_proof_is_rejected` creates a proof from a corrupted trace and "
        "checks rejection. Separately, `Audit.Prove` runs the compiled Plonky3 worker and a mandatory self-check. "
        "`Audit.Verify` runs in a fresh process. The mutation test flips one bit without changing the proof length, "
        "requires worker rejection and verifies the unchanged proof again. Only the prover receives the ML-DSA signatures. The independent v3 verifier receives public inputs and the proof. "
        "The binding test submits the same proof with a second valid QC over the same message and signer set. "
        "A different randomized signature or signer bitmap must invalidate the proof.",
        compare(PROOF),
        "## Performance observations",
        "Timings do not affect conformance. Go averages cover 100 operations each on disposable data. "
        "Each committee has one proof sample. Worker generation comes from the production timer rounded to milliseconds. "
        "The combined time includes its mandatory verification. Independent verification includes process startup. "
        "On Linux, GNU time records peak RSS of the largest process in each committee run, including child workers. "
        "This is not a sum across processes.",
        table(["ML-DSA-44 operation","Mean (us)"],[(k,timing("api",k+"_ns",1000)) for k in ("keygen","sign","verify")]),
        table(["Seats","QC verify mean (ms)","Generation (ms)","Generation + self-check (ms)",
               "Independent verify (ms)","Proof size (bytes)","Peak RSS (MiB)"],
              [(n,timing(n,"qc_verify_ns",1e6),timing(n,"prove_ms"),timing(n,"prove_and_check_ns",1e6),
                  timing(n,"proof_verify_ns",1e6),timing(n,"proof_bytes"),timing(n,"rss_kib",1024)) for n in SIZES]),
        "## Test commands",
        "Run `bash PQ/nist_test.sh` from the repository root. `$RUN` denotes a fresh temporary directory. "
        "The runner uses `GOFLAGS=-mod=readonly -buildvcs=false` and `GOWORK=off`, resolves the Go toolchain "
        "selected by go.mod and isolates the Go build cache, the standard test module cache, Cargo target, "
        "overlay and ACVP files. It sets `ACVP_DIR=$RUN`. The timer wraps measured binaries when available.",
        table(["Stage","Exit","Seconds","Command"],[(name,rc,f"{s:.3f}",f"`{cmd}`") for name,rc,s,cmd in commands]),
    ]
    return "\n\n".join(part for part in text if part)+"\n"

def save(done):
    with tempfile.NamedTemporaryFile("w",encoding="utf-8",dir=REPORT.parent,delete=False) as out:
        out.write(render(done))
        os.fchmod(out.fileno(),0o644)
    os.replace(out.name,REPORT)

finished = False
try:
    with tempfile.TemporaryDirectory(prefix="cypher-nist-") as work:
        temp = Path(work).resolve()
        environment()
        save(False)
        download()
        direct_vectors()
        standard_tests()
        for test in ("dynamic_committee_lengths","rejects_malformed_inputs","trace_mutations",
                     "check_reencoded_witness_regions","public_schedule_covers_all_offsets_and_padding"):
            rust_test(test)
        for test in ("nist_sigver","invalid_trace_proof_is_rejected",
                     "reject_wrong_commitment_even_with_rebound_transcript","reject_rehashed_noncanonical_hint"):
            rust_test(test,ignored=True)
        integration()
    finished = True
except (Exception,KeyboardInterrupt) as exc:
    problem("Runner",f"{type(exc).__name__} {exc}")
finally:
    save(finished)
    counts = sum((c for _,c in results),collections.Counter())
    print(" ".join(f"{key}={counts[key]}" for key in COLUMNS),flush=True)
    print(f"Result file: {REPORT}",flush=True)
sys.exit(0 if finished and not errors else 1)
PY
