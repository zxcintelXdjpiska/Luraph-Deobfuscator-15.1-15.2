import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.join(HERE, "..", "core")
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from pes_process_limits import apply
apply()

cmd = sys.argv[1]

if cmd == "pipeline":

    config_file = sys.argv[2]
    with open(config_file, "r", encoding="utf-8") as f:
        c = json.load(f)

    from obfuscators.pes_base import Job
    from obfuscators.luraph_v15 import pes_driver as driver
    import pes_harness as harness

    class DummyArgs:
        DEFAULTS = {
            # --cfg KEY=VALUE list consumed by harness.user_cfg (the node cfg
            # extras already travel inside c["cfg"], so this stays empty)
            "cfg": [],
            "keep_harness": False, "no_hooks": False, "no_devirt": False,
            "max_runs": 1, "raw": None, "input_text": None, "port": None,
        }

        def __init__(self, d):
            for k, v in d.items():
                setattr(self, k, v)

        def __getattr__(self, k):
            # the python driver reads attrs the node CLI never passes
            return DummyArgs.DEFAULTS.get(k, False)

    args = DummyArgs(c["args"])
    job = Job(c["input"], c["source"], args, c["trace_path"], c["debug"], c["obfuscator"])
    job.source_path = c["source_path"]
    job.credit_header = lambda: ""

    runner = harness.Runner(job)
    runner.luau = c["luau_exe"]

    profiler = None
    prof_path = os.environ.get("DEOB_PROFILE")
    if prof_path:
        import cProfile
        profiler = cProfile.Profile()

    if profiler:
        profiler.enable()
    driver.lift(
        job,
        runner,
        c["patched"],
        c["cfg"],
        c.get("chunks", {}),
        c["run_text"],
        c["ppath"],
        c["dpath"],
        c.get("chunk_paths", []),
    )
    if profiler:
        profiler.disable()
        profiler.dump_stats(prof_path)
        sys.stderr.write("[*] cProfile stats written to %s\n" % prof_path)
    runner.finish()

    dpath = c["dpath"]
    if os.path.exists(dpath):
        with open(dpath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        clean = []
        skip_header = True
        for line in lines:
            stripped = line.strip()
            if skip_header and (
                stripped.startswith("-- Deobfuscated by") or
                stripped.startswith("-- Detected obfuscation") or
                stripped.startswith("-- Local names are inferred") or
                stripped.startswith("-- source:") or
                stripped.startswith("-- NOTE: reconstructed") or
                stripped.startswith("--       during the trace")
            ):
                continue
            if skip_header and stripped == "":
                continue
            skip_header = False
            clean.append(line)
        with open(dpath, "w", encoding="utf-8", newline="\n") as f:
            f.writelines(clean)

    if not os.path.exists(dpath) or not hasattr(job, "lift_stats"):
        sys.exit("devirtualization produced no complete output artifact")
    if c.get("metrics_path"):
        from pes_lift_quality import write_metrics
        # ppath is an isolated working copy. Export only captured facts from
        # the full lift that produced this output, never symbolic mutations.
        with open(c["ppath"], "w", encoding="utf-8", newline="\n") as f:
            json.dump(job.lift_capture, f)
            f.write("\n")
        write_metrics(c["metrics_path"], dpath, c["ppath"], job.lift_stats, job.lift_requests)
    print(json.dumps({"success": True, "output": dpath}))

elif cmd == "candidate":
    # Offline candidates must never instantiate Runner/HarnessServer or fetch
    # constants. They all read the same immutable, already captured dump.
    with open(sys.argv[2], encoding="utf-8") as f:
        c = json.load(f)
    from obfuscators.luraph_v15 import pes_devirt as devirt
    from pes_lift_quality import write_metrics
    text, stats, requests, _ = devirt.run_big_stack(
        devirt.lift_program, c["source_path"], c["ppath"], c.get("chunk_paths", []))
    with open(c["dpath"], "x", encoding="utf-8", newline="\n") as f:
        f.write(devirt.finish_text(text) + "\n")
    result = write_metrics(c["metrics_path"], c["dpath"], c["ppath"], stats, requests)
    if not result["syntax_valid"]:
        sys.exit("offline candidate failed syntax validation")

else:
    sys.exit(f"Unknown command: {cmd} (expected: pipeline or candidate)")
