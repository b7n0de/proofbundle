#!/usr/bin/env python3
"""python3 -I run_sid_04.py READER.py CASES_DIR VERDICTS.json

Runs a reader (sid_axes.py or sid_axes_v2.py) on the cases of draft-gruszka-scitt-statement-identification-04 and counts
where it agrees with them. Every 'expected' member is removed before the axes are computed, and the verdicts are written
to VERDICTS.json before the expected results are read. A variant is compared on the axes the draft states for it.
Exits with 0 when every check agrees, 1 when one does not. Python standard library only; no network.
"""
import base64, hashlib, importlib.util, json, os, sys

if len(sys.argv) != 4:
    sys.exit(__doc__)
reader, cases, out = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("reader", reader)
X = importlib.util.module_from_spec(spec); spec.loader.exec_module(X)


def data(o):
    b = base64.b64decode(o["base64"], validate=True)
    if len(b) != o["length"] or hashlib.sha256(b).hexdigest() != o["sha256"]:
        sys.exit("a byte string is not the one its length and sha256 name")
    return b


def opt(o):
    return X.NOT_SUPPLIED if o is None else data(o)


def load(cid):
    with open(os.path.join(cases, cid + ".json"), encoding="utf-8") as f:
        return json.load(f)


ids = sorted((n[:-5] for n in os.listdir(cases) if n.startswith("C") and n.endswith(".json")), key=lambda x: int(x[1:]))
verdicts = {}
for cid in ids:
    f = load(cid); f.pop("expected", None)
    for v in f.get("variants", []):
        v.pop("expected", None)
    i = f["inputs"]
    given = {"external_aad": i["external_aad"], "detached_payload": i["detached_payload"]}

    def axes(change, rules):
        g = {**given, **change}
        try:
            return X.axes(data(i["candidate"]), data(i["reference"]), i["scheme"]["alg"], i["scheme"]["name"],
                          opt(g["external_aad"]), opt(g["detached_payload"]), data(i["stated_key"]["public_key"]), rules)
        except Exception as e:
            return {"error": "%s: %s" % (type(e).__name__, e)}
    verdicts[cid] = {"case": axes({}, "all"),
                     "variants": [axes(v.get("change", {}), v.get("rules", "all")) for v in f.get("variants", [])]}
with open(out, "w", encoding="utf-8") as f:
    f.write(json.dumps(verdicts, indent=1, sort_keys=True) + "\n")

good = total = 0
for cid in ids:
    f = load(cid)
    pairs = [(cid, f["expected"], verdicts[cid]["case"])]
    pairs += [("%s, variant: %s" % (cid, v["name"]), v["expected"], g) for v, g in zip(f.get("variants", []), verdicts[cid]["variants"])]
    for name, want, got in pairs:
        ok = got == want if not isinstance(want, dict) else isinstance(got, dict) and all(k in got and got[k] == want[k] for k in want)
        total += 1; good += ok
        if not ok:
            print("differs: %s\n  the draft: %s\n  the reader: %s" % (name, json.dumps(want, sort_keys=True), json.dumps(got, sort_keys=True)))
print("%s: %d of %d agree (%d cases, %d variants)" % (os.path.basename(reader), good, total, len(ids), total - len(ids)))
sys.exit(0 if good == total else 1)
