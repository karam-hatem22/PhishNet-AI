import json, subprocess, sys, os

domains = [
    # Legit
    'google.com',
    'facebook.com',
    'microsoft.com',
    'amazon.com',
    'youtube.com',
    # Suspicious / Short random
    'xkd73hf92ab.com',
    'nflxso.net',
    # Clear DGA
    'zyg7fkdls92nf.com',
    'jdks82hfks92.net',
    'bfsdhq83hfka.org',
    'rjq2kxfp.com',
    'kvqlpoq.biz',
    'tkdshfks9237hfka.info',
    'qjxkzvprtm.com',
]

script = os.path.join(os.path.dirname(__file__), 'predict_dns.py')

print(f"\n{'Domain':35s} {'Verdict':12s} {'DGA%':8s} {'Legit%':8s}")
print("-" * 68)

for d in domains:
    result = subprocess.run([sys.executable, script, d], capture_output=True, text=True)
    try:
        data = json.loads(result.stdout.strip())
        verdict = data.get("verdict", "?")
        dga_p   = data.get("dga_prob", 0) * 100
        leg_p   = data.get("legit_prob", 0) * 100
        flag    = "<<< MALICIOUS" if verdict == "malicious" else ""
        print(f"{d:35s} {verdict:12s} {dga_p:7.1f}% {leg_p:7.1f}%  {flag}")
    except Exception as e:
        print(f"{d:35s} ERROR: {result.stdout[:100]}")

print("-" * 68)
