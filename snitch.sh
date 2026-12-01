#!/usr/bin/env bash
#    ____  _   _ ___ _____ ____ _   _
#   / ___|| \ | |_ _|_   _/ ___| | | |
#   \___ \|  \| || |  | || |   | |_| |
#    ___) | |\  || |  | || |___|  _  |
#   |____/|_| \_|___| |_| \____|_| |_|   (el chivato)  - versión Linux
#   Software Nosy Inspector That Calls out Hazards
#
# Analiza la carpeta de un software de Windows desde Linux (Endeavour/Arch, Debian...)
# y lo cuenta como linPEAS: [MALO] [PRECAUCIÓN] [INFO] [BIEN] + qué hacer.
# Es el equivalente estático de snitch.ps1 (el Footprint tras instalar se hace en Windows).
#
# USO
#   ./snitch.sh /ruta/al/software                 # todo
#   ./snitch.sh /ruta/al/software -o /tmp/salida  # carpeta de salida
#   ./snitch.sh /ruta/al/software --quick         # sin ClamAV/Trivy/strings
#   ./snitch.sh /ruta --no-extract --no-clam --no-trivy --trivy-offline --no-strings
#
# HERRAMIENTAS (opcionales; lo que falte se avisa)
#   Arch/Endeavour: sudo pacman -S --needed perl-image-exiftool 7zip msitools innoextract unshield \
#                                cabextract osslsigncode clamav python-pefile trivy
#   Debian/Ubuntu:  sudo apt install libimage-exiftool-perl p7zip-full msitools innoextract unshield \
#                                cabextract osslsigncode clamav python3-pefile   (+ trivy desde aquasecurity)
#
# Seguridad: el contenido analizado es NO CONFIABLE. Nada de la carpeta se ejecuta; los
# extractores corren sobre una copia en la carpeta de salida. Mejor como usuario sin privilegios.

set -u
PY="$(command -v python3 || true)"
if [ -z "$PY" ]; then echo "Necesito python3." >&2; exit 1; fi
SNITCH_PY="$(mktemp -t snitch.XXXXXX.py)"
trap 'rm -f "$SNITCH_PY"' EXIT
cat > "$SNITCH_PY" <<'PYEOF'
import os, sys, re, json, csv, html, hashlib, shutil, struct, subprocess, argparse, datetime, math, tempfile
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.0"
HOY = datetime.datetime.now()

ap = argparse.ArgumentParser(prog="snitch.sh", description="SNITCH - el chivato (Linux)")
ap.add_argument("target")
ap.add_argument("-o", "--out")
ap.add_argument("--no-extract", action="store_true")
ap.add_argument("--quick", action="store_true")
ap.add_argument("--no-clam", action="store_true")
ap.add_argument("--no-trivy", action="store_true")
ap.add_argument("--trivy-offline", action="store_true")
ap.add_argument("--no-strings", action="store_true")
ap.add_argument("--no-color", action="store_true")
ap.add_argument("--optional", help="regex extra de rutas que van en la entrega pero no se despliegan (p.ej. '3rdParty/Drivers')")
A = ap.parse_args()
if A.quick: A.no_clam = A.no_trivy = A.no_strings = True

COLOR = sys.stdout.isatty() and not A.no_color
def c(code, s): return f"\033[{code}m{s}\033[0m" if COLOR else s
NCOL = {"MALO": "1;31", "PRECAUCION": "1;33", "INFO": "1;36", "BIEN": "1;32"}
NTXT = {"MALO": "MALO", "PRECAUCION": "PRECAUCIÓN", "INFO": "INFO", "BIEN": "BIEN"}
NORD = {"MALO": 0, "PRECAUCION": 1, "INFO": 2, "BIEN": 3}

TARGET = os.path.realpath(A.target.rstrip("/"))
if not os.path.isdir(TARGET): sys.exit(f"No existe la carpeta: {TARGET}")
nombre = re.sub(r"[^\w.-]", "_", os.path.basename(TARGET))
OUT = os.path.realpath(A.out or os.path.join(os.path.expanduser("~"), f"SNITCH_{nombre}"))
if (OUT + "/").startswith(TARGET + "/"): sys.exit("La salida no puede estar dentro de la carpeta analizada.")
RAW = os.path.join(OUT, "raw"); EXT = os.path.join(OUT, "extraido")
os.makedirs(RAW, exist_ok=True)

FINDINGS = []; CAT = ["General"]; ERRORS = []; CVES = []
def add_cve(cve, sev, comp, ver, fix, donde, fuente, url=None, nota="", absp=None):
    if not url:
        url = f"https://nvd.nist.gov/vuln/detail/{cve}" if cve.startswith("CVE-") else (f"https://github.com/advisories/{cve}" if cve.startswith("GHSA-") else "")
    if absp: donde = chain(absp)[0]
    CVES.append(dict(CVE=cve, Severidad=(sev or "UNKNOWN").upper(), Componente=comp, Version=ver or "", CorregidoEn=fix or "", Donde=donde or "", Fuente=fuente, URL=url, Nota=nota, Abs=absp or ""))
# Falsos positivos conocidos de antivirus: SHA256 -> motivo. Ampliable con ~/.snitch/fp_conocidos.csv (SHA256,Nombre,Motivo)
KNOWN_FP = {"0C5F9C7041D9133BE7FB247567FD1A25676C3D0A127499DF4322CA2AC2C4E2C2":
            "amcap.exe, ejemplo de captura de vídeo del SDK de DirectX 8.0 (Microsoft, 2001); firma genérica Agent"}
try:
    with open(os.path.join(os.path.expanduser("~"), ".snitch", "fp_conocidos.csv"), encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            if r.get("SHA256"): KNOWN_FP[r["SHA256"].strip().upper()] = f"{r.get('Nombre', '')}: {r.get('Motivo', '')}".strip(": ")
except Exception: pass
DRV_CVE = {"iqvw64e.sys": [("CVE-2015-2291", "HIGH")], "iqvw64.sys": [("CVE-2015-2291", "HIGH")], "rtcore64.sys": [("CVE-2019-16098", "HIGH")],
           "dbutil_2_3.sys": [("CVE-2021-21551", "HIGH")], "gdrv.sys": [("CVE-2018-19320", "CRITICAL")], "aswarpot.sys": [("CVE-2022-26522", "HIGH")]}
def section(t):
    CAT[0] = t
    print(); print(c("90", "═" * 78)); print(c("1;35", "  " + t)); print(c("90", "═" * 78))
# Alcance: "Se instala" (núcleo del fabricante), "Dependencia" (terceros/Microsoft que el instalador menciona),
# "Dependencia no referenciada" (terceros que ningún script menciona) y "Herramienta de soporte" (no se despliega).
OPT_RX = (r"(?i)(^|/)(SysInternals[^/]*|Misc|Tools?|Utilities|Utils|Support|Manuals?|Docs?|Documentation|Extras?|Demos?|Samples?|"
          r"Legacy|Old|WinXP|XP|Win2000|W2K)(/|$)|(windowsxp|xp_|mdac_typ|dotnetfx\.exe|NetFx20|dxsetup\.exe|wmp11|PRO2K3XP)")
if A.optional: OPT_RX = OPT_RX + "|" + A.optional
OPTIONAL = re.compile(OPT_RX)
EXTSRC = {}      # carpeta de extracción -> paquete del que sale
PE_BY_PATH = {}  # ruta -> registro PE (se rellena en la sección 3)
def chain(p):
    """Ruta lógica (paquete::interior) y lista de paquetes de los que sale el fichero."""
    parts, srcs = [], []
    for _ in range(6):
        if not p.startswith(EXT + os.sep): break
        top = os.path.join(EXT, os.path.relpath(p, EXT).split(os.sep)[0])
        src = EXTSRC.get(top)
        if not src: break
        parts.insert(0, os.path.relpath(p, top)); srcs.insert(0, src); p = src
    base = os.path.relpath(p, TARGET) if p.startswith(TARGET + os.sep) else (os.path.relpath(p, OUT) if p.startswith(OUT + os.sep) else p)
    return "/".join([base] + parts), srcs
MSREDIST = re.compile(r"(MSSQL|SQL\d{4}|SQLNCLI|SSMS|netfx|NDP\d|dotnetfx|vcredist|VC_redist|winsxs|PCUSOURCE|Microsoft SQL Server)", re.I)
SOPORTE, DEP, DEPNR, CORE = "Herramienta de soporte", "Dependencia", "Dependencia no referenciada", "Se instala"
_CORPUS = []
def corpus():
    """Texto de scripts/config del instalador (entrega + núcleo extraído), para saber qué paquetes se mencionan."""
    if not _CORPUS:
        parts = []
        for p, _ in allf:
            e = os.path.splitext(p)[1].lower()
            if e not in {".bat", ".cmd", ".ini", ".iss", ".inf", ".xml", ".json", ".txt", ".ps1", ".vbs", ".config", ".nsi", ".lst", ".cfg", ".prq", ".sql"}: continue
            try:
                if os.path.getsize(p) > (2 << 20): continue
                if p.startswith(EXT + os.sep) and any(dep_pkg(sp) for sp in chain(p)[1]): continue
                parts.append(open(p, "rb").read().decode("utf-8", errors="ignore").replace("\x00", "").lower())
            except Exception: pass
        _CORPUS.append("\n".join(parts))
    return _CORPUS[0]
def dep_pkg(sp):
    return (PE_BY_PATH.get(sp) or {}).get("Clase") in ("Tercero", "Microsoft") or bool(MSREDIST.search(sp))
def referenced(sp):
    n = os.path.basename(sp).lower(); st = os.path.splitext(n)[0]
    c = corpus(); return n in c or (len(st) >= 5 and st in c)
def is_optional(p):
    return bool(OPTIONAL.search(chain(p)[0]))
def kind(p):
    lg, srcs = chain(p)
    if OPTIONAL.search(lg): return SOPORTE
    deps = [sp for sp in srcs if dep_pkg(sp)]
    if MSREDIST.search(lg) and not deps: deps = [p]
    if not deps and (PE_BY_PATH.get(p) or {}).get("Clase") == "Tercero": deps = [p]
    if not deps: return CORE
    if MSREDIST.search(lg) or any(referenced(sp) for sp in deps): return DEP
    return DEPNR
def alcance(files):
    fl = [f for f in (files or []) if f]
    if not fl: return "General"
    ks = {kind(f) for f in fl}
    for k in (CORE, DEP, DEPNR, SOPORTE):
        if k in ks: return k
TAG = {SOPORTE: "herramienta de soporte", DEP: "dependencia", DEPNR: "dependencia no referenciada"}
def F(nivel, frase, accion=None, evid=None, files=None):
    al = alcance(files)
    if al == DEPNR and accion: accion += " Confirmar con el proveedor (o en el Footprint) si este paquete se instala: ningún script de la entrega lo menciona."
    FINDINGS.append(dict(Nivel=nivel, Categoria=CAT[0], Frase=frase, Accion=accion or "", Evidencia=str(evid or ""), Alcance=al))
    print("  " + c(NCOL[nivel], f"[{NTXT[nivel]}]") + (c("90", f" [{TAG[al]}]") if al in TAG else "") + " " + frase)
    if accion: print(c("90", f"         -> {accion}"))
    if evid and len(str(evid)) <= 220: print(c("90", f"         · {evid}"))
def short(lst, n=5):
    a = []
    for x in lst:
        if x and x not in a: a.append(x)
    return ", ".join(map(str, a)) if len(a) <= n else ", ".join(map(str, a[:n])) + f" y {len(a)-n} más"
def rel(p): return p.replace(TARGET, ".") if p else p
def save_csv(rows, name):
    rows = [r for r in rows if r]
    if not rows: return 0
    keys = list(rows[0].keys())
    with open(os.path.join(RAW, name), "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
    return len(rows)
def run(cmd, timeout=900, **kw):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **kw)
    except Exception as e:
        ERRORS.append(f"{cmd[0]}: {e}"); return None

print(c("1;36", f"""
   ____  _   _ ___ _____ ____ _   _
  / ___|| \\ | |_ _|_   _/ ___| | | |    (\\_/)
  \\___ \\|  \\| || |  | || |   | |_| |    (o.o)  el chivato
   ___) | |\\  || |  | || |___|  _  |    (")(")
  |____/|_| \\_|___| |_| \\____|_| |_|   v{VERSION} (Linux)
  Software Nosy Inspector That Calls out Hazards
"""))
print("  LEYENDA: " + c(NCOL["MALO"], "[MALO]") + " actuar antes de instalar  " + c(NCOL["PRECAUCION"], "[PRECAUCIÓN]") +
      " condición/revisar  " + c(NCOL["INFO"], "[INFO]") + " contexto  " + c(NCOL["BIEN"], "[BIEN]") + " control correcto")
print(c("90", f"  Salida: {OUT}\n"))

# ---------------------------------------------------------------- herramientas
T = {k: shutil.which(v) for k, v in dict(exiftool="exiftool", sevenzip="7z", msiextract="msiextract", msiinfo="msiinfo",
     innoextract="innoextract", unshield="unshield", cabextract="cabextract", osslsigncode="osslsigncode",
     clamscan="clamscan", trivy="trivy").items()}
if not T["sevenzip"]: T["sevenzip"] = shutil.which("7zz") or shutil.which("7za")
try:
    import pefile; HAVE_PEFILE = True
except Exception:
    HAVE_PEFILE = False
DESC = dict(exiftool="metadatos de MSI/documentos", sevenzip="abrir NSIS/CAB/ZIP/7z/RAR/ISO", msiextract="extraer MSI (msitools)",
    msiinfo="leer tablas MSI: servicios, acciones (msitools)", innoextract="abrir Inno Setup", unshield="abrir CAB de InstallShield",
    cabextract="abrir CAB", osslsigncode="verificar firma Authenticode", clamscan="antivirus ClamAV (con BD)",
    trivy="CVEs de librerías y secretos")
print("  Herramientas:")
for k, v in T.items():
    print(("   " + c("32", "[OK]   ") if v else "   " + c("33", "[FALTA]")) + f" {k:<12} {DESC[k]}")
print(("   " + c("32", "[OK]   ") if HAVE_PEFILE else "   " + c("33", "[FALTA]")) + " python-pefile versiones, protecciones e imports de binarios")
save_csv([dict(Herramienta=k, Ruta=v or "") for k, v in T.items()], "herramientas.csv")

# ---------------------------------------------------------------- utilidades
_hc = {}
def sha256(p):
    if p not in _hc:
        h = hashlib.sha256()
        try:
            with open(p, "rb") as fh:
                for ch in iter(lambda: fh.read(1 << 20), b""): h.update(ch)
            _hc[p] = h.hexdigest().upper()
        except Exception: _hc[p] = "ERROR"
    return _hc[p]
def magic(p, n=8):
    try:
        with open(p, "rb") as fh: return fh.read(n)
    except Exception: return b""
def walk(root):
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            if os.path.isfile(p) and not os.path.islink(p): yield p

def lol_db():
    cache = os.path.join(os.path.expanduser("~"), ".snitch"); os.makedirs(cache, exist_ok=True)
    f = os.path.join(cache, "loldrivers.json")
    if not os.path.exists(f) or (HOY.timestamp() - os.path.getmtime(f)) > 30 * 86400:
        import urllib.request
        for u in ("https://www.loldrivers.io/api/drivers.json",
                  "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.json"):
            try:
                with urllib.request.urlopen(u, timeout=120) as r: data = r.read()
                if len(data) > 1 << 20: open(f, "wb").write(data); break
            except Exception: pass
    db = dict(ok=False, hashes=set(), names=set(), fecha=None, info={})
    if os.path.exists(f):
        t = open(f, encoding="utf-8", errors="ignore").read()
        db["hashes"] = {m.lower() for m in re.findall(r'"(?:SHA256|SHA1|MD5)"\s*:\s*"([0-9a-fA-F]{32,64})"', t)}
        db["names"] = {m.lower() for m in re.findall(r'"(?:Filename|OriginalFilename)"\s*:\s*"([^"]+\.sys)"', t)}
        db["ok"] = len(db["hashes"]) > 1000; db["fecha"] = datetime.datetime.fromtimestamp(os.path.getmtime(f))
        try:
            for e in json.loads(t):
                cv = [x for x in (e.get("CVEs") or e.get("CVE") or []) if isinstance(x, str) and x.startswith("CVE-")]
                for smp in e.get("KnownVulnerableSamples") or []:
                    for k in ("SHA256", "SHA1", "MD5"):
                        if smp.get(k): db["info"][smp[k].lower()] = (e.get("Id", ""), cv)
        except Exception: pass
    return db

# ---------------------------------------------------------------- 1. entrega
section("1. Entrega y cadena de custodia")
tgt = sorted(walk(TARGET))
manif = [dict(Ruta=os.path.relpath(p, TARGET), Bytes=os.path.getsize(p), SHA256=sha256(p)) for p in tgt]
save_csv(manif, "manifiesto_sha256.csv")
tam = round(sum(m["Bytes"] for m in manif) / 1048576, 1)
cands = [p for p in tgt if re.search(r"(?i)/(setup|install|autorun)\.exe$", p) or p.lower().endswith(".msi")]
cands.sort(key=lambda p: (p.count("/"), os.path.getsize(p)))
F("INFO", f"La entrega tiene {len(tgt)} ficheros ({tam} MB). Hash SHA256 de todos en raw/manifiesto_sha256.csv.",
  "Comparar el SHA256 del instalador/ZIP con el que publique el proveedor por un canal oficial (no VirusTotal).",
  f"Instalador principal probable: {rel(cands[0])} SHA256 {sha256(cands[0])}" if cands else None)
F("INFO", "En Linux no hay flujos alternativos NTFS (ADS) que revisar; si te importa la marca 'descargado de internet', usa snitch.ps1.")

# ---------------------------------------------------------------- 2. paquetes
section("2. Instaladores y paquetes")
def pkg_type(p):
    e = os.path.splitext(p)[1].lower(); m = magic(p, 8)
    if e == ".cab" and m[:4] == b"ISc(":
        mm = re.match(r"(?i)^data(\d+)\.cab$", os.path.basename(p))
        if mm and int(mm.group(1)) > 1 and os.path.exists(os.path.join(os.path.dirname(p), "data1.cab")): return None
        return "IS-CAB"
    simple = {".msi": "MSI", ".msp": "MSP", ".cab": "CAB", ".zip": "ZIP", ".7z": "7Z", ".rar": "RAR", ".iso": "ISO",
              ".msix": "MSIX", ".appx": "MSIX", ".jar": "JAR", ".war": "JAR"}
    if e in simple: return simple[e]
    if e == ".hdr" and m[:4] == b"ISc(": return None
    if e != ".exe": return None
    try:
        with open(p, "rb") as fh: buf = fh.read(16 << 20)
    except Exception: return None
    if b"Nullsoft" in buf: return "NSIS"
    if b"Inno Setup" in buf: return "INNO"
    if b".wixburn" in buf: return "WIX-BURN"
    if b"InstallShield" in buf: return "INSTALLSHIELD"
    if b"Advanced Installer" in buf: return "ADVANCED-INSTALLER"
    return "EXE" if os.path.getsize(p) > (2 << 20) else None

def has_files(d):
    return any(True for _ in walk(d))
def expand(p, tipo, dest):
    os.makedirs(dest, exist_ok=True)
    if tipo == "MSI":
        if T["msiextract"]:
            run([T["msiextract"], "-C", dest, p])
            if has_files(dest): return "extraído (msiextract)"
        if T["sevenzip"]:
            run([T["sevenzip"], "x", "-y", "-bso0", "-bse0", "-bsp0", "-pnopass", f"-o{dest}", p])
            if has_files(dest): return "extraído (7z)"
        return "NO ABIERTO: falta msitools/7z"
    if tipo == "IS-CAB":
        if not T["unshield"]: return "NO ABIERTO: CAB de InstallShield (falta unshield)"
        r = run([T["unshield"], "-d", dest, "x", p])
        return "extraído (unshield)" if has_files(dest) else f"fallo unshield ({r.returncode if r else '?'})"
    if tipo == "INNO":
        if not T["innoextract"]: return "NO ABIERTO: falta innoextract"
        run([T["innoextract"], "-s", "-d", dest, p])
        return "extraído (innoextract)" if has_files(dest) else "fallo innoextract"
    if tipo == "INSTALLSHIELD":
        if T["sevenzip"]:
            run([T["sevenzip"], "x", "-y", "-bso0", "-bse0", "-bsp0", "-pnopass", f"-o{dest}", p])
            if has_files(dest): return "extraído (7z)"
        return "NO ABIERTO: InstallShield (si trae data1.cab al lado, se abre con unshield; si no, Footprint)"
    if tipo in ("WIX-BURN", "ADVANCED-INSTALLER"): return f"NO ABIERTO: {tipo} (analizar tras instalar con snitch.ps1 -Mode Footprint)"
    if tipo == "JAR": return "no abierto (JAR: lo cubre Trivy)"
    if tipo == "CAB" and T["cabextract"]:
        run([T["cabextract"], "-q", "-d", dest, p])
        if has_files(dest): return "extraído (cabextract)"
    if not T["sevenzip"]: return "NO ABIERTO: falta 7-Zip"
    if tipo == "EXE":
        r = run([T["sevenzip"], "l", "-pnopass", p], timeout=120)
        types = re.findall(r"^Type = (.+)$", r.stdout.decode(errors="ignore"), re.M) if r else []
        if not [t for t in types if t.strip() != "PE"]:
            shutil.rmtree(dest, ignore_errors=True); return "no es contenedor"
    run([T["sevenzip"], "x", "-y", "-bso0", "-bse0", "-bsp0", "-pnopass", f"-o{dest}", p])
    return "extraído (7z)" if has_files(dest) else "fallo 7z"

pkgs = []; msis = []; seen = set(); queue = tgt
for depth in (1, 2, 3):
    nxt = []; i = 0
    for p in queue:
        tipo = pkg_type(p)
        if not tipo: continue
        h = sha256(p)
        if h in seen: continue
        seen.add(h); i += 1
        if tipo == "MSI": msis.append(p)
        estado = "no abierto (--no-extract)"
        if not A.no_extract:
            dest = os.path.join(EXT, f"{depth}_{i:03d}_" + re.sub(r"[^\w.-]", "_", os.path.splitext(os.path.basename(p))[0])[:60])
            estado = expand(p, tipo, dest)
            EXTSRC[dest] = p
            if estado.startswith("extraído"): nxt += list(walk(dest))
        pkgs.append(dict(Nivel=depth, Tipo=tipo, MB=round(os.path.getsize(p) / 1048576, 1), Estado=estado, Ruta=p))
    if A.no_extract or not nxt: break
    queue = nxt
save_csv(pkgs, "paquetes.csv")
abiertos = [p for p in pkgs if p["Estado"].startswith("extraído")]
cerrados = [p for p in pkgs if p["Tipo"] != "JAR" and (p["Estado"].startswith(("NO ABIERTO", "fallo", "no abierto (--")))]
re_ms_pkg = re.compile(r"/(MSSQL|SQL\d{4}|SSMS|vcredist|VC_redist|DotNet|NDP\d|dotnetfx)", re.I)
cerr_imp = [p for p in cerrados if not re_ms_pkg.search(p["Ruta"])]
from collections import Counter
F("INFO", f"Se han encontrado {len(pkgs)} instaladores/paquetes; {len(abiertos)} abiertos para analizar su contenido.", None,
  short([f"{k}: {v}" for k, v in Counter(p['Tipo'] for p in pkgs).items()], 12))
if cerr_imp:
    F("PRECAUCION", f"{len(cerr_imp)} paquetes del fabricante NO se han podido abrir: el análisis estático no cubre lo que hay dentro.",
      "Instalar la herramienta que falte o analizarlos tras instalar con snitch.ps1 -Mode Footprint.",
      short([f"{rel(p['Ruta'])} [{p['Estado']}]" for p in cerr_imp], 6))
if len(cerrados) > len(cerr_imp):
    F("INFO", f"Otros {len(cerrados)-len(cerr_imp)} paquetes sin abrir son redistribuibles de Microsoft (SQL, .NET, VC++): se valoran por versión.")
iscab = [p for p in pkgs if p["Tipo"] == "IS-CAB" and p["Estado"].startswith("extraído")]
if iscab: F("BIEN", f"Se han abierto {len(iscab)} CAB de InstallShield con unshield (en Windows no se puede sin instalar).", None, short([rel(p['Ruta']) for p in iscab], 4))

def msi_table(msi, table):
    if not T["msiinfo"]: return []
    r = run([T["msiinfo"], "export", msi, table], timeout=60)
    if not r or r.returncode != 0: return []
    lines = r.stdout.decode("utf-8", errors="ignore").splitlines()
    if len(lines) < 3: return []
    cols = lines[0].split("\t")
    return [dict(zip(cols, l.split("\t"))) for l in lines[3:] if l.strip()]
svc, cas, props = [], [], []
for m in msis:
    bn = os.path.basename(m)
    for r in msi_table(m, "ServiceInstall"): svc.append(dict(MSI=bn, Nombre=r.get("DisplayName", ""), Servicio=r.get("Name", ""), Inicio=r.get("StartType", ""), Cuenta=r.get("StartName", ""), Args=r.get("Arguments", "")))
    for r in msi_table(m, "CustomAction"):
        try: t = int(r.get("Type", "0"))
        except ValueError: t = 0
        cas.append(dict(MSI=bn, Accion=r.get("Action", ""), Tipo=t, Origen=r.get("Source", ""), Destino=r.get("Target", "")))
    for r in msi_table(m, "Property"):
        if re.search(r"(?i)pass|pwd|secret|apikey|token", r.get("Property", "")) and r.get("Value") and not re.match(r"^\[.*\]$", r.get("Value", "")):
            props.append(dict(MSI=bn, Propiedad=r["Property"], Valor=r["Value"]))
save_csv(svc, "msi_servicios.csv"); save_csv(cas, "msi_customactions.csv"); save_csv(props, "msi_propiedades_sensibles.csv")
if msis and not T["msiinfo"]: F("INFO", "Sin msitools no se leen las tablas internas de los MSI (servicios que instalan, scripts que ejecutan).", "Instalar msitools.")
ms_msi = re.compile(r"^(SQL|MSODBC|MSOLEDB|SQLNCLI|SSMS|netfx|NDP|dotnet|vc_?red|vs_|windowsdesktop|aspnetcore|Microsoft)", re.I)
svc = list({(x["Nombre"], x["Servicio"], x["Cuenta"]): x for x in svc}.values())
cas = list({(x["MSI"], x["Accion"]): x for x in cas}.values())
for s in [x for x in svc if not ms_msi.match(x["MSI"])]:
    ini = {"2": "automático", "3": "manual", "4": "deshabilitado"}.get(s["Inicio"], s["Inicio"])
    cta = s["Cuenta"] if s["Cuenta"] and "LocalSystem" not in s["Cuenta"] else "SYSTEM"
    F("INFO", f"El MSI {s['MSI']} instala el servicio '{s['Nombre']}' (inicio {ini}) que correrá como {cta}.",
      "Comprobar en el Footprint que su carpeta no es modificable por usuarios." if cta == "SYSTEM" else None, f"{s['Servicio']} {s['Args']}")
risk = [x for x in cas if (x["Tipo"] & 0x3F) in (2, 5, 6, 18, 21, 22, 34, 37, 38, 50, 53, 54) and not ms_msi.match(x["MSI"])]
for bn in sorted({x["MSI"] for x in risk}):
    g = [x for x in risk if x["MSI"] == bn]
    scr = [x for x in g if (x["Tipo"] & 0x3F) in (5, 6, 21, 22, 37, 38, 53, 54)]
    sysm = [x for x in g if (x["Tipo"] & 0x800) and (x["Tipo"] & 0x400)]
    t = f"El MSI {bn} ejecuta {len(g)} acciones personalizadas (programas o scripts) durante la instalación"
    if scr: t += f", {len(scr)} de ellas en VBScript/JScript"
    if sysm: t += f", {len(sysm)} como SYSTEM"
    F("PRECAUCION" if scr else "INFO", t + ".", "Revisar qué hacen (raw/msi_customactions.csv) o vigilarlas en sandbox/Footprint." if scr else None,
      short([f"{x['Accion']}: {x['Destino']}" for x in g], 4))
for pr in props: F("MALO", f"El MSI {pr['MSI']} trae un valor sensible por defecto en la propiedad {pr['Propiedad']}.", "Cambiarlo tras instalar y pedir al proveedor que no lo incluya.", f"{pr['Propiedad']}={pr['Valor']}")

allf = [(p, "Entrega") for p in tgt] + ([(p, "Extraído") for p in walk(EXT)] if os.path.isdir(EXT) else [])

# ---------------------------------------------------------------- 3. binarios
section("3. Binarios: firma digital y protecciones")
print(c("90", "  (inventariando binarios, puede tardar...)"))
PE_EXT = {".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".ax", ".efi", ".com", ".mui", ".tlb", ".olb", ".acm", ".tsp",
          ".pyd", ".node", ".winmd", ".msstyles", ".rll", ".ds", ".vxd", ".ime", ".flt", ".sfx"}
TERCEROS = re.compile(r"Serilog|Newtonsoft|Swashbuckle|ZZZ Projects|Stefan Prodan|Trolltech|Qt Company|Perforce|Sysinternals|Realtek|Intel|Dell|eMPIA|ASIX|SafeNet|Thales|Rainbow|Flexera|Macrovision|InstallShield|Sony|Belkin|Prolific|Hipp, Wyrick|SQLite|Mistachkin|Oracle|Java|Python|Adobe|Igor Pavlov|NVIDIA|AMD|Logitech|Silicon Lab|FTDI|Wibu|Progress Software|Magnitude|Wiesemann", re.I)
INJ = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC"}
KEY = {"GetAsyncKeyState", "GetKeyboardState"}
DL = {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW"}
DBG = {"IsDebuggerPresent", "CheckRemoteDebuggerPresent"}
PACK = re.compile(r"^(UPX\d|\.aspack|\.adata|\.MPRESS\d|\.themida|\.vmp\d|\.enigma\d|\.petite|\.nsp\d|\.packed|PEC2|\.perplex)$", re.I)

def pe_info(p):
    d = dict(Version="", FileVersion="", ProductVersion="", Producto="", Company="", OriginalFilename="", Arch="", Compilado="",
             ASLR="", DEP="", CFG="", DotNet=False, EsDll=False, Packer="", Firmado=False, Imports=set(), Dlls=set())
    if HAVE_PEFILE:
        try:
            pe = pefile.PE(p, fast_load=True)
        except Exception:
            return None
        try:
            dirs = [pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
            if os.path.getsize(p) < (64 << 20): dirs.append(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"])
            pe.parse_data_directories(directories=dirs)
        except Exception: pass
        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        d["Arch"] = {0x14c: "x86", 0x8664: "x64", 0xAA64: "ARM64"}.get(fh.Machine, hex(fh.Machine))
        try:
            ts = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=fh.TimeDateStamp)
            if datetime.datetime(1995, 1, 1) < ts < HOY + datetime.timedelta(days=2): d["Compilado"] = ts.strftime("%Y-%m-%d")
        except Exception: pass
        dc = oh.DllCharacteristics
        d["ASLR"], d["DEP"], d["CFG"] = bool(dc & 0x40), bool(dc & 0x100), bool(dc & 0x4000)
        d["EsDll"] = bool(fh.Characteristics & 0x2000)
        dd = oh.DATA_DIRECTORY
        d["DotNet"] = len(dd) > 14 and dd[14].VirtualAddress != 0
        d["Firmado"] = len(dd) > 4 and dd[4].VirtualAddress != 0 and dd[4].Size > 0
        d["Packer"] = ",".join(n for n in (s.Name.rstrip(b"\0").decode(errors="ignore") for s in pe.sections) if PACK.match(n))
        try:
            vs = pe.VS_FIXEDFILEINFO[0]
            d["Version"] = f"{vs.FileVersionMS >> 16}.{vs.FileVersionMS & 0xFFFF}.{vs.FileVersionLS >> 16}.{vs.FileVersionLS & 0xFFFF}"
            if d["Version"] == "0.0.0.0": d["Version"] = ""
        except Exception: pass
        try:
            for fi in pe.FileInfo or []:
                for e in fi:
                    for st in getattr(e, "StringTable", []) or []:
                        for k, v in st.entries.items():
                            k = k.decode(errors="ignore"); v = v.decode(errors="ignore").strip()
                            m = {"CompanyName": "Company", "FileVersion": "FileVersion", "ProductVersion": "ProductVersion",
                                 "ProductName": "Producto", "OriginalFilename": "OriginalFilename"}.get(k)
                            if m and v and not d[m]: d[m] = v
        except Exception: pass
        try:
            for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                if imp.dll: d["Dlls"].add(imp.dll.decode(errors="ignore").lower())
                for s in imp.imports:
                    if s.name: d["Imports"].add(s.name.decode(errors="ignore"))
        except Exception: pass
        pe.close()
        return d
    # sin pefile: cabecera mínima
    try:
        with open(p, "rb") as fh:
            b = fh.read(4096)
        lf = struct.unpack_from("<I", b, 0x3C)[0]
        if b[lf:lf+4] != b"PE\0\0": return None
        mach, nsec, ts = struct.unpack_from("<HHI", b, lf + 4); chars = struct.unpack_from("<H", b, lf + 22)[0]
        opt = lf + 24; mg = struct.unpack_from("<H", b, opt)[0]; dc = struct.unpack_from("<H", b, opt + 70)[0]
        ddo = opt + (112 if mg == 0x20b else 96)
        d["Arch"] = {0x14c: "x86", 0x8664: "x64", 0xAA64: "ARM64"}.get(mach, hex(mach))
        d["ASLR"], d["DEP"], d["CFG"], d["EsDll"] = bool(dc & 0x40), bool(dc & 0x100), bool(dc & 0x4000), bool(chars & 0x2000)
        d["DotNet"] = struct.unpack_from("<I", b, ddo + 14 * 8)[0] != 0
        d["Firmado"] = struct.unpack_from("<I", b, ddo + 4 * 8)[0] != 0
        tsd = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=ts)
        if datetime.datetime(1995, 1, 1) < tsd < HOY: d["Compilado"] = tsd.strftime("%Y-%m-%d")
        return d
    except Exception:
        return None

pes = []
n = 0
for p, origen in allf:
    if magic(p, 2) != b"MZ": continue
    info = pe_info(p)
    if info is None: continue
    n += 1
    if n % 200 == 0: print(".", end="", flush=True)
    comp = info["Company"]
    clase = "Microsoft" if re.search(r"Microsoft|^\.NET|\.NET Foundation", f"{comp}|{info['Producto']}") else ("Tercero" if TERCEROS.search(comp or "") else "Fabricante")
    info.update(Origen=origen, Clase=clase, Nombre=os.path.basename(p), Ruta=p, Bytes=os.path.getsize(p), SHA256=sha256(p),
                ExtNoPE="SI" if origen == "Entrega" and os.path.splitext(p)[1].lower() not in PE_EXT else "", Firma="NotSigned", Firmante="")
    pes.append(info)
print()

# firma con osslsigncode (en paralelo)
CAFILE = next((f for f in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ca-certificates/extracted/tls-ca-bundle.pem", "/etc/pki/tls/certs/ca-bundle.crt") if os.path.exists(f)), None)
def verify(pe):
    if not pe["Firmado"]: return
    if not T["osslsigncode"]: pe["Firma"] = "Firmado (sin verificar)"; return
    cmd = [T["osslsigncode"], "verify", "-in", pe["Ruta"]] + (["-CAfile", CAFILE] if CAFILE else [])
    r = run(cmd, timeout=60)
    out = r.stdout.decode(errors="ignore") if r else ""
    m = re.search(r"Signer's certificate:.*?Subject:\s*(.+?)$", out, re.S | re.M)
    if m:
        cn = re.search(r"CN\s*=\s*([^,/\n]+)", m.group(1)); pe["Firmante"] = (cn.group(1) if cn else m.group(1)).strip()
    if re.search(r"Signature verification: ok", out): pe["Firma"] = "Valid"
    elif re.search(r"(?i)mismatch|digest.*(differ|fail)", out): pe["Firma"] = "HashMismatch"
    elif re.search(r"(?i)No signature found", out): pe["Firma"] = "NotSigned"
    else: pe["Firma"] = "NotTrusted"
if pes:
    print(c("90", f"  (verificando firmas de {sum(1 for p in pes if p['Firmado'])} binarios firmados...)"))
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex: list(ex.map(verify, pes))
for pe in pes:
    if pe["Clase"] == "Fabricante" and re.search(r"Microsoft", pe["Firmante"] or ""): pe["Clase"] = "Microsoft"
for pe in pes: PE_BY_PATH[pe["Ruta"]] = pe
for pe in pes: pe["Alcance"] = kind(pe["Ruta"])
save_csv([{k: v for k, v in pe.items() if k not in ("Imports", "Dlls")} for pe in pes], "binarios.csv")
# para las frases: un binario = un hash (los paquetes repiten ficheros); se prefiere la copia fuera de instaladores de Microsoft
_u = {}
for pe in sorted(pes, key=lambda x: (bool(MSREDIST.search(x["Ruta"])), x["Origen"] != "Entrega")):
    _u.setdefault((pe["SHA256"], pe["Nombre"].lower()), pe)
n_total = len(pes); pes = list(_u.values())

fab = [p for p in pes if p["Clase"] == "Fabricante"]
vend = Counter(p["Company"] for p in fab if p["Company"]).most_common(1)
vendor = vend[0][0] if vend else "el fabricante"
F("INFO", f"{len(pes)} binarios Windows distintos ({n_total} contando copias): {len(fab)} propios del fabricante (principal: {vendor}), {sum(1 for p in pes if p['Clase']=='Tercero')} de terceros y {sum(1 for p in pes if p['Clase']=='Microsoft')} de Microsoft.", None, "Detalle en raw/binarios.csv")
if not HAVE_PEFILE: F("PRECAUCION", "Falta python-pefile: no se leen versiones ni fabricante de los binarios, y muchas reglas de obsolescencia no funcionarán.", "sudo pacman -S python-pefile (o pip install pefile) y repetir.")
rotos = [p for p in pes if p["Firma"] == "HashMismatch"]
if rotos: F("MALO", f"{len(rotos)} binarios tienen la firma ROTA: se han modificado después de firmarse.", "No instalar hasta que el proveedor lo explique; comparar con su hash oficial.", short([rel(p["Ruta"]) for p in rotos]))
noconf = [p for p in pes if p["Firma"] == "NotTrusted"]
if noconf: F("INFO", f"{len(noconf)} binarios firmados cuya firma osslsigncode no puede validar en Linux (certificado caducado con sello de tiempo, catálogo, raíz no incluida...).", "Si alguno es del fabricante, confirmarlo en Windows con sigcheck -i o snitch.ps1.", short([p["Nombre"] for p in noconf], 6))
fno = [p for p in fab if p["Firma"] == "NotSigned"]; fsi = [p for p in fab if p["Firma"] == "Valid"]
if fno:
    exes = [p for p in fno if not p["EsDll"] and p["Nombre"].lower().endswith(".exe")]
    F("PRECAUCION", f"{len(fno)} binarios propios del fabricante NO están firmados ({len(exes)} ejecutables). Sin firma no hay forma de saber si alguien los ha modificado.",
      "Pedir al proveedor binarios firmados o, como mínimo, el hash oficial de cada versión.", short([p["Nombre"] for p in exes + fno], 8), [p["Ruta"] for p in fno])
if fsi: F("BIEN", f"{len(fsi)} binarios del fabricante tienen firma válida ({short([p['Firmante'] for p in fsi], 3)}).")
msok = [p for p in pes if p["Clase"] == "Microsoft" and p["Firma"] == "Valid"]
if msok: F("BIEN", f"{len(msok)} componentes de Microsoft con firma válida.")
ren = [p for p in pes if p["ExtNoPE"]]
if ren: F("PRECAUCION", f"{len(ren)} ficheros son ejecutables de Windows aunque su extensión no lo parece.", "Comprobar qué son; es una técnica para colar binarios.", short([rel(p["Ruta"]) for p in ren]))
fexe = [p for p in fab if re.search(r"\.(exe|dll)$", p["Nombre"], re.I) and p["Arch"]]
sinp = [p for p in fexe if p["ASLR"] is False or p["DEP"] is False]
if fexe:
    if sinp: F("PRECAUCION", f"{len(sinp)} de {len(fexe)} binarios del fabricante no tienen ASLR o DEP (protecciones básicas que dificultan explotar fallos de memoria). Es una nota de hardening, no una vulnerabilidad.", "Pedir al proveedor que compile con /DYNAMICBASE y /NXCOMPAT.", short([p["Nombre"] for p in sinp], 6), [p["Ruta"] for p in sinp])
    else: F("BIEN", "Todos los binarios del fabricante tienen ASLR y DEP activados.")
pk = [p for p in pes if p["Packer"]]
if pk: F("PRECAUCION", f"{len(pk)} binarios están empaquetados/ofuscados ({short([p['Packer'] for p in pk], 3)}): esconden su código y los antivirus los miran peor.", "Normal en protectores de licencias; detonarlos en un sandbox antes de validar.", short([rel(p["Ruta"]) for p in pk]), [p["Ruta"] for p in pk])
viejos = [p for p in fexe if p["Compilado"] and p["Compilado"] < (HOY.replace(year=HOY.year - 10)).strftime("%Y-%m-%d")]
if viejos: F("PRECAUCION", f"{len(viejos)} binarios del fabricante se compilaron hace más de 10 años: probablemente no reciben mantenimiento de seguridad.", "Preguntar al proveedor si esos módulos siguen soportados.", short([f"{p['Nombre']} ({p['Compilado']})" for p in sorted(viejos, key=lambda x: x['Compilado'])], 6), [p["Ruta"] for p in viejos])
api_hits = {}
for p in fab:
    for k, s in (("inyección de código en otros procesos", INJ), ("captura de teclado", KEY), ("descarga de ficheros de internet", DL), ("detección de depuradores", DBG)):
        if p["Imports"] & s: api_hits.setdefault(k, []).append(p["Nombre"])
for k, v in api_hits.items():
    lvl = "PRECAUCION" if "inyección" in k else "INFO"
    F(lvl, f"Binarios del fabricante que importan funciones de {k} ({short(v, 4)}).", "Normal en protectores de licencia/depuración; confirmar comportamiento en un sandbox." if lvl == "PRECAUCION" else None)

# ---------------------------------------------------------------- 4. drivers
section("4. Drivers de kernel")
lol = lol_db()
drv = [p for p in pes if p["Nombre"].lower().endswith(".sys")]
for d in drv:
    d["Lol"] = "NO COMPROBADO" if not lol["ok"] else ("EN LOLDRIVERS (hash)" if d["SHA256"].lower() in lol["hashes"] else ("NOMBRE EN LOLDRIVERS" if d["Nombre"].lower() in lol["names"] else "limpio"))
save_csv([dict(Origen=d["Origen"], Nombre=d["Nombre"], Version=d["Version"], Company=d["Company"], Firma=d["Firma"], Firmante=d["Firmante"], Arch=d["Arch"], Compilado=d["Compilado"], Lol=d["Lol"], SHA256=d["SHA256"], Ruta=d["Ruta"]) for d in drv], "drivers.csv")
if not drv: F("BIEN", "El software no incluye drivers de kernel.")
else:
    hits = [d for d in drv if d["Lol"].startswith("EN LOL")]; nom = [d for d in drv if d["Lol"].startswith("NOMBRE")]
    if not lol["ok"]: F("PRECAUCION", "No se ha podido cargar la base de loldrivers: los drivers no se han comprobado.", "Copiar loldrivers.json a ~/.snitch/ y repetir.")
    for d in hits:
        lid, cv = lol["info"].get(d["SHA256"].lower(), ("", []))
        lst = [(x_, "HIGH") for x_ in cv] or DRV_CVE.get(d["Nombre"].lower(), [])
        url = f"https://www.loldrivers.io/drivers/{lid}/" if lid else None
        if lst:
            for cid_, sv in lst: add_cve(cid_, sv, f"Driver {d['Nombre']} ({d['Company']})", d["Version"], "no instalar / versión corregida del fabricante", rel(d["Ruta"]), "loldrivers", None, "Driver vulnerable conocido (BYOVD)", d["Ruta"])
        else: add_cve("BYOVD (sin CVE)", "HIGH", f"Driver {d['Nombre']} ({d['Company']})", d["Version"], "", rel(d["Ruta"]), "loldrivers", url, "Listado en loldrivers sin CVE asignada", d["Ruta"])
    if not lol["ok"]: pass
    elif hits: F("MALO", f"{len(hits)} drivers son drivers VULNERABLES conocidos (loldrivers/BYOVD): sirven a un atacante para desactivar el EDR desde el kernel.", "No instalar el paquete que trae estos drivers; si hace falta, pedir versión corregida y bloquear sus hashes en el EDR.", short([chain(d["Ruta"])[0] for d in hits]), [d["Ruta"] for d in hits])
    else: F("BIEN", f"Ninguno de los {len(drv)} drivers está en loldrivers (BD del {lol['fecha']:%Y-%m-%d}).")
    if nom: F("PRECAUCION", f"{len(nom)} drivers se llaman igual que drivers vulnerables conocidos (hash distinto).", "Comprobar la versión exacta en loldrivers.io.", short([d["Nombre"] for d in nom]))
    dno = [d for d in drv if d["Firma"] in ("NotSigned", "HashMismatch")]
    if dno: F("PRECAUCION", f"{len(dno)} drivers no tienen firma: Windows de 64 bits no debería cargarlos (o son de 32 bits/heredados).", "Instalar solo los drivers del hardware que se vaya a usar; descartar el resto.", short([d["Nombre"] for d in dno], 6), [d["Ruta"] for d in dno])
    dold = [d for d in drv if d["Compilado"] and d["Compilado"] < HOY.replace(year=HOY.year - 10).strftime("%Y-%m-%d")]
    if dold: F("PRECAUCION", f"{len(dold)} drivers tienen más de 10 años.", "Descartarlos si el hardware no se usa; los drivers antiguos son la vía típica de BYOVD.", short([f"{d['Nombre']} ({d['Compilado']})" for d in dold], 6), [d["Ruta"] for d in dold])

# ---------------------------------------------------------------- 5. componentes
section("5. Componentes y obsolescencia")
def eol(nombre, fecha, fich, extra="", sev="MALO"):
    dt = datetime.datetime.strptime(fecha, "%Y-%m-%d"); ev = short([chain(x["Ruta"])[0] for x in fich], 3)
    files = [x["Ruta"] for x in fich]
    if alcance(files) == SOPORTE:
        if dt < HOY:
            dirs = short(sorted({chain(f)[0].split("/")[0] + "/" + "/".join(chain(f)[0].split("/")[1:-1])[:60] for f in files}), 2)
            F("PRECAUCION", f"{nombre} está fuera de soporte desde {dt:%d/%m/%Y}, pero solo aparece en herramientas de soporte o extras de la entrega.{extra}",
              f"No desplegar esa carpeta/paquete ({dirs}): no hace falta para que funcione el software.", ev, files)
        return
    if dt < HOY: F(sev, f"{nombre} está fuera de soporte desde {dt:%d/%m/%Y}: ya no recibe parches de seguridad.{extra}", "Pedir al proveedor una versión sobre un componente soportado; mientras, aislar el equipo y restringir su exposición de red.", ev, files)
    elif dt < HOY + datetime.timedelta(days=365): F("PRECAUCION", f"{nombre} deja de tener soporte el {dt:%d/%m/%Y}.{extra}", "Pedir al proveedor su plan de actualización.", ev, files)
def by_name(rx): return [p for p in pes if re.search(rx, p["Nombre"], re.I)]
VENDOR_DLLS = set()
for p in pes:
    if p["Clase"] == "Fabricante" and not is_optional(p["Ruta"]): VENDOR_DLLS |= p.get("Dlls") or set()
clr = [p for p in by_name(r"^(coreclr\.dll|System\.Private\.CoreLib\.dll)$") if not re.search(r"/(Microsoft SQL Server|dotnet)/", p["Ruta"])]
NETMAP = {"4.700": (".NET Core 3.x", "2022-12-13"), "5.0": (".NET 5", "2022-05-10"), "6.0": (".NET 6", "2024-11-12"), "7.0": (".NET 7", "2024-05-14"),
          "8.0": (".NET 8", "2026-11-10"), "9.0": (".NET 9", "2026-11-10"), "10.0": (".NET 10", "2028-11-14")}
groups = {}
for p in clr:
    k = ".".join((p["Version"] or p["FileVersion"]).split(".")[:2])
    if k.startswith("4.700"): k = "4.700"
    groups.setdefault(k, []).append(p)
for k, g in groups.items():
    if k in NETMAP:
        apps = short([os.path.basename(os.path.dirname(p["Ruta"])) for p in g], 4)
        eol(f"El runtime {NETMAP[k][0]} que lleva incluido la aplicación ({apps})", NETMAP[k][1], g, " Al ir incluido en la app, Windows Update NO lo actualiza.")
SQLEOL = {10: ("SQL Server 2008", "2019-07-09"), 11: ("SQL Server 2012", "2022-07-12"), 12: ("SQL Server 2014", "2024-07-09"), 13: ("SQL Server 2016", "2026-07-14"),
          14: ("SQL Server 2017", "2027-10-12"), 15: ("SQL Server 2019", "2030-01-08"), 16: ("SQL Server 2022", "2033-01-11")}
for s in by_name(r"^sqlservr\.exe$"):
    try: mj = int((s["ProductVersion"] or "0").split(".")[0])
    except ValueError: mj = 0
    if mj in SQLEOL: eol(f"{SQLEOL[mj][0]} ({s['ProductVersion']})", SQLEOL[mj][1], [s])
rtm = sorted({s["ProductVersion"] for s in by_name(r"^sqlservr\.exe$") if re.match(r"^(15\.0\.2000|16\.0\.1000|14\.0\.1000)\.", s["ProductVersion"] or "")})
if rtm: F("PRECAUCION", f"El instalador de SQL Server trae la versión RTM ({', '.join(rtm)}), sin parches acumulados.", "Tras instalar, aplicar la última actualización de seguridad (GDR/CU) y comprobarlo en el Footprint.")
RULES = [("OpenSSL 1.0.x", r"^(libeay32|ssleay32|libcrypto-1_0|libssl-1_0).*\.dll$", "", "2019-12-31"),
         ("OpenSSL 1.1.1", r"^(libcrypto|libssl)-1_1.*\.dll$", "", "2023-09-11"),
         ("OpenSSL 3.0", r"^(libcrypto|libssl)-3.*\.dll$", r"^3\.0\.", "2026-09-07"), ("OpenSSL 3.1", r"^(libcrypto|libssl)-3.*\.dll$", r"^3\.1\.", "2025-03-14"),
         ("OpenSSL 3.2", r"^(libcrypto|libssl)-3.*\.dll$", r"^3\.2\.", "2025-11-23"), ("OpenSSL 3.3", r"^(libcrypto|libssl)-3.*\.dll$", r"^3\.3\.", "2026-04-09"),
         ("OpenSSL 3.4", r"^(libcrypto|libssl)-3.*\.dll$", r"^3\.4\.", "2026-10-22"),
         ("Qt 4", r"^Qt(Core|Gui|Network)4\.dll$", "", "2015-12-31"), ("Python 2", r"^python2\d\.dll$", "", "2020-01-01"),
         ("Python 3.7", r"^python37\.dll$", "", "2023-06-27"), ("Python 3.8", r"^python38\.dll$", "", "2024-10-07"),
         ("Python 3.9", r"^python39\.dll$", "", "2025-10-31"), ("Python 3.10", r"^python310\.dll$", "", "2026-10-31"),
         ("Adobe Flash", r"^(flash\d*.*\.ocx|swflash\.ocx|NPSWF.*\.dll)$", "ADOBE", "2020-12-31"),
         ("Visual C++ 2005", r"^msvc[pr]80\.dll$", "", "2016-04-12"), ("Visual C++ 2008", r"^msvc[pr]90\.dll$", "", "2018-04-10"),
         ("Visual C++ 2010", r"^msvc[pr]100\.dll$", "", "2020-07-14"), ("Visual C++ 2012", r"^msvc[pr]110\.dll$", "", "2023-01-10"),
         ("Visual C++ 2013", r"^msvc[pr]120\.dll$", "", "2024-04-09"), ("WinPcap", r"^(wpcap|packet)\.dll$", r"^4\.", "2018-03-08")]
OPT = re.compile(r"/(Polybase|DTS|Extensibility|SSMS|Management Studio)/", re.I)
for nom, rx, vr, fecha in RULES:
    if vr == "ADOBE": hit = [p for p in by_name(rx) if re.search(r"(?i)adobe|macromedia|shockwave", f"{p['Company']}|{p['Producto']}")]
    else: hit = [p for p in by_name(rx) if not vr or re.match(vr, p["Version"] or p["FileVersion"] or "")]
    if not hit: continue
    inst = [p for p in hit if not OPT.search(chain(p["Ruta"])[0]) and not MSREDIST.search(chain(p["Ruta"])[0])]
    if inst and nom.startswith("Visual C++"):
        usados = [p for p in inst if p["Nombre"].lower() in VENDOR_DLLS]
        if usados: eol(f"{nom} ({len(usados)} ficheros), cargado por binarios del fabricante", fecha, usados, sev="MALO")
        resto = [p for p in inst if p not in usados]
        if resto: eol(f"{nom} ({len(resto)} ficheros, sin binario del fabricante que lo cargue)", fecha, resto, sev="PRECAUCION")
    elif inst: eol(f"{nom} ({len(inst)} ficheros)", fecha, inst)
    else: F("INFO", f"{nom} aparece solo dentro de instaladores de Microsoft (SQL Server, .NET, redistribuibles) o en componentes opcionales que normalmente no se instalan.", "Confirmar en el Footprint que no quedan instalados.", short([rel(p["Ruta"]) for p in hit], 2))
def vtuple(v):
    try: return tuple(int(x) for x in v.split(".")[:4])
    except Exception: return None
zl = [p for p in by_name(r"^zlib(1|wapi)?\.dll$") if vtuple(p["Version"]) and vtuple(p["Version"]) < (1, 2, 13, 0)]
if zl: F("INFO", f"zlib {short([p['Version'] for p in zl], 2)} tiene CVEs conocidas (p.ej. CVE-2022-37434).", "Solo relevante si ese componente se instala y procesa datos externos.", short([rel(p["Ruta"]) for p in zl], 2))
jars = [p for p, _ in allf if os.path.basename(p).lower().startswith("log4j")]
l4s = [p for p in jars if re.match(r"^log4j-core-2\.((\d|1[0-6])(\.\d+)*|17\.0)\.jar$", os.path.basename(p))]
l41 = [p for p in jars if os.path.basename(p).startswith("log4j-1.")]
for p in l4s:
    for cid_, sv in (("CVE-2021-44228", "CRITICAL"), ("CVE-2021-45046", "CRITICAL"), ("CVE-2021-45105", "MEDIUM"), ("CVE-2021-44832", "MEDIUM")):
        add_cve(cid_, sv, "Apache log4j-core", re.sub(r"^log4j-core-|\.jar$", "", os.path.basename(p)), "2.17.1", rel(p), "regla SNITCH", None, "", p)
for p in l41:
    opt = bool(re.search(r"/(DTS|Polybase)/", p, re.I))
    for cid_, sv in (("CVE-2019-17571", "CRITICAL"), ("CVE-2022-23305", "CRITICAL"), ("CVE-2022-23302", "HIGH"), ("CVE-2022-23307", "HIGH"), ("CVE-2021-4104", "HIGH")):
        add_cve(cid_, sv, "Apache log4j 1.x (sin soporte)", re.sub(r"^log4j-|\.jar$", "", os.path.basename(p)), "migrar a log4j 2.17.1+ / reload4j", rel(p), "regla SNITCH", None, "Solo en componente opcional de SQL Server" if opt else "", p)
if l4s: F("MALO", "Incluye log4j-core vulnerable a Log4Shell (CVE-2021-44228 y siguientes).", "Exigir log4j 2.17.1 o superior.", short([rel(p) for p in l4s]))
if l41:
    if all(re.search(r"/(DTS|Polybase)/", p, re.I) for p in l41): F("INFO", "log4j 1.x (sin soporte desde 2015) aparece solo en componentes opcionales de SQL Server (DTS/PolyBase).", "Confirmar en el Footprint que no se instalan.", short([os.path.basename(p) for p in l41], 2))
    else: F("PRECAUCION", "Incluye log4j 1.x, sin soporte desde 2015 y con CVEs sin parche (CVE-2019-17571, CVE-2021-4104, CVE-2022-23305...).", "Pedir al proveedor migrar a log4j 2.17.1+ o reload4j.", short([rel(p) for p in l41]))
legacy = [p for p in tgt if re.search(r"(?i)(windowsxp|xp_|mdac_typ|dotnetfx\.exe|NetFx20|dxsetup\.exe|wmp11|PRO2K3XP)", os.path.basename(p))]
if legacy: F("PRECAUCION", "La entrega incluye instaladores de la era Windows XP (.NET 2.0, MDAC, DirectX 9, WMP 11, drivers XP...).", "No instalarlos: en Windows 10/11 sobran y algunos rebajan la seguridad del equipo. Instalar solo lo necesario.", short([rel(p) for p in legacy], 5), legacy)
sysi = [p for p in pes if re.search(r"Sysinternals", f"{p['Company']}|{p['Producto']}", re.I)]
if sysi: F("PRECAUCION", f"La entrega incluye herramientas Sysinternals ({short([p['Nombre'] for p in sysi], 4)}). Son legítimas pero de doble uso.", "No desplegar esa carpeta en el equipo final.", None, [p["Ruta"] for p in sysi])
rem = [p for p in pes if re.search(r"(?i)TeamViewer|AnyDesk|UltraVNC|TightVNC|RealVNC|winvnc|ScreenConnect|Radmin|LogMeIn|Ammyy|RustDesk|Splashtop|DameWare", f"{p['Nombre']}|{p['Producto']}|{p['Company']}")]
if rem: F("MALO", f"Incluye software de ACCESO REMOTO ({short([p['Producto'] for p in rem], 3)}).", "Confirmar con el proveedor si es su vía de soporte; si se acepta, por VPN corporativa y con aprobación por sesión. Si no, no instalarlo.", short([rel(p["Ruta"]) for p in rem], 3), [p["Ruta"] for p in rem])
for s in {x["SHA256"]: x for x in by_name(r"^(lservnt\.exe|hasplms\.exe|aksmon.*|CodeMeter\.exe)$")}.values():
    F("PRECAUCION", f"Incluye un gestor de licencias que escucha por red ({s['Nombre']} {s['Version']} - {s['Producto']}).", "Limitar su puerto en el firewall (Sentinel RMS: UDP/TCP 5093; HASP: 1947) a los equipos que comparten licencia.", chain(s["Ruta"])[0], [s["Ruta"]])
sw = by_name(r"^Swashbuckle\.AspNetCore\.SwaggerUI\.dll$")
if sw: F("PRECAUCION", "Algún servicio web del fabricante incluye Swagger UI (documentación interactiva de la API).", "Comprobar tras instalar que /swagger no es accesible en producción.", short([os.path.basename(os.path.dirname(p["Ruta"])) for p in sw], 3))
kw = by_name(r"^Microsoft\.AspNetCore\.Server\.Kestrel\.Core\.dll$")
if kw: F("INFO", f"Incluye servicios web propios (ASP.NET Core/Kestrel) en: {short([os.path.basename(os.path.dirname(p['Ruta'])) for p in kw], 4)}.", "En el Footprint, mirar en qué puerto escuchan y si usan HTTPS.")

if T["trivy"] and not A.no_trivy:
    print(c("90", "  (Trivy: CVEs de librerías y secretos...)"))
    tv, tsec = [], []
    for root, org in [(TARGET, "Entrega")] + ([(EXT, "Extraido")] if os.path.isdir(EXT) else []):
        out = os.path.join(RAW, f"trivy_{org}.json")
        cmd = [T["trivy"], "fs", "--scanners", "vuln,secret", "--format", "json", "--output", out, "--quiet"]
        if A.trivy_offline: cmd += ["--skip-db-update", "--offline-scan"]
        run(cmd + [root], timeout=3600)
        if os.path.exists(out):
            try: j = json.load(open(out, encoding="utf-8"))
            except Exception: continue
            for res in j.get("Results") or []:
                for v in res.get("Vulnerabilities") or []:
                    tv.append(dict(Abs=os.path.join(root, res.get("Target") or ""), Target=res.get("Target"), Pkg=v.get("PkgName"), Ver=v.get("InstalledVersion"), Fix=v.get("FixedVersion") or "", Sev=v.get("Severity"), CVE=v.get("VulnerabilityID"), URL=v.get("PrimaryURL") or "", Titulo=(v.get("Title") or "")[:140]))
                for s in res.get("Secrets") or []:
                    tsec.append(dict(Target=res.get("Target"), Regla=s.get("RuleID"), Sev=s.get("Severity"), Titulo=s.get("Title")))
    tv = list({(v["Target"], v["Pkg"], v["Ver"], v["CVE"]): v for v in tv}.values())
    tsec = list({(x["Target"], x["Regla"]): x for x in tsec}.values())
    save_csv(tv, "trivy_vulns.csv"); save_csv(tsec, "trivy_secretos.csv")
    for v in tv: add_cve(v["CVE"], v["Sev"], v["Pkg"], v["Ver"], v["Fix"], rel(v["Abs"]), "Trivy", v["URL"] or None, v["Titulo"], v["Abs"])
    if not any(f.startswith("trivy_") and f.endswith(".json") for f in os.listdir(RAW)):
        F("PRECAUCION", "Trivy no ha generado resultados (¿sin base de datos de vulnerabilidades o sin internet?).", "Ejecutar 'trivy fs --download-db-only' con internet una vez y repetir con --trivy-offline.")
    elif not tv: F("BIEN", "Trivy no encuentra CVEs en las librerías que reconoce (.NET deps.json, Java, npm, Python).")
    else:
        grp = {}
        for v in tv: grp.setdefault((v["Pkg"], v["Ver"]), []).append(v)
        orden = sorted(grp.items(), key=lambda kv: -(sum(1 for v in kv[1] if v["Sev"] == "CRITICAL") * 100 + sum(1 for v in kv[1] if v["Sev"] == "HIGH")))
        for (pkg, ver), g in orden[:15]:
            cc = sum(1 for v in g if v["Sev"] == "CRITICAL"); hh = sum(1 for v in g if v["Sev"] == "HIGH")
            if cc + hh == 0: continue
            fix = next((v["Fix"] for v in g if v["Fix"]), "")
            F("MALO" if cc else "PRECAUCION", f"La librería {pkg} {ver} tiene {len(g)} vulnerabilidad{'es' if len(g) != 1 else ''} conocida{'s' if len(g) != 1 else ''} ({cc} crítica{'s' if cc != 1 else ''}, {hh} alta{'s' if hh != 1 else ''}).",
              f"Pedir al proveedor actualizarla (corregido en {fix})." if fix else "Pedir al proveedor sustituirla o justificar que no es explotable.",
              f"{rel(g[0]['Target'])} | {short([v['CVE'] for v in g], 4)}", [v["Abs"] for v in g])
    for s in tsec: F("MALO" if s["Sev"] in ("CRITICAL", "HIGH") else "PRECAUCION", f"Trivy detecta un secreto: {s['Titulo']}.", "Revisar el fichero y, si es real, pedir al proveedor que lo retire y rote la clave.", rel(s["Target"]))
elif not A.no_trivy: F("INFO", "Trivy no está disponible: no se han buscado CVEs en librerías .NET/Java/npm/Python.", "Instalar trivy (pacman -S trivy) para cubrirlo.")

# ---------------------------------------------------------------- 6. scripts
section("6. Scripts, configuración y credenciales")
DUMP = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".iss", ".nsi", ".inf", ".ini", ".cfg", ".conf", ".config", ".sql", ".reg", ".properties"}
SCAN = DUMP | {".xml", ".json", ".yml", ".yaml", ".txt", ".manifest", ".env"}
REGLAS = [("Credencial", r"(?i)\b(pass(word|wd)?|pwd|sapwd|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret|connectionstring)\b[\"']?\s*[:=]\s*[\"']?[^\s\"';<>]{3,}"),
          ("Credencial", r"(?i)(osql|sqlcmd|isql|bcp)(\.exe)?\"?\s.*\s-P\s*\S+"), ("Credencial", r"(?i)\bWITH\s+PASSWORD\s*=\s*N?'[^']+'"),
          ("Credencial", r"(?i)(user id|uid)\s*=\s*[^;]+;\s*(password|pwd)\s*=\s*[^;\"]+"), ("Credencial", r"(?i)\bnet\s+user\s+\S+\s+\S+"),
          ("Credencial", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), ("Credencial", r"(?i)AutoAdminLogon|DefaultPassword"),
          ("SQL", r"(?i)SECURITYMODE\s*=\s*\"?SQL|TCPENABLED\s*=\s*1|CHECK_POLICY\s*=\s*OFF|CHECK_EXPIRATION\s*=\s*OFF|xp_cmdshell|sp_addsrvrolemember|ALTER\s+SERVER\s+ROLE\s+sysadmin"),
          ("Permisos", r"(?i)\b(icacls|cacls|xcacls|takeown)\b.*(S-1-1-0|Everyone|Todos|S-1-5-11|S-1-5-32-545|\bUsers\b|Usuarios)"),
          ("Firewall", r"(?i)netsh\s+(adv)?firewall|New-NetFirewallRule|Set-NetFirewallProfile"),
          ("SeguridadSO", r"(?i)EnableLUA|ConsentPromptBehavior|bcdedit|testsigning|nointegritychecks|DisableAntiSpyware|DisableRealtimeMonitoring|Set-MpPreference|Add-MpPreference"),
          ("Persistencia", r"(?i)schtasks\s+/create|CurrentVersion\\Run|\bsc(\.exe)?\s+(create|config)\b|New-Service"),
          ("Cuentas", r"(?i)net\s+localgroup\s+(administrators|administradores)|Add-LocalGroupMember"),
          ("Descarga", r"(?i)(https?|ftp)://[^\s\"'<>]+\.(exe|msi|ps1|dll|zip|bat)\b|Invoke-WebRequest|DownloadFile|bitsadmin|certutil\s+-urlcache")]
REGLAS = [(t, re.compile(r)) for t, r in REGLAS]
SKIP = re.compile(r"<maml:|<command:|<dev:|publicKeyToken")
def read_text(p):
    b = open(p, "rb").read()
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"): return b.decode("utf-16", errors="ignore")
    if b[:3] == b"\xef\xbb\xbf": return b[3:].decode("utf-8", errors="ignore")
    try: return b.decode("utf-8")
    except UnicodeDecodeError: return b.decode("cp1252", errors="ignore")
hits = []
with open(os.path.join(RAW, "scripts_dump.txt"), "w", encoding="utf-8-sig") as dump:
    for p, org in allf:
        e = os.path.splitext(p)[1].lower(); bn = os.path.basename(p)
        if e not in SCAN or os.path.getsize(p) > (2 << 20) or bn.endswith("-Help.xml"): continue
        try: t = read_text(p)
        except Exception: continue
        if (e in DUMP or (bn.lower().startswith("appsettings") and e == ".json")) and os.path.getsize(p) <= 512 * 1024:
            dump.write(f"\n==================== {p} ====================\n{t}\n")
        for ln, line in enumerate(t.splitlines(), 1):
            if len(line) > 2000 or SKIP.search(line): continue
            for tipo, rx in REGLAS:
                if rx.search(line): hits.append(dict(Tipo=tipo, Fichero=p, Linea=ln, Texto=line.strip()[:250], Origen=org))
save_csv(hits, "hallazgos_scripts.csv")
MSX = re.compile(r"/(Microsoft SQL Server|SQL\d{4}Ex_Setup/(x64|x86|PCUSOURCE|redist)|SSMS)", re.I)
hf = [h for h in hits if not MSX.search(h["Fichero"])]
cred = list({h["Texto"]: h for h in hf if h["Tipo"] == "Credencial"}.values())
if cred:
    pw = []
    for h in cred:
        m = re.search(r"(?i)(?:PASSWORD\s*=\s*N?'([^']+)'|-P\s*(\S+)|SAPWD=\"?([^\"\s]+))", h["Texto"])
        if m:
            v = next(x for x in m.groups() if x) if any(m.groups()) else None
            if v and v not in pw and not re.match(r"^(%[^%]*%?|\$\w+|\[.*\]|%\d)$", v): pw.append(v)
    fr = f"Hay {len(cred)} líneas con contraseñas o claves EN CLARO en los scripts/configuración del instalador"
    if pw: fr += f" (valores: {short(pw, 4)})"
    if 0 < len(pw) < len(cred): fr += ". Varias cuentas comparten la misma contraseña"
    F("MALO", fr + ". Si son valores de fábrica, serán iguales en todas las instalaciones del proveedor.",
      "Cambiar todas esas contraseñas tras instalar (con el procedimiento del proveedor para no romper la aplicación) y comprobarlo con snitch.ps1 -Mode Footprint -SqlCreds.",
      short([f"{os.path.basename(h['Fichero'])}:{h['Linea']} {h['Texto']}" for h in cred], 6), [h["Fichero"] for h in cred])
sq = [h for h in hf if h["Tipo"] == "SQL"]
if any(re.search(r'(?i)SECURITYMODE\s*=\s*"?SQL', h["Texto"]) for h in sq): F("PRECAUCION", "El instalador configura SQL Server con autenticación mixta (usuarios SQL además de Windows).", "Si es imprescindible, contraseñas fuertes y únicas; idealmente usar autenticación de Windows.")
if any(re.search(r"(?i)TCPENABLED\s*=\s*1", h["Texto"]) for h in sq): F("PRECAUCION", "El instalador abre SQL Server a la red (TCP habilitado).", "Restringir el puerto 1433 en el firewall a los equipos de la aplicación.")
cp = [h for h in sq if re.search(r"(?i)CHECK_POLICY\s*=\s*OFF", h["Texto"])]
if cp: F("MALO", "El instalador DESACTIVA la política de contraseñas de SQL Server (CHECK_POLICY = OFF): permite claves triviales y sin bloqueo por intentos.", "Reactivar CHECK_POLICY tras cambiar las contraseñas.", short([os.path.basename(h["Fichero"]) for h in cp]), [h["Fichero"] for h in cp])
if any(re.search(r"(?i)xp_cmdshell", h["Texto"]) for h in sq): F("MALO", "Los scripts SQL usan/activan xp_cmdshell (ejecutar comandos del sistema desde SQL).", "Confirmar con el proveedor; si no es imprescindible, mantenerlo desactivado.")
def grp_f(tipo): return [h for h in hf if h["Tipo"] == tipo]
if grp_f("Permisos"): F("PRECAUCION", f"{len(grp_f('Permisos'))} comandos cambian permisos de carpetas dando acceso a Everyone/Users.", "Revisar que no den ESCRITURA a usuarios sobre carpetas con ejecutables.", short([f"{os.path.basename(h['Fichero'])}: {h['Texto']}" for h in grp_f('Permisos')], 2), [h['Fichero'] for h in grp_f('Permisos')])
if grp_f("SeguridadSO"): F("MALO", "Los scripts tocan protecciones del sistema (UAC, Defender, firma de drivers...).", "No ejecutar esos pasos; pedir al proveedor alternativa que no rebaje la seguridad.", short([f"{os.path.basename(h['Fichero'])}: {h['Texto']}" for h in grp_f('SeguridadSO')], 3), [h['Fichero'] for h in grp_f('SeguridadSO')])
if grp_f("Firewall"): F("PRECAUCION", "Los scripts modifican el firewall de Windows.", "Revisar qué puertos abren y a quién.", short([h["Texto"] for h in grp_f("Firewall")], 3), [h["Fichero"] for h in grp_f("Firewall")])
if grp_f("Cuentas"): F("MALO", "Los scripts añaden cuentas al grupo de Administradores.", "No permitirlo sin justificación del proveedor.", short([h["Texto"] for h in grp_f("Cuentas")], 3), [h["Fichero"] for h in grp_f("Cuentas")])
if grp_f("Descarga"): F("PRECAUCION", "Los scripts descargan cosas de internet durante la instalación.", "Comprobar origen y que se haga por HTTPS; en un equipo sin internet fallará.", short([h["Texto"] for h in grp_f("Descarga")], 3), [h["Fichero"] for h in grp_f("Descarga")])
if grp_f("Persistencia"): F("INFO", "Los scripts crean servicios, tareas o arranques automáticos.", None, short([f"{os.path.basename(h['Fichero'])}: {h['Texto']}" for h in grp_f('Persistencia')], 3))
if not (cred or sq or grp_f("Permisos") or grp_f("SeguridadSO") or grp_f("Cuentas")): F("BIEN", "No se han encontrado contraseñas en claro ni cambios peligrosos de configuración en los scripts.")
cfg = [p for p, _ in allf if os.path.basename(p).lower().startswith("appsettings") and p.lower().endswith(".json")]
if cfg: F("INFO", f"Hay {len(cfg)} ficheros appsettings*.json (configuración de servicios .NET): volcados en raw/scripts_dump.txt.", "Revisar en ellos puertos (Kestrel/Urls), URLs externas, claves y si 'Swagger'/'Development' está activo en producción.", short([rel(p) for p in cfg], 4))
CERT = {".pfx", ".p12", ".pem", ".key", ".crt", ".cer", ".der", ".p7b", ".jks", ".keystore"}
certs = []
for p, _ in allf:
    e = os.path.splitext(p)[1].lower()
    if e not in CERT: continue
    pv = "CONTENEDOR" if e in (".pfx", ".p12", ".jks", ".keystore") else ""
    if not pv and os.path.getsize(p) < (1 << 20) and b"PRIVATE KEY" in open(p, "rb").read(): pv = "CLAVE"
    certs.append(dict(Fichero=os.path.basename(p), Priv=pv, Ruta=p))
save_csv(certs, "certificados.csv")
ck = [x for x in certs if x["Priv"] == "CLAVE"]; cc = [x for x in certs if x["Priv"] == "CONTENEDOR"]
if ck: F("MALO", f"La entrega incluye {len(ck)} CLAVES PRIVADAS en claro: serán las mismas en todas las instalaciones del proveedor.", "Pedir al proveedor que el certificado se genere en cada instalación.", short([chain(x["Ruta"])[0] for x in ck]), [x["Ruta"] for x in ck])
if cc: F("PRECAUCION", f"La entrega incluye {len(cc)} almacenes de certificados (.pfx/.p12/.jks) que pueden llevar clave privada.", "Comprobar si contienen clave privada (openssl pkcs12 -info -in X -nokeys) y si es común a todos los clientes.", short([chain(x["Ruta"])[0] for x in cc]), [x["Ruta"] for x in cc])
ri = [p for p in pes if re.search(r"(?i)root.*cert|cert.*root|InstallCert", p["Nombre"])]
if ri: F("PRECAUCION", f"El software trae una utilidad para instalar un certificado raíz en el equipo ({short([p['Nombre'] for p in ri], 2)}).", "En el Footprint, ver qué CA se añade y preguntar al proveedor si es única por instalación.")

# ---------------------------------------------------------------- 7. red
section("7. Red: a dónde habla el software")
if not A.no_strings:
    print(c("90", "  (buscando URLs e IPs en binarios no-Microsoft...)"))
    RURL = re.compile(rb"(?i)\b(?:https?|ftp|wss?)://(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s\"'<>\x00-\x1f\x7f-\xff\\^`{|}]*)?")
    RIP = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
    NOISE = re.compile(r"(?i)(microsoft\.com|windows\.com|windowsupdate|msdn|aka\.ms|w3\.org|xmlsoap|schemas\.|digicert|verisign|symantec|globalsign|sectigo|usertrust|comodo|entrust|thawte|godaddy|ocsp\.|crl\.|\.crl\b|\.crt\b|purl\.org|openxmlformats|ns\.adobe|apache\.org|gnu\.org|unicode\.org|ietf\.org|iana\.org|github\.com|facebook|twitter|instagram|soundcloud|fb\.me|swagger\.io|example\.(com|org)|newtonsoft|sqlite\.org|serilog|nuget\.org|dotnet|exslt\.org|iec\.ch|icu-project|mozilla\.org|xml\.org|openssl\.org)")
    urls, ips = {}, {}
    def nver(v): return ".".join(str(int(x)) for x in re.split(r"[.,]\s*", v.strip()) if x.isdigit())
    ALLVERS = set()
    for x in pes:
        for v in (x["Version"], x["FileVersion"], x["ProductVersion"]):
            for m in re.findall(r"\d+(?:[.,]\s?\d+){1,3}", v or ""): ALLVERS.add(nver(m))
    VERCTX = re.compile(r"(?i)(ver(sion)?|build|rev(ision)?|\bv|release|driverver)[\s:=._,-]*$|,\s*$")
    def ip_version_like(ip, blob, start, pe):
        n = nver(ip)
        if n in ALLVERS: return True
        mm = ".".join(n.split(".")[:2])
        if any(nver(v).startswith(mm + ".") for v in (pe["Version"], pe["FileVersion"], pe["ProductVersion"]) if v): return True
        before = blob[max(0, start - 32):start].decode("latin-1", errors="ignore").replace("\x00", "").rstrip()
        return bool(VERCTX.search(before))
    for p in [x for x in pes if x["Clase"] != "Microsoft" and x["Bytes"] < (64 << 20)]:
        try: b = open(p["Ruta"], "rb").read()
        except Exception: continue
        u16 = b.decode("utf-16-le", errors="ignore").encode("latin-1", errors="ignore")
        for blob in (b, u16):
            for m in RURL.findall(blob):
                v = m.decode("latin-1").rstrip(".,);'")
                if not NOISE.search(v): urls.setdefault(v, set()).add(p["Nombre"])
            for m in RIP.finditer(blob):
                v = m.group(0).decode()
                if not ip_version_like(v, blob, m.start(), p): ips.setdefault(v, set()).add(p["Nombre"])
    def ip_pub(ip):
        if any(len(x) > 1 and x.startswith("0") for x in ip.split(".")): return False
        o = [int(x) for x in ip.split(".")]
        if o[1] == 0 and o[2] == 0: return False
        if o[0] < 11 or o[0] == 127 or o[0] >= 224: return False
        if (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168) or (o[0] == 169 and o[1] == 254) or (o[0] == 100 and 64 <= o[1] <= 127): return False
        if o[:3] in ([192, 0, 2], [198, 51, 100], [203, 0, 113]) or (o[2] == 0 and o[3] == 0): return False
        return True
    def ip_priv(ip):
        o = [int(x) for x in ip.split(".")]
        return (o[0] == 10 and o[1] > 0) or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)
    iprows = [dict(IP=k, Publica=ip_pub(k), Privada=ip_priv(k), Ficheros=", ".join(sorted(v))) for k, v in ips.items()]
    urlrows = [dict(URL=k, Ficheros=", ".join(sorted(v))) for k, v in urls.items()]
    save_csv(iprows, "red_ips.csv"); save_csv(urlrows, "red_urls.csv")
    pub = [r for r in iprows if r["Publica"]]; prv = [r for r in iprows if r["Privada"]]
    if pub: F("PRECAUCION", f"Hay {len(pub)} IPs públicas escritas dentro de binarios del fabricante o terceros ({short([r['IP'] for r in pub], 4)}).", "Comprobar en sandbox/Footprint si el software se conecta a ellas y bloquearlas si no es necesario.", short([f"{r['IP']} en {r['Ficheros']}" for r in pub], 4))
    if prv: F("INFO", f"Hay IPs internas fijas en binarios ({short([r['IP'] for r in prv], 4)}): restos de la red del fabricante o configuración por defecto.", None, short([f"{r['IP']} en {r['Ficheros']}" for r in prv], 3))
    from urllib.parse import urlparse
    http = [r for r in urlrows if r["URL"].lower().startswith("http://") and not re.search(r"(?i)localhost|127\.0\.0\.1|0\.0\.0\.0", r["URL"])]
    cdn = [r for r in urlrows if re.search(r"(?i)cdnjs|code\.jquery|bootstrapcdn|jsdelivr|unpkg|googleapis\.com/ajax|cloudflare", r["URL"])]
    if cdn: F("PRECAUCION", f"La interfaz web del fabricante carga librerías JavaScript desde internet ({short([urlparse(r['URL']).hostname for r in cdn], 3)}): en un equipo sin internet fallará y si el CDN se compromete se ejecuta código ajeno.", "Pedir al proveedor que sirva esas librerías en local.", short([r["URL"] for r in cdn], 4))
    if http: F("PRECAUCION", f"Hay {len(http)} direcciones http:// (sin cifrar) en binarios ({short([urlparse(r['URL']).hostname for r in http], 4)}).", "Comprobar si se usan para algo real (actualizaciones, licencias, envío de datos) y exigir HTTPS.", short([r["URL"] for r in http], 4))
    otros = [r for r in urlrows if r not in http and r not in cdn]
    if otros: F("INFO", f"Otros {len(otros)} dominios en binarios: {short(sorted({urlparse(r['URL']).hostname for r in otros}), 8)}.", None, "raw/red_urls.csv")
else: F("INFO", "Búsqueda de URLs/IPs omitida (--no-strings/--quick).")

# ---------------------------------------------------------------- 8. antivirus
section("8. Antivirus y reputación")
if T["clamscan"] and not A.no_clam:
    print(c("90", "  (ClamAV escaneando, también dentro de ZIP/CAB/MSI/NSIS...)"))
    out = []
    for root in [TARGET] + ([EXT] if os.path.isdir(EXT) else []):
        r = run([T["clamscan"], "-r", "-i", "--stdout", "--max-filesize=2000M", "--max-scansize=4000M", "--alert-encrypted=no", root], timeout=7200)
        if r: out += r.stdout.decode(errors="ignore").splitlines()
    open(os.path.join(RAW, "clamav.txt"), "w", encoding="utf-8").write("\n".join(out))
    found = [l for l in out if l.endswith(" FOUND")]
    scanned = sum(int(m.group(1)) for l in out for m in [re.match(r"^Scanned files:\s*(\d+)", l)] if m)
    if any(re.search(r"No supported database files found|cli_loaddb|Can't open file or directory.*\.c[lv]d", l) for l in out):
        F("PRECAUCION", "ClamAV no tiene base de firmas: el escaneo no se ha hecho.", "Ejecutar 'sudo freshclam' (o copiar main/daily/bytecode.cvd a /var/lib/clamav) y repetir.")
    elif found:
        GEN = re.compile(r"(?i)\.(Agent|Heur\w*|Generic|Gen|Packed|PUA|Malware)[.-]|Heuristics?\.|\.Agent-")
        dudosos, reales, conocidos = [], [], []
        for l in dict.fromkeys(found):
            path, sig = l.rsplit(": ", 1)[0], l.rsplit(": ", 1)[-1][:-6]
            pe = PE_BY_PATH.get(path) or {}
            if sha256(path) in KNOWN_FP: conocidos.append((path, sig, KNOWN_FP[sha256(path)])); continue
            ms = pe.get("Clase") == "Microsoft" or re.search(r"(?i)microsoft", pe.get("Company", "") or "")
            (dudosos if GEN.search(sig) and (ms or pe.get("Firma") == "Valid") else reales).append((path, sig, pe))
        if reales: F("MALO", f"ClamAV detecta {len(reales)} ficheros como malware: {short([x[1] for x in reales], 3)}.", "No instalar. Detonar esos ficheros en un sandbox y confirmar con el proveedor (puede ser un falso positivo de empaquetador).", short([chain(x[0])[0] for x in reales], 4), [x[0] for x in reales])
        porhash = {}
        for path, sig, motivo in conocidos: porhash.setdefault(sha256(path), []).append((path, sig, motivo))
        for h, g in porhash.items():
            copias = f" ({len(g)} copias)" if len(g) > 1 else ""
            F("INFO", f"ClamAV marca {os.path.basename(g[0][0])}{copias} con {g[0][1]}, pero es un falso positivo conocido: {g[0][2]}.", None,
              f"SHA256 {h} | {short([chain(x[0])[0] for x in g], 4)} | raw/clamav.txt es la salida cruda de ClamAV y lo sigue listando", [x[0] for x in g])
        if conocidos and not reales and not dudosos: F("BIEN", f"Quitando los falsos positivos conocidos, ClamAV no detecta malware en {scanned} ficheros.")
        for path, sig, pe in dudosos:
            F("PRECAUCION", f"A CONFIRMAR: ClamAV marca {os.path.basename(path)} ({pe.get('Producto') or pe.get('Company') or 'binario de Microsoft'}{', ' + pe.get('Compilado', '') if pe.get('Compilado') else ''}) con una firma genérica ({sig}). Huele a falso positivo.",
              f"Consultar el SHA256 {pe.get('SHA256', sha256(path))} en VirusTotal; aunque salga limpio, si no hace falta para el software, no desplegarlo.", chain(path)[0], [path])
    else: F("BIEN", f"ClamAV no detecta malware conocido en {scanned} ficheros (incluido el contenido de paquetes). Ojo: no detectar no es garantía de limpio.")
elif not A.no_clam: F("INFO", "ClamAV no está disponible: sin escaneo antivirus local.", "sudo pacman -S clamav && sudo freshclam")
F("INFO", "VirusTotal no se consulta desde aquí (no se sube nada).", "Si quieres reputación, consulta los hashes de raw/manifiesto_sha256.csv (vt-cli o la web) desde un equipo con internet.")

# ---------------------------------------------------------------- 9. metadatos
section("9. Metadatos (exiftool) y revisión manual")
if T["exiftool"]:
    docs = [p for p, _ in allf if re.search(r"(?i)\.(msi|pdf|docx?|xlsx?|pptx?|chm|rtf)$", p)][:400]
    if docs:
        argf = os.path.join(RAW, "exif_args.txt"); open(argf, "w", encoding="utf-8").write("\n".join(docs))
        r = run([T["exiftool"], "-j", "-q", "-q", "-charset", "filename=utf8", "-@", argf], timeout=600)
        meta = []
        if r:
            open(os.path.join(RAW, "exiftool.json"), "wb").write(r.stdout)
            try: meta = json.loads(r.stdout.decode("utf-8", errors="ignore") or "[]")
            except Exception: meta = []
        aut = []
        for m in meta:
            for k in ("Author", "Creator", "LastModifiedBy"):
                v = str(m.get(k) or "").strip()
                if v and not re.match(r"(?i)^(Microsoft|Windows User|Usuario|Administrator|Admin)$", v) and v not in aut: aut.append(v)
        if aut: F("INFO", f"Autores/herramientas en metadatos de MSI y documentos: {short(aut, 6)}.", "Útil para atribuir la autoría del paquete; no es un riesgo.")
        mm = [f"{m.get('FileName')}: {m.get('Subject', '')} [{m.get('Author', '')}]" for m in meta if str(m.get("FileName", "")).lower().endswith(".msi")]
        if mm: F("INFO", f"MSI incluidos: {short(mm, 5)}")
else: F("INFO", "exiftool no está disponible: sin revisión de metadatos de MSI/documentos.", "sudo pacman -S perl-image-exiftool")
man = sorted([p for p in fno if p["Nombre"].lower().endswith(".exe")], key=lambda x: -x["Bytes"])[:10]
if man: F("INFO", f"Revisar a mano (pestudio en Windows, o sandbox) los ejecutables propios sin firma más relevantes: {short([p['Nombre'] for p in man], 10)}.")

# ---------------------------------------------------------------- informe
cob = f"{len(cerr_imp)} paquetes del fabricante sin abrir: el veredicto no cubre su contenido (ver Instaladores y paquetes)." if cerr_imp else None
def corta(f):
    t = re.split(r"(?<=\.)\s", f)[0]
    return (t[:107] + "...") if len(t) > 110 else t.rstrip(".:")
ordf = sorted(FINDINGS, key=lambda f: (NORD[f["Nivel"]], f["Categoria"]))
cnt = Counter(f["Nivel"] for f in FINDINGS); nM, nP, nI, nB = cnt["MALO"], cnt["PRECAUCION"], cnt["INFO"], cnt["BIEN"]
mCore = [f for f in FINDINGS if f["Nivel"] == "MALO" and f["Alcance"] != SOPORTE]
mExtra = [f for f in FINDINGS if f["Nivel"] == "MALO" and f["Alcance"] == SOPORTE]
mNR = [f for f in mCore if f["Alcance"] == DEPNR]
if mNR: cob = ((cob + " ") if cob else "") + f"{len(mNR)} puntos en rojo están en dependencias que ningún script menciona: confirmar con el proveedor o en el Footprint si se instalan."
ver = (f"NO APTO TAL CUAL (orientativo): {len(mCore)} puntos en rojo en lo que se instala. Pasaría a APTO CON CONDICIONES si se resuelven." if mCore else
       f"APTO CON CONDICIONES (orientativo): no desplegar las {len(mExtra)} herramientas de soporte marcadas en rojo y aplicar las {nP} precauciones." if mExtra else
       f"APTO CON CONDICIONES (orientativo): aplicar las {nP} precauciones." if nP else
       "APTO (orientativo): no se han encontrado problemas con las comprobaciones hechas.")
with open(os.path.join(OUT, "hallazgos.csv"), "w", newline="", encoding="utf-8-sig") as fh:
    w = csv.DictWriter(fh, fieldnames=["Nivel", "Alcance", "Categoria", "Frase", "Accion", "Evidencia"]); w.writeheader(); w.writerows(FINDINGS)
titulo = f"Análisis estático de {os.path.basename(TARGET)}"
acc = [f for f in ordf if f["Nivel"] in ("MALO", "PRECAUCION") and f["Accion"]]
cats = []
for f in FINDINGS:
    if f["Categoria"] not in cats: cats.append(f["Categoria"])
L = [f"SNITCH v{VERSION} (Linux) - {titulo}", f"Fecha: {HOY:%Y-%m-%d %H:%M}   Equipo: {os.uname().nodename} / {os.environ.get('USER', '')}   Modo: Static",
     f"Objetivo: {TARGET}", "=" * 78, f"RESUMEN: {nM} MALO | {nP} PRECAUCIÓN | {nI} INFO | {nB} BIEN", f"VEREDICTO: {ver}"]
if cob: L.append(f"COBERTURA: {cob}")
L += ["El veredicto final lo pone el analista; esto es una ayuda, no un sustituto.", ""]
if acc:
    L.append("QUÉ HACER (por prioridad):")
    for i, a in enumerate(acc, 1): L += [f"  {i:2}. [{NTXT[a['Nivel']]}]" + (f" [{TAG[a['Alcance']]}]" if a["Alcance"] in TAG else "") + f" {a['Accion']}", f"          (motivo: {corta(a['Frase'])})"]
    L.append("")
SEVORD = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
SEVES = {"CRITICAL": "críticas", "HIGH": "altas", "MEDIUM": "medias", "LOW": "bajas"}
# Condiciones para que una CVE sea explotable (si no se dan, baja la severidad en contexto)
CVE_COND = {"CVE-2019-17571": "solo si se usa el SocketServer de log4j", "CVE-2022-23305": "solo con JDBCAppender configurado",
            "CVE-2022-23302": "solo con JMSSink configurado", "CVE-2022-23307": "solo si se usa Chainsaw", "CVE-2021-4104": "solo con JMSAppender configurado"}
def cve_ctx(x):
    sev = x["Severidad"]; a = x.get("Abs") or ""
    k = kind(a) if a else CORE; lg = "/" + chain(a)[0] + "/" if a else ""
    if k == SOPORTE: return "LOW", "herramienta de soporte: no se despliega"
    if OPT.search(lg): return "LOW", "componente opcional de SQL Server: normalmente no se instala"
    if x["CVE"] in CVE_COND:
        s2 = sev if SEVORD.get(sev, 4) >= SEVORD["MEDIUM"] else "MEDIUM"
        return s2, CVE_COND[x["CVE"]] + "; el kit no trae esa configuración"
    if k == DEPNR: return sev, "dependencia que ningún script menciona: confirmar si se instala"
    if k == DEP: return sev, "dependencia que despliega el instalador"
    return sev, "se instala con el software"
grp = {}
for x in CVES:
    key = x["CVE"] if not x["CVE"].startswith("BYOVD") else x["CVE"] + "|" + x["Componente"]
    sc, txt = cve_ctx(x); x["SevCtx"], x["Ctx"] = sc, txt
    grp.setdefault(key, []).append(x)
CVEU = []
for key, g in grp.items():
    top = min(g, key=lambda y: (SEVORD.get(y["SevCtx"], 4), SEVORD.get(y["Severidad"], 4)))
    rutas = sorted({y["Donde"] for y in g if y["Donde"]})
    CVEU.append(dict(CVE=g[0]["CVE"], Severidad=min((y["Severidad"] for y in g), key=lambda v: SEVORD.get(v, 4)),
                     SeveridadContexto=top["SevCtx"], Contexto=top["Ctx"],
                     Componente=" | ".join(sorted({y["Componente"] for y in g})), Version=" | ".join(sorted({y["Version"] for y in g if y["Version"]})),
                     CorregidoEn=" | ".join(sorted({y["CorregidoEn"] for y in g if y["CorregidoEn"]})), NumRutas=len(rutas), Donde=" | ".join(rutas),
                     Fuente=" | ".join(sorted({y["Fuente"] for y in g})), URL=g[0]["URL"], Nota=next((y["Nota"] for y in g if y["Nota"]), "")))
CVEU.sort(key=lambda x: (SEVORD.get(x["SeveridadContexto"], 4), SEVORD.get(x["Severidad"], 4), x["Componente"], x["CVE"]))
cvecnt = Counter(x["Severidad"] for x in CVEU); ctxcnt = Counter(x["SeveridadContexto"] for x in CVEU)
with open(os.path.join(OUT, "cves.csv"), "w", newline="", encoding="utf-8-sig") as fh:
    w = csv.DictWriter(fh, fieldnames=["CVE", "Severidad", "SeveridadContexto", "Contexto", "Componente", "Version", "CorregidoEn", "NumRutas", "Donde", "Fuente", "URL", "Nota"])
    w.writeheader(); w.writerows(CVEU)
def cnt_txt(cc): return ", ".join(f"{cc[k]} {v}" for k, v in SEVES.items())
if CVEU:
    L.append(f"CVEs CONOCIDAS: {len(CVEU)} distintas. Severidad nominal: {cnt_txt(cvecnt)}. En contexto: {cnt_txt(ctxcnt)}. Detalle en cves.csv")
    comp = {}
    for x in CVEU: comp.setdefault(x["Componente"], []).append(x)
    for cn, g in comp.items():
        cc = Counter(y["SeveridadContexto"] for y in g)
        L.append(f"  - {cn} ({g[0]['Version'] or '-'}): {len(g)} CVEs, en contexto {cc['CRITICAL']} C / {cc['HIGH']} A / {cc['MEDIUM']} M / {cc['LOW']} B. {g[0]['Contexto']}. Corregido en: {g[0]['CorregidoEn'] or '-'}")
        L.append(f"      {short([y['CVE'] for y in g], 8)}")
    L.append("")
for cat in cats:
    L += ["-" * 78, "  " + cat, "-" * 78]
    for f in sorted([x for x in FINDINGS if x["Categoria"] == cat], key=lambda x: NORD[x["Nivel"]]):
        L.append(f"[{NTXT[f['Nivel']]}]" + (f" [{TAG[f['Alcance']]}]" if f["Alcance"] in TAG else "") + f" {f['Frase']}")
        if f["Accion"]: L.append(f"      -> {f['Accion']}")
        if f["Evidencia"]: L.append(f"      · {f['Evidencia']}")
    L.append("")
open(os.path.join(OUT, "00_INFORME.txt"), "w", encoding="utf-8-sig").write("\n".join(L))
E = html.escape
def resp(f): return "Proveedor" if re.search(r"(?i)\b(pedir|exigir|preguntar)\b[^.;]*proveedor|proveedor[^.;]*\b(actualizar|corregir|sustituir)", f["Accion"]) else "Nosotros"
corr = [f for f in ordf if f["Nivel"] in ("MALO", "PRECAUCION")]
SEVCOL = {"CRITICAL": "#7f0000", "HIGH": "#c62828", "MEDIUM": "#ef6c00", "LOW": "#757575", "UNKNOWN": "#9e9e9e"}
H = [f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>SNITCH - {E(titulo)}</title><style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#f6f6f8;color:#222}}h1{{margin:0}}h2{{margin:4px 0 10px}}.sub{{color:#666;margin-bottom:16px}}
.card{{background:#fff;border-radius:8px;padding:14px 18px;margin:12px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
.b{{display:inline-block;min-width:88px;text-align:center;border-radius:4px;padding:2px 6px;font-weight:600;font-size:12px;color:#fff}}
.MALO{{background:#c62828}}.PRECAUCION{{background:#e6a100}}.INFO{{background:#1e88e5}}.BIEN{{background:#2e7d32}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th{{background:#37474f;color:#fff;text-align:left;padding:6px}}td{{border-bottom:1px solid #eee;padding:6px;vertical-align:top}}
.e{{color:#888;font-size:11px;word-break:break-all}}.ver{{font-size:18px;font-weight:600}}a{{color:#1565c0;text-decoration:none}}.sv{{color:#fff;border-radius:4px;padding:1px 6px;font-size:11px;font-weight:600}}
</style></head><body><h1>SNITCH &middot; el chivato</h1>
<div class="sub">{E(titulo)} &middot; {HOY:%Y-%m-%d %H:%M} &middot; {E(os.uname().nodename)}</div>
<div class="card"><p class="ver">{E(ver)}</p>
<p><span class="b MALO">MALO {len(mCore)}</span>{(' <span class="e">(+' + str(len(mExtra)) + ' en herramientas de soporte)</span>') if mExtra else ''} <span class="b PRECAUCION">PRECAUCIÓN {nP}</span> &nbsp; CVEs distintas: <b>{len(CVEU)}</b>. En contexto: {cnt_txt(ctxcnt)} <span class="e">(nominal: {cnt_txt(cvecnt)})</span></p>
{('<p><b>Cobertura:</b> ' + E(cob) + '</p>') if cob else ''}<p style="color:#888">El veredicto final lo pone el analista. Detalle completo (contexto y controles correctos) en 00_INFORME.txt y hallazgos.csv.</p></div>"""]
for quien, titulo_t in (("Proveedor", "Lo tiene que corregir el proveedor"), ("Nosotros", "Lo corregimos nosotros (instalación y configuración)")):
    rows = [f for f in corr if resp(f) == quien]
    if not rows: continue
    H.append(f'<div class="card"><h2>{titulo_t} ({len(rows)})</h2><table><tr><th style="width:96px">Nivel</th><th>Problema</th><th style="width:34%">Acción</th></tr>')
    for f in rows:
        H.append(f'<tr><td><span class="b {f["Nivel"]}">{NTXT[f["Nivel"]]}</span>' + (f'<div class="e" style="margin-top:4px">{TAG[f["Alcance"]]}</div>' if f["Alcance"] in TAG else '') + f'</td><td>{E(f["Frase"])}' + (f'<div class="e">{E(f["Evidencia"][:400])}</div>' if f["Evidencia"] else "") + f'</td><td>{E(f["Accion"])}</td></tr>')
    H.append("</table></div>")
if CVEU:
    H.append(f'<div class="card"><h2>CVEs conocidas ({len(CVEU)} distintas)</h2><p class="e">"En contexto" baja la severidad cuando la CVE está en algo que no se despliega o necesita una configuración que el kit no trae. La nominal es la de la base de datos.</p><table><tr><th>CVE</th><th>En contexto</th><th>Nominal</th><th>Componente</th><th>Instalada</th><th>Corregida en</th><th>Dónde</th><th>Fuente</th></tr>')
    for x in CVEU:
        cid = f'<a href="{E(x["URL"])}">{E(x["CVE"])}</a>' if x["URL"] else E(x["CVE"])
        donde = E(x["Donde"][:500]) + (f' <b>({x["NumRutas"]} rutas)</b>' if x["NumRutas"] > 1 else "")
        H.append(f'<tr><td>{cid}' + (f'<div class="e">{E(x["Nota"])}</div>' if x["Nota"] else "") +
                 f'</td><td><span class="sv" style="background:{SEVCOL.get(x["SeveridadContexto"], "#9e9e9e")}">{E(x["SeveridadContexto"])}</span><div class="e">{E(x["Contexto"])}</div></td>'
                 f'<td><span class="sv" style="background:{SEVCOL.get(x["Severidad"], "#9e9e9e")};opacity:.6">{E(x["Severidad"])}</span></td>'
                 f'<td>{E(x["Componente"])}</td><td>{E(x["Version"])}</td><td>{E(x["CorregidoEn"])}</td><td class="e">{donde}</td><td>{E(x["Fuente"])}</td></tr>')
    H.append("</table></div>")
else:
    H.append('<div class="card"><h2>CVEs conocidas</h2><p>No se han encontrado CVEs en los componentes que SNITCH sabe cruzar (librerías con manifiesto vía Trivy, drivers vulnerables, log4j). Los binarios nativos sin manifiesto no se cruzan con CVEs.</p></div>')
H.append('<p class="e">Las CVEs salen de Trivy (librerías con manifiesto: .NET deps.json, Java, npm, Python), loldrivers y reglas propias. Los binarios nativos del fabricante sin manifiesto no se cruzan con bases de CVEs.</p></body></html>')
open(os.path.join(OUT, "INFORME.html"), "w", encoding="utf-8").write("".join(H))
open(os.path.join(RAW, "errores.log"), "w", encoding="utf-8").write("\n".join(ERRORS))
print(); print(c("90", "═" * 78))
print("  RESUMEN: " + c(NCOL["MALO"], f"{nM} MALO  ") + c(NCOL["PRECAUCION"], f"{nP} PRECAUCIÓN  ") + c(NCOL["INFO"], f"{nI} INFO  ") + c(NCOL["BIEN"], f"{nB} BIEN"))
print("  " + c(NCOL["MALO"] if nM else NCOL["PRECAUCION"] if nP else NCOL["BIEN"], f"VEREDICTO: {ver}"))
if cob: print(c("33", f"  COBERTURA: {cob}"))
print(c("90", f"  Informe: {os.path.join(OUT, '00_INFORME.txt')}  |  {os.path.join(OUT, 'INFORME.html')}"))
print(c("90", "  Siguiente: en la VM Windows -> snitch.ps1 -Mode Baseline, instalar, snitch.ps1 -Mode Footprint -SqlCreds ..."))
PYEOF
"$PY" -I "$SNITCH_PY" "$@"
exit $?
