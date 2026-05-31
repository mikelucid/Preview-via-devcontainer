#!/bin/bash
set -e

INPUT_FILE="$1"
WORKDIR="/workspaces/$(basename $PWD)/rebuilt_project"

if [ ! -f "$INPUT_FILE" ]; then
    echo "Error: $INPUT_FILE not found in workspace root."
    exit 1
fi

# Install required tools
if [[ "$INPUT_FILE" == *.pdf ]] && ! command -v pdftotext &>/dev/null; then
    echo "Installing poppler-utils..."
    sudo apt-get update -qq && sudo apt-get install -y -qq poppler-utils
fi

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"

echo "==> Extracting file structure from $INPUT_FILE ..."

case "$INPUT_FILE" in
    *.pdf)
        TEXTFILE="$WORKDIR/raw_text.txt"
        pdftotext -layout "$INPUT_FILE" "$TEXTFILE"
        python3 -c "
import sys, os, re
workdir = sys.argv[1]
textfile = sys.argv[2]
with open(textfile) as f: content = f.read()
pattern = r'##\s*File:\s*([^\n]+)\n(.*?)(?=\n##\s*File:|\Z)'
matches = re.findall(pattern, content, re.DOTALL)
if not matches:
    print('No file blocks found.')
    sys.exit(1)
for fp, code in matches:
    full = os.path.join(workdir, fp.strip())
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w') as f: f.write(code.strip()+'\n')
    print(f'  Created: {fp.strip()}')
" "$WORKDIR" "$TEXTFILE"
        ;;
    *.txt)
        python3 -c "
import sys, os, re
workdir = sys.argv[1]
textfile = sys.argv[2]
with open(textfile) as f: content = f.read()
pattern = r'##\s*File:\s*([^\n]+)\n(.*?)(?=\n##\s*File:|\Z)'
matches = re.findall(pattern, content, re.DOTALL)
if not matches:
    print('No file blocks found.')
    sys.exit(1)
for fp, code in matches:
    full = os.path.join(workdir, fp.strip())
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w') as f: f.write(code.strip()+'\n')
    print(f'  Created: {fp.strip()}')
" "$WORKDIR" "$INPUT_FILE"
        ;;
    *.json)
        python3 -c "
import sys, os, json
workdir = sys.argv[1]
jsonfile = sys.argv[2]
with open(jsonfile) as f: data = json.load(f)
if isinstance(data, dict) and 'files' in data:
    items = data['files']
elif isinstance(data, list):
    items = data
else:
    print('Unsupported JSON structure.')
    sys.exit(1)
for item in items:
    fp = item.get('path', item.get('file', ''))
    code = item.get('content', item.get('code', ''))
    if not fp or not code:
        continue
    full = os.path.join(workdir, fp.strip())
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w') as f: f.write(code.strip()+'\n')
    print(f'  Created: {fp.strip()}')
" "$WORKDIR" "$INPUT_FILE"
        ;;
    *)
        echo "Unsupported file type. Use .pdf, .txt or .json"
        exit 1
        ;;
esac

cd "$WORKDIR"

echo ""
echo "============================================="
echo "   SECURITY & ERROR ADVISORY"
echo "============================================="
python3 << 'PYEOF' "$WORKDIR"
import os, re, sys

workdir = sys.argv[1]
warnings = []

# 1. Hard-coded secrets
secret_patterns = {
    "Generic API key": r'(?i)(api[_-]?key|apikey|secret|password|token)\s*[:=]\s*[\'"][^\'"]+[\'"]',
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',
    "Private key header": r'-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----',
}
for root, _, files in os.walk(workdir):
    for fname in files:
        if fname.endswith(('.py','.js','.ts','.json','.yml','.yaml','.env','.sh','.tf')):
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, 'r', errors='ignore') as f:
                    content = f.read()
                for desc, pat in secret_patterns.items():
                    if re.search(pat, content):
                        warnings.append(f"  ⚠️  Possible {desc} found in {os.path.relpath(fpath, workdir)}")
            except:
                pass

# 2. Insecure configurations
for root, _, files in os.walk(workdir):
    if 'Dockerfile' in files:
        fpath = os.path.join(root, 'Dockerfile')
        with open(fpath) as f:
            docker = f.read()
        if 'EXPOSE' in docker and '0.0.0.0' in docker:
            warnings.append("  ⚠️  Dockerfile exposes on 0.0.0.0 – restrict to 127.0.0.1 if possible")
    if '.env' in files and '.gitignore' not in files:
        warnings.append("  ⚠️  .env file present but no .gitignore – secrets may be committed")

# 3. Dependency vulnerabilities (quick scan after install)
if os.path.exists('package.json'):
    warnings.append("  ℹ️  Run 'npm audit' for vulnerability details (will be attempted later).")
if os.path.exists('requirements.txt'):
    warnings.append("  ℹ️  Run 'pip-audit' to check Python dependencies (install with: pip install pip-audit).")

if warnings:
    print("\n".join(warnings))
else:
    print("  ✅ No obvious security issues found.")
PYEOF

echo ""
echo "==> Installing project dependencies..."
if [ -f "package.json" ]; then
    npm install --no-audit 2>/dev/null || true
    echo "Running npm audit..."
    npm audit || true
    echo "  ✅ Node dependencies installed. Start with: npm start"
elif [ -f "requirements.txt" ]; then
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    echo "  ✅ Python environment ready. Activate with: source venv/bin/activate"
elif [ -f "pyproject.toml" ]; then
    pip install -e .
elif [ -f "Cargo.toml" ]; then
    cargo build --quiet
    echo "  ✅ Rust project built. Run with: cargo run"
elif [ -f "go.mod" ]; then
    go build ./...
    echo "  ✅ Go project built. Run with: go run ."
else
    echo "  ℹ️  No standard dependency file found. Install dependencies manually if needed."
fi

echo ""
echo "============================================="
echo "   MISSING CODE DETECTION (for Copilot)"
echo "============================================="
python3 << 'PYEOF' "$WORKDIR"
import os, re, sys

workdir = sys.argv[1]
missing_imports = []
no_entry = True
entry_candidates = ['index.js','app.py','main.py','server.js','main.go','src/main.rs','lib.rs']

# Collect all file paths
all_files = set()
for root, _, files in os.walk(workdir):
    for f in files:
        all_files.add(os.path.relpath(os.path.join(root, f), workdir))

# Check for missing imports in Python and JavaScript
for root, _, files in os.walk(workdir):
    for fname in files:
        fpath = os.path.join(root, fname)
        rel = os.path.relpath(fpath, workdir)
        if fname.endswith('.py'):
            with open(fpath) as f:
                for line in f:
                    m = re.match(r'^\s*(?:from|import)\s+([\w\.]+)', line)
                    if m:
                        mod = m.group(1).replace('.', '/') + '.py'
                        if mod not in all_files and not any(mod.startswith(p) for p in ['os','sys','json']):
                            missing_imports.append(f"  ❌ {rel} imports missing module {m.group(1)}")
        elif fname.endswith(('.js','.ts','.jsx','.tsx')):
            with open(fpath) as f:
                for line in f:
                    m = re.match(r'^\s*(?:import|require)\s*.*?[\'"](.+?)[\'"]', line)
                    if m:
                        imp = m.group(1)
                        if imp.startswith('./') or imp.startswith('../'):
                            # resolve relative path
                            base = os.path.dirname(rel)
                            target = os.path.normpath(os.path.join(base, imp))
                            if not target.endswith(('.js','.ts','.jsx','.tsx','.json')):
                                target += '.js'  # guess extension
                            if target not in all_files:
                                missing_imports.append(f"  ❌ {rel} imports missing file {target}")

# Check for missing entry point
for cand in entry_candidates:
    if cand in all_files:
        no_entry = False
        break
if no_entry:
    print("  ❌ No obvious entry point detected (e.g., index.js, app.py).")
    print("     👉 Ask Copilot: 'Create a simple entry point that ties the project together'")

if missing_imports:
    for m in missing_imports:
        print(m)
    print("\n  👉 Use GitHub Copilot to generate these missing files or modules.")
else:
    print("  ✅ All imports look satisfied, or no imports found.")

# Write Copilot task file
copilot_tasks = []
if no_entry:
    copilot_tasks.append("- Generate an entry point file (e.g., index.js, app.py) that initializes the application.")
for m in missing_imports:
    copilot_tasks.append(f"- Create the missing file/module referenced in: {m.strip()}")
if copilot_tasks:
    with open(os.path.join(workdir, 'COPILOT_TASKS.md'), 'w') as f:
        f.write("# Copilot Tasks – Complete this project\n\n")
        f.write("Ask GitHub Copilot (Chat or inline) to:\n\n")
        f.write("\n".join(copilot_tasks))
        f.write("\n\nJust open the Chat panel and type: `@workspace` followed by your request.\n")
    print("\n  📄 A COPILOT_TASKS.md file has been created with instructions for Copilot.")
PYEOF

echo ""
echo "============================================="
echo "   ✅ Setup complete. Rebuilt project in:"
echo "   $WORKDIR"
echo "   Open any file and start using Copilot to finish missing pieces."
echo "============================================="
