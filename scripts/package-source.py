"""Create the source archive from the project's public source allowlist."""
import pathlib
import sys
import zipfile

root = pathlib.Path(__file__).resolve().parent.parent
output = pathlib.Path(sys.argv[1])
output.parent.mkdir(parents=True, exist_ok=True)
files = []
for folder in ('src', 'tests', 'scripts', 'cores', 'macos', '.github'):
    for file in (root / folder).rglob('*'):
        if not file.is_file() or any(part in ('bin', 'obj', '__pycache__') for part in file.relative_to(root).parts):
            continue
        if file.suffix.lower() not in ('.exe', '.dll', '.dylib', '.pdb', '.pyc'):
            files.append(file)
for name in ('.gitignore', 'Directory.Build.props', 'LICENSE', 'THIRD-PARTY-NOTICES.md', 'README.md', 'RELEASE-NOTES.md'):
    files.append(root / name)
with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
    for file in sorted(files):
        archive.write(file, file.relative_to(root).as_posix())
print(f'Source archive: {output} ({len(files)} files)')
