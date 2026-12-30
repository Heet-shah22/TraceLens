"""Write a clean, deterministic multi-file training set without overwriting files."""
from pathlib import Path
from server.demo import samples
if __name__ == '__main__':
    out = Path('synthetic-demo')
    out.mkdir(exist_ok=False)
    for name, data in samples():
        (out/name).write_bytes(data)
    print(f'Five synthetic files in {out.resolve()}. Select 2026 and UTC offset 0.')
