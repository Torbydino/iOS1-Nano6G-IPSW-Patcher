#!/usr/bin/env python3
"""
iOS1-Nano6G-IPSW-Patcher
Estrae un .ipsw di iPhone OS 1.0, decifra in Python puro (pycryptodome) il rootfs .dmg
se viene fornita --key (36 byte hex: 16 byte AES-128 + 20 byte HMAC-SHA1),
converte in UDRW (rootfs_rw.dmg), monta in read/write con hdiutil,
modifica SpringBoard.app, rimuove le app superflue e salva l'output.
"""

import argparse
import hashlib
import hmac
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

from Crypto.Cipher import AES

APPS_TO_REMOVE = [
    "MobilePhone.app",
    "MobileSMS.app",
    "MobileSafari.app",
    "Camera.app",
]

COMP_MAGIC = b"comp"
ENCR_V2_MAGIC = b"encrcdsa"


def run_cmd(args: List[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, text=True, capture_output=True, check=check)


def extract_ipsw(ipsw_path: Path, work_dir: Path) -> None:
    if not zipfile.is_zipfile(ipsw_path):
        raise ValueError(f"Archivio non valido o non ZIP: {ipsw_path}")

    print(f"[1/5] Estrazione {ipsw_path.name} -> {work_dir}")
    root_resolved = work_dir.resolve()
    with zipfile.ZipFile(ipsw_path, "r") as zf:
        for info in zf.infolist():
            target = (work_dir / info.filename).resolve()
            if not str(target).startswith(str(root_resolved)):
                raise RuntimeError(f"Percorso Zip Slip bloccato: {info.filename}")
        zf.extractall(work_dir)


def find_kernelcache(work_dir: Path) -> Path:
    matches = [
        p for p in work_dir.rglob("*")
        if p.is_file() and "kernelcache" in p.name.lower()
    ]
    if not matches:
        raise FileNotFoundError("Nessun kernelcache trovato nell'.ipsw estratto.")
    matches.sort(key=lambda p: p.stat().st_size, reverse=True)
    return matches[0]


def find_largest_dmg(work_dir: Path) -> Path:
    dmgs = [p for p in work_dir.rglob("*.dmg") if p.is_file()]
    if not dmgs:
        raise FileNotFoundError("Nessun file .dmg trovato nell'.ipsw estratto.")
    dmgs.sort(key=lambda p: p.stat().st_size, reverse=True)
    return dmgs[0]


def parse_key_36_bytes(hex_key: str) -> Tuple[bytes, bytes]:
    """Divide una chiave hex da 36 byte (72 hex) in AES-128 (16B) e HMAC-SHA1 (20B)."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", hex_key)
    if len(cleaned) != 72:
        raise ValueError(
            "La chiave --key deve essere esattamente di 36 byte (72 caratteri esadecimali): "
            "16 byte AES-128 + 20 byte HMAC-SHA1."
        )
    raw = bytes.fromhex(cleaned)
    return raw[:16], raw[16:]


def compute_block_iv(hmac_key: bytes, chunk_no: int) -> bytes:
    """Calcola l'IV a 16 byte per il blocco usando HMAC-SHA1 sull'indice del blocco."""
    block_bytes = struct.pack(">I", chunk_no)
    digest = hmac.new(hmac_key, block_bytes, hashlib.sha1).digest()
    return digest[:16]


def decrypt_dmg_pure_python(enc_dmg: Path, dec_dmg: Path, hex_key: str) -> None:
    """Decifra un .dmg cifrato Apple encrcdsa v2 in Python puro usando pycryptodome."""
    aes_key, hmac_key = parse_key_36_bytes(hex_key)
    file_size = enc_dmg.stat().st_size

    with enc_dmg.open("rb") as fin:
        header = fin.read(0x48)
        if len(header) < 0x48:
            raise ValueError("File .dmg troppo corto per contenere l'intestazione encrcdsa v2.")

        magic = header[0x00:0x08]
        if magic != ENCR_V2_MAGIC:
            raise ValueError(
                f"Header .dmg non riconosciuto ({magic!r}): atteso b'encrcdsa'."
            )

        version = struct.unpack(">I", header[0x08:0x0C])[0]
        block_size = struct.unpack(">I", header[0x34:0x38])[0]
        data_size = struct.unpack(">Q", header[0x38:0x40])[0]
        data_offset = struct.unpack(">Q", header[0x40:0x48])[0]

        if block_size <= 0 or block_size > 1024 * 1024:
            raise ValueError(f"block_size non valido nell'header encrcdsa: {block_size}")
        if data_offset >= file_size:
            raise ValueError(
                f"data_offset (0x{data_offset:X}) oltre la dimensione del file ({file_size})."
            )

        max_available = file_size - data_offset
        if data_size == 0 or data_size > max_available:
            print(
                f"  [!] data_size ({data_size}) fuori range, uso residuo file ({max_available} byte)."
            )
            data_size = max_available

        print(
            f"  [i] Header encrcdsa v{version}: block_size={block_size}, "
            f"data_size={data_size}, data_offset=0x{data_offset:X} ({data_offset})"
        )

        fin.seek(data_offset)
        dec_dmg.parent.mkdir(parents=True, exist_ok=True)

        remaining = data_size
        chunk_no = 0

        with dec_dmg.open("wb") as fout:
            while remaining > 0:
                to_read = min(block_size, remaining)
                chunk = fin.read(to_read)
                if not chunk:
                    break

                iv = compute_block_iv(hmac_key, chunk_no)
                cipher = AES.new(aes_key, AES.MODE_CBC, iv)

                if len(chunk) % AES.block_size == 0:
                    plain = cipher.decrypt(chunk)
                else:
                    padded_len = ((len(chunk) + AES.block_size - 1) // AES.block_size) * AES.block_size
                    plain = cipher.decrypt(chunk.ljust(padded_len, b"\x00"))[:len(chunk)]

                fout.write(plain)
                remaining -= len(chunk)
                chunk_no += 1

    print(f"  [+] Decifrati {chunk_no} blocchi -> {dec_dmg}")


def convert_to_udrw(src_dmg: Path, dst_dmg: Path) -> Path:
    """Converte un .dmg in formato scrivibile UDRW usando hdiutil convert."""
    if dst_dmg.exists():
        dst_dmg.unlink()

    # hdiutil convert aggiunge automaticamente .dmg se non specificato in -o
    out_prefix = dst_dmg.with_suffix("")
    proc = run_cmd(
        [
            "hdiutil",
            "convert",
            str(src_dmg),
            "-format",
            "UDRW",
            "-o",
            str(out_prefix),
        ],
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(f"hdiutil convert UDRW fallito: {detail}")

    if not dst_dmg.exists():
        raise FileNotFoundError(f"Conversione completata ma file non trovato: {dst_dmg}")

    print(f"  [+] Convertito in UDRW -> {dst_dmg}")
    return dst_dmg


def decompress_lzss_apple(src: bytes, expected_size: Optional[int] = None) -> bytes:
    out = bytearray()
    ring = bytearray(4096)
    r = 4078
    i = 0
    n = len(src)
    flags = 0

    while i < n:
        if (i & 7) == 0:
            flags = src[i]
            i += 1
            if i >= n:
                break
        else:
            flags >>= 1

        if (flags & 1) == 0:
            if i + 1 >= n:
                break
            b1, b2 = src[i], src[i + 1]
            i += 2
            pos = b1 | ((b2 & 0xF0) << 4)
            length = (b2 & 0x0F) + 3
            for k in range(length):
                c = ring[(pos + k) & 0xFFF]
                out.append(c)
                ring[r] = c
                r = (r + 1) & 0xFFF
                if expected_size and len(out) >= expected_size:
                    return bytes(out)
        else:
            if i >= n:
                break
            c = src[i]
            i += 1
            out.append(c)
            ring[r] = c
            r = (r + 1) & 0xFFF
            if expected_size and len(out) >= expected_size:
                return bytes(out)

    return bytes(out)


def unpack_kernelcache(kernel_src: Path, kernel_dst: Path, work_dir: Path) -> None:
    xpwntool = shutil.which("xpwntool")
    if xpwntool:
        tmp_dec = work_dir / "kernelcache.dec"
        proc = run_cmd([xpwntool, str(kernel_src), str(tmp_dec)], check=False)
        if proc.returncode == 0 and tmp_dec.exists() and tmp_dec.stat().st_size > 0:
            shutil.copy2(tmp_dec, kernel_dst)
            print(f"  [+] Kernelcache decompresso con xpwntool -> {kernel_dst.name}")
            return

    data = kernel_src.read_bytes()
    comp_offset = data.find(COMP_MAGIC)
    if comp_offset != -1 and comp_offset + 16 <= len(data):
        uncomp_size = struct.unpack(">I", data[comp_offset + 8:comp_offset + 12])[0]
        payload = data[comp_offset + 12:]
        if 0 < uncomp_size < 128 * 1024 * 1024:
            decompressed = decompress_lzss_apple(payload, expected_size=uncomp_size)
            if len(decompressed) >= 1024:
                kernel_dst.write_bytes(decompressed)
                print(f"  [+] Kernelcache comp/LZSS decompresso -> {kernel_dst.name}")
                return

    shutil.copy2(kernel_src, kernel_dst)
    print(f"  [!] Formato comp/LZSS non riconosciuto: copiato originale -> {kernel_dst.name}")


def try_attach_readwrite(dmg_path: Path, mount_point: Path) -> Tuple[bool, str]:
    mount_point.mkdir(parents=True, exist_ok=True)
    proc = run_cmd(
        [
            "hdiutil",
            "attach",
            "-readwrite",
            "-noverify",
            "-nobrowse",
            "-mountpoint",
            str(mount_point),
            str(dmg_path),
        ],
        check=False,
    )
    detail = proc.stderr.strip() or proc.stdout.strip()
    return proc.returncode == 0, detail


def detach_dmg(mount_point: Path) -> None:
    proc = run_cmd(["hdiutil", "detach", str(mount_point)], check=False)
    if proc.returncode != 0:
        run_cmd(["hdiutil", "detach", "-force", str(mount_point)], check=False)


def patch_plist_file(plist_path: Path, mount_point: Path, updates: dict) -> None:
    try:
        with plist_path.open("rb") as f:
            data = plistlib.load(f)
        if not isinstance(data, dict):
            print(f"  [!] {plist_path.relative_to(mount_point)} non è un dizionario plist.")
            return
        data.update(updates)
        with plist_path.open("wb") as f:
            plistlib.dump(data, f)
        print(f"  [+] Aggiornato {plist_path.relative_to(mount_point)}")
    except Exception as exc:
        print(f"  [!] Errore modificando {plist_path.relative_to(mount_point)}: {exc}")


def patch_springboard(mount_point: Path) -> None:
    sb_dir = mount_point / "System" / "Library" / "CoreServices" / "SpringBoard.app"
    if not sb_dir.exists():
        found = list(mount_point.rglob("SpringBoard.app"))
        if not found:
            print("  [!] SpringBoard.app non trovato; salto patch.")
            return
        sb_dir = found[0]

    info_plist = sb_dir / "Info.plist"
    if info_plist.exists():
        patch_plist_file(
            info_plist,
            mount_point,
            {"Nano6GTargetResolution": "240x240", "Nano6GIconGrid": "3x3"},
        )

    n45_plist = sb_dir / "N45AP.plist"
    if n45_plist.exists():
        patch_plist_file(
            n45_plist,
            mount_point,
            {"screen-width": 240, "screen-height": 240, "Nano6GIconGrid": "3x3"},
        )

    for app_name in APPS_TO_REMOVE:
        for app_path in mount_point.rglob(app_name):
            if app_path.is_dir():
                shutil.rmtree(app_path, ignore_errors=True)
                print(f"  [-] Rimosso {app_path.relative_to(mount_point)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Patcha un .ipsw per iOS1-Nano6G-Loader.")
    parser.add_argument("ipsw_path", type=Path, help="Percorso del file .ipsw originale")
    parser.add_argument(
        "--key",
        type=str,
        default=None,
        help="Chiave esadecimale da 36 byte (16B AES-128 + 20B HMAC-SHA1)",
    )
    parser.add_argument("--keep-work", action="store_true", help="Non svuota work/ prima")
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent
    work_dir = project_root / "work"
    output_dir = project_root / "output"
    output_dir.mkdir(parents=True, exist_ok=True)

    ipsw_path = args.ipsw_path.expanduser().resolve()
    if not ipsw_path.exists():
        print(f"File non trovato: {ipsw_path}", file=sys.stderr)
        return 1

    if args.key:
        try:
            parse_key_36_bytes(args.key)
        except ValueError as exc:
            print(f"Errore --key: {exc}", file=sys.stderr)
            return 1

    if not args.keep_work and work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        extract_ipsw(ipsw_path, work_dir)

        print("[2/5] Ricerca kernelcache e rootfs .dmg...")
        kernel_path = find_kernelcache(work_dir)
        rootfs_dmg = find_largest_dmg(work_dir)
        print(f"  [+] kernelcache: {kernel_path.name}")
        print(f"  [+] rootfs     : {rootfs_dmg.name}")

        decrypted_dmg = work_dir / "rootfs_decrypted.dmg"
        rw_dmg = work_dir / "rootfs_rw.dmg"
        patched_dmg = output_dir / "rootfs_patched.dmg"

        print("[3/5] Decifratura, conversione UDRW e mount read/write con hdiutil...")
        with tempfile.TemporaryDirectory(prefix="nano6g_") as tmp:
            mnt = Path(tmp)
            active_dmg = rootfs_dmg

            if args.key:
                decrypt_dmg_pure_python(rootfs_dmg, decrypted_dmg, args.key)
                active_dmg = convert_to_udrw(decrypted_dmg, rw_dmg)
            else:
                ok_direct, _ = try_attach_readwrite(rootfs_dmg, mnt)
                if ok_direct:
                    detach_dmg(mnt)
                else:
                    active_dmg = convert_to_udrw(rootfs_dmg, rw_dmg)

            ok, detail = try_attach_readwrite(active_dmg, mnt)
            if not ok:
                raise RuntimeError(
                    "Impossibile montare il .dmg UDRW in lettura/scrittura.\n"
                    f"Dettagli hdiutil: {detail}"
                )

            try:
                print("[4/5] Patch SpringBoard.app e rimozione app...")
                patch_springboard(mnt)
            finally:
                print("[5/5] Unmount e salvataggio output/rootfs_patched.dmg...")
                detach_dmg(mnt)

            shutil.copy2(active_dmg, patched_dmg)

        print("[+] Preparazione kernelcache_patched.bin...")
        unpack_kernelcache(kernel_path, output_dir / "kernelcache_patched.bin", work_dir)
        print(f"Fatto! Output in {output_dir}")
        return 0
    except Exception as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())