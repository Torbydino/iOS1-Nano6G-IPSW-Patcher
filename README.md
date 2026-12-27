# iOS1-Nano6G-IPSW-Patcher

Tool CLI in Python 3 per macOS (compagno di **iOS1-Nano6G-Loader**).
Estrae un archivio `.ipsw` di iPhone OS 1.0, decifra opzionalmente il `rootfs` `.dmg`
in Python puro con `pycryptodome` (`--key`), decomprime il `kernelcache`,
monta il `rootfs` in lettura/scrittura con `hdiutil`, aggiorna `SpringBoard.app`
e rimuove le app non necessarie per l'iPod nano 6G (240×240, 64 MB RAM).

## Requisiti
- macOS con `hdiutil` nativo
- Python 3.9+
- Dipendenze in `requirements.txt` (`pycryptodome`)

## Uso

```bash
python3 -m pip install -r requirements.txt
python3 patcher.py input/iPhone1,1_1.0_1A543a_Restore.ipsw --key <72_caratteri_hex>