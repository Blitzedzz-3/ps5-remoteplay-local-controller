# rplc — Remote Play local controller payload (PS5)

Keeps a controller connected directly to the PS5 working while an official Remote Play session is running.

**Status: working on PS5 firmware 14.23** (`r230729/releases/14.23`), tested 2026-12-26. Requires an existing userland jailbreak with an ELF loader on TCP 9021 (e.g. ElNino). In-memory only, nothing is written to the console.

## The problem

Remote Play's controller is a virtual DualSense. When a controller connected directly to the PS5 picks the same PS5 user that Remote Play is using, the login manager (`SceShellUI` → `Sce.Vsh.ShellUI.LoginMgr.dll.sprx`) evicts the existing controller via `sceMbusDisconnectDevice`. The official Remote Play session then ends.

`rplc` patches `sceMbusDisconnectDevice` in `libSceMbus.sprx` (+0x43d0) to:

```asm
xor eax, eax    ; 31 c0
ret             ; c3
```

So eviction attempts return success without disconnecting anything, and the local controller stays active alongside the Remote Play session.

## Modes

Mode is chosen over the control socket (the receiver sends `MODE <mode>` on connect) or `/data/rplc/mode.txt`. Multiple modes can be comma-separated (`nodisconnect,dump`). If neither is present, it defaults to **`nodisconnect`**.

| mode | what it does |
| --- | --- |
| `nodisconnect` (default) | stubs `sceMbusDisconnectDevice` (`WNxCIjZdcTo`) to `xor eax,eax; ret` in the `libSceMbus` copies used by SceShellCore / SceRemotePlay / SceShellUI. Records original bytes in `/data/rplc/patches.txt`. |
| `dump` | raw-dumps mapped images of `SceShellCore`, `SceRemotePlay` and relevant libs to `/data/rplc/dumps/`, streams them to the receiver. |
| `modules` | enumerates every loaded module in `SceShellCore`, `SceShellUI`, `SceRemotePlay`, scans for LoginMgr strings, dumps matches + main modules. |
| `status` | read-only: pids, module bases/paths, resolves Mbus / RemotePlay / Pad / HidControl NIDs. |
| `restore` | puts the original bytes back using `/data/rplc/patches.txt` (same boot only). |

A reboot also clears the patch.

## Build

Needs a [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk) v0.50 tree. SDK v0.50 predates the 14.23 crt switch case, so the Makefile post-patches the single `cmp ebx, 0x14220000` to `0x14230000` after linking — the same fix the kdump payload used.

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make clean all
```

Output: `rplc.elf`.

## Run

### No receiver (default `nodisconnect`)

Just send the ELF to the console's elfldr:

```sh
nc -q 0 <ps5-ip> 9021 < rplc.elf
```

The payload waits ~2 s for a host receiver, finds none, applies `nodisconnect`, logs to `/data/rplc/rplc.log`, and shows a toast. No host helper needed.

### With the receiver (dumps / other modes)

1. Start the host receiver first. It retries until the payload connects and sends the mode over the socket:

   ```sh
   python3 rplc_recv.py --host <ps5-ip> --mode dump
   ```

2. Send the ELF to the console's elfldr:

   ```sh
   nc -q 0 <ps5-ip> 9021 < rplc.elf
   ```

   (or `make test PS5_HOST=<ps5-ip>`)

3. Start Remote Play, connect your controller directly to the PS5 and pick the same user. The stream should stay alive and the local controller should work.

You can also write the mode to `/data/rplc/mode.txt` (host-sent mode takes priority).

## Notes

- Not affiliated with Sony. Use on your own console, at your own risk.
- Only the `libSceMbus` `sceMbusDisconnectDevice` entry is modified, in memory. Reboot or `--mode restore` undoes it.
- The mapped-image dump code is there for porting to other firmware/versions; module-relative offsets from the 14.23 analysis are in [`docs/14.23-notes.md`](docs/14.23-notes.md).

## Credits

- `io.c` / `io.h` / `self.c` / `self.h` / `self-prospero.c` / `sha256.c` / `sha256.h`: from the PS5 Payload SDK by John Törnblom (GPL-3.0).
- Prior work that informed the approach: `earthonion/remoteplay_unlock` (SceRemotePlay patch technique), `Darkatek7/ProsperoSunshine` and `phantomptr/ps5upload` (Mbus/virtual pad and Remote Play behaviour notes).
- License: GPL-3.0-only (see [LICENSE](LICENSE)).
